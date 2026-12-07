// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package harness

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A settings file with odd formatting and key order, so "restored" can only
// pass if the original bytes come back rather than a re-encoding of them.
const userSettings = "{\n\t\"theme\":   \"dark\",\n\t\"permissions\": {\"allow\": [\"Bash(git status)\"]},\n" +
	"\t\"hooks\": {\"PreToolUse\": [{\"matcher\": \"Bash\", \"hooks\": [{\"type\": \"command\", \"command\": \"./audit.sh\"}]}]}\n}\n"

type installFixture struct {
	m      *fakeMachine
	env    Env
	state  string
	binary string
	path   string
}

func newInstall(t *testing.T) installFixture {
	m := newMachine(t)
	f := installFixture{m: m, env: m.env(), state: filepath.Join(m.home, ".unveilr", "runtime"), binary: "/opt/unveilr's/bin/unveilr"}
	f.path, _ = ClaudeSettingsPath(f.env, InstallScopeUser, "")
	return f
}

func (f installFixture) install(t *testing.T, mode, failClosed, version string) InstallResult {
	t.Helper()
	res, err := InstallClaudeCode(f.env, InstallOptions{
		Scope: InstallScopeUser, Binary: f.binary, Policies: []string{"/etc/unveilr/policy.yaml"},
		Mode: mode, FailClosed: failClosed, Version: version, StateDir: f.state,
	})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func (f installFixture) settings(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(f.path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func unveilrHandlers(doc map[string]any) []map[string]any {
	var out []map[string]any
	for _, g := range preToolUse(doc) {
		group, _ := g.(map[string]any)
		handlers, _ := group["hooks"].([]any)
		for _, h := range handlers {
			spec, _ := h.(map[string]any)
			if cmd, _ := spec["command"].(string); strings.Contains(cmd, "hook") && strings.Contains(cmd, "claude-code") {
				out = append(out, spec)
			}
		}
	}
	return out
}

func TestInstallAddsOneHookAndKeepsEverythingElse(t *testing.T) {
	f := newInstall(t)
	f.m.write(f.path, userSettings)
	res := f.install(t, "enforce", FailClosedAuto, "2.1.300 (Claude Code)")
	if res.Action != "installed" || !res.FailClosed {
		t.Fatalf("got %+v", res)
	}
	doc := f.settings(t)
	if doc["theme"] != "dark" || len(preToolUse(doc)) != 2 {
		t.Fatalf("the other settings and the existing hook must survive: %v", doc)
	}
	ours := unveilrHandlers(doc)
	if len(ours) != 1 || ours[0]["onFailure"] != "block" {
		t.Fatalf("unveilr hook: %+v", ours)
	}
	if !strings.HasPrefix(ours[0]["command"].(string), `'/opt/unveilr'\''s/bin/unveilr' hook claude-code`) {
		t.Fatalf("every argument is shell-quoted, including a quote in the path: %s", ours[0]["command"])
	}
	again := f.install(t, "enforce", FailClosedAuto, "2.1.300")
	if again.Action != "unchanged" {
		t.Fatalf("installing twice changes nothing: %s", again.Action)
	}
	switched := f.install(t, "observe", FailClosedAuto, "2.1.300")
	if switched.Action != "updated" || len(unveilrHandlers(f.settings(t))) != 1 {
		t.Fatalf("switching mode replaces the hook rather than adding a second: %+v", switched)
	}
}

func TestFailClosedIsAddedOnlyForAVersionThatSupportsIt(t *testing.T) {
	for _, tc := range []struct {
		version, choice string
		want            bool
		warns           string
	}{
		{"2.1.150 (Claude Code)", FailClosedAuto, false, "predates onFailure"},
		{"", FailClosedAuto, false, "version unknown"},
		{"2.1.295", FailClosedAuto, true, ""},
		{"2.1.150", FailClosedAlways, true, "may not support it"},
		{"2.1.300", FailClosedNever, false, "fails open"},
	} {
		f := newInstall(t)
		res := f.install(t, "enforce", tc.choice, tc.version)
		ours := unveilrHandlers(f.settings(t))
		_, has := ours[0]["onFailure"]
		if res.FailClosed != tc.want || has != tc.want {
			t.Errorf("%s/%s: failClosed %v, key present %v", tc.version, tc.choice, res.FailClosed, has)
		}
		if tc.warns != "" && !strings.Contains(strings.Join(res.Warnings, " "), tc.warns) {
			t.Errorf("%s/%s: warnings %v do not say %q", tc.version, tc.choice, res.Warnings, tc.warns)
		}
	}
}

func TestUninstallRestoresTheOriginalBytes(t *testing.T) {
	f := newInstall(t)
	f.m.write(f.path, userSettings)
	if err := os.Chmod(f.path, 0o640); err != nil {
		t.Fatal(err)
	}
	f.install(t, "enforce", FailClosedAuto, "2.1.300")
	f.install(t, "observe", FailClosedAuto, "2.1.300") // an update in between still restores the true original
	results, err := UninstallClaudeCode(f.env, f.state, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].Action != "restored" {
		t.Fatalf("got %+v", results)
	}
	raw, _ := os.ReadFile(f.path)
	if !bytes.Equal(raw, []byte(userSettings)) {
		t.Fatalf("restored file differs:\n%s", raw)
	}
	if fi, _ := os.Stat(f.path); fi.Mode().Perm() != 0o640 {
		t.Fatalf("the file mode must come back too: %v", fi.Mode().Perm())
	}
	if statuses, _ := InstallStatuses(f.state); len(statuses) != 0 {
		t.Fatalf("the install record is cleared: %+v", statuses)
	}
	backups, _ := filepath.Glob(filepath.Join(f.state, "backups", "*"))
	if len(backups) != 0 {
		t.Fatalf("backups are removed after a restore: %v", backups)
	}
}

func TestUninstallRemovesAFileAndDirectoryItCreated(t *testing.T) {
	f := newInstall(t)
	f.install(t, "enforce", FailClosedAuto, "2.1.300")
	if _, err := UninstallClaudeCode(f.env, f.state, "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Dir(f.path)); !os.IsNotExist(err) {
		t.Fatal("the .claude directory the install created must be gone")
	}
}

func TestAFileEditedAfterInstallLosesOnlyTheHook(t *testing.T) {
	f := newInstall(t)
	f.m.write(f.path, userSettings)
	f.install(t, "enforce", FailClosedAuto, "2.1.300")
	doc := f.settings(t)
	doc["model"] = "opus"
	edited, _ := json.MarshalIndent(doc, "", "  ")
	f.m.write(f.path, string(edited))

	statuses, _ := InstallStatuses(f.state)
	if !statuses[0].FileChanged || !statuses[0].HookPresent {
		t.Fatalf("status: %+v", statuses[0])
	}
	results, err := UninstallClaudeCode(f.env, f.state, "", "")
	if err != nil || results[0].Action != "removed-hook-only" {
		t.Fatalf("got %+v %v", results, err)
	}
	after := f.settings(t)
	if after["model"] != "opus" || len(unveilrHandlers(after)) != 0 || len(preToolUse(after)) != 1 {
		t.Fatalf("the user's edit and their own hook stay, the Unveilr hook goes: %v", after)
	}
}

func TestStatusNoticesAHookSomeoneRemoved(t *testing.T) {
	f := newInstall(t)
	f.install(t, "enforce", FailClosedAuto, "2.1.300")
	f.m.write(f.path, `{"theme": "dark"}`)
	statuses, _ := InstallStatuses(f.state)
	if statuses[0].HookPresent || !strings.Contains(statuses[0].Note, "removed") {
		t.Fatalf("status: %+v", statuses[0])
	}
	results, _ := UninstallClaudeCode(f.env, f.state, "", "")
	if results[0].Action != "already-removed" {
		t.Fatalf("uninstall: %+v", results[0])
	}
}

func TestInstallRefusesWhatItCannotSafelyEdit(t *testing.T) {
	f := newInstall(t)
	f.m.write(f.path, "{not json")
	if _, err := InstallClaudeCode(f.env, InstallOptions{Scope: InstallScopeUser, Binary: f.binary, Mode: "enforce", StateDir: f.state}); err == nil {
		t.Fatal("invalid JSON must be left alone")
	}
	if raw, _ := os.ReadFile(f.path); string(raw) != "{not json" {
		t.Fatal("the invalid file was changed")
	}

	g := newInstall(t)
	target := filepath.Join(g.m.home, "elsewhere.json")
	g.m.write(target, `{}`)
	if err := os.MkdirAll(filepath.Dir(g.path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, g.path); err != nil {
		t.Fatal(err)
	}
	if _, err := InstallClaudeCode(g.env, InstallOptions{Scope: InstallScopeUser, Binary: g.binary, Mode: "enforce", StateDir: g.state}); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("writing through a symlink must be refused: %v", err)
	}
	for _, bad := range []InstallOptions{
		{Scope: InstallScopeUser, Binary: "unveilr", Mode: "enforce", StateDir: g.state},
		{Scope: InstallScopeUser, Binary: g.binary, Mode: "audit", StateDir: g.state},
		{Scope: InstallScopeUser, Binary: g.binary, Mode: "enforce", Policies: []string{"policy.yaml"}, StateDir: g.state},
		{Scope: "machine", Binary: g.binary, Mode: "enforce", StateDir: g.state},
	} {
		if _, err := InstallClaudeCode(g.env, bad); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestManagedScopeIsPrintedNeverWritten(t *testing.T) {
	f := newInstall(t)
	res, err := InstallClaudeCode(f.env, InstallOptions{Scope: InstallScopeManaged, Binary: f.binary, Mode: "enforce", FailClosed: FailClosedAuto, Version: "2.1.300", StateDir: f.state})
	if err != nil {
		t.Fatal(err)
	}
	if res.Action != "printed" || res.Path != "/etc/claude-code/managed-settings.json" || !strings.Contains(res.Snippet, "onFailure") {
		t.Fatalf("got %+v", res)
	}
	if _, err := os.Stat(f.m.redirect(res.Path)); !os.IsNotExist(err) {
		t.Fatal("managed settings must not be written")
	}
}

func TestDryRunWritesNothing(t *testing.T) {
	f := newInstall(t)
	res, err := InstallClaudeCode(f.env, InstallOptions{Scope: InstallScopeUser, Binary: f.binary, Mode: "enforce", StateDir: f.state, DryRun: true})
	if err != nil || res.Action != "dry-run" || !strings.Contains(res.Snippet, "PreToolUse") {
		t.Fatalf("got %+v %v", res, err)
	}
	if _, err := os.Stat(f.path); !os.IsNotExist(err) {
		t.Fatal("dry run wrote the settings file")
	}
}

func TestCoverageReadsTheInstalledHook(t *testing.T) {
	f := newInstall(t)
	f.m.bins["claude"] = "/usr/bin/claude"
	f.m.version["/usr/bin/claude"] = "2.1.300"
	f.install(t, "enforce", FailClosedAuto, "2.1.300")
	r := row(t, Coverage(f.env, Discover(f.env, "")), "claude-code", BoundaryShell)
	if r.Status != StatusIntercepted || !strings.Contains(strings.Join(r.Reasons, " "), "can change") {
		t.Fatalf("a user-scope hook is intercepted, never enforced: %s %v", r.Status, r.Reasons)
	}
}
