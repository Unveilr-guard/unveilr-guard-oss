// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package harness

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The registry is a set of claims about other vendors' products. These tests keep
// each claim sourced and keep the vocabulary closed, so an unsupported boundary
// cannot quietly read as covered.

func TestEveryAdapterDeclaresEveryBoundaryWithAKnownOffer(t *testing.T) {
	known := map[Offer]bool{
		OfferBlockingFailClosed: true, OfferBlockingFailOpen: true, OfferPostEventOnly: true,
		OfferHarnessSetting: true, OfferNone: true, OfferUnknown: true,
	}
	for _, a := range Registry() {
		seen := map[string]bool{}
		for _, c := range a.Capabilities {
			if !known[c.Offer] {
				t.Errorf("%s/%s: unknown offer %q", a.ID, c.Boundary, c.Offer)
			}
			if seen[c.Boundary] {
				t.Errorf("%s declares %s twice", a.ID, c.Boundary)
			}
			seen[c.Boundary] = true
		}
		for _, b := range Boundaries {
			if !seen[b] {
				t.Errorf("%s does not declare %s; say unknown rather than leave it out", a.ID, b)
			}
		}
	}
}

func TestEveryAdapterCitesWhereItsFactsCameFrom(t *testing.T) {
	for _, a := range Registry() {
		if len(a.Sources) == 0 || len(a.Limitations) == 0 || a.HookTrust == "" {
			t.Errorf("%s needs sources, limitations and a hook-trust statement", a.ID)
		}
		for _, s := range a.Sources {
			if s.URL == "" || s.Read == "" || (s.Kind != "vendor_docs" && s.Kind != "installed_version") {
				t.Errorf("%s: incomplete source %+v", a.ID, s)
			}
		}
	}
}

func TestABlockingOfferNamesTheEventsThatBlock(t *testing.T) {
	for _, a := range Registry() {
		for _, c := range a.Capabilities {
			blocking := c.Offer == OfferBlockingFailClosed || c.Offer == OfferBlockingFailOpen
			if blocking && len(c.Events) == 0 {
				t.Errorf("%s/%s claims a blocking hook without naming its event", a.ID, c.Boundary)
			}
		}
	}
}

func TestCodexIsNeverDeclaredFailClosed(t *testing.T) {
	// Codex documents that a PreToolUse error or timeout can let the tool run, and no setting that changes it.
	a, _ := ByID("codex")
	for _, c := range a.Capabilities {
		if c.Offer == OfferBlockingFailClosed {
			t.Fatalf("codex/%s is declared fail-closed without a documented setting", c.Boundary)
		}
	}
	if a.FailClosedSince != "" {
		t.Fatal("codex has no fail-closed version")
	}
}

// fakeMachine is a home directory and a set of files, with no real binaries run.
type fakeMachine struct {
	t       *testing.T
	home    string
	project string
	sys     string
	bins    map[string]string
	version map[string]string
}

func newMachine(t *testing.T) *fakeMachine {
	root := t.TempDir()
	m := &fakeMachine{t: t, home: filepath.Join(root, "home"), project: filepath.Join(root, "repo"), sys: filepath.Join(root, "sys"),
		bins: map[string]string{}, version: map[string]string{}}
	for _, d := range []string{m.home, m.project, m.sys} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return m
}

func (m *fakeMachine) write(path, body string) {
	m.t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		m.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		m.t.Fatal(err)
	}
}

func (m *fakeMachine) env() Env {
	return Env{
		Home: m.home, GOOS: "linux",
		Getenv: func(string) string { return "" },
		LookPath: func(name string) (string, error) {
			if p, ok := m.bins[name]; ok {
				return p, nil
			}
			return "", errors.New("not found")
		},
		Version:  func(path string) string { return m.version[path] },
		ReadFile: func(p string) ([]byte, error) { return os.ReadFile(m.redirect(p)) },
		Exists: func(p string) bool {
			_, err := os.Stat(m.redirect(p))
			return err == nil
		},
	}
}

// redirect maps the absolute managed-settings paths into the test's own directory.
func (m *fakeMachine) redirect(p string) string {
	if strings.HasPrefix(p, "/etc/") {
		return filepath.Join(m.sys, p)
	}
	return p
}

func row(t *testing.T, report []HarnessCoverage, id, boundary string) BoundaryCoverage {
	t.Helper()
	for _, hc := range report {
		if hc.ID != id {
			continue
		}
		for _, b := range hc.Boundaries {
			if b.Boundary == boundary {
				return b
			}
		}
	}
	t.Fatalf("no %s/%s row", id, boundary)
	return BoundaryCoverage{}
}

const guardHook = `{"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": "ug hook pre-tool"%s}]}]}}`

func TestDiscoveryFindsOnlyWhatIsThereAndHidesPaths(t *testing.T) {
	m := newMachine(t)
	m.bins["claude"] = "/usr/bin/claude"
	m.version["/usr/bin/claude"] = "2.1.300 (Claude Code)"
	m.write(filepath.Join(m.home, ".claude", "settings.json"), `{}`)
	m.write(filepath.Join(m.project, ".codex", "config.toml"), `approval_policy = "on-request"`)
	got := Discover(m.env(), m.project)
	byID := map[string]Installation{}
	for _, inst := range got {
		byID[inst.ID] = inst
	}
	if c := byID["claude-code"]; !c.Present || c.Version != "2.1.300 (Claude Code)" || c.ConfigFiles[0].Display != "~/.claude/settings.json" {
		t.Fatalf("claude: %+v", c)
	}
	if c := byID["codex"]; !c.Present || c.Binary != "" || c.ConfigFiles[0].Display != ".codex/config.toml" || c.ConfigFiles[0].Scope != "project" {
		t.Fatalf("a project's .codex directory is enough to report Codex: %+v", c)
	}
	if byID["cursor"].Present {
		t.Fatal("nothing of Cursor exists here")
	}
}

func TestAUnveilrHookIsEnforcedOnlyWhenManagedFailClosedAndSupported(t *testing.T) {
	cases := []struct {
		name, version, path, onFailure string
		want                           Status
		reason                         string
	}{
		{"managed, fail-closed, supported version", "2.1.300", "/etc/claude-code/managed-settings.json", `, "onFailure": "block"`, StatusEnforced, ""},
		{"user settings can be edited by the agent's user", "2.1.300", "home:.claude/settings.json", `, "onFailure": "block"`, StatusIntercepted, "can change"},
		{"fails open", "2.1.300", "/etc/claude-code/managed-settings.json", ``, StatusIntercepted, "not set to fail closed"},
		{"version predates onFailure", "2.1.150", "/etc/claude-code/managed-settings.json", `, "onFailure": "block"`, StatusIntercepted, "predates"},
		{"version unknown", "", "/etc/claude-code/managed-settings.json", `, "onFailure": "block"`, StatusValidationRequired, "version is unknown"},
		{"project hook needs workspace trust", "2.1.300", "project:.claude/settings.json", `, "onFailure": "block"`, StatusValidationRequired, "trusted"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := newMachine(t)
			m.bins["claude"] = "/usr/bin/claude"
			m.version["/usr/bin/claude"] = tc.version
			path := tc.path
			switch {
			case strings.HasPrefix(path, "home:"):
				path = filepath.Join(m.home, strings.TrimPrefix(path, "home:"))
			case strings.HasPrefix(path, "project:"):
				path = filepath.Join(m.project, strings.TrimPrefix(path, "project:"))
			default:
				path = m.redirect(path)
			}
			m.write(path, strings.Replace(guardHook, "%s", tc.onFailure, 1))
			env := m.env()
			report := Coverage(env, Discover(env, m.project))
			for _, b := range []string{BoundaryToolCall, BoundaryShell, BoundaryMCP, BoundaryFileRead} {
				r := row(t, report, "claude-code", b)
				if r.Status != tc.want {
					t.Fatalf("%s: got %s, want %s (%v)", b, r.Status, tc.want, r.Reasons)
				}
				if tc.reason != "" && !strings.Contains(strings.Join(r.Reasons, " "), tc.reason) {
					t.Fatalf("%s: reasons %v do not say %q", b, r.Reasons, tc.reason)
				}
			}
			if r := row(t, report, "claude-code", BoundaryPrompt); r.Status != StatusNotConfigured {
				t.Fatalf("a PreToolUse hook does not cover prompts: %s", r.Status)
			}
		})
	}
}

func TestANarrowHookCoversOnlyItsOwnBoundary(t *testing.T) {
	m := newMachine(t)
	m.bins["claude"] = "/usr/bin/claude"
	m.version["/usr/bin/claude"] = "2.1.300"
	m.write(filepath.Join(m.sys, "/etc/claude-code/managed-settings.json"),
		`{"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "ug hook", "onFailure": "block"}]}]}}`)
	env := m.env()
	report := Coverage(env, Discover(env, ""))
	if r := row(t, report, "claude-code", BoundaryShell); r.Status != StatusEnforced {
		t.Fatalf("shell: %s %v", r.Status, r.Reasons)
	}
	for _, b := range []string{BoundaryToolCall, BoundaryMCP, BoundaryFileRead} {
		if r := row(t, report, "claude-code", b); r.Status != StatusNotConfigured {
			t.Fatalf("a Bash-only hook does not cover %s: %s", b, r.Status)
		}
	}
}

func TestAManagedOnlyPolicyStopsUserHooksFromCounting(t *testing.T) {
	m := newMachine(t)
	m.bins["claude"] = "/usr/bin/claude"
	m.version["/usr/bin/claude"] = "2.1.300"
	m.write(filepath.Join(m.sys, "/etc/claude-code/managed-settings.json"), `{"allowManagedHooksOnly": true}`)
	m.write(filepath.Join(m.home, ".claude", "settings.json"), strings.Replace(guardHook, "%s", `, "onFailure": "block"`, 1))
	env := m.env()
	r := row(t, Coverage(env, Discover(env, "")), "claude-code", BoundaryShell)
	if r.Status != StatusNotConfigured || !strings.Contains(strings.Join(r.Reasons, " "), "allowManagedHooksOnly") {
		t.Fatalf("a user hook does not run under allowManagedHooksOnly: %s %v", r.Status, r.Reasons)
	}
}

func TestCodexHooksAreAtBestInterceptedAndOffWhenDisabled(t *testing.T) {
	m := newMachine(t)
	m.write(filepath.Join(m.home, ".codex", "hooks.json"), `{"hooks": {"PreToolUse": [{"hooks": [{"type": "command", "command": "unveilr hook"}]}]}}`)
	env := m.env()
	r := row(t, Coverage(env, Discover(env, "")), "codex", BoundaryShell)
	if r.Status != StatusValidationRequired || !strings.Contains(strings.Join(r.Reasons, " "), "no fail-closed setting") {
		t.Fatalf("a user Codex hook fails open and needs trust: %s %v", r.Status, r.Reasons)
	}
	m.write(filepath.Join(m.sys, "/etc/codex/hooks.json"), `{"hooks": {"PreToolUse": [{"hooks": [{"type": "command", "command": "unveilr hook"}]}]}}`)
	r = row(t, Coverage(env, Discover(env, "")), "codex", BoundaryShell)
	if r.Status != StatusIntercepted {
		t.Fatalf("even a managed Codex hook fails open, so it is never enforced: %s %v", r.Status, r.Reasons)
	}
	m.write(filepath.Join(m.home, ".codex", "config.toml"), "[features]\nhooks = false\n")
	r = row(t, Coverage(env, Discover(env, "")), "codex", BoundaryShell)
	if r.Status != StatusNotConfigured {
		t.Fatalf("hooks turned off: %s", r.Status)
	}
}

func TestNonGuardHooksAndUnsupportedBoundariesAreSaidPlainly(t *testing.T) {
	m := newMachine(t)
	m.write(filepath.Join(m.home, ".cursor", "hooks.json"), `{"hooks": {"beforeShellExecution": [{"command": "./audit.sh", "failClosed": true}]}}`)
	m.write(filepath.Join(m.home, ".cursor", "mcp.json"), `{"mcpServers": {
	  "wrapped": {"command": "unveilr", "args": ["mcp", "proxy", "--policy", "p.yaml", "--", "npx", "x@1.0.0"]},
	  "direct": {"command": "npx", "args": ["y@1.0.0"]}}}`)
	env := m.env()
	report := Coverage(env, Discover(env, ""))
	r := row(t, report, "cursor", BoundaryShell)
	if r.Status != StatusNotConfigured || !strings.Contains(strings.Join(r.Reasons, " "), "none calls Unveilr") {
		t.Fatalf("someone else's hook is not Unveilr coverage: %s %v", r.Status, r.Reasons)
	}
	if r := row(t, report, "cursor", BoundaryCredentials); r.Status != StatusUnsupported {
		t.Fatalf("credentials: %s", r.Status)
	}
	var servers []MCPServerCoverage
	for _, hc := range report {
		if hc.ID == "cursor" {
			servers = hc.MCPServers
		}
	}
	if len(servers) != 2 || servers[0].Name != "direct" || servers[0].Status != StatusNotConfigured || servers[1].Status != StatusIntercepted {
		t.Fatalf("mcp servers: %+v", servers)
	}
}

func TestVersionComparison(t *testing.T) {
	for _, tc := range []struct {
		have, want  string
		atLeast, ok bool
	}{
		{"2.1.295 (Claude Code)", "2.1.295", true, true},
		{"2.1.300", "2.1.295", true, true},
		{"2.1.150 (Claude Code)", "2.1.295", false, true},
		{"2.10.0", "2.9.9", true, true},
		{"", "2.1.295", false, false},
		{"2026.05.24-dda726e", "2.1.295", true, true},
	} {
		atLeast, ok := versionAtLeast(tc.have, tc.want)
		if atLeast != tc.atLeast || ok != tc.ok {
			t.Errorf("%q >= %q: got %v %v", tc.have, tc.want, atLeast, ok)
		}
	}
}

func TestThePublishedTableMatchesTheRegistry(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "harnesses.md"))
	if err != nil {
		t.Fatal(err)
	}
	rows := map[string][]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		cells := strings.Split(strings.Trim(line, "| "), "|")
		if len(cells) != 4 {
			continue
		}
		for i := range cells {
			cells[i] = strings.TrimSpace(cells[i])
		}
		rows[cells[0]] = cells[1:]
	}
	order := []string{"claude-code", "codex", "cursor"}
	for _, b := range Boundaries {
		row, ok := rows[b]
		if !ok {
			t.Errorf("docs/harnesses.md has no row for %s", b)
			continue
		}
		for i, id := range order {
			a, _ := ByID(id)
			if got, want := row[i], string(a.Capability(b).Offer); got != want {
				t.Errorf("%s/%s: docs say %q, registry says %q", id, b, got, want)
			}
		}
	}
}
