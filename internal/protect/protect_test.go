// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package protect

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.unveilr.ai/guard/internal/evidence"
	"go.unveilr.ai/guard/internal/fixture"
	"go.unveilr.ai/guard/internal/policy/loader"
	"go.unveilr.ai/guard/internal/scanner/repo"
	"go.unveilr.ai/guard/pkg/policy"
)

const fakeBinary = "/opt/unveilr/bin/unveilr" // never executed by these tests

// newFixture creates a fixture project and the options every step uses.
func newFixture(t *testing.T, binary string) Options {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "demo")
	if err := fixture.Init(dir, binary, time.Now()); err != nil {
		t.Fatal(err)
	}
	return Options{Project: dir, Binary: binary, StateDir: filepath.Join(root, "state"), Ledger: filepath.Join(root, "evidence.jsonl")}
}

// snapshot is every file under dir with its content and mode.
func snapshot(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, _ := os.ReadFile(path)
		info, _ := d.Info()
		rel, _ := filepath.Rel(dir, path)
		out[rel] = info.Mode().String() + " " + string(raw)
		return nil
	})
	return out
}

func sameTree(t *testing.T, before, after map[string]string) {
	t.Helper()
	if len(before) != len(after) {
		t.Fatalf("files changed: %d before, %d after", len(before), len(after))
	}
	for k, v := range before {
		if after[k] != v {
			t.Fatalf("%s changed", k)
		}
	}
}

func serverEntryOf(t *testing.T, project, name string) ServerCommand {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(project, ".mcp.json"))
	if err != nil {
		t.Fatal(err)
	}
	return ServerCommand{Command: rawCommand(raw, name), Args: rawArgs(raw, name)}
}

func editConfig(t *testing.T, project string, edit func(servers map[string]any)) {
	t.Helper()
	path := filepath.Join(project, ".mcp.json")
	raw, _ := os.ReadFile(path)
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	edit(doc["mcpServers"].(map[string]any))
	out, _ := json.MarshalIndent(doc, "", "  ")
	if err := os.WriteFile(path, out, 0o644); err != nil {
		t.Fatal(err)
	}
}

// ACT-06: the preview explains the change and leaves active configuration unchanged.
func TestPreviewExplainsTheChangeAndWritesNothing(t *testing.T) {
	o := newFixture(t, fakeBinary)
	before := snapshot(t, filepath.Dir(o.Project))
	p, err := Plan(o)
	if err != nil {
		t.Fatal(err)
	}
	sameTree(t, before, snapshot(t, filepath.Dir(o.Project)))
	again, _ := Plan(o)
	if p.ID == "" || p.ID != again.ID {
		t.Fatalf("the preview id must be stable for the same state: %q %q", p.ID, again.ID)
	}
	if p.Finding != "UVR-1206" || p.Server != fixture.ServerName || p.Task != "fixture-read-notes" || p.Verified {
		t.Fatalf("preview = %+v", p)
	}
	if p.Existing.Wrapped || !strings.HasPrefix(p.Existing.Summary, "None") {
		t.Fatalf("existing = %+v", p.Existing)
	}
	if strings.Join(p.AffectedOperations, ",") != "write_file" || strings.Join(p.UnchangedCapabilities, ",") != "read_file,list_directory" {
		t.Fatalf("operations = %v, unchanged = %v", p.AffectedOperations, p.UnchangedCapabilities)
	}
	if !strings.Contains(p.Expected[0], "not yet verified") || p.Ownership == "" || p.EnforcementBoundary == "" {
		t.Fatalf("expected = %v", p.Expected)
	}
	for _, u := range repo.UnmanagedMCPPaths {
		if !contains(p.Limitations, u) {
			t.Fatalf("limitations must list the unmanaged path %q", u)
		}
	}
	parsed, err := policy.Parse([]byte(p.Proposed.PolicyYAML))
	if err != nil || policy.SetHash([]policy.Policy{parsed}) != p.Proposed.Revision {
		t.Fatalf("the proposed policy must parse to the previewed revision: %v", err)
	}
	policyAbs := filepath.Join(o.Project, ".unveilr", "policies", "workspace-files.yaml")
	want := append([]string{"mcp", "proxy", "--mode", "enforce", "--name", fixture.ServerName, "--agent", "fixture-agent", "--policy", policyAbs, "--"},
		append([]string{p.Proposed.ConfigBefore.Command}, p.Proposed.ConfigBefore.Args...)...)
	if p.Proposed.ConfigAfter.Command != fakeBinary || strings.Join(p.Proposed.ConfigAfter.Args, " ") != strings.Join(want, " ") {
		t.Fatalf("config after = %+v", p.Proposed.ConfigAfter)
	}
}

// ACT-07: the reviewed policy becomes active only following user approval.
func TestApplyWithoutApprovalChangesNothing(t *testing.T) {
	o := newFixture(t, fakeBinary)
	p, _ := Plan(o)
	before := snapshot(t, filepath.Dir(o.Project))
	if _, err := Apply(o, p.ID); !errors.Is(err, ErrNotApproved) {
		t.Fatalf("err = %v", err)
	}
	sameTree(t, before, snapshot(t, filepath.Dir(o.Project)))
}

func TestApplyRefusesAPreviewOfAnotherState(t *testing.T) {
	o := newFixture(t, fakeBinary)
	o.Approved = true
	p, _ := Plan(o)
	if _, err := Apply(o, "pv_0000000000000000"); !errors.Is(err, ErrPreviewStale) {
		t.Fatalf("wrong id: err = %v", err)
	}
	editConfig(t, o.Project, func(s map[string]any) { s["other"] = map[string]any{"command": "true"} })
	edited := snapshot(t, o.Project)
	if _, err := Apply(o, p.ID); !errors.Is(err, ErrPreviewStale) {
		t.Fatalf("changed config: err = %v", err)
	}
	sameTree(t, edited, snapshot(t, o.Project))
}

func TestApplyNeverReplacesAnotherPolicyFile(t *testing.T) {
	o := newFixture(t, fakeBinary)
	o.Approved = true
	mine := filepath.Join(o.Project, ".unveilr", "policies", "workspace-files.yaml")
	if err := os.MkdirAll(filepath.Dir(mine), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mine, []byte("# someone else's policy\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	p, err := Plan(o)
	if err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, o.Project)
	if _, err := Apply(o, p.ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("err = %v", err)
	}
	sameTree(t, before, snapshot(t, o.Project))
}

func TestApplyDoesNotWriteThroughALinkedFolder(t *testing.T) {
	o := newFixture(t, fakeBinary)
	o.Approved = true
	outside := t.TempDir()
	p, err := Plan(o)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(o.Project, ".unveilr"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(o.Project, ".unveilr", "policies")); err != nil {
		t.Skip(err)
	}
	if _, err := Apply(o, p.ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("err = %v", err)
	}
	if entries, _ := os.ReadDir(outside); len(entries) != 0 {
		t.Fatalf("wrote %v outside the project", entries)
	}
}

func TestApplyConfiguresTheWrapAndRecordsItAsConfiguredOnly(t *testing.T) {
	o := newFixture(t, fakeBinary)
	o.Approved = true
	p, _ := Plan(o)
	res, err := Apply(o, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != "APPLIED_NOT_VERIFIED" || res.Revision != p.Proposed.Revision || res.EvidenceID == "" {
		t.Fatalf("result = %+v", res)
	}
	if got := serverEntryOf(t, o.Project, fixture.ServerName); strings.Join(got.Args, " ") != strings.Join(p.Proposed.ConfigAfter.Args, " ") {
		t.Fatalf("configured = %+v", got)
	}
	loaded, err := loader.Load([]string{filepath.Join(o.Project, filepath.FromSlash(p.Proposed.PolicyPath))})
	if err != nil || policy.SetHash(loaded.Policies) != p.Proposed.Revision {
		t.Fatalf("the written policy does not load as the previewed revision: %v", err)
	}
	if f := scanAuthority(t, o.Project); len(f) != 0 {
		t.Fatalf("the finding must clear once the wrap denies the write: %+v", f)
	}
	if _, err := Plan(o); !errors.Is(err, ErrNoFinding) {
		t.Fatalf("a second preview must find nothing to protect: %v", err)
	}
	records, _ := evidence.ReadRecords(o.Ledger, 0)
	if len(records) != 1 {
		t.Fatalf("records = %d", len(records))
	}
	e := records[0].Event
	if e.Adapter.Name != "unveilr-protect" || e.Intent.Context["classification"] != repo.AuthorityConfigured ||
		e.Intent.Context["policyRevision"] != p.Proposed.Revision || e.Intent.Context["projectId"] != ProjectID(o.Project) {
		t.Fatalf("apply evidence = %+v", e.Intent)
	}
	if raw, _ := json.Marshal(e); strings.Contains(string(raw), o.Project) {
		t.Fatal("evidence must not record the project path")
	}
}

// ACT-13: the previous configuration is restored and checked.
func TestRollbackRestoresTheOriginalBytes(t *testing.T) {
	o := newFixture(t, fakeBinary)
	original := snapshot(t, o.Project)
	o.Approved = true
	p, _ := Plan(o)
	if _, err := Apply(o, p.ID); err != nil {
		t.Fatal(err)
	}
	unconfirmed := o
	unconfirmed.Approved = false
	applied := snapshot(t, o.Project)
	if _, err := Rollback(unconfirmed); !errors.Is(err, ErrNotConfirmed) || !strings.Contains(err.Error(), p.Proposed.Revision) {
		t.Fatalf("rollback without --yes must say what it would remove: %v", err)
	}
	sameTree(t, applied, snapshot(t, o.Project))

	res, err := Rollback(o)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != "RESTORED" || res.Revision != p.Proposed.Revision || res.RestoredRevision != "" || !strings.HasPrefix(res.RestoredState, "None") {
		t.Fatalf("result = %+v", res)
	}
	sameTree(t, original, snapshot(t, o.Project))
	if f := scanAuthority(t, o.Project); len(f) != 1 {
		t.Fatal("the finding is open again after rollback")
	}
	if _, err := Rollback(o); !errors.Is(err, ErrNothingToUndo) {
		t.Fatalf("a second rollback: %v", err)
	}
	records, _ := evidence.ReadRecords(o.Ledger, 0)
	if last := records[len(records)-1].Event; last.Intent.Action.Name != "rollback" || last.Intent.Context["policyRevisionRemoved"] != p.Proposed.Revision {
		t.Fatalf("rollback evidence = %+v", last.Intent)
	}
}

func TestRollbackKeepsUnrelatedEdits(t *testing.T) {
	o := newFixture(t, fakeBinary)
	before := serverEntryOf(t, o.Project, fixture.ServerName)
	o.Approved = true
	p, _ := Plan(o)
	if _, err := Apply(o, p.ID); err != nil {
		t.Fatal(err)
	}
	editConfig(t, o.Project, func(s map[string]any) {
		s["notes-search"] = map[string]any{"command": "npx", "args": []any{"-y", "notes"}}
	})
	res, err := Rollback(o)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != "PROTECTION_REMOVED" {
		t.Fatalf("status = %s", res.Status)
	}
	if got := serverEntryOf(t, o.Project, fixture.ServerName); got.Command != before.Command || strings.Join(got.Args, " ") != strings.Join(before.Args, " ") {
		t.Fatalf("server entry = %+v, want %+v", got, before)
	}
	if got := serverEntryOf(t, o.Project, "notes-search"); got.Command != "npx" {
		t.Fatal("the unrelated server was lost")
	}
}

func TestRollbackLeavesAHandEditedServerAlone(t *testing.T) {
	o := newFixture(t, fakeBinary)
	o.Approved = true
	p, _ := Plan(o)
	if _, err := Apply(o, p.ID); err != nil {
		t.Fatal(err)
	}
	editConfig(t, o.Project, func(s map[string]any) {
		s[fixture.ServerName].(map[string]any)["args"] = []any{"mcp", "proxy", "--", "something-else"}
	})
	edited := snapshot(t, o.Project)
	if _, err := Rollback(o); !errors.Is(err, ErrConflict) {
		t.Fatalf("err = %v", err)
	}
	sameTree(t, edited, snapshot(t, o.Project))
}

func TestAnObserveWrapComesBackExactlyAsItWas(t *testing.T) {
	o := newFixture(t, fakeBinary)
	mine := filepath.Join(o.Project, "audit.yaml")
	if err := os.WriteFile(mine, []byte(`apiVersion: guard.unveilr.ai/v1alpha1
kind: Policy
metadata: {name: audit}
spec:
  rules:
    - id: warn-list
      match: {action.name: list_directory}
      effect: warn
`), 0o644); err != nil {
		t.Fatal(err)
	}
	inner := serverEntryOf(t, o.Project, fixture.ServerName)
	observe := append([]string{"mcp", "proxy", "--mode", "observe", "--policy", mine, "--", inner.Command}, inner.Args...)
	editConfig(t, o.Project, func(s map[string]any) {
		args := make([]any, len(observe))
		for i, a := range observe {
			args[i] = a
		}
		s[fixture.ServerName] = map[string]any{"command": fakeBinary, "args": args}
	})
	o.Approved = true
	p, err := Plan(o)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Existing.Wrapped || p.Existing.Mode != "observe" || p.Existing.Revision == "" || !contains(p.Proposed.ConfigAfter.Args, mine) {
		t.Fatalf("preview = %+v / %+v", p.Existing, p.Proposed.ConfigAfter)
	}
	if !strings.Contains(strings.Join(p.Expected, " "), "observe mode today") {
		t.Fatalf("the preview must say the mode changes: %v", p.Expected)
	}
	if _, err := Apply(o, p.ID); err != nil {
		t.Fatal(err)
	}
	editConfig(t, o.Project, func(s map[string]any) { s["other"] = map[string]any{"command": "true"} })
	res, err := Rollback(o)
	if err != nil {
		t.Fatal(err)
	}
	if got := serverEntryOf(t, o.Project, fixture.ServerName); strings.Join(got.Args, " ") != strings.Join(observe, " ") {
		t.Fatalf("after rollback = %v, want the observe wrap %v", got.Args, observe)
	}
	if res.RestoredRevision != p.Existing.Revision || !strings.Contains(res.RestoredState, "observe mode") {
		t.Fatalf("result = %+v", res)
	}
}

func TestPreviewRefusesAWrapItDoesNotManage(t *testing.T) {
	o := newFixture(t, fakeBinary)
	inner := serverEntryOf(t, o.Project, fixture.ServerName)
	args := []any{"mcp", "proxy", "--task", "task.yaml", "--", inner.Command}
	for _, a := range inner.Args {
		args = append(args, a)
	}
	editConfig(t, o.Project, func(s map[string]any) { s[fixture.ServerName] = map[string]any{"command": fakeBinary, "args": args} })
	if _, err := Plan(o); !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), "--task") {
		t.Fatalf("err = %v", err)
	}
}

func TestPreviewShowsRedactedArgumentsAndApplyKeepsTheRealOnes(t *testing.T) {
	o := newFixture(t, fakeBinary)
	editConfig(t, o.Project, func(s map[string]any) {
		entry := s[fixture.ServerName].(map[string]any)
		entry["args"] = append(entry["args"].([]any), "--token=ghp_0123456789abcdef0123")
	})
	o.Approved = true
	p, err := Plan(o)
	if err != nil {
		t.Fatal(err)
	}
	if raw, _ := json.Marshal(p); strings.Contains(string(raw), "ghp_0123456789abcdef0123") {
		t.Fatal("the preview leaks the token")
	}
	if _, err := Apply(o, p.ID); err != nil {
		t.Fatal(err)
	}
	if got := serverEntryOf(t, o.Project, fixture.ServerName); !contains(got.Args, "--token=ghp_0123456789abcdef0123") {
		t.Fatalf("apply must keep the server's real arguments: %v", got.Args)
	}
}

func TestCompareWithoutRunsIsUnknown(t *testing.T) {
	o := newFixture(t, fakeBinary)
	o.Server = fixture.ServerName
	c, err := Compare(o)
	if err != nil {
		t.Fatal(err)
	}
	if c.Verdict != CompareUnknown || c.Rows[0].Before.Classification != repo.AuthorityUnknown || len(c.UnmanagedPaths) == 0 || len(c.NotTested) == 0 {
		t.Fatalf("comparison = %+v", c)
	}
}

func scanAuthority(t *testing.T, dir string) []repo.Finding {
	t.Helper()
	findings, err := repo.Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []repo.Finding
	for _, f := range findings {
		if f.Rule == "UVR-1206" || f.Rule == "UVR-1207" {
			out = append(out, f)
		}
	}
	return out
}

func contains(items []string, want string) bool {
	for _, item := range items {
		if item == want {
			return true
		}
	}
	return false
}

// The same steps on a project that uses the reference filesystem server. Only
// the configuration is exercised here: verify runs against the fixture alone.
func TestProtectWorksOnTheReferenceFilesystemServer(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, body string) {
		path := filepath.Join(dir, rel)
		_ = os.MkdirAll(filepath.Dir(path), 0o755)
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	original := `{"mcpServers":{"docs":{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem@2.4.2","./docs"]},` +
		`"notes":{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem","./notes"]}}}`
	write(".mcp.json", original)
	write(".unveilr/task.yaml", `apiVersion: guard.unveilr.ai/v1alpha1
kind: TaskAuthorization
metadata: {id: summarize-docs}
spec:
  agentId: claude-code
  sessionId: docs
  expiresAt: 2099-01-01T00:00:00Z
  capabilities: [read_file, read_text_file, list_directory, search_files]
`)
	o := Options{Project: dir, Binary: fakeBinary, StateDir: filepath.Join(t.TempDir(), "state"), Ledger: filepath.Join(t.TempDir(), "e.jsonl"), Approved: true}
	if _, err := Plan(o); err == nil {
		t.Fatal("with two protectable servers the preview must ask which one")
	}
	o.Server = "docs"
	p, err := Plan(o)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(p.AffectedOperations, ",") != "append_file,copy_file,create_directory,edit_file,move_file,write_file" ||
		strings.Join(p.AffectedResources, ",") != "./docs" {
		t.Fatalf("preview = %v on %v", p.AffectedOperations, p.AffectedResources)
	}
	if _, err := Apply(o, p.ID); err != nil {
		t.Fatal(err)
	}
	got := serverEntryOf(t, dir, "docs")
	if got.Command != fakeBinary || !contains(got.Args, "--agent") || !contains(got.Args, "claude-code") || got.Args[len(got.Args)-1] != "./docs" {
		t.Fatalf("docs entry = %+v", got)
	}
	if other := serverEntryOf(t, dir, "notes"); other.Command != "npx" {
		t.Fatal("the other server must be left alone")
	}
	var open []string
	for _, f := range scanAuthority(t, dir) {
		open = append(open, f.Authority.Server)
	}
	if strings.Join(open, ",") != "notes" {
		t.Fatalf("open findings after protecting docs = %v", open)
	}
	if _, err := Rollback(o); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(filepath.Join(dir, ".mcp.json")); string(raw) != original {
		t.Fatalf("rollback did not restore the original bytes:\n%s", raw)
	}
}

// A change to .mcp.json in the last moment before the rewrite is kept, and
// nothing of the protection is left behind.
func TestApplyRefusesAChangeMadeWhileApplying(t *testing.T) {
	o := newFixture(t, fakeBinary)
	o.Approved = true
	p, _ := Plan(o)
	beforeConfigWrite = func() {
		editConfig(t, o.Project, func(s map[string]any) { s["added-meanwhile"] = map[string]any{"command": "true"} })
	}
	defer func() { beforeConfigWrite = func() {} }()
	if _, err := Apply(o, p.ID); !errors.Is(err, ErrPreviewStale) {
		t.Fatalf("err = %v", err)
	}
	if got := serverEntryOf(t, o.Project, "added-meanwhile"); got.Command != "true" {
		t.Fatal("the change made meanwhile was lost")
	}
	if got := serverEntryOf(t, o.Project, fixture.ServerName); contains(got.Args, "proxy") {
		t.Fatal("the server was wrapped anyway")
	}
	if _, err := os.Stat(filepath.Join(o.Project, filepath.FromSlash(p.Proposed.PolicyPath))); err == nil {
		t.Fatal("the generated policy was left behind")
	}
	if _, err := Rollback(o); !errors.Is(err, ErrNothingToUndo) {
		t.Fatalf("nothing was applied, so nothing is recorded: %v", err)
	}
}

func TestApplyThatCannotKeepABackupChangesNothing(t *testing.T) {
	o := newFixture(t, fakeBinary)
	o.Approved = true
	// The state directory is fine; only the backup cannot be written.
	if err := os.MkdirAll(o.StateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(o.StateDir, "backups"), []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, o.Project)
	p, _ := Plan(o)
	_, err := Apply(o, p.ID)
	if err == nil || !strings.Contains(err.Error(), "could not keep the previous configuration, so nothing was changed") {
		t.Fatalf("err = %v", err)
	}
	sameTree(t, before, snapshot(t, o.Project))
}
