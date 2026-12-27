// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package repo

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.unveilr.ai/guard/internal/fixture"
)

const readOnlyTask = `apiVersion: guard.unveilr.ai/v1alpha1
kind: TaskAuthorization
metadata: {id: read-notes}
spec:
  agentId: fixture-agent
  sessionId: s1
  expiresAt: 2099-01-01T00:00:00Z
  capabilities: [read_file, list_directory]
`

const denyWritePolicy = `apiVersion: guard.unveilr.ai/v1alpha1
kind: Policy
metadata: {name: deny-write}
spec:
  rules:
    - id: deny-write
      match: {action.name: write_file}
      effect: deny
`

func project(t *testing.T, mcpJSON string, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	files[".mcp.json"] = mcpJSON
	for rel, body := range files {
		path := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func mcpJSON(t *testing.T, command string, args ...string) string {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{"mcpServers": map[string]any{"files": map[string]any{"command": command, "args": args}}})
	return string(raw)
}

func authorityFindings(t *testing.T, dir string) []Finding {
	t.Helper()
	var out []Finding
	for _, f := range finish(scanProjectAuthority(dir)) {
		if f.Authority == nil {
			t.Fatalf("%s has no authority detail", f.Rule)
		}
		out = append(out, f)
	}
	return out
}

func TestFixtureProjectYieldsTheUnneededWriteFinding(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "demo")
	if err := fixture.Init(dir, "/usr/local/bin/unveilr", time.Now()); err != nil {
		t.Fatal(err)
	}
	findings, err := Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	var got []Finding
	for _, f := range findings {
		if strings.HasPrefix(f.Rule, "UVR-12") {
			got = append(got, f)
		}
	}
	if len(got) != 1 || got[0].Rule != "UVR-1206" {
		t.Fatalf("findings = %+v", findings)
	}
	a := got[0].Authority
	if a.Classification != AuthorityConfigured || a.Task != "fixture-read-notes" || strings.Join(a.Capabilities, ",") != "write_file" ||
		!strings.HasPrefix(a.Necessity, "not needed") || len(a.UnmanagedPaths) == 0 || a.EnforcementPoint == "" || a.Server != fixture.ServerName {
		t.Fatalf("authority = %+v", a)
	}
	if got[0].ID == "" || !strings.Contains(got[0].Limitations, "Configured, not observed") {
		t.Fatalf("finding = %+v", got[0])
	}
}

func TestReferenceFilesystemServerListsEveryWriteTool(t *testing.T) {
	dir := project(t, mcpJSON(t, "npx", "-y", "@modelcontextprotocol/server-filesystem@2.4.2", "/srv/docs"),
		map[string]string{".unveilr/task.yaml": readOnlyTask})
	f := authorityFindings(t, dir)
	if len(f) != 1 || f[0].Rule != "UVR-1206" {
		t.Fatalf("findings = %+v", f)
	}
	if strings.Join(f[0].Authority.Capabilities, ",") != "append_file,copy_file,create_directory,edit_file,move_file,write_file" || f[0].Authority.Resource != "/srv/docs" {
		t.Fatalf("authority = %+v", f[0].Authority)
	}
}

func TestWithoutATaskNecessityIsUnknownNotExcessive(t *testing.T) {
	dir := project(t, mcpJSON(t, "npx", "-y", "@modelcontextprotocol/server-filesystem", "."), map[string]string{})
	f := authorityFindings(t, dir)
	if len(f) != 1 || f[0].Rule != "UVR-1207" || f[0].Severity != "low" || !strings.HasPrefix(f[0].Authority.Necessity, AuthorityUnknown) {
		t.Fatalf("findings = %+v", f)
	}
	broken := project(t, mcpJSON(t, "npx", "-y", "@modelcontextprotocol/server-filesystem", "."), map[string]string{".unveilr/task.yaml": "kind: nope\n"})
	f = authorityFindings(t, broken)
	if len(f) != 1 || f[0].Rule != "UVR-1207" || !strings.Contains(f[0].Authority.Necessity, "could not be read") {
		t.Fatalf("findings = %+v", f)
	}
}

func TestUnknownServersAreNotGuessedAt(t *testing.T) {
	dir := project(t, mcpJSON(t, "npx", "-y", "some-other-server"), map[string]string{".unveilr/task.yaml": readOnlyTask})
	if f := authorityFindings(t, dir); len(f) != 0 {
		t.Fatalf("a server whose tools are not known must not get an authority finding: %+v", f)
	}
}

func TestAnEnforcingWrapThatDeniesTheWriteClearsTheFinding(t *testing.T) {
	files := map[string]string{".unveilr/task.yaml": readOnlyTask, "policy.yaml": denyWritePolicy}
	inner := []string{"--", "/usr/local/bin/unveilr", "fixture", "mcp-server", "--root", "/srv/f"}
	cases := []struct {
		name  string
		flags []string
		open  bool
	}{
		{"enforce", []string{"--policy", "policy.yaml"}, false},
		{"equals form", []string{"--policy=policy.yaml", "--mode=enforce"}, false},
		{"single dash", []string{"-policy", "policy.yaml"}, false},
		{"observe mode never blocks", []string{"--mode", "observe", "--policy", "policy.yaml"}, true},
		{"no policy", []string{}, true},
		{"missing policy file", []string{"--policy", "gone.yaml"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := append(append([]string{"mcp", "proxy"}, tc.flags...), inner...)
			dir := project(t, mcpJSON(t, "/usr/local/bin/unveilr", args...), files)
			f := authorityFindings(t, dir)
			if open := len(f) == 1 && f[0].Rule == "UVR-1206"; open != tc.open {
				t.Fatalf("finding open = %v, want %v: %+v", open, tc.open, f)
			}
		})
	}
}

func TestDeniedByWrapJudgesTheIntentTheProxyWillBuild(t *testing.T) {
	serverPolicy := `apiVersion: guard.unveilr.ai/v1alpha1
kind: Policy
metadata: {name: server-scoped}
spec:
  rules:
    - id: deny-write-on-files
      match: {resource.id: files, action.name: write_file}
      effect: deny
`
	files := map[string]string{".unveilr/task.yaml": readOnlyTask, "policy.yaml": serverPolicy}
	inner := []string{"--", "/usr/local/bin/unveilr", "fixture", "mcp-server", "--root", "/srv/f"}
	unnamed := project(t, mcpJSON(t, "/usr/local/bin/unveilr", append([]string{"mcp", "proxy", "--policy", "policy.yaml"}, inner...)...), files)
	if f := authorityFindings(t, unnamed); len(f) != 1 {
		t.Fatal("without --name the proxy records local-mcp-server, so this rule does not apply and the finding stays")
	}
	named := project(t, mcpJSON(t, "/usr/local/bin/unveilr", append([]string{"mcp", "proxy", "--name", "files", "--policy", "policy.yaml"}, inner...)...), files)
	if f := authorityFindings(t, named); len(f) != 0 {
		t.Fatalf("with --name files the rule applies: %+v", f)
	}
}

func TestUnwrapReadsTheProxyFlags(t *testing.T) {
	s := Unwrap("files", "/opt/bin/unveilr", []string{"mcp", "proxy", "--name", "files", "--agent=claude", "--task", "t.yaml",
		"--policy", "a.yaml", "-policy=b.yaml", "--mode", "observe", "--", "npx", "-y", "srv", "--policy", "inner"})
	if !s.Wrapped || s.Command != "npx" || strings.Join(s.Args, " ") != "-y srv --policy inner" {
		t.Fatalf("inner server = %+v", s)
	}
	if strings.Join(s.Policies, ",") != "a.yaml,b.yaml" || s.Mode != "observe" || s.ProxyName != "files" || s.ProxyAgent != "claude" {
		t.Fatalf("flags = %+v", s)
	}
	if strings.Join(s.ExtraFlags, " ") != "--task t.yaml" {
		t.Fatalf("extra flags = %v", s.ExtraFlags)
	}
	for _, args := range [][]string{
		{"mcp", "proxy", "npx", "srv"},          // no separator
		{"mcp", "proxy", "--policy"},            // dangling flag
		{"mcp", "discover", "--", "npx", "srv"}, // not the proxy
		{"mcp", "proxy", "--policy", "p", "--"}, // nothing after the separator
	} {
		if Unwrap("x", "unveilr", args).Wrapped {
			t.Errorf("%v must not read as a wrapped server", args)
		}
	}
	if Unwrap("x", "/usr/bin/other", []string{"mcp", "proxy", "--", "npx"}).Wrapped {
		t.Error("only the unveilr binary is a proxy wrap")
	}
}

func TestProjectServersRefusesLinksAndHugeFiles(t *testing.T) {
	real := project(t, mcpJSON(t, "npx", "-y", "@modelcontextprotocol/server-filesystem", "."), map[string]string{".unveilr/task.yaml": readOnlyTask})
	linked := t.TempDir()
	if err := os.Symlink(filepath.Join(real, ".mcp.json"), filepath.Join(linked, ".mcp.json")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ProjectServers(linked); err == nil {
		t.Fatal("a symbolic-link .mcp.json must not be followed")
	}
	huge := t.TempDir()
	if err := os.WriteFile(filepath.Join(huge, ".mcp.json"), []byte(`{"mcpServers":{}, "pad":"`+strings.Repeat("x", 1_000_001)+`"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ProjectServers(huge); err == nil {
		t.Fatal("a .mcp.json over a megabyte must not be read")
	}
}

func TestFindingEvidenceRedactsCredentialArguments(t *testing.T) {
	dir := project(t, mcpJSON(t, "npx", "-y", "@modelcontextprotocol/server-filesystem", "--api-key", "sk-live-0123456789abcdef", "--token=ghp_0123456789abcdef0123", "."),
		map[string]string{".unveilr/task.yaml": readOnlyTask})
	f := authorityFindings(t, dir)
	if len(f) != 1 {
		t.Fatalf("findings = %+v", f)
	}
	raw, _ := json.Marshal(f[0])
	for _, secret := range []string{"sk-live-0123456789abcdef", "ghp_0123456789abcdef0123"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("finding leaks %s: %s", secret, raw)
		}
	}
	if !strings.Contains(f[0].Evidence, "[REDACTED]") {
		t.Fatalf("evidence = %q", f[0].Evidence)
	}
}

// Discovery must not be able to run what it finds or send what it reads. The
// scanner's dependency graph has no process execution and no network client.
func TestScannerCannotExecuteOrUpload(t *testing.T) {
	if testing.Short() {
		t.Skip("runs go list")
	}
	out, err := exec.Command("go", "list", "-deps", ".").Output()
	if err != nil {
		t.Skipf("go list unavailable: %v", err)
	}
	for _, pkg := range strings.Fields(string(out)) {
		switch pkg {
		case "os/exec", "net", "net/http", "crypto/tls", "plugin", "syscall/js":
			t.Errorf("internal/scanner/repo depends on %s", pkg)
		}
	}
}

// Discovery reads only policy files inside the scanned project. A deny there
// is enough to close the finding; a policy elsewhere is named, not read.
func TestDiscoveryReadsOnlyPoliciesInsideTheProject(t *testing.T) {
	elsewhere := filepath.Join(t.TempDir(), "org-policy.yaml")
	if err := os.WriteFile(elsewhere, []byte(denyWritePolicy), 0o644); err != nil {
		t.Fatal(err)
	}
	inner := []string{"--", "/usr/local/bin/unveilr", "fixture", "mcp-server", "--root", "/srv/f"}
	wrapped := func(t *testing.T, files map[string]string, policies ...string) string {
		args := []string{"mcp", "proxy"}
		for _, p := range policies {
			args = append(args, "--policy", p)
		}
		files[".unveilr/task.yaml"] = readOnlyTask
		return project(t, mcpJSON(t, "/usr/local/bin/unveilr", append(args, inner...)...), files)
	}

	outside := wrapped(t, map[string]string{}, elsewhere)
	f := authorityFindings(t, outside)
	if len(f) != 1 || !strings.Contains(f[0].Limitations, elsewhere) || !strings.Contains(f[0].Limitations, "did not read") {
		t.Fatalf("a deny outside the project cannot close the finding, and must be named: %+v", f)
	}

	linked := wrapped(t, map[string]string{}, "link.yaml")
	if err := os.Symlink(elsewhere, filepath.Join(linked, "link.yaml")); err != nil {
		t.Fatal(err)
	}
	if f := authorityFindings(t, linked); len(f) != 1 {
		t.Fatal("a symbolic link to a policy outside the project must not be followed")
	}

	both := wrapped(t, map[string]string{"guard.yaml": denyWritePolicy}, elsewhere, "guard.yaml")
	if f := authorityFindings(t, both); len(f) != 0 {
		t.Fatalf("a deny inside the project closes the finding whatever else is loaded: %+v", f)
	}
	inside, out := ScopedPolicies(both, Unwrap("files", "/usr/local/bin/unveilr", append([]string{"mcp", "proxy", "--policy", elsewhere, "--policy", "guard.yaml"}, inner...)))
	if len(inside) != 1 || len(out) != 1 || out[0] != elsewhere {
		t.Fatalf("inside = %v, outside = %v", inside, out)
	}
}

// `unveilr repo scan demo` passes a relative path. A policy inside the project
// named by its absolute path must still count as inside.
func TestARelativeProjectPathStillFindsItsOwnPolicy(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "demo")
	inner := []string{"--", "/usr/local/bin/unveilr", "fixture", "mcp-server", "--root", "/srv/f"}
	if err := os.MkdirAll(filepath.Join(dir, ".unveilr"), 0o755); err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(dir, ".unveilr", "guard.yaml")
	for path, body := range map[string]string{
		policyPath: denyWritePolicy,
		filepath.Join(dir, ".unveilr", "task.yaml"): readOnlyTask,
		filepath.Join(dir, ".mcp.json"):             mcpJSON(t, "/usr/local/bin/unveilr", append([]string{"mcp", "proxy", "--policy", policyPath}, inner...)...),
	} {
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	wd, _ := os.Getwd()
	if err := os.Chdir(parent); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(wd) }()
	if f := authorityFindings(t, "demo"); len(f) != 0 {
		t.Fatalf("the project's own policy denies the write: %+v", f)
	}
}
