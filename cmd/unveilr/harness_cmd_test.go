// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"path/filepath"
	"testing"
)

// isolated points discovery at an empty home and an empty PATH, so the result
// depends on the fixture alone and no installed harness is run.
func isolated(t *testing.T) (home, project string) {
	t.Helper()
	root := t.TempDir()
	home, project = filepath.Join(root, "home"), filepath.Join(root, "repo")
	for _, d := range []string{home, project} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("PATH", "")
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	t.Setenv("CODEX_HOME", "")
	return home, project
}

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestHarnessScanGatesCIOnTheRequestedSeverity(t *testing.T) {
	home, project := isolated(t)
	writeFile(t, filepath.Join(project, ".claude", "settings.json"), `{"permissions": {"allow": ["Bash"]}}`)
	writeFile(t, filepath.Join(home, ".codex", "config.toml"), "sandbox_mode = \"danger-full-access\"\napproval_policy = \"never\"\n")

	if code := cmdHarness([]string{"scan", "--project", project, "--no-exec", "--json"}); code != 1 {
		t.Fatalf("a critical user setting must fail the default gate, got %d", code)
	}
	if code := cmdHarness([]string{"scan", "--project", project, "--no-exec", "--no-user", "--json"}); code != 0 {
		t.Fatalf("without user files only the high project finding remains, below the default critical gate, got %d", code)
	}
	if code := cmdHarness([]string{"scan", "--project", project, "--no-exec", "--no-user", "--fail-on", "high", "--json"}); code != 1 {
		t.Fatalf("--fail-on high must fail on the project's unrestricted shell rule, got %d", code)
	}
	if code := cmdHarness([]string{"scan", "--project", project, "--no-exec", "--fail-on", "none", "--json"}); code != 0 {
		t.Fatalf("--fail-on none is report-only, got %d", code)
	}
}

func TestHarnessScanHonorsDocumentedSuppressions(t *testing.T) {
	_, project := isolated(t)
	writeFile(t, filepath.Join(project, ".claude", "settings.json"), `{"permissions": {"allow": ["Bash"]}}`)
	writeFile(t, filepath.Join(project, ".unveilr-suppress.yaml"), "apiVersion: v1\nsuppressions:\n  - rule: UVR-1802\n    path: .claude/settings.json\n    reason: sandboxed CI runner with no credentials\n")
	if code := cmdHarness([]string{"scan", "--project", project, "--no-exec", "--fail-on", "high", "--json"}); code != 0 {
		t.Fatalf("a suppressed finding must not fail the gate, got %d", code)
	}
}

func TestHarnessCommandRejectsUnknownInput(t *testing.T) {
	isolated(t)
	if code := cmdHarness(nil); code != 2 {
		t.Fatalf("no verb: %d", code)
	}
	if code := cmdHarness([]string{"assess"}); code != 2 {
		t.Fatalf("unknown verb: %d", code)
	}
	if code := cmdHarness([]string{"scan", "--fail-on", "severe"}); code != 2 {
		t.Fatalf("unknown severity: %d", code)
	}
	for _, verb := range []string{"discover", "coverage"} {
		if code := cmdHarness([]string{verb, "--no-exec", "--json"}); code != 0 {
			t.Fatalf("%s on an empty machine: %d", verb, code)
		}
	}
}

func TestHarnessScanSARIFKeepsTheGateAndRefusesTwoFormats(t *testing.T) {
	_, project := isolated(t)
	writeFile(t, filepath.Join(project, ".claude", "settings.json"), `{"permissions": {"allow": ["Bash"]}}`)
	if code := cmdHarness([]string{"scan", "--project", project, "--no-exec", "--sarif", "--fail-on", "high"}); code != 1 {
		t.Fatalf("SARIF output must not change the CI gate, got %d", code)
	}
	if code := cmdHarness([]string{"scan", "--project", project, "--no-exec", "--sarif", "--json"}); code != 2 {
		t.Fatalf("two output formats at once is a usage error, got %d", code)
	}
}
