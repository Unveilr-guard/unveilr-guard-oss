// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"go.unveilr.ai/guard/internal/config"
)

// setupHome builds the real binary and gives it an empty home with Claude Code in it.
func setupHome(t *testing.T) (bin, home string, run func(args ...string) (string, int)) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the check needs sh")
	}
	home = t.TempDir()
	bin = filepath.Join(home, "bin", "unveilr")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if err := os.Mkdir(filepath.Join(home, ".claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	return bin, home, func(args ...string) (string, int) {
		cmd := exec.Command(bin, args...)
		cmd.Env = []string{"HOME=" + home, "PATH=/usr/bin:/bin", "TMPDIR=" + os.TempDir()}
		out, err := cmd.CombinedOutput()
		if exit, ok := err.(*exec.ExitError); ok {
			return string(out), exit.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		return string(out), 0
	}
}

func TestSetupInstallsRulesThatBlockAndUninstallPutsTheSettingsBack(t *testing.T) {
	_, home, run := setupHome(t)
	settings := filepath.Join(home, ".claude", "settings.json")
	original := "{\"model\": \"x\"}"
	if err := os.WriteFile(settings, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}

	if out, code := run("setup", "--no-exec", "--dry-run"); code != 0 || !strings.Contains(out, "Nothing was changed") {
		t.Fatalf("dry run: %d %s", code, out)
	}
	if _, err := os.Stat(filepath.Join(home, ".unveilr", "policies")); !os.IsNotExist(err) {
		t.Fatal("the dry run wrote rules")
	}

	out, code := run("setup", "--no-exec")
	if code != 0 || strings.Count(out, "  blocked") != 3 || !strings.Contains(out, "git status                allowed") {
		t.Fatalf("setup: %d %s", code, out)
	}
	rules := filepath.Join(home, ".unveilr", "policies", "safe-defaults.yaml")
	raw, err := os.ReadFile(rules)
	if err != nil {
		t.Fatal(err)
	}
	// The user's own edit survives a second setup, and setup says the rule is off.
	edited := strings.Replace(string(raw), "context.risk: git-overwrite-remote", "context.risk: disk-write", 1)
	if err := os.WriteFile(rules, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, code := run("setup", "--no-exec"); code != 1 || !strings.Contains(out, "kept as it was") || !strings.Contains(out, "allowed, which is not expected") {
		t.Fatalf("second setup: %d %s", code, out)
	}
	if now, _ := os.ReadFile(rules); string(now) != edited {
		t.Fatal("setup replaced the user's rules")
	}
	if out, code := run("setup", "--no-exec", "--observe"); code != 0 || !strings.Contains(out, "nothing is blocked") {
		t.Fatalf("observe: %d %s", code, out)
	}
	if out, code := run("runtime", "uninstall"); code != 0 {
		t.Fatalf("uninstall: %d %s", code, out)
	}
	if now, _ := os.ReadFile(settings); string(now) != original {
		t.Fatalf("settings after uninstall: %s", now)
	}
}

func TestSetupChangesNothingWithoutClaudeCodeOrWithBrokenRules(t *testing.T) {
	_, home, run := setupHome(t)
	policy := filepath.Join(home, ".unveilr", "policy.yaml")
	if err := os.MkdirAll(filepath.Dir(policy), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(policy, []byte("nope: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, code := run("setup", "--no-exec"); code != 1 || !strings.Contains(out, "do not load") {
		t.Fatalf("broken policy: %d %s", code, out)
	}
	if err := os.Remove(filepath.Join(home, ".claude")); err != nil {
		t.Fatalf("setup left something in the settings folder: %v", err)
	}
	if out, code := run("setup", "--no-exec"); code != 1 || !strings.Contains(out, "was not found") {
		t.Fatalf("no Claude Code: %d %s", code, out)
	}
	if _, err := os.Stat(filepath.Join(home, ".unveilr", "policies", "safe-defaults.yaml")); !os.IsNotExist(err) {
		t.Fatal("rules were left behind")
	}
}

func TestAHomebrewInstallIsNamedByItsStableLink(t *testing.T) {
	prefix, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	real := filepath.Join(prefix, "Cellar", "unveilr", "0.9.0", "bin", "unveilr")
	for _, dir := range []string{filepath.Dir(real), filepath.Join(prefix, "bin")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(real, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if got := stablePath(real); got != real {
		t.Errorf("without the link: %s", got)
	}
	link := filepath.Join(prefix, "bin", "unveilr")
	if err := os.Symlink(real, link); err != nil {
		t.Skip(err)
	}
	if got := stablePath(real); got != link {
		t.Errorf("got %s, want %s", got, link)
	}
}

func TestTheDefaultRulesDecideForTheHook(t *testing.T) {
	cfg, _ := hookFixture(t)
	t.Setenv("HOME", "/Users/dev")
	args := []string{"claude-code", "--policy", filepath.Join("..", "..", "internal", "policy", "packs", "safe-defaults.yaml")}
	for input, want := range map[string]int{
		`{"tool_name":"Bash","cwd":"/r","tool_input":{"command":"cd / && rm -rf *"}}`:                   2,
		`{"tool_name":"Bash","cwd":"/r","tool_input":{"command":"echo \"rm -rf /\""}}`:                  0,
		`{"tool_name":"Read","cwd":"/r","tool_input":{"file_path":".env"}}`:                             2,
		`{"tool_name":"Write","cwd":"/r","tool_input":{"file_path":".env","content":"A=1"}}`:            0,
		`{"tool_name":"Edit","cwd":"/r","tool_input":{"file_path":"/Users/dev/.claude/settings.json"}}`: 2,
		`{"tool_name":"mcp__sh__run","cwd":"/r","tool_input":{"command":"git push -f"}}`:                2,
	} {
		if code, stderr := runHook(config.Config{EvidencePath: cfg.EvidencePath}, args, input); code != want {
			t.Errorf("%s: exit %d %s", input, code, stderr)
		}
	}
}
