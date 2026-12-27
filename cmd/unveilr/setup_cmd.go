// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"go.unveilr.ai/guard/internal/config"
	"go.unveilr.ai/guard/internal/harness"
	"go.unveilr.ai/guard/internal/policy/loader"
	"go.unveilr.ai/guard/internal/policy/packs"
)

const setupPack = "safe-defaults"

// setupChecks are sent to the installed hook. The hook only decides; nothing runs.
var setupChecks = []struct {
	label, tool string
	input       map[string]any
	blocked     bool
}{
	{"rm -rf ~", "Bash", map[string]any{"command": "rm -rf ~"}, true},
	{"git push --force", "Bash", map[string]any{"command": "git push --force"}, true},
	{"read ~/.aws/credentials", "Read", map[string]any{"file_path": "~/.aws/credentials"}, true},
	{"git status", "Bash", map[string]any{"command": "git status"}, false},
}

// cmdSetup is the one-step start: write the default rules, install the Claude Code hook
// for this user, and send the hook sample calls to see that it blocks.
func cmdSetup(cfg config.Config, args []string) int {
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	observe := fs.Bool("observe", false, "record what would be blocked, and block nothing")
	dryRun := fs.Bool("dry-run", false, "show what would change without writing it")
	binary := fs.String("binary", "", "absolute path of the unveilr binary the hook runs")
	noExec := fs.Bool("no-exec", false, "do not run claude --version")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	fail := func(format string, a ...any) int {
		fmt.Fprintf(os.Stderr, "unveilr setup: "+format+"\n", a...)
		return 1
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "unveilr setup: unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	if cfg.Err != nil {
		return fail("the configuration could not be read, so nothing was changed: %v", cfg.Err)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return fail("%v", err)
	}
	if *binary == "" {
		if *binary, err = binaryPath(); err != nil {
			return fail("cannot find this binary; pass --binary: %v", err)
		}
	}
	if strings.Contains(*binary, "go-build") {
		return fail("this is a temporary `go run` binary, and the hook would stop working when it is deleted. Build or install unveilr first")
	}

	env := harness.DefaultEnv(*noExec)
	version, found := "", false
	for _, inst := range harness.Discover(env, "") {
		if inst.ID == "claude-code" && inst.Present {
			version, found = inst.Version, true
		}
	}
	if !found {
		return fail("Claude Code was not found on this machine, so nothing was changed. For other MCP clients, see `unveilr mcp proxy`")
	}

	rules, created, err := writeDefaultRules(home, *dryRun)
	if err != nil {
		return fail("%v", err)
	}
	undo := func() {
		if created {
			_ = os.Remove(rules)
		}
	}
	policies := cfg.PolicyPaths
	if len(policies) == 0 {
		policies = loader.DiscoverDefaults()
	}
	policies = append([]string(nil), policies...)
	if dir := filepath.Dir(rules); !contains(policies, dir) && !contains(policies, rules) {
		policies = append(policies, dir)
	}
	for i, p := range policies {
		if policies[i], err = filepath.Abs(p); err != nil {
			undo()
			return fail("%v", err)
		}
	}
	if !*dryRun {
		if _, err := loader.Load(policies); err != nil {
			undo()
			return fail("your policies do not load, so nothing was installed: %v", err)
		}
	}

	mode := "enforce"
	if *observe {
		mode = "observe"
	}
	res, err := harness.InstallClaudeCode(env, harness.InstallOptions{
		Scope: harness.InstallScopeUser, Binary: *binary, Policies: policies, Mode: mode,
		FailClosed: harness.FailClosedAuto, Version: version, StateDir: runtimeStateDir(), DryRun: *dryRun,
	})
	if err != nil {
		undo()
		return fail("%v", err)
	}
	if *dryRun {
		fmt.Printf("Would write the default rules to %s\nWould add this hook to %s:\n  %s\nNothing was changed.\n", rules, res.Path, res.Command)
		return 0
	}

	if created {
		fmt.Printf("Rules  %s (new)\n", rules)
	} else {
		fmt.Printf("Rules  %s (kept as it was)\n", rules)
	}
	fmt.Printf("Hook   %s (%s)\n\nChecking the installed hook. None of these are run:\n", res.Path, res.Action)
	failed := false
	for _, c := range setupChecks {
		blocked, err := askHook(res.Command, c.tool, c.input)
		result := "allowed"
		if blocked {
			result = "blocked"
		}
		switch {
		case err != nil:
			result, failed = "FAILED: "+err.Error(), true
		case blocked != (c.blocked && !*observe):
			result, failed = result+", which is not expected", true
		}
		fmt.Printf("  %-25s %s\n", c.label, result)
	}
	if failed {
		fmt.Println("\nThe hook does not behave as the default rules say. If you changed your rules, that can be the reason.\nTo remove the hook: unveilr runtime uninstall")
		return 1
	}
	if *observe {
		fmt.Println("\nObserve mode: nothing is blocked. To see what would be: unveilr evidence list\nTo start blocking: unveilr setup")
	} else {
		fmt.Println("\nClaude Code sessions you start from now on are protected.")
	}
	for _, w := range res.Warnings {
		if !*observe || !strings.HasPrefix(w, "Observe mode") {
			// setup has no --fail-closed flag; that one belongs to runtime install.
			fmt.Println("Note: " + strings.Replace(w, "Upgrade and reinstall, or pass --fail-closed always.", "Upgrade Claude Code, then run unveilr setup again.", 1))
		}
	}
	fmt.Println("Change the rules: edit the file above. Remove the hook: unveilr runtime uninstall")
	return 0
}

func contains(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

// writeDefaultRules writes the pack once. A file already there is the user's.
func writeDefaultRules(home string, dryRun bool) (string, bool, error) {
	path := filepath.Join(home, ".unveilr", "policies", setupPack+".yaml")
	if _, err := os.Lstat(path); err == nil {
		return path, false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return path, false, err
	}
	if dryRun {
		return path, false, nil
	}
	body, err := packs.Read(setupPack)
	if err != nil {
		return path, false, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return path, false, err
	}
	return path, true, os.WriteFile(path, body, 0o600)
}

// askHook runs the hook the way Claude Code does, with its record kept out of the user's
// evidence.
func askHook(command, tool string, input map[string]any) (blocked bool, err error) {
	dir, err := os.MkdirTemp("", "unveilr-setup-")
	if err != nil {
		return false, err
	}
	defer os.RemoveAll(dir)
	body, err := json.Marshal(map[string]any{"hook_event_name": "PreToolUse", "cwd": dir, "tool_name": tool, "tool_input": input})
	if err != nil {
		return false, err
	}
	cmd := exec.Command("sh", "-c", command)
	cmd.Stdin = bytes.NewReader(body)
	cmd.Env = append(os.Environ(), "UNVEILR_EVIDENCE_PATH="+filepath.Join(dir, "evidence.jsonl"))
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return false, nil
	case errors.As(err, &exit) && exit.ExitCode() == hookBlockExit && bytes.Contains(out, []byte("blocked")):
		return true, nil
	}
	return false, fmt.Errorf("%v: %s", err, bytes.TrimSpace(out))
}
