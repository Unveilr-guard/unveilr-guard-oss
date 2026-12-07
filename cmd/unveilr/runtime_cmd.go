// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"go.unveilr.ai/guard/internal/harness"
	"go.unveilr.ai/guard/internal/policy/loader"
)

const runtimeUsage = `usage: unveilr runtime install|status|uninstall [flags]
  install    Add the Unveilr PreToolUse hook to Claude Code settings
             [--scope user|project|managed] [--project PATH] [--policy FILE]...
             [--mode enforce|observe] [--fail-closed auto|always|never]
             [--binary PATH] [--dry-run]
  status     Recorded installs, whether each hook is still there, and coverage
  uninstall  Restore each settings file as it was, or remove only the hook if it changed
             [--scope user|project] [--project PATH]
  Common: [--json] [--no-exec]`

// runtimeStateDir holds the install record and the original-file backups.
func runtimeStateDir() string {
	if dir := os.Getenv("UNVEILR_RUNTIME_DIR"); dir != "" {
		return dir
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".unveilr", "runtime")
}

func cmdRuntime(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, runtimeUsage)
		return 2
	}
	verb := args[0]
	fs := flag.NewFlagSet("runtime "+verb, flag.ContinueOnError)
	scope := fs.String("scope", "", "user, project or managed")
	project := fs.String("project", ".", "repository for project scope")
	mode := fs.String("mode", "enforce", "install: enforce or observe")
	failClosed := fs.String("fail-closed", harness.FailClosedAuto, "install: auto, always or never")
	binary := fs.String("binary", "", "install: absolute path of the unveilr binary the hook runs")
	dryRun := fs.Bool("dry-run", false, "install: print the settings file without writing it")
	asJSON := fs.Bool("json", false, "output JSON")
	noExec := fs.Bool("no-exec", false, "do not run claude --version")
	var policies stringList
	fs.Var(&policies, "policy", "install: local policy file or directory (repeatable)")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	root, _ := filepath.Abs(*project)
	env := harness.DefaultEnv(*noExec)
	state := runtimeStateDir()

	switch verb {
	case "install":
		return runtimeInstall(env, state, root, *scope, *mode, *failClosed, *binary, policies, *dryRun, *asJSON)
	case "status":
		return runtimeStatus(env, state, root, *asJSON)
	case "uninstall":
		results, err := harness.UninstallClaudeCode(env, state, *scope, root)
		if err != nil {
			fmt.Fprintf(os.Stderr, "unveilr runtime uninstall: %v\n", err)
			return 1
		}
		if *asJSON {
			writeJSON(map[string]any{"removed": results})
			return 0
		}
		if len(results) == 0 {
			fmt.Println("No recorded Unveilr hook installs matched.")
		}
		for _, r := range results {
			fmt.Printf("%-18s %s (%s). %s\n", r.Action, r.Path, r.Scope, r.Note)
		}
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown runtime command %q\n%s\n", verb, runtimeUsage)
		return 2
	}
}

func runtimeInstall(env harness.Env, state, root, scope, mode, failClosed, binary string, policies []string, dryRun, asJSON bool) int {
	if scope == "" {
		scope = harness.InstallScopeUser
	}
	if failClosed != harness.FailClosedAuto && failClosed != harness.FailClosedAlways && failClosed != harness.FailClosedNever {
		fmt.Fprintf(os.Stderr, "unveilr runtime install: --fail-closed must be auto, always or never\n")
		return 2
	}
	if binary == "" {
		exe, err := os.Executable()
		if err == nil {
			exe, err = filepath.EvalSymlinks(exe)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "unveilr runtime install: cannot find this binary; pass --binary: %v\n", err)
			return 1
		}
		binary = exe
	}
	var absPolicies []string
	for _, p := range policies {
		abs, err := filepath.Abs(p)
		if err != nil {
			fmt.Fprintf(os.Stderr, "unveilr runtime install: %v\n", err)
			return 1
		}
		absPolicies = append(absPolicies, abs)
	}
	// A hook whose policy does not load refuses every call. Find that out now, not at the first tool call.
	if len(absPolicies) > 0 {
		if _, err := loader.Load(absPolicies); err != nil {
			fmt.Fprintf(os.Stderr, "unveilr runtime install: the policy does not load, so nothing was installed: %v\n", err)
			return 1
		}
	}
	version := ""
	for _, inst := range harness.Discover(env, root) {
		if inst.ID == "claude-code" {
			version = inst.Version
		}
	}
	res, err := harness.InstallClaudeCode(env, harness.InstallOptions{
		Scope: scope, Project: root, Binary: binary, Policies: absPolicies, Mode: mode,
		FailClosed: failClosed, Version: version, StateDir: state, DryRun: dryRun,
	})
	if len(absPolicies) == 0 {
		res.Warnings = append(res.Warnings, "No --policy was given. At each call the hook uses UNVEILR_POLICY_PATHS or ~/.unveilr/policy.yaml; with neither, only the built-in detector can block.")
	}
	if strings.Contains(binary, "go-build") {
		res.Warnings = append(res.Warnings, "The hook points at a temporary `go run` binary. Pass --binary with an installed unveilr.")
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "unveilr runtime install: %v\n", err)
		return 1
	}
	if asJSON {
		writeJSON(res)
		return 0
	}
	fmt.Printf("%s: %s (%s scope)\n", res.Action, res.Path, res.Scope)
	fmt.Printf("hook command: %s\n", res.Command)
	fmt.Printf("fails closed: %v\n", res.FailClosed)
	if res.Snippet != "" {
		fmt.Println(res.Snippet)
	}
	for _, w := range res.Warnings {
		fmt.Println("warning: " + w)
	}
	fmt.Println("\nCheck it with: unveilr runtime status")
	return 0
}

func runtimeStatus(env harness.Env, state, root string, asJSON bool) int {
	installs, err := harness.InstallStatuses(state)
	if err != nil {
		fmt.Fprintf(os.Stderr, "unveilr runtime status: %v\n", err)
		return 1
	}
	var claude *harness.HarnessCoverage
	for _, hc := range harness.Coverage(env, harness.Discover(env, root)) {
		if hc.ID == "claude-code" {
			c := hc
			claude = &c
		}
	}
	if asJSON {
		writeJSON(map[string]any{"installs": installs, "coverage": claude, "limits": harness.Limits})
		return 0
	}
	if len(installs) == 0 {
		fmt.Println("No Unveilr hook has been installed with unveilr runtime install.")
	}
	for _, s := range installs {
		state := "present"
		if !s.HookPresent {
			state = "MISSING"
		}
		fmt.Printf("%-8s %s (%s, %s, fails closed: %v) %s\n", state, s.Path, s.Scope, s.Mode, s.FailClosed, s.Note)
	}
	if claude != nil && claude.Present {
		fmt.Printf("\nClaude Code %s coverage:\n", claude.Version)
		for _, b := range claude.Boundaries {
			fmt.Printf("  %-20s %-34s %s\n", b.Status, b.Label, strings.Join(b.Reasons, " "))
		}
	}
	return 0
}
