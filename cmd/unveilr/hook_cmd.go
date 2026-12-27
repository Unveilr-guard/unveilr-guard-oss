// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"

	"go.unveilr.ai/guard/internal/adapters/claudecode"
	"go.unveilr.ai/guard/internal/config"
	"go.unveilr.ai/guard/internal/evidence"
	"go.unveilr.ai/guard/internal/policy/loader"
)

// Claude Code documents exit code 2 from a PreToolUse hook as "block", with
// stderr shown to the model. Any other non-zero exit lets the tool run, so
// every refusal here, including "could not read my input", must be exactly 2.
const hookBlockExit = 2

const maxHookInput = 8 << 20

// cmdHook is what Claude Code runs before a tool call. It never prints an
// allow, so Claude Code's own permission prompt still decides what it decides.
func cmdHook(cfg config.Config, args []string, stdin io.Reader, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "claude-code" {
		fmt.Fprintln(stderr, "usage: unveilr hook claude-code [--mode enforce|observe] [--policy FILE]...")
		return hookBlockExit
	}
	fs := flag.NewFlagSet("hook claude-code", flag.ContinueOnError)
	fs.SetOutput(stderr)
	mode := fs.String("mode", claudecode.ModeEnforce, "enforce or observe")
	var policyPaths stringList
	fs.Var(&policyPaths, "policy", "local policy file or directory (repeatable)")
	if err := fs.Parse(args[1:]); err != nil {
		return hookBlockExit
	}
	observe := *mode == claudecode.ModeObserve
	if !observe && *mode != claudecode.ModeEnforce {
		fmt.Fprintf(stderr, "Unveilr Guard: unknown --mode %q, so the call is refused\n", *mode)
		return hookBlockExit
	}
	refuse := func(reason string) int {
		if observe {
			fmt.Fprintf(stderr, "Unveilr Guard (observe): %s\n", reason)
			return 0
		}
		fmt.Fprintf(stderr, "Unveilr Guard refused this call: %s\n", reason)
		return hookBlockExit
	}

	if cfg.Err != nil {
		return refuse("the configuration could not be read: " + cfg.Err.Error())
	}
	raw, err := io.ReadAll(io.LimitReader(stdin, maxHookInput+1))
	if err != nil || len(raw) > maxHookInput {
		return refuse("the hook input could not be read")
	}
	var in claudecode.Input
	if err := json.Unmarshal(raw, &in); err != nil {
		return refuse("the hook input is not valid JSON")
	}
	if in.HookEventName != "" && in.HookEventName != "PreToolUse" {
		// Wired to an event it does not decide. Doing nothing is the only safe answer.
		return 0
	}
	if in.ToolName == "" {
		return refuse("the hook input names no tool")
	}

	paths := []string(policyPaths)
	if len(paths) == 0 {
		paths = cfg.PolicyPaths
	}
	if len(paths) == 0 {
		paths = loader.DiscoverDefaults()
	}
	loaded, err := loader.Load(paths)
	if err != nil {
		return refuse("local policy could not be loaded: " + err.Error())
	}
	ledger, err := evidence.Open(cfg.EvidencePath)
	if err != nil {
		// Evidence is a record, not the authority. The decision still stands.
		fmt.Fprintf(stderr, "Unveilr Guard: evidence ledger unavailable (%v)\n", err)
		ledger = nil
	}
	result := claudecode.Hook{Policies: loaded.Policies, Ledger: ledger, Mode: *mode}.Decide(in)
	if result.Block {
		fmt.Fprintf(stderr, "Unveilr Guard blocked %s: %s\n", in.ToolName, result.Reason)
		return hookBlockExit
	}
	return 0
}
