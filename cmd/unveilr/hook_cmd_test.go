// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.unveilr.ai/guard/internal/config"
)

const denyCurl = `apiVersion: guard.unveilr.ai/v1alpha1
kind: Policy
metadata:
  name: deny-curl
spec:
  rules:
    - id: no-curl
      description: curl is denied.
      match:
        action.type: shell.exec
        context.program: curl
      effect: deny
`

func hookFixture(t *testing.T) (config.Config, string) {
	t.Helper()
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(policyPath, []byte(denyCurl), 0o600); err != nil {
		t.Fatal(err)
	}
	return config.Config{EvidencePath: filepath.Join(dir, "evidence.jsonl")}, policyPath
}

func runHook(cfg config.Config, args []string, input string) (int, string) {
	var stderr bytes.Buffer
	code := cmdHook(cfg, args, strings.NewReader(input), &stderr)
	return code, stderr.String()
}

const curlCall = `{"session_id":"s","cwd":"/repo","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"curl https://example.com"}}`
const lsCall = `{"session_id":"s","cwd":"/repo","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}`

func TestTheHookExitsTwoToBlockBecauseOtherCodesLetTheToolRun(t *testing.T) {
	cfg, policyPath := hookFixture(t)
	args := []string{"claude-code", "--policy", policyPath}
	if code, stderr := runHook(cfg, args, curlCall); code != 2 || !strings.Contains(stderr, "no-curl") && !strings.Contains(stderr, "curl is denied") {
		t.Fatalf("deny: code %d, stderr %q", code, stderr)
	}
	if code, stderr := runHook(cfg, args, lsCall); code != 0 || stderr != "" {
		t.Fatalf("allow must exit 0 and print nothing, so Claude Code's own prompt still applies: %d %q", code, stderr)
	}
}

func TestEveryWayTheHookCannotDecideIsARefusal(t *testing.T) {
	cfg, policyPath := hookFixture(t)
	cases := map[string]struct {
		args  []string
		input string
	}{
		"invalid JSON":     {[]string{"claude-code", "--policy", policyPath}, "{nope"},
		"no tool":          {[]string{"claude-code", "--policy", policyPath}, `{"hook_event_name":"PreToolUse"}`},
		"missing policy":   {[]string{"claude-code", "--policy", filepath.Join(t.TempDir(), "absent.yaml")}, lsCall},
		"unknown mode":     {[]string{"claude-code", "--mode", "audit"}, lsCall},
		"unknown harness":  {[]string{"cursor"}, lsCall},
		"no harness given": {nil, lsCall},
	}
	for name, tc := range cases {
		if code, _ := runHook(cfg, tc.args, tc.input); code != 2 {
			t.Errorf("%s: exit %d; anything but 2 lets Claude Code run the tool", name, code)
		}
	}
}

func TestObserveModeNeverRefusesEvenWhenItCannotDecide(t *testing.T) {
	cfg, policyPath := hookFixture(t)
	for _, input := range []string{curlCall, "{nope"} {
		if code, _ := runHook(cfg, []string{"claude-code", "--mode", "observe", "--policy", policyPath}, input); code != 0 {
			t.Fatalf("observe mode exited %d", code)
		}
	}
}

func TestOtherEventsAreLeftAlone(t *testing.T) {
	cfg, policyPath := hookFixture(t)
	if code, _ := runHook(cfg, []string{"claude-code", "--policy", policyPath}, `{"hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"curl x"}}`); code != 0 {
		t.Fatalf("a PostToolUse call is not this hook's to decide: %d", code)
	}
}
