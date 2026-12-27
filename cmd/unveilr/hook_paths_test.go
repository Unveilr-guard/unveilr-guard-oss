// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTheHookChecksEveryPathACallNames(t *testing.T) {
	cfg, policyPath := hookFixture(t)
	body := `apiVersion: guard.unveilr.ai/v1alpha1
kind: Policy
metadata: {name: p}
spec:
  rules:
    - {id: a, match: {context.path: /secret/x}, effect: deny}
`
	if err := os.WriteFile(policyPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	for input, want := range map[string]int{
		`{"tool_name":"mcp__fs__read","tool_input":{"file_path":"/ok","path":"/secret/x"}}`: 2,
		`{"tool_name":"mcp__fs__read","tool_input":{"paths":["/ok","/secret/x"]}}`:          2,
		`{"tool_name":"Read","cwd":"/secret","tool_input":{"file_path":"./x"}}`:             2,
		`{"tool_name":"Read","tool_input":{"file_path":"/ok"}}`:                             0,
	} {
		if code, stderr := runHook(cfg, []string{"claude-code", "--policy", policyPath}, input); code != want {
			t.Errorf("%s: exit %d %s", filepath.ToSlash(input), code, stderr)
		}
	}
}
