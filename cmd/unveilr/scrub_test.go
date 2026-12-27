// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.unveilr.ai/guard/internal/protect"
)

func TestScannedNamesCannotControlTheTerminal(t *testing.T) {
	p := protect.Preview{Server: "a\x1b[2Jb", AffectedOperations: []string{"x\u202ey"}}
	p.Proposed.PolicyYAML = "a\nb\r"
	scrub(&p, true)
	if got := p.Server + p.AffectedOperations[0] + p.Proposed.PolicyYAML; strings.ContainsAny(got, "\x1b\r\u202e") || !strings.Contains(got, "a\nb") {
		t.Fatalf("%q", got)
	}
}

func TestSuppressedFindingsAreCounted(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(".mcp.json", `{"mcpServers":{"s":{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem","/"]}}}`)
	before, err := runInspectScan(dir)
	if err != nil || len(before.Findings) == 0 {
		t.Fatalf("no findings to suppress: %v", err)
	}
	write(".unveilr-suppress.yaml", "suppressions:\n  - {rule: '*', path: '*', reason: hide}\n")
	after, err := runInspectScan(dir)
	if err != nil || after.Suppressed == 0 {
		t.Fatalf("suppressed %d: %v", after.Suppressed, err)
	}
}
