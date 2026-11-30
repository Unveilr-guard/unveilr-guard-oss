// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package authority

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCompareDetectsAddedServerAndRemovedDeny(t *testing.T) {
	base := t.TempDir()
	next := t.TempDir()
	policy := `apiVersion: guard.unveilr.ai/v1alpha1
kind: Policy
metadata:
  name: local
spec:
  rules:
    - id: deny-shell
      description: shell is denied
      match:
        action.name: shell
      effect: deny
    - id: hold-deploy
      description: deploy waits for approval
      match:
        action.name: deploy
      effect: require_approval
`
	write(t, base, "guard.yaml", policy)
	write(t, next, "guard.yaml", `apiVersion: guard.unveilr.ai/v1alpha1
kind: Policy
metadata:
  name: local
spec:
  rules:
    - id: allow-read
      description: read is allowed
      match:
        action.name: read_file
      effect: allow
`)
	write(t, next, ".mcp.json", `{"mcpServers":{"extra":{"command":"npx","args":["-y","example-tool"]}}}`)
	report, err := Compare(base, next)
	if err != nil {
		t.Fatal(err)
	}
	if report.Verdict != "authority-expansion" {
		t.Fatalf("verdict %s", report.Verdict)
	}
	kinds := map[string]bool{}
	for _, change := range report.Changes {
		kinds[change.Kind] = true
	}
	if !kinds["policy-weakened"] || !kinds["approval-removed"] || !kinds["mcp-server-added"] {
		t.Fatalf("changes = %#v", report.Changes)
	}
	if ExitCode(report) != 1 {
		t.Fatal("exit code")
	}
}

func write(t *testing.T, dir, rel, body string) {
	t.Helper()
	path := filepath.Join(dir, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}
