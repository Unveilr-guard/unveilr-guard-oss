// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package mcp

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.unveilr.ai/guard/internal/config"
	"go.unveilr.ai/guard/internal/evidence"
	"go.unveilr.ai/guard/pkg/policy"
)

const denyReadPolicy = `apiVersion: guard.unveilr.ai/v1alpha1
kind: Policy
metadata:
  name: protect-local
spec:
  rules:
    - id: deny-sensitive-read
      description: local reads are denied in this test
      match:
        action.name: read_file
      effect: deny
`

func testPolicy(t *testing.T, raw string) policy.Policy {
	t.Helper()
	parsed, err := policy.Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if problems := policy.Validate(parsed); policy.Fatal(problems) {
		t.Fatalf("invalid test policy: %v", problems)
	}
	return parsed
}

func testProxy(t *testing.T, policies []policy.Policy, allowlist []string) (*Proxy, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "evidence.jsonl")
	ledger, err := evidence.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{
		SaaSURL:             "http://127.0.0.1:1",
		FilesystemAllowlist: allowlist,
	}
	return New(cfg, "", policies, ledger), path
}

func toolCall(name string, args map[string]any) map[string]any {
	return map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name": name, "arguments": args,
		},
	}
}

type bufferCloser struct{ *bytes.Buffer }

func (bufferCloser) Close() error { return nil }

func TestDeniedToolCallIsNotWrittenToTheChild(t *testing.T) {
	allowed := t.TempDir()
	proxy, _ := testProxy(t, []policy.Policy{testPolicy(t, denyReadPolicy)}, []string{allowed})
	var child bytes.Buffer
	line, _ := json.Marshal(toolCall("read_file", map[string]any{"path": filepath.Join(allowed, "notes.txt")}))
	proxy.clientToChild(bytes.NewReader(append(line, '\n')), bufferCloser{&child})
	if child.Len() != 0 {
		t.Fatalf("denied call was forwarded: %s", child.String())
	}
}

func TestOfflineProxyEnforcesLocalPolicyAndRecordsEvidence(t *testing.T) {
	t.Parallel()
	allowed := t.TempDir()
	proxy, evidencePath := testProxy(t, []policy.Policy{testPolicy(t, denyReadPolicy)}, []string{allowed})

	blocked, response := proxy.enforce(toolCall("read_file", map[string]any{
		"path":  filepath.Join(allowed, "notes.txt"),
		"token": "must-never-be-persisted",
	}))
	if !blocked {
		t.Fatal("local deny policy did not block the tool call")
	}
	encoded, _ := json.Marshal(response)
	if !strings.Contains(string(encoded), "blocked by local policy") {
		t.Fatalf("unexpected response: %s", encoded)
	}

	summary, err := evidence.Verify(evidencePath)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Records != 1 {
		t.Fatalf("evidence records = %d, want 1", summary.Records)
	}
	raw, err := os.ReadFile(evidencePath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "must-never-be-persisted") {
		t.Fatal("raw tool arguments leaked into local evidence")
	}
}

func TestOfflineProxyAllowsWithoutPoliciesAndStillRecordsDecision(t *testing.T) {
	t.Parallel()
	allowed := t.TempDir()
	proxy, evidencePath := testProxy(t, nil, []string{allowed})

	blocked, _ := proxy.enforce(toolCall("list_files", map[string]any{"path": allowed}))
	if blocked {
		t.Fatal("policy-free local proxy blocked a safe call")
	}
	summary, err := evidence.Verify(evidencePath)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Records != 1 {
		t.Fatalf("evidence records = %d, want 1", summary.Records)
	}
}

func TestFilesystemAllowlistDoesNotAcceptPrefixSibling(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	allowed := filepath.Join(root, "workspace")
	if err := os.Mkdir(allowed, 0o700); err != nil {
		t.Fatal(err)
	}
	proxy, _ := testProxy(t, nil, []string{allowed})

	if proxy.pathAllowed(filepath.Join(root, "workspace-escape", "secret")) {
		t.Fatal("a path sharing only the allowlist prefix was accepted")
	}
	if !proxy.pathAllowed(filepath.Join(allowed, "nested", "file")) {
		t.Fatal("a true allowlist descendant was rejected")
	}
}

func TestUnsupportedLocalEffectFailsClosed(t *testing.T) {
	t.Parallel()
	raw := strings.Replace(denyReadPolicy, "effect: deny", "effect: require_approval", 1)
	allowed := t.TempDir()
	proxy, evidencePath := testProxy(t, []policy.Policy{testPolicy(t, raw)}, []string{allowed})

	blocked, response := proxy.enforce(toolCall("read_file", map[string]any{"path": allowed}))
	if !blocked {
		t.Fatal("unsupported approval effect was silently treated as allow")
	}
	encoded, _ := json.Marshal(response)
	if !strings.Contains(string(encoded), "requires the Unveilr enterprise plane") {
		t.Fatalf("unexpected response: %s", encoded)
	}
	if _, err := evidence.Verify(evidencePath); err != nil {
		t.Fatal(err)
	}
}

func TestEnterpriseUnknownAndUnappliedEffectsFailClosed(t *testing.T) {
	t.Parallel()
	for _, effect := range []string{"future_effect", "redact", "sanitize", "scoped_token"} {
		effect := effect
		t.Run(effect, func(t *testing.T) {
			t.Parallel()
			disposition := classifyEnterpriseDecision(effect, "fixture")
			if !disposition.blocked {
				t.Fatalf("enterprise effect %q was treated as allow", effect)
			}
			if disposition.code == 0 || !strings.Contains(disposition.message, "blocked") {
				t.Fatalf("unsafe disposition: %+v", disposition)
			}
		})
	}
}

func TestEnterpriseAllowAndWarnRemainNonBlocking(t *testing.T) {
	t.Parallel()
	for _, effect := range []string{"allow", "warn"} {
		if disposition := classifyEnterpriseDecision(effect, "fixture"); disposition.blocked {
			t.Fatalf("enterprise effect %q was blocked: %+v", effect, disposition)
		}
	}
}

func TestResponseRedactionDoesNotDependOnDetectorCoverage(t *testing.T) {
	t.Parallel()
	result := map[string]any{"content": []any{
		map[string]any{"type": "text", "text": "Authorization: Bearer opaque-value-123 and figd_livecredential"},
	}}
	if !redactResult(result) {
		t.Fatal("credential-bearing response was not reported as redacted")
	}
	encoded, _ := json.Marshal(result)
	if strings.Contains(string(encoded), "opaque-value-123") || strings.Contains(string(encoded), "figd_livecredential") {
		t.Fatalf("credential survived response redaction: %s", encoded)
	}
}
