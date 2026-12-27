// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package mcp

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.unveilr.ai/guard/internal/evidence"
	"go.unveilr.ai/guard/pkg/policy"
)

func TestTheServerDoesNotGetTheControlPlaneToken(t *testing.T) {
	got := strings.Join(childEnv([]string{"PATH=/bin", "UNVEILR_API_TOKEN=secret", "GITHUB_TOKEN=kept"}), " ")
	if got != "PATH=/bin GITHUB_TOKEN=kept" {
		t.Fatalf("child environment: %s", got)
	}
}

func TestHugePathsNeitherHangTheProxyNorBreakTheLedger(t *testing.T) {
	many := make([]any, 2000)
	for i := range many {
		many[i] = "/tmp/" + strings.Repeat("a/", 2000)
	}
	for name, args := range map[string]map[string]any{
		"one long name": {"path": "/tmp/" + strings.Repeat("a", 4_300_000)},
		"many segments": {"path": "/tmp/" + strings.Repeat("a/", 1_500_000)},
		"many paths":    {"paths": many},
		"at the limit":  {"paths": many[:9]},
		"long text":     {"note": strings.Repeat("a", 300_000)},
	} {
		t.Run(name, func(t *testing.T) {
			p, ledger := testProxy(t, nil, []string{"/tmp"})
			start := time.Now()
			p.EvaluateToolCall("read", args)
			if took := time.Since(start); took > 5*time.Second {
				t.Fatalf("the check took %s", took)
			}
			p.EvaluateToolCall(strings.Repeat("n", 3_000_000), nil)
			p.EvaluateToolCall("read", map[string]any{"path": "/tmp/ok"})
			if s, err := evidence.Verify(ledger); err != nil || s.Records != 3 {
				t.Fatalf("ledger after the calls: %+v %v", s, err)
			}
		})
	}
}

func TestADenyRuleOnAFileMatchesEverySpellingOfIt(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(dir, "secret.txt")
	if err := os.WriteFile(secret, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(dir, "link")); err != nil {
		t.Skip(err)
	}
	deny := testPolicy(t, `apiVersion: guard.unveilr.ai/v1alpha1
kind: Policy
metadata: {name: p}
spec:
  rules:
    - {id: no-secret, match: {context.path: "`+secret+`"}, effect: deny}
`)
	p, _ := testProxy(t, []policy.Policy{deny}, []string{dir})
	for _, args := range []map[string]any{
		{"path": secret}, {"path": dir + "/./secret.txt"}, {"path": dir + "//secret.txt"}, {"path": dir + "/link"},
		{"path": "file://" + secret}, {"paths": []any{dir + "/ok", secret}}, {"file_path": secret},
	} {
		if !p.EvaluateToolCall("read", args).Blocked {
			t.Errorf("allowed %v", args)
		}
	}
	if d := p.EvaluateToolCall("read", map[string]any{"path": dir + "/ok"}); d.Blocked {
		t.Errorf("another file was refused: %s", d.Message)
	}
}
