// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package taskauth

import (
	"testing"
	"time"

	"go.unveilr.ai/guard/pkg/schema"
)

func taskYAML() string {
	return `apiVersion: guard.unveilr.ai/v1alpha1
kind: TaskAuthorization
metadata:
  id: task_1
spec:
  agentId: agent-a
  sessionId: sess-1
  expiresAt: 2099-01-01T00:00:00Z
  capabilities: [read_file, http_post]
  resources: ["repo/"]
  prohibited: [shell]
`
}

func intent(tool, agent, session, path string) schema.ActionIntent {
	return schema.ActionIntent{
		Agent:   schema.Agent{ID: agent},
		Action:  schema.Action{Type: "mcp.tool", Name: tool},
		Context: map[string]any{"sessionId": session, "path": path},
	}
}

func allow() schema.Decision {
	return schema.Decision{Effect: schema.EffectAllow, SupportedLocally: true, Reason: "allowed"}
}

func TestTaskAllowsOnlyTheBoundEnvelope(t *testing.T) {
	task, err := Parse([]byte(taskYAML()))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	ok := Tighten(allow(), intent("read_file", "agent-a", "sess-1", "repo/a.txt"), &task, nil, nil, now)
	if ok.Effect != schema.EffectAllow {
		t.Fatalf("bound read denied: %+v", ok)
	}
	for _, tc := range []struct {
		name string
		in   schema.ActionIntent
		code string
	}{
		{"other agent", intent("read_file", "agent-b", "sess-1", "repo/a.txt"), CodeAgentMismatch},
		{"other session", intent("read_file", "agent-a", "sess-2", "repo/a.txt"), CodeSessionMismatch},
		{"outside capability", intent("delete_file", "agent-a", "sess-1", "repo/a.txt"), CodeCapabilityDenied},
		{"outside resource", intent("read_file", "agent-a", "sess-1", "/etc/passwd"), CodeResourceDenied},
		{"prohibited", intent("shell", "agent-a", "sess-1", "repo/a.txt"), CodeProhibited},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := Tighten(allow(), tc.in, &task, nil, nil, now)
			if got.Effect != schema.EffectDeny || got.ReasonCodes[0] != tc.code {
				t.Fatalf("got %+v", got)
			}
		})
	}
}

// The path is the agent's choice, so a prefix must hold as a directory, not as text.
func TestResourceScopeHoldsAsADirectory(t *testing.T) {
	now := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		scope, path string
		allowed     bool
	}{
		{"repo/", "repo/a.txt", true},
		{"repo/", "repo/sub/a.txt", true},
		{"repo/", "repo", true},
		{"repo/", "./repo/a.txt", true},
		{"repo/", "repo//a.txt", true},
		{"repo/", "repo/..a.txt", true},
		{"./repo", "repo/a.txt", true},
		{".", "a.txt", true},
		{"/", "/srv/a.txt", true},
		{"/repo/src", "/repo/src/a.go", true},
		{"/repo/src/a.go", "/repo/src/a.go", true},

		{"repo/**", "repo/sub/a.txt", true},
		{"repo/**", "repo-secrets/a.txt", false},
		{"/**", "/etc/passwd", false}, // name "/" to allow everything
		{"repo/", "repo/../../etc/passwd", false},
		{"repo/", "repo/../.env", false},
		{"repo/", "repo/..", false},
		{"repo/", `repo\..\.env`, false},
		{"repo/", "repo-secrets/.env", false},
		{"/repo/src", "/repo/src-secrets/.env", false},
		{"/repo/src/a.go", "/repo/src/a.go.bak", false},
		// The kernel follows link before "..", so this can leave repo/ even though the text does not.
		{"repo/", "repo/link/../a.txt", false},
		{".", "../a.txt", false},
		{".", "/etc/passwd", false},
		{"", "repo/a.txt", false},
	} {
		t.Run(tc.scope+" "+tc.path, func(t *testing.T) {
			task, err := Parse([]byte(taskYAML()))
			if err != nil {
				t.Fatal(err)
			}
			task.Spec.Resources = []string{tc.scope}
			got := Tighten(allow(), intent("read_file", "agent-a", "sess-1", tc.path), &task, nil, nil, now)
			if tc.allowed && got.Effect != schema.EffectAllow {
				t.Fatalf("denied: %+v", got)
			}
			if !tc.allowed && (got.Effect != schema.EffectDeny || got.ReasonCodes[0] != CodeResourceDenied) {
				t.Fatalf("got %+v", got)
			}
		})
	}
}

func TestMissingAgentDenies(t *testing.T) {
	task, err := Parse([]byte(taskYAML()))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	got := Tighten(allow(), intent("read_file", "", "sess-1", "repo/a.txt"), &task, nil, nil, now)
	if got.Effect != schema.EffectDeny || got.ReasonCodes[0] != CodeMissing {
		t.Fatalf("got %+v", got)
	}
}

func TestExpiredTaskDenies(t *testing.T) {
	raw := taskYAML()
	raw = replace(raw, "2099-01-01T00:00:00Z", "2000-01-01T00:00:00Z")
	task, err := Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	got := Tighten(allow(), intent("read_file", "agent-a", "sess-1", "repo/a.txt"), &task, nil, nil, time.Now())
	if got.ReasonCodes[0] != CodeExpired {
		t.Fatalf("got %+v", got)
	}
}

func TestSequenceDeniesAfterPriorMediatedAction(t *testing.T) {
	task, err := Parse([]byte(taskYAML()))
	if err != nil {
		t.Fatal(err)
	}
	rules := []SequenceRule{{ID: "no-exfil", WhenSeen: []string{"read_file"}, Deny: []string{"http_post"}}}
	now := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	first := Tighten(allow(), intent("http_post", "agent-a", "sess-1", "repo/a.txt"), &task, nil, rules, now)
	if first.Effect != schema.EffectAllow {
		t.Fatal("http_post alone should be allowed by this task")
	}
	second := Tighten(allow(), intent("http_post", "agent-a", "sess-1", "repo/a.txt"), &task, []string{"read_file"}, rules, now)
	if second.ReasonCodes[0] != CodeSequenceDenied {
		t.Fatalf("got %+v", second)
	}
}

func TestEmptyCapabilityListIsRejected(t *testing.T) {
	raw := replace(taskYAML(), "capabilities: [read_file, http_post]", "capabilities: []")
	if _, err := Parse([]byte(raw)); err == nil {
		t.Fatal("empty capabilities were accepted")
	}
}

func replace(s, old, new string) string {
	return s[:index(s, old)] + new + s[index(s, old)+len(old):]
}

func index(s, part string) int {
	for i := 0; i+len(part) <= len(s); i++ {
		if s[i:i+len(part)] == part {
			return i
		}
	}
	panic("missing")
}
