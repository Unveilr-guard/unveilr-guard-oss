// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package taskauth

import (
	"strings"
	"testing"
	"time"

	"go.unveilr.ai/guard/pkg/schema"
)

func TestAMisspelledTaskLimitIsAnError(t *testing.T) {
	for _, change := range [][2]string{
		{"resources:", "resource:"}, {"prohibited:", "prohibitted:"}, {"kind: TaskAuthorization", "kind: TaskAuthorization\nextra: 1"},
	} {
		if _, err := Parse([]byte(replace(taskYAML(), change[0], change[1]))); err == nil {
			t.Errorf("%q was accepted, so the limit it meant is silently missing", change[1])
		}
	}
	if _, err := Parse([]byte(taskYAML() + "---\nkind: Other\n")); err == nil {
		t.Error("a second document was ignored")
	}
}

func TestASequenceRuleThatCannotFireIsAnError(t *testing.T) {
	for _, raw := range []string{
		"rules:\n  - id: a\n    whenseen: [read_file]\n    deny: [http_post]\n",
		"rules:\n  - id: a\n    whenSeen: [read_file]\n",
		"rules:\n  - id: a\n    deny: [http_post]\n",
		"rulez: []\n",
	} {
		if _, err := ParseSession([]byte(raw)); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
	if _, err := ParseSession([]byte("# nothing yet\n")); err != nil {
		t.Errorf("an empty policy is valid: %v", err)
	}
}

func TestEveryPathMustBeInScope(t *testing.T) {
	task, err := Parse([]byte(taskYAML()))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	try := func(scope string, ctx map[string]any, resource string) schema.Effect {
		task.Spec.Resources = []string{scope}
		ctx["sessionId"] = "sess-1"
		in := schema.ActionIntent{Agent: schema.Agent{ID: "agent-a"}, Action: schema.Action{Name: "read_file"}, Context: ctx,
			Resource: &schema.Resource{Type: "mcp.server", ID: resource}}
		return Tighten(allow(), in, &task, nil, nil, now).Effect
	}
	if try("repo/", map[string]any{"path": "repo/a", "paths": []string{"repo/a", "/etc/x"}}, "local") != schema.EffectDeny {
		t.Error("the second path was not checked")
	}
	if try("repo/", map[string]any{"paths": []string{"repo/a", "repo/b"}}, "local") != schema.EffectAllow {
		t.Error("paths in scope were refused")
	}
	// A server that shares the folder's name is not the folder.
	if try("repo/", map[string]any{}, "repo") != schema.EffectDeny || try(".", map[string]any{}, "local") != schema.EffectDeny {
		t.Error("a call with no path passed because of its server's name")
	}
	if try("local", map[string]any{}, "local") != schema.EffectAllow {
		t.Error("a scope that names the server exactly was refused")
	}
	for _, p := range []string{"~/x", "file:///etc/x", "C:/x"} {
		if try(".", map[string]any{"path": p}, "local") != schema.EffectDeny {
			t.Errorf("%s is not inside the current folder", p)
		}
	}
	if !strings.Contains(taskYAML(), "repo/") {
		t.Fatal("fixture changed")
	}
}
