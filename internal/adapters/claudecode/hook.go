// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

// Package claudecode decides a Claude Code PreToolUse hook call with the same
// local evaluator, detector and evidence ledger the stdio MCP proxy uses.
//
// The hook is an enforcement point only as far as Claude Code honors it.
// Claude Code documents that exit code 2 blocks the tool call, that a hook which
// fails or times out lets the call run unless the hook sets onFailure: block
// (2.1.295 or later), and that a PreToolUse call stays blocked even if another
// hook allows it. An allow here returns nothing, so Claude Code's own permission
// prompt still applies: this hook only ever removes permission.
package claudecode

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"go.unveilr.ai/guard/internal/evidence"
	"go.unveilr.ai/guard/internal/policy/evaluator"
	"go.unveilr.ai/guard/internal/risk"
	"go.unveilr.ai/guard/internal/scanner/detect"
	"go.unveilr.ai/guard/internal/toolpath"
	"go.unveilr.ai/guard/internal/version"
	"go.unveilr.ai/guard/pkg/policy"
	"go.unveilr.ai/guard/pkg/schema"
)

// Action types this adapter produces, besides the shared schema ones.
const (
	ActionFSRead       = "fs.read"
	ActionWebFetch     = "web.fetch"
	ActionHarnessTool  = "harness.tool"
	Provider           = "claude-code"
	ModeEnforce        = "enforce"
	ModeObserve        = "observe"
	detectorBlockScore = 80
)

// Input is what Claude Code writes to a hook's standard input.
type Input struct {
	SessionID      string         `json:"session_id"`
	TranscriptPath string         `json:"transcript_path"`
	Cwd            string         `json:"cwd"`
	HookEventName  string         `json:"hook_event_name"`
	ToolName       string         `json:"tool_name"`
	ToolInput      map[string]any `json:"tool_input"`
	PermissionMode string         `json:"permission_mode"`
}

// Result is the hook's answer. Block means exit code 2 with Reason on stderr.
type Result struct {
	Block    bool
	Reason   string
	Status   string
	Decision schema.Decision
	Intent   schema.ActionIntent
}

// Hook holds what a decision needs. Policies may be empty; the evaluator then
// applies its default and says so in the reason.
type Hook struct {
	Policies []policy.Policy
	Ledger   *evidence.Ledger
	Mode     string
}

// Normalize turns a Claude Code tool call into the shared ActionIntent, so the
// same policy file governs this hook and the MCP proxy. Arguments are never
// copied into the intent: they can hold secrets, and the ledger stores intents.
func Normalize(in Input) schema.ActionIntent {
	ctx := map[string]any{"harness": Provider, "toolName": in.ToolName}
	if in.SessionID != "" {
		ctx["sessionId"] = in.SessionID
	}
	if in.PermissionMode != "" {
		ctx["permissionMode"] = in.PermissionMode
	}
	action := schema.Action{Type: ActionHarnessTool, Provider: Provider, Name: in.ToolName}
	var resource *schema.Resource
	switch {
	case strings.HasPrefix(in.ToolName, "mcp__"):
		server, tool := splitMCP(in.ToolName)
		action = schema.Action{Type: schema.ActionMCPTool, Provider: "mcp", Name: tool}
		resource = &schema.Resource{Type: "mcp.server", ID: server}
		ctx["serverId"] = server
	case in.ToolName == "Bash":
		action.Type = schema.ActionShellExec
		if program := programOf(stringField(in.ToolInput, "command")); program != "" {
			ctx["program"] = program
		}
	case in.ToolName == "Write" || in.ToolName == "Edit" || in.ToolName == "MultiEdit" || in.ToolName == "NotebookEdit":
		action.Type = schema.ActionFSWrite
	case in.ToolName == "Read" || in.ToolName == "Glob" || in.ToolName == "Grep" || in.ToolName == "LS":
		action.Type = ActionFSRead
	case in.ToolName == "WebFetch" || in.ToolName == "WebSearch":
		action.Type = ActionWebFetch
	}
	if paths := toolpath.Arguments(in.ToolInput); len(paths) > 0 {
		var all []string
		for _, p := range paths {
			p = absolute(p, in.Cwd)
			all = append(all, p)
			// A rule naming a file must also match a link to it.
			if real, err := filepath.EvalSymlinks(p); err == nil && real != p {
				all = append(all, real)
			}
		}
		ctx["path"] = all[0]
		ctx["paths"] = all
	}
	kind := risk.Other
	switch {
	case in.ToolName == "Glob" || in.ToolName == "LS":
		kind = risk.Lists
	case action.Type == ActionFSRead:
		kind = risk.Reads
	case action.Type == schema.ActionFSWrite:
		kind = risk.Writes
	}
	risk.Annotate(ctx, kind, in.ToolInput, in.Cwd)
	if u := stringField(in.ToolInput, "url"); u != "" {
		ctx["url"] = u
	}
	return schema.ActionIntent{
		APIVersion: schema.APIVersion, Kind: schema.KindActionIntent,
		ID: randomID("act_"), Timestamp: time.Now().UTC().Format(time.RFC3339),
		Agent:    schema.Agent{ID: Provider, Type: "coding-assistant"},
		Action:   action,
		Resource: resource,
		Context:  ctx,
	}
}

// Decide runs the detector backstop and then local policy, exactly in the
// proxy's order, and records one evidence event.
func (h Hook) Decide(in Input) Result {
	intent := Normalize(in)
	if _, score := detect.Scan(detect.Text(in.ToolInput)); score >= detectorBlockScore {
		return h.finish(intent, builtIn(intent, "the request's risk is too high according to the local detector"), true)
	}
	decision, err := evaluator.New(version.Version).Evaluate(context.Background(), intent, h.Policies)
	if err != nil {
		return h.finish(intent, builtIn(intent, "local policy evaluation failed: "+err.Error()), true)
	}
	switch {
	case decision.Effect == schema.EffectDeny:
		return h.finish(intent, decision, true)
	case !decision.SupportedLocally:
		// require_approval, step_up and the rest need something this machine does
		// not have. They fail closed, as they do in the MCP proxy.
		return h.finish(intent, decision, true)
	}
	return h.finish(intent, decision, false)
}

func (h Hook) finish(intent schema.ActionIntent, decision schema.Decision, wouldBlock bool) Result {
	reason := decision.Reason
	if wouldBlock && !decision.SupportedLocally && decision.Effect != schema.EffectDeny {
		reason = fmt.Sprintf("policy effect %q needs an approval or step-up this machine cannot provide: %s", decision.Effect, decision.Reason)
	}
	res := Result{Reason: reason, Decision: decision, Intent: intent}
	switch {
	case wouldBlock && h.Mode == ModeObserve:
		// Observe mode is visibility, not a control. The ledger says the call went ahead.
		res.Status = schema.ExecutionAllowed
		h.record(intent, decision, res.Status, "observe mode: would have been blocked: "+reason, false)
	case wouldBlock:
		res.Block = true
		res.Status = schema.ExecutionBlocked
		if !decision.SupportedLocally && decision.Effect != schema.EffectDeny {
			res.Status = schema.ExecutionUnsupported
		}
		h.record(intent, decision, res.Status, reason, true)
	case decision.Effect == schema.EffectWarn:
		res.Status = schema.ExecutionWarned
		h.record(intent, decision, res.Status, reason, h.Mode != ModeObserve)
	default:
		res.Status = schema.ExecutionAllowed
		h.record(intent, decision, res.Status, "no objection; Claude Code's own permission check still applies", h.Mode != ModeObserve)
	}
	return res
}

func (h Hook) record(intent schema.ActionIntent, decision schema.Decision, status, detail string, authoritative bool) {
	if h.Ledger == nil {
		return
	}
	agent := intent.Agent
	_, _ = h.Ledger.Append(schema.EvidenceEvent{
		APIVersion: schema.APIVersion, Kind: schema.KindEvidenceEvent,
		EventID: randomID("evt_"), Timestamp: time.Now().UTC().Format(time.RFC3339),
		Agent: &agent, Intent: intent, Decision: decision,
		Policy: &schema.EvidencePolicy{
			Name: decision.MatchedPolicy, RuleID: decision.MatchedRule, PolicySetHash: decision.Engine.PolicySetHash,
		},
		Adapter:   schema.EvidenceAdapter{Name: "claude-code-hook", Version: version.Version, Authoritative: authoritative},
		Execution: schema.EvidenceExecution{Status: status, Detail: detail},
		Redaction: &schema.EvidenceRedaction{Applied: true, Fields: []string{"intent.action.arguments"}},
	})
}

// Refusal is the decision used when the hook cannot evaluate at all: unreadable
// input or policy. It is never an allow.
func Refusal(reason string) schema.Decision {
	return builtIn(schema.ActionIntent{ID: "act_unreadable"}, reason)
}

func builtIn(intent schema.ActionIntent, reason string) schema.Decision {
	return schema.Decision{
		APIVersion: schema.APIVersion, Kind: schema.KindDecision,
		IntentID: intent.ID, Timestamp: time.Now().UTC().Format(time.RFC3339),
		Effect: schema.EffectDeny, SupportedLocally: true, Reason: reason,
		Engine: schema.Engine{Name: evaluator.EngineName, Version: version.Version},
	}
}

// splitMCP reads Claude Code's mcp__<server>__<tool> tool name.
func splitMCP(name string) (server, tool string) {
	rest := strings.TrimPrefix(name, "mcp__")
	if i := strings.Index(rest, "__"); i >= 0 {
		return rest[:i], rest[i+2:]
	}
	return rest, rest
}

var assignment = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

// programOf returns the first program a shell command runs, skipping leading
// VAR=value assignments. It is a matching aid for exact-match policy, not a
// parser: `sh -c 'curl ...'` reports sh, which is why a policy that names
// programs should also deny the shells it does not expect.
func programOf(command string) string {
	for _, field := range strings.Fields(command) {
		if assignment.MatchString(field) {
			continue
		}
		return filepath.Base(strings.Trim(field, `"'`))
	}
	return ""
}

// absolute reads ~ and relative paths the way Claude Code's tools do.
func absolute(p, cwd string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			p = home + p[1:]
		}
	}
	if !filepath.IsAbs(p) && cwd != "" {
		p = filepath.Join(cwd, p)
	}
	return filepath.Clean(p)
}

func stringField(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return s
}

func randomID(prefix string) string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return prefix + hex.EncodeToString(b)
}
