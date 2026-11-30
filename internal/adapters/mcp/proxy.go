// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

// Package proxy wraps a local stdio MCP server, enforcing policy + detection
// on every tool call before forwarding, and scanning/redacting responses. It
// speaks newline-delimited JSON-RPC (the common MCP stdio framing).
package mcp

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"go.unveilr.ai/guard/internal/cloud/client"
	"go.unveilr.ai/guard/internal/config"
	"go.unveilr.ai/guard/internal/evidence"
	"go.unveilr.ai/guard/internal/policy/evaluator"
	"go.unveilr.ai/guard/internal/scanner/detect"
	"go.unveilr.ai/guard/internal/version"
	"go.unveilr.ai/guard/pkg/policy"
	"go.unveilr.ai/guard/pkg/schema"
)

type Proxy struct {
	cfg      config.Config
	api      *client.Client
	serverID string
	outMu    sync.Mutex
	out      *bufio.Writer
	policies []policy.Policy
	local    *evaluator.Local
	ledger   *evidence.Ledger
	online   bool
	saasUp   bool
	// Mode is "enforce" (default) or "observe". Observe records a deny and still
	// forwards the call. It is not a control.
	Mode string
	// Tightener may only narrow a local allow. It runs before any forward.
	Tightener func(intent schema.ActionIntent, decision schema.Decision) schema.Decision
}

// CallDecision is the safe, printable result of evaluating one tool call. It
// powers the local demo and tests without starting or executing an MCP server.
type CallDecision struct {
	Blocked bool   `json:"blocked"`
	Code    int    `json:"code,omitempty"`
	Message string `json:"message"`
}

type enterpriseDisposition struct {
	recognised bool
	blocked    bool
	status     string
	code       int
	message    string
}

func New(cfg config.Config, serverID string, policies []policy.Policy, ledger *evidence.Ledger) *Proxy {
	api := client.New(cfg)
	online := serverID != "" && cfg.APIToken != ""
	saasUp := false
	if online {
		saasUp = api.Health() == nil
	}
	return &Proxy{
		cfg: cfg, api: api, serverID: serverID, out: bufio.NewWriter(os.Stdout),
		policies: policies, local: evaluator.New(version.Version), ledger: ledger,
		online: online, saasUp: saasUp,
	}
}

// EvaluateToolCall runs the exact enforcement path used by the stdio proxy but
// never forwards or executes the request.
func (p *Proxy) EvaluateToolCall(toolName string, args map[string]any) CallDecision {
	blocked, response := p.enforce(map[string]any{
		"jsonrpc": "2.0",
		"id":      "local-evaluation",
		"method":  "tools/call",
		"params": map[string]any{
			"name": toolName, "arguments": args,
		},
	})
	if !blocked {
		return CallDecision{Message: "allowed"}
	}
	errValue, _ := response["error"].(map[string]any)
	message, _ := errValue["message"].(string)
	code := 0
	switch value := errValue["code"].(type) {
	case int:
		code = value
	case float64:
		code = int(value)
	}
	return CallDecision{Blocked: true, Code: code, Message: message}
}

// Run spawns the child MCP server and proxies stdio with enforcement.
func (p *Proxy) Run(command string, args []string) error {
	cmd := exec.Command(command, args...)
	childIn, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	childOut, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("failed to start %s: %w", command, err)
	}
	mode := "local"
	if p.online {
		mode = "enterprise"
	}
	fmt.Fprintf(os.Stderr, "[unveilr] shielding %q (mode=%s, policies=%d, control-plane=%v)\n", command, mode, len(p.policies), p.saasUp)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); p.clientToChild(os.Stdin, childIn) }()
	go func() { defer wg.Done(); p.childToClient(childOut) }()
	wg.Wait()
	return cmd.Wait()
}

func (p *Proxy) writeJSON(v any) {
	p.outMu.Lock()
	defer p.outMu.Unlock()
	b, _ := json.Marshal(v)
	p.out.Write(b)
	p.out.WriteByte('\n')
	p.out.Flush()
}

func (p *Proxy) writeLine(line []byte) {
	p.outMu.Lock()
	defer p.outMu.Unlock()
	p.out.Write(line)
	p.out.WriteByte('\n')
	p.out.Flush()
}

func (p *Proxy) clientToChild(r io.Reader, childIn io.WriteCloser) {
	defer childIn.Close() // closing child stdin lets it exit when the client disconnects
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1024*1024), 8*1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		var msg map[string]any
		if json.Unmarshal(line, &msg) != nil {
			p.forward(childIn, line)
			continue
		}
		if msg["method"] == "tools/call" {
			if blocked, errResp := p.enforce(msg); blocked {
				if p.Mode == "observe" {
					// Observe records the denial inside enforce and still forwards.
					// This mode is visibility, not a control.
					p.forward(childIn, line)
					continue
				}
				p.writeJSON(errResp) // synthesize error to the client; do not forward
				continue
			}
		}
		p.forward(childIn, line)
	}
}

func (p *Proxy) forward(childIn io.Writer, line []byte) {
	childIn.Write(line)
	childIn.Write([]byte("\n"))
}

func (p *Proxy) childToClient(childOut io.Reader) {
	sc := bufio.NewScanner(childOut)
	sc.Buffer(make([]byte, 1024*1024), 8*1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		var msg map[string]any
		if json.Unmarshal(line, &msg) != nil {
			p.writeLine(line)
			continue
		}
		// Scan + redact result text before it reaches the client/agent.
		if result, ok := msg["result"].(map[string]any); ok {
			text := flattenContent(result)
			findings, score := detect.Scan(text)
			redacted := redactResult(result)
			if len(findings) > 0 || redacted {
				if p.online && p.saasUp {
					p.api.SendEvent(map[string]any{"type": "detection", "direction": "response", "serverId": p.serverID, "findings": findings, "riskScore": score})
				}
				b, _ := json.Marshal(msg)
				p.writeLine(b)
				continue
			}
		}
		p.writeLine(line)
	}
}

// enforce returns (blocked, errorResponse). Local safety and policy always run.
// Central governance is additionally authoritative only when the operator
// explicitly supplies both --server and an API token; local mode never calls
// the network.
func (p *Proxy) enforce(msg map[string]any) (bool, map[string]any) {
	id := msg["id"]
	params, _ := msg["params"].(map[string]any)
	toolName, _ := params["name"].(string)
	args, _ := params["arguments"].(map[string]any)
	if args == nil {
		args = map[string]any{}
	}
	intent := p.intent(toolName, args)

	// Local filesystem allowlist (always enforced, even offline).
	if path, ok := args["path"].(string); ok && !p.pathAllowed(path) {
		reason := fmt.Sprintf("path %q is outside the local filesystem allowlist", path)
		p.record(intent, builtInDecision(intent, reason), schema.ExecutionBlocked, reason)
		return true, rpcError(id, -32002, "blocked: "+reason)
	}

	// Local detection backstop.
	findings, score := detect.Scan(flattenArgs(args))
	if score >= 80 {
		reason := "request risk is too high according to the local detector"
		if p.online && p.saasUp {
			p.api.SendEvent(map[string]any{"type": "block", "serverId": p.serverID, "toolName": toolName, "reason": "local detection backstop", "findings": findings})
		}
		p.record(intent, builtInDecision(intent, reason), schema.ExecutionBlocked, reason)
		return true, rpcError(id, -32002, "blocked: "+reason)
	}

	localDecision, err := p.local.Evaluate(context.Background(), intent, p.policies)
	if err != nil {
		reason := "local policy evaluation failed: " + err.Error()
		p.record(intent, builtInDecision(intent, reason), schema.ExecutionAdapterError, reason)
		return true, rpcError(id, -32005, "blocked: "+reason)
	}
	switch {
	case localDecision.Effect == schema.EffectDeny:
		p.record(intent, localDecision, schema.ExecutionBlocked, localDecision.Reason)
		return true, rpcError(id, -32002, "blocked by local policy: "+localDecision.Reason)
	case !localDecision.SupportedLocally:
		p.record(intent, localDecision, schema.ExecutionUnsupported, localDecision.Reason)
		return true, rpcError(id, -32006, "blocked: "+localDecision.Reason)
	case localDecision.Effect == schema.EffectWarn:
		p.record(intent, localDecision, schema.ExecutionWarned, localDecision.Reason)
	}

	if p.Tightener != nil && localDecision.Effect != schema.EffectDeny && localDecision.SupportedLocally {
		tightened := p.Tightener(intent, localDecision)
		if tightened.Effect == schema.EffectDeny || !tightened.SupportedLocally {
			status := schema.ExecutionBlocked
			if !tightened.SupportedLocally {
				status = schema.ExecutionUnsupported
			}
			p.record(intent, tightened, status, tightened.Reason)
			return true, rpcError(id, -32002, "blocked: "+tightened.Reason)
		}
		localDecision = tightened
	}

	if !p.online {
		if localDecision.Effect != schema.EffectWarn {
			p.record(intent, localDecision, schema.ExecutionAllowed, localDecision.Reason)
		}
		return false, nil
	}
	if !p.saasUp {
		reason := "enterprise control plane is unavailable"
		p.record(intent, enterpriseErrorDecision(intent, reason), schema.ExecutionAdapterError, reason)
		return true, rpcError(id, -32005, "blocked: "+reason)
	}
	res, err := p.api.Simulate(p.serverID, toolName, args, []string{"mcp:call"}, []string{"developer"}, "aal1")
	if err != nil {
		reason := "authoritative enterprise policy decision is unavailable"
		p.record(intent, enterpriseErrorDecision(intent, reason), schema.ExecutionAdapterError, reason)
		return true, rpcError(id, -32005, "blocked: "+reason)
	}
	d := res.Authorization.Decision
	decision := enterpriseDecision(intent, d, res.Authorization.Reason)
	p.api.SendEvent(map[string]any{"type": "policy_decision", "serverId": p.serverID, "toolName": toolName, "decision": d})
	disposition := classifyEnterpriseDecision(d, res.Authorization.Reason)
	if !disposition.recognised {
		decision = enterpriseErrorDecision(intent, disposition.message)
	} else if disposition.status == schema.ExecutionUnsupported {
		decision.Reason = disposition.message
	}
	p.record(intent, decision, disposition.status, disposition.message)
	if disposition.blocked {
		return true, rpcError(id, disposition.code, disposition.message)
	}
	return false, nil
}

func classifyEnterpriseDecision(effect, reason string) enterpriseDisposition {
	switch effect {
	case "allow":
		return enterpriseDisposition{true, false, schema.ExecutionAllowed, 0, reason}
	case "warn":
		return enterpriseDisposition{true, false, schema.ExecutionWarned, 0, reason}
	case "deny":
		return enterpriseDisposition{true, true, schema.ExecutionBlocked, -32002, "blocked by policy: " + reason}
	case "require_approval":
		return enterpriseDisposition{true, true, schema.ExecutionBlocked, -32003, "approval required: " + reason}
	case "step_up":
		return enterpriseDisposition{true, true, schema.ExecutionBlocked, -32004, "step-up authentication required"}
	case "redact", "sanitize", "scoped_token":
		message := fmt.Sprintf("blocked: enterprise effect %q requires a transformation this adapter cannot apply", effect)
		return enterpriseDisposition{true, true, schema.ExecutionUnsupported, -32006, message}
	default:
		message := fmt.Sprintf("blocked: enterprise returned unrecognised decision %q", effect)
		return enterpriseDisposition{false, true, schema.ExecutionAdapterError, -32005, message}
	}
}

func (p *Proxy) pathAllowed(path string) bool {
	abs, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	for _, allowed := range p.cfg.FilesystemAllowlist {
		allowedAbs, err := filepath.Abs(allowed)
		if err != nil {
			continue
		}
		rel, err := filepath.Rel(allowedAbs, abs)
		if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

func (p *Proxy) intent(toolName string, args map[string]any) schema.ActionIntent {
	now := time.Now().UTC().Format(time.RFC3339)
	serverID := p.serverID
	if serverID == "" {
		serverID = "local-mcp-server"
	}
	contextValues := map[string]any{"serverId": serverID}
	if path, ok := args["path"].(string); ok {
		contextValues["path"] = path
	}
	return schema.ActionIntent{
		APIVersion: schema.APIVersion,
		Kind:       schema.KindActionIntent,
		ID:         randomID("act_"),
		Timestamp:  now,
		Agent:      schema.Agent{ID: "unattributed-local-agent", Type: "coding-assistant"},
		Action:     schema.Action{Type: schema.ActionMCPTool, Provider: "mcp", Name: toolName},
		Resource:   &schema.Resource{Type: "mcp.server", ID: serverID},
		Context:    contextValues,
	}
}

func (p *Proxy) record(intent schema.ActionIntent, decision schema.Decision, status, detail string) {
	if p.ledger == nil {
		return
	}
	agent := intent.Agent
	event := schema.EvidenceEvent{
		APIVersion: schema.APIVersion,
		Kind:       schema.KindEvidenceEvent,
		EventID:    randomID("evt_"),
		Timestamp:  time.Now().UTC().Format(time.RFC3339),
		Actor:      intent.Actor,
		Agent:      &agent,
		Intent:     intent,
		Decision:   decision,
		Policy: &schema.EvidencePolicy{
			Name: decision.MatchedPolicy, RuleID: decision.MatchedRule,
			PolicySetHash: decision.Engine.PolicySetHash,
		},
		Adapter:   schema.EvidenceAdapter{Name: "mcp", Version: version.Version, Authoritative: true},
		Execution: schema.EvidenceExecution{Status: status, Detail: detail},
		Redaction: &schema.EvidenceRedaction{Applied: true, Fields: []string{"intent.action.arguments"}},
	}
	if _, err := p.ledger.Append(event); err != nil {
		fmt.Fprintf(os.Stderr, "[unveilr] evidence append failed: %v\n", err)
	}
}

func builtInDecision(intent schema.ActionIntent, reason string) schema.Decision {
	return schema.Decision{
		APIVersion: schema.APIVersion, Kind: schema.KindDecision,
		IntentID: intent.ID, Timestamp: time.Now().UTC().Format(time.RFC3339),
		Effect: schema.EffectDeny, SupportedLocally: true, Reason: reason,
		Engine: schema.Engine{Name: evaluator.EngineName, Version: version.Version},
	}
}

func enterpriseErrorDecision(intent schema.ActionIntent, reason string) schema.Decision {
	decision := builtInDecision(intent, reason)
	decision.Engine.Name = "unveilr-guard-enterprise-unavailable"
	return decision
}

func enterpriseDecision(intent schema.ActionIntent, effect, reason string) schema.Decision {
	return schema.Decision{
		APIVersion: schema.APIVersion, Kind: schema.KindDecision,
		IntentID: intent.ID, Timestamp: time.Now().UTC().Format(time.RFC3339),
		Effect: schema.Effect(effect), SupportedLocally: schema.LocallySupported(schema.Effect(effect)),
		Reason: reason, Engine: schema.Engine{Name: "unveilr-guard-enterprise", Version: version.Version},
	}
}

func randomID(prefix string) string {
	raw := make([]byte, 12)
	if _, err := rand.Read(raw); err != nil {
		return fmt.Sprintf("%s%d", prefix, time.Now().UnixNano())
	}
	return prefix + hex.EncodeToString(raw)
}

func rpcError(id any, code int, message string) map[string]any {
	return map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": code, "message": message}}
}

func flattenArgs(args map[string]any) string {
	b, _ := json.Marshal(args)
	return string(b)
}

func flattenContent(result map[string]any) string {
	content, ok := result["content"].([]any)
	if !ok {
		b, _ := json.Marshal(result)
		return string(b)
	}
	var sb strings.Builder
	for _, c := range content {
		if m, ok := c.(map[string]any); ok {
			if t, ok := m["text"].(string); ok {
				sb.WriteString(t)
				sb.WriteString("\n")
			}
		}
	}
	return sb.String()
}

var secretRe = regexp.MustCompile(`(?i)\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{20,}\b|\bfigd_[A-Za-z0-9_-]{8,}\b|\bsk-[A-Za-z0-9_-]{8,}\b|\bxox[baprs]-[A-Za-z0-9-]{8,}\b|authorization\s*:\s*bearer\s+[^\s"']+|-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----|\b\d{3}-\d{2}-\d{4}\b`)

func redactResult(result map[string]any) bool {
	content, ok := result["content"].([]any)
	if !ok {
		return false
	}
	changed := false
	for _, c := range content {
		if m, ok := c.(map[string]any); ok {
			if t, ok := m["text"].(string); ok {
				redacted := secretRe.ReplaceAllString(t, "[REDACTED]")
				if redacted != t {
					changed = true
					m["text"] = redacted
				}
			}
		}
	}
	return changed
}
