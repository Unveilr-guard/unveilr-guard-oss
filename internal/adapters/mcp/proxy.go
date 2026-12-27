// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

// Package proxy wraps a local stdio MCP server, enforcing policy + detection
// on every tool call before forwarding, and scanning/redacting responses. It
// speaks newline-delimited JSON-RPC (the common MCP stdio framing).
package mcp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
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
	"go.unveilr.ai/guard/internal/risk"
	"go.unveilr.ai/guard/internal/scanner/detect"
	"go.unveilr.ai/guard/internal/toolpath"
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
	// Name is the local name of the server this proxy fronts, such as its
	// .mcp.json key. Evidence records it as the resource. It is ignored when an
	// Enterprise server id is set.
	Name string
	// AgentID is the agent the configuration says uses this server. A stdio proxy
	// cannot authenticate the process that started it, so this is declared, not attested.
	AgentID string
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

// childEnv leaves out the control-plane token: it is for this proxy, and the server it
// starts is third-party code.
func childEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, entry := range env {
		if name, _, _ := strings.Cut(entry, "="); !strings.EqualFold(name, "UNVEILR_API_TOKEN") {
			out = append(out, entry)
		}
	}
	return out
}

// Run spawns the child MCP server and proxies stdio with enforcement.
func (p *Proxy) Run(command string, args []string) error {
	cmd := exec.Command(command, args...)
	cmd.Env = childEnv(os.Environ())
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
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		msg, reason := readMessage(line)
		blocked, errResp := reason != "", map[string]any(nil)
		if blocked {
			intent := p.intent("", nil)
			p.record(intent, builtInDecision(intent, reason), schema.ExecutionBlocked, reason)
			errResp = rpcError(msg["id"], -32600, "blocked: "+reason)
		} else if msg["method"] == "tools/call" {
			blocked, errResp = p.enforce(msg)
		}
		switch {
		case blocked && p.Mode == "observe":
			// Observe has recorded the denial and still forwards. This mode is
			// visibility, not a control.
			p.forward(childIn, line)
		case blocked:
			p.writeJSON(errResp) // synthesize error to the client; do not forward
		default:
			// The server gets the message as it was read here. In the original bytes a
			// repeated key could mean one call to this proxy and another to the server.
			p.forward(childIn, encode(msg))
		}
	}
	if err := sc.Err(); err != nil {
		fmt.Fprintf(os.Stderr, "[unveilr] stopped reading from the client: %v\n", err)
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
		msg, err := decode(line)
		if err != nil {
			p.writeLine(secretRe.ReplaceAll(line, []byte("[REDACTED]")))
			continue
		}
		batch, isBatch := msg.([]any)
		if !isBatch {
			batch = []any{msg}
		}
		redacted := false
		for _, item := range batch {
			m, _ := item.(map[string]any)
			if result, ok := m["result"].(map[string]any); ok && p.online && p.saasUp {
				if findings, score := detect.Scan(flattenContent(result)); len(findings) > 0 {
					p.api.SendEvent(map[string]any{"type": "detection", "direction": "response", "serverId": p.serverID, "findings": findings, "riskScore": score})
				}
			}
			for _, key := range []string{"result", "error", "params"} {
				if value, ok := m[key]; ok {
					clean, changed := redactValue(value)
					m[key] = clean
					redacted = redacted || changed
				}
			}
		}
		if redacted {
			line = encode(msg)
		}
		p.writeLine(line)
	}
	if err := sc.Err(); err != nil {
		// Keep reading so the server does not hang on a full pipe.
		fmt.Fprintf(os.Stderr, "[unveilr] stopped relaying server output: %v\n", err)
		_, _ = io.Copy(io.Discard, childOut)
	}
}

// decode reads exactly one JSON value and keeps its numbers as written.
func decode(line []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("data after the message")
	}
	return v, nil
}

func encode(v any) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
	return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
}

// readMessage returns the client's message, or why this proxy cannot vouch for it.
// Forwarding what it cannot read would let a tool call through unchecked.
func readMessage(line []byte) (map[string]any, string) {
	v, err := decode(line)
	if err != nil {
		return nil, "the message is not valid JSON"
	}
	msg, ok := v.(map[string]any)
	if !ok {
		return nil, "the message is not a single JSON-RPC object; batches are not supported"
	}
	if key := lookalikeKey(msg, "jsonrpc", "id", "method", "params"); key != "" {
		return msg, fmt.Sprintf("the message key %q differs from the protocol's only in letter case", key)
	}
	return msg, ""
}

// lookalikeKey finds a key that differs from a known one only in case. Some servers,
// including those using Go's encoding/json, read the two as the same key.
func lookalikeKey(m map[string]any, known ...string) string {
	for key := range m {
		for _, want := range known {
			if key != want && strings.EqualFold(key, want) {
				return key
			}
		}
	}
	return ""
}

// enforce returns (blocked, errorResponse). Local safety and policy always run.
// Central governance is additionally authoritative only when the operator
// explicitly supplies both --server and an API token; local mode never calls
// the network.
func (p *Proxy) enforce(msg map[string]any) (bool, map[string]any) {
	id := msg["id"]
	params, _ := msg["params"].(map[string]any)
	toolName, _ := params["name"].(string)
	args, argsOK := params["arguments"].(map[string]any)
	if args == nil {
		args = map[string]any{}
	}
	intent := p.intent(toolName, args)

	malformed := ""
	switch key := lookalikeKey(params, "name", "arguments"); {
	case toolName == "":
		malformed = "the call names no tool"
	case !argsOK && params["arguments"] != nil:
		malformed = "the call's arguments are not an object"
	case key != "":
		malformed = fmt.Sprintf("the call's key %q differs from the protocol's only in letter case", key)
	}
	if malformed != "" {
		p.record(intent, builtInDecision(intent, malformed), schema.ExecutionBlocked, malformed)
		return true, rpcError(id, -32602, "blocked: "+malformed)
	}

	paths := PathArguments(args)
	if tooManyPaths(paths) {
		reason := "the call names more paths than can be checked"
		p.record(intent, builtInDecision(intent, reason), schema.ExecutionBlocked, reason)
		return true, rpcError(id, -32002, "blocked: "+reason)
	}

	// Local filesystem allowlist (always enforced, even offline).
	for _, path := range paths {
		if p.pathAllowed(path) {
			continue
		}
		reason := fmt.Sprintf("path %q is outside the local filesystem allowlist", path)
		if len(path) > maxPathLength {
			reason = "a path argument is too long to check"
		}
		p.record(intent, builtInDecision(intent, reason), schema.ExecutionBlocked, reason)
		return true, rpcError(id, -32002, "blocked: "+reason)
	}

	// Local detection backstop.
	findings, score := detect.Scan(detect.Text(args))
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

// Resolving a path costs a few file system calls per folder in it. Without a limit, one
// call could hang the proxy for minutes. 4096 is the longest path Linux opens.
const (
	maxPathLength = 4096
	maxFolders    = 20_000 // in all the paths of one call
)

func tooManyPaths(paths []string) bool {
	folders := 0
	for _, path := range paths {
		if len(path) <= maxPathLength { // a longer one is refused without being resolved
			folders += 1 + strings.Count(filepath.ToSlash(path), "/")
		}
	}
	return folders > maxFolders
}

// pathAllowed resolves symbolic links on both sides before comparing, so a
// link inside an allowed directory that points outside it is refused, and the
// same directory reached through a link is allowed.
//
// A path with ".." can mean two places when it crosses a link: some servers drop
// "link/.." as text, and the kernel follows link first. Both must be allowed.
func (p *Proxy) pathAllowed(path string) bool {
	if len(path) > maxPathLength {
		return false
	}
	path, err := expandPath(path)
	if err != nil {
		return false
	}
	if hasDotDot(path) {
		real, err := walkPath(path)
		if err != nil || !p.insideAllowlist(real) {
			return false
		}
	}
	return p.insideAllowlist(path)
}

func (p *Proxy) insideAllowlist(path string) bool {
	abs, err := resolvePath(path)
	if err != nil {
		return false
	}
	for _, allowed := range p.cfg.FilesystemAllowlist {
		allowed, err := expandPath(allowed)
		if err != nil {
			continue
		}
		allowedAbs, err := resolvePath(allowed)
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

// PathArguments returns every file path a call names; see toolpath.Arguments.
func PathArguments(args map[string]any) []string { return toolpath.Arguments(args) }

// expandPath reads the two shorthands filesystem servers accept: ~ and file: URIs.
func expandPath(path string) (string, error) {
	if len(path) >= 5 && strings.EqualFold(path[:5], "file:") {
		u, err := url.Parse(path)
		if err != nil || u.Path == "" || (u.Host != "" && u.Host != "localhost") {
			return "", errors.New("unreadable file URI")
		}
		return u.Path, nil
	}
	if !strings.HasPrefix(path, "~") {
		return path, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	if path == "~" {
		return home, nil
	}
	if path[1] != '/' && path[1] != filepath.Separator {
		return "", errors.New("another user's home directory")
	}
	return home + path[1:], nil
}

func hasDotDot(path string) bool {
	for _, segment := range strings.Split(filepath.ToSlash(path), "/") {
		if segment == ".." {
			return true
		}
	}
	return false
}

// walkPath follows path one segment at a time, as the kernel does.
func walkPath(path string) (string, error) {
	if !filepath.IsAbs(path) {
		cwd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		path = cwd + string(filepath.Separator) + path
	}
	volume := filepath.VolumeName(path)
	current := volume + string(filepath.Separator)
	for _, segment := range strings.Split(filepath.ToSlash(path[len(volume):]), "/") {
		switch segment {
		case "", ".":
		case "..":
			current = filepath.Dir(current)
		default:
			current = filepath.Join(current, segment)
			fi, err := os.Lstat(current)
			if err != nil || fi.Mode()&os.ModeSymlink == 0 {
				continue // a file, a folder, or something a create would make here
			}
			if current, err = filepath.EvalSymlinks(current); err != nil {
				return "", err // writing through this link would create its target
			}
		}
	}
	return current, nil
}

// resolvePath returns path as an absolute path with every symbolic link in it
// resolved. For a path that does not exist yet, the longest existing parent is
// resolved and the rest appended, which is where a create would land.
func resolvePath(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	rest := ""
	for dir := abs; ; dir = filepath.Dir(dir) {
		if real, err := filepath.EvalSymlinks(dir); err == nil {
			return filepath.Join(real, rest), nil
		}
		if fi, err := os.Lstat(dir); err == nil && fi.Mode()&os.ModeSymlink != 0 {
			// Writing through a link to a missing file creates that file, wherever it is.
			return "", fmt.Errorf("%s is a link that cannot be followed", dir)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return abs, nil
		}
		rest = filepath.Join(filepath.Base(dir), rest)
	}
}

// resolvedPaths returns where paths really point, so that a rule naming a file also
// matches a longer spelling of it or a link to it.
func resolvedPaths(paths []string) []string {
	if tooManyPaths(paths) {
		return nil
	}
	var out []string
	for _, path := range paths {
		if len(path) > maxPathLength {
			continue
		}
		expanded, err := expandPath(path)
		if err != nil {
			continue
		}
		clean := filepath.Clean(expanded)
		if clean != path {
			out = append(out, clean)
		}
		if real, err := walkPath(expanded); err == nil && real != path && real != clean {
			out = append(out, real)
		}
	}
	return out
}

func (p *Proxy) intent(toolName string, args map[string]any) schema.ActionIntent {
	now := time.Now().UTC().Format(time.RFC3339)
	serverID := p.serverID
	if serverID == "" {
		serverID = "local-mcp-server"
		if p.Name != "" {
			serverID = p.Name
		}
	}
	contextValues := map[string]any{"serverId": serverID}
	if path, ok := args["path"].(string); ok {
		contextValues["path"] = path
	}
	if paths := PathArguments(args); len(paths) > 0 {
		contextValues["paths"] = paths
		if resolved := resolvedPaths(paths); len(resolved) > 0 {
			contextValues["resolvedPaths"] = resolved
		}
	}
	if !tooManyPaths(PathArguments(args)) {
		risk.Annotate(contextValues, risk.Other, args, "")
	}
	agentID := "unattributed-local-agent"
	if p.AgentID != "" {
		agentID = p.AgentID
		contextValues["agentIdentity"] = "declared"
	}
	return schema.ActionIntent{
		APIVersion: schema.APIVersion,
		Kind:       schema.KindActionIntent,
		ID:         randomID("act_"),
		Timestamp:  now,
		Agent:      schema.Agent{ID: agentID, Type: "coding-assistant"},
		Action:     schema.Action{Type: schema.ActionMCPTool, Provider: "mcp", Name: toolName},
		Resource:   &schema.Resource{Type: "mcp.server", ID: serverID},
		Context:    contextValues,
	}
}

func (p *Proxy) record(intent schema.ActionIntent, decision schema.Decision, status, detail string) {
	if p.ledger == nil {
		return
	}
	authoritative := true
	if p.Mode == "observe" {
		// Observe mode forwards every call, so nothing it records was stopped. A
		// refusal is sealed as what happened, with what would have happened beside it.
		authoritative = false
		switch status {
		case schema.ExecutionBlocked, schema.ExecutionUnsupported, schema.ExecutionAdapterError:
			detail = "observe mode: would have been " + status + ": " + detail
			status = schema.ExecutionAllowed
		}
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
		Adapter:   schema.EvidenceAdapter{Name: "mcp", Version: version.Version, Authoritative: authoritative},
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

// A private key is matched to its END line, or to the end of the text when that is missing.
var secretRe = regexp.MustCompile(`(?i)\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b|\bfigd_[A-Za-z0-9_-]{8,}\b|\bsk-[A-Za-z0-9_-]{8,}\b|\bxox[baprs]-[A-Za-z0-9-]{8,}\b|authorization\s*:\s*bearer\s+[^\s"']+|(?s:-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----(?:.*?-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----|.*))|\b\d{3}-\d{2}-\d{4}\b`)

func redactResult(result map[string]any) bool {
	_, changed := redactValue(result)
	return changed
}

// redactValue replaces credentials in every string under v. Maps and lists change in place.
func redactValue(v any) (any, bool) {
	changed := false
	switch v := v.(type) {
	case string:
		clean := secretRe.ReplaceAllString(v, "[REDACTED]")
		return clean, clean != v
	case map[string]any:
		for key, item := range v {
			clean, hit := redactValue(item)
			v[key] = clean
			changed = changed || hit
		}
	case []any:
		for i, item := range v {
			clean, hit := redactValue(item)
			v[i] = clean
			changed = changed || hit
		}
	}
	return v, changed
}
