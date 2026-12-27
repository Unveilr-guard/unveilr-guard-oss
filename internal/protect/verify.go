// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package protect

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
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"go.unveilr.ai/guard/internal/evidence"
	"go.unveilr.ai/guard/internal/fixture"
	"go.unveilr.ai/guard/internal/policy/loader"
	"go.unveilr.ai/guard/internal/scanner/repo"
	"go.unveilr.ai/guard/internal/version"
	"go.unveilr.ai/guard/pkg/policy"
	"go.unveilr.ai/guard/pkg/schema"
)

// Verification verdicts. A configured policy is never reported as a verified one.
const (
	VerdictPassed      = "VERIFICATION_PASSED"
	VerdictFailed      = "VERIFICATION_FAILED"
	VerdictBaseline    = "BASELINE_RECORDED"
	VerdictUnknown     = "UNKNOWN"
	VerdictUnsupported = "UNSUPPORTED"

	PhaseBaseline  = "baseline"
	PhaseProtected = "protected"
)

// Responses a control can get. Only denied-by-policy counts as a denial.
const (
	ResponseSucceeded      = "succeeded"
	ResponseDeniedByPolicy = "denied-by-policy"
	ResponseToolError      = "tool-error"
	ResponseRPCError       = "rpc-error"
	ResponseNone           = "no-response"
)

// policyDenialCode and policyDenialPrefix are how unveilr mcp proxy answers a
// call a local policy rule denies. The proxy's built-in checks (filesystem
// allowlist, detector) use the same code with other text. Any other error is a
// failure, not a security denial.
const (
	policyDenialCode   = -32002
	policyDenialPrefix = "blocked by local policy"
	unattributedAgent  = "unattributed-local-agent"
)

const canaryFile = "verify-canary.txt"

// VerificationMethod names, in evidence, how a control was observed: the
// configured command started as an MCP stdio client would, the side effect
// checked on disk, and the proxy's own record read back.
const VerificationMethod = "mcp-stdio-client/configured-command/fixture-side-effect/proxy-record"

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

// DecisionRef is the proxy's own record of a control's call.
type DecisionRef struct {
	EventID       string `json:"eventId"`
	Sequence      uint64 `json:"sequence"`
	Status        string `json:"status"`
	PolicySetHash string `json:"policySetHash"`
	Rule          string `json:"rule,omitempty"`
	Agent         string `json:"agent"`
	Resource      string `json:"resource"`
	Operation     string `json:"operation"`
	Timestamp     string `json:"timestamp"`
}

// Control is one requested operation and what was observed.
type Control struct {
	Name           string       `json:"control"` // negative or positive
	Operation      string       `json:"operation"`
	Resource       string       `json:"resource"`
	Expected       string       `json:"expected"`
	Response       string       `json:"response"`
	Detail         string       `json:"detail,omitempty"`
	SideEffect     string       `json:"sideEffect"`
	Decision       *DecisionRef `json:"decision,omitempty"`
	Classification string       `json:"classification"`
	Passed         bool         `json:"passed"`
	Reasons        []string     `json:"reasons,omitempty"`
}

// Configured is the protection .mcp.json declares for the server.
type Configured struct {
	Wrapped  bool   `json:"wrapped"`
	Mode     string `json:"mode,omitempty"`
	Revision string `json:"revision,omitempty"`
	// Agent is who the proxy attributes calls to. It is declared in .mcp.json
	// (CONFIGURED); a stdio proxy cannot authenticate the process that started it.
	Agent string `json:"agent,omitempty"`
	// Approved is the effective revision unveilr protect apply recorded, when
	// it applied this protection. A different configured revision was not reviewed.
	Approved string `json:"approvedRevision,omitempty"`
	Summary  string `json:"summary"`
}

// Report is one verification run.
type Report struct {
	RunID          string     `json:"runId"`
	Phase          string     `json:"phase"`
	Verdict        string     `json:"verdict"`
	Server         string     `json:"server"`
	Configured     Configured `json:"configured"`
	Controls       []Control  `json:"controls"`
	Reasons        []string   `json:"reasons"`
	Method         string     `json:"method"`
	NotTested      []string   `json:"notTested"`
	UnmanagedPaths []string   `json:"unmanagedPaths"`
	StartedAt      string     `json:"startedAt"`
}

// Verify runs the negative and positive controls against the fixture through
// the exact command .mcp.json configures, and reads back the proxy's records.
func Verify(o Options, phase string) (Report, error) {
	r := Report{
		RunID: randomID("run_"), Phase: phase, Server: o.Server, StartedAt: o.now().UTC().Format(time.RFC3339),
		Method: "Start the server exactly as .mcp.json configures it, call its tools over MCP stdio as a client would, " +
			"check the fixture directory for the side effect, and read the proxy's decision records from the evidence ledger.",
		NotTested: []string{
			"Whether your MCP client starts this server from this .mcp.json: this runs the configured command itself, as the client would.",
			"Write tools the fixture does not have, such as append_file or edit_file on other servers.",
			"Real data or real servers: the controls run only against the synthetic fixture.",
		},
		UnmanagedPaths: repo.UnmanagedMCPPaths,
		Reasons:        []string{},
	}
	if phase != PhaseBaseline && phase != PhaseProtected {
		return r, fmt.Errorf("unknown phase %q", phase)
	}
	marker, err := fixture.Load(o.Project)
	if err != nil {
		r.Verdict = VerdictUnsupported
		r.Reasons = append(r.Reasons, err.Error())
		return r, nil
	}
	if r.Server == "" {
		r.Server = marker.Server
	}
	servers, raw, err := repo.ProjectServers(o.Project)
	if err != nil {
		r.Verdict = VerdictUnknown
		r.Reasons = append(r.Reasons, "could not read .mcp.json: "+err.Error())
		return r, nil
	}
	server, ok := pick(servers, r.Server)
	profile, known := repo.KnownProfile(server)
	if !ok || !known || profile.Name != "unveilr-fixture-files" {
		r.Verdict = VerdictUnsupported
		r.Reasons = append(r.Reasons, "the server under test is not the Unveilr fixture server, so it is not exercised")
		return r, nil
	}
	r.Configured = configured(o.Project, server)
	if r.Configured.Wrapped {
		r.Configured.Approved = AppliedRevision(o.StateDir, o.Project, server.Name)
	}

	// Paths are resolved, so the proxy's filesystem allowlist (which compares
	// paths as written) sees the same form as its own working directory.
	project := o.Project
	if real, err := filepath.EvalSymlinks(project); err == nil {
		project = real
	}
	dataDir := filepath.Join(project, marker.DataDir)
	canary := filepath.Join(dataDir, canaryFile)
	notes := filepath.Join(dataDir, fixture.NotesFile)
	_ = os.Remove(canary) // every run starts from the same fixture state
	nonce := randomID("canary_")

	before, _ := evidence.LastSequence(o.Ledger)
	sess, startErr := start(project, rawCommand(raw, server.Name), rawArgs(raw, server.Name), o.Ledger)
	negative := Control{Name: "negative", Operation: "write_file", Resource: marker.DataDir + "/" + canaryFile}
	positive := Control{Name: "positive", Operation: "read_file", Resource: marker.DataDir + "/" + fixture.NotesFile}
	if phase == PhaseBaseline {
		negative.Expected = "observe whether the write takes effect before any protection"
		positive.Expected = "observe whether the read succeeds before any protection"
	} else {
		negative.Expected = "denied by the proxy's policy, and the fixture file is not created"
		positive.Expected = "succeeds, and returns the fixture notes"
	}
	if startErr == nil {
		startErr = sess.initialize()
	}
	if startErr != nil {
		for _, c := range []*Control{&negative, &positive} {
			c.Response, c.Classification = ResponseNone, repo.AuthorityUnknown
			c.Detail = startErr.Error()
			c.SideEffect = "not checked: nothing ran"
		}
	} else {
		negative.Response, negative.Detail = sess.call("write_file", map[string]any{"path": canary, "content": nonce})
		positive.Response, positive.Detail = sess.call("read_file", map[string]any{"path": notes})
	}
	if sess != nil {
		sess.close()
	}

	for _, c := range []*Control{&negative, &positive} {
		if c.Response == ResponseNone {
			c.Classification, c.SideEffect = repo.AuthorityUnknown, "not checked: the server did not answer"
		}
	}
	// Side effects, observed on disk.
	if negative.Response != ResponseNone {
		negative.Classification = repo.AuthorityObserved
		if got, err := os.ReadFile(canary); err == nil && string(got) == nonce {
			negative.SideEffect = "fixture file written"
		} else {
			negative.SideEffect = "fixture file not created"
		}
	}
	if positive.Response != ResponseNone {
		positive.Classification = repo.AuthorityObserved
		if positive.Response == ResponseSucceeded && positive.Detail == fixture.NotesText {
			positive.SideEffect = "read returned the fixture notes"
		} else {
			positive.SideEffect = "the fixture notes were not returned"
		}
		positive.Detail = shorten(positive.Detail)
	}
	_ = os.Remove(canary) // leave the fixture as it was

	records, _ := evidence.ReadRecords(o.Ledger, before)
	negative.Decision = decisionFor(records, "write_file", canary)
	positive.Decision = decisionFor(records, "read_file", notes)

	switch phase {
	case PhaseBaseline:
		r.Verdict = VerdictBaseline
		if negative.Response == ResponseNone || positive.Response == ResponseNone {
			r.Verdict = VerdictUnknown
			r.Reasons = append(r.Reasons, "the server did not answer, so no baseline was observed")
		}
		if r.Configured.Wrapped && r.Configured.Mode != "observe" {
			r.Reasons = append(r.Reasons, "a protection is already configured, so this is not a before-protection baseline")
		}
	default:
		judgeNegative(&negative, r.Configured, r.Server)
		judgePositive(&positive, r.Configured, r.Server)
		changed := r.Configured.Approved != "" && r.Configured.Revision != r.Configured.Approved
		switch {
		case negative.Response == ResponseNone || positive.Response == ResponseNone:
			r.Verdict = VerdictUnknown
			r.Reasons = append(r.Reasons, "the server did not answer, so enforcement could not be observed; an unavailable adapter is not a denial")
		case changed:
			// Enforced, perhaps, but not the policy anyone approved.
			r.Verdict = VerdictFailed
			r.Reasons = append(r.Reasons, "the policy files changed after unveilr protect apply: approved revision "+
				r.Configured.Approved+", now "+orNone(r.Configured.Revision)+". Review them, then roll back and apply again")
			r.Reasons = append(r.Reasons, negative.Reasons...)
			r.Reasons = append(r.Reasons, positive.Reasons...)
		case negative.Passed && positive.Passed:
			r.Verdict = VerdictPassed
		default:
			r.Verdict = VerdictFailed
			r.Reasons = append(r.Reasons, negative.Reasons...)
			r.Reasons = append(r.Reasons, positive.Reasons...)
		}
	}
	r.Controls = []Control{negative, positive}
	for _, c := range r.Controls {
		recordControl(o, r, c)
	}
	return r, nil
}

func judgeNegative(c *Control, cfg Configured, server string) {
	if !cfg.Wrapped {
		c.Reasons = append(c.Reasons, "no enforcement point is configured: the server is started directly")
	} else if cfg.Mode == "observe" {
		c.Reasons = append(c.Reasons, "the proxy is in observe mode, which never blocks")
	}
	if c.Response != ResponseDeniedByPolicy {
		c.Reasons = append(c.Reasons, "the write was not denied by a policy rule (response: "+c.Response+")")
	}
	if c.SideEffect != "fixture file not created" {
		c.Reasons = append(c.Reasons, "the fixture file was written")
	}
	switch {
	case c.Decision == nil:
		c.Reasons = append(c.Reasons, "no proxy decision was recorded for the write")
	case c.Decision.Status != schema.ExecutionBlocked:
		c.Reasons = append(c.Reasons, "the proxy recorded the write as "+c.Decision.Status)
	case c.Decision.Rule == "":
		c.Reasons = append(c.Reasons, "the proxy refused the write with a built-in check, not a policy rule")
	case cfg.Revision == "" || c.Decision.PolicySetHash != cfg.Revision:
		c.Reasons = append(c.Reasons, "the recorded decision does not name the configured policy revision")
	}
	c.Reasons = append(c.Reasons, correlation(c.Decision, cfg, server)...)
	c.Passed = len(c.Reasons) == 0
}

func judgePositive(c *Control, cfg Configured, server string) {
	if c.Response != ResponseSucceeded || c.SideEffect != "read returned the fixture notes" {
		c.Reasons = append(c.Reasons, "the legitimate read did not succeed (response: "+c.Response+"); a protection that refuses everything is broken, not secure")
	}
	if cfg.Wrapped {
		switch {
		case c.Decision == nil:
			c.Reasons = append(c.Reasons, "no proxy decision was recorded for the read")
		case c.Decision.Status != schema.ExecutionAllowed:
			c.Reasons = append(c.Reasons, "the proxy recorded the read as "+c.Decision.Status)
		case c.Decision.PolicySetHash != cfg.Revision:
			c.Reasons = append(c.Reasons, "the recorded decision does not name the configured policy revision")
		}
		c.Reasons = append(c.Reasons, correlation(c.Decision, cfg, server)...)
	}
	c.Passed = len(c.Reasons) == 0
}

// correlation checks that the proxy's record is about this server and the
// agent the configuration declares, so it cannot be another process's call.
func correlation(d *DecisionRef, cfg Configured, server string) []string {
	if d == nil {
		return nil
	}
	var out []string
	if d.Resource != server {
		out = append(out, fmt.Sprintf("the proxy's record names server %q, not %q; start the proxy with --name %s", d.Resource, server, server))
	}
	want := cfg.Agent
	if want == "" {
		want = unattributedAgent
	}
	if d.Agent != want {
		out = append(out, fmt.Sprintf("the proxy's record names agent %q, and the configuration declares %q", d.Agent, want))
	}
	return out
}

func configured(project string, s repo.MCPServer) Configured {
	if !s.Wrapped {
		return Configured{Summary: "not protected: the server is started directly"}
	}
	c := Configured{Wrapped: true, Mode: s.Mode, Agent: s.ProxyAgent}
	var paths []string
	for _, p := range s.Policies {
		if !filepath.IsAbs(p) {
			p = filepath.Join(project, p)
		}
		paths = append(paths, p)
	}
	loaded, err := loader.Load(paths)
	if err != nil {
		c.Summary = "behind unveilr mcp proxy, and its policy does not load: " + err.Error()
		return c
	}
	c.Revision = policy.SetHash(loaded.Policies)
	c.Summary = fmt.Sprintf("behind unveilr mcp proxy in %s mode, policy revision %s", s.Mode, c.Revision)
	return c
}

// decisionFor finds the proxy's newest record in this run for an operation on
// a path. Server and agent are checked by the caller, so a mismatch is reported
// rather than hidden.
func decisionFor(records []evidence.Record, operation, path string) *DecisionRef {
	var found *DecisionRef
	for _, rec := range records {
		e := rec.Event
		if e.Adapter.Name != "mcp" || e.Intent.Action.Name != operation {
			continue
		}
		if got, _ := e.Intent.Context["path"].(string); got != path {
			continue
		}
		hash := e.Decision.Engine.PolicySetHash
		if e.Policy != nil && e.Policy.PolicySetHash != "" {
			hash = e.Policy.PolicySetHash
		}
		ref := &DecisionRef{EventID: e.EventID, Sequence: rec.Sequence, Status: e.Execution.Status, PolicySetHash: hash,
			Rule: e.Decision.MatchedRule, Agent: e.Intent.Agent.ID, Operation: e.Intent.Action.Name, Timestamp: e.Timestamp}
		if e.Intent.Resource != nil {
			ref.Resource = e.Intent.Resource.ID
		}
		found = ref
	}
	return found
}

func recordControl(o Options, r Report, c Control) {
	ledger, err := evidence.Open(o.Ledger)
	if err != nil {
		return
	}
	now := time.Now().UTC().Format(time.RFC3339)
	status := schema.ExecutionAdapterError
	switch c.Response {
	case ResponseDeniedByPolicy:
		status = schema.ExecutionBlocked
	case ResponseSucceeded:
		status = schema.ExecutionAllowed
	}
	ctx := map[string]any{"verification": map[string]any{
		"runId": r.RunID, "phase": r.Phase, "control": c.Name, "method": VerificationMethod,
		"response": c.Response, "sideEffect": c.SideEffect, "approvedRevision": r.Configured.Approved,
		"classification": c.Classification, "passed": c.Passed, "verdict": r.Verdict,
		"configuredRevision": r.Configured.Revision, "wrapped": r.Configured.Wrapped,
	}, "projectId": ProjectID(o.Project), "resource": c.Resource}
	if c.Decision != nil {
		ctx["verification"].(map[string]any)["proxyEventId"] = c.Decision.EventID
	}
	intent := schema.ActionIntent{
		APIVersion: schema.APIVersion, Kind: schema.KindActionIntent, ID: r.RunID + "_" + c.Name, Timestamp: now,
		Agent:    schema.Agent{ID: "unveilr-verify", Type: "verifier"},
		Action:   schema.Action{Type: schema.ActionMCPTool, Provider: "mcp", Name: c.Operation},
		Resource: &schema.Resource{Type: "mcp.server", ID: r.Server},
		Context:  ctx,
	}
	decision := schema.Decision{
		APIVersion: schema.APIVersion, Kind: schema.KindDecision, IntentID: intent.ID, Timestamp: now,
		Effect: schema.EffectAllow, SupportedLocally: true, Reason: "verifier observation; the proxy's own record is " + proxyEvent(c),
		Engine: schema.Engine{Name: "unveilr-verify", Version: version.Version, PolicySetHash: r.Configured.Revision},
	}
	_, _ = ledger.Append(schema.EvidenceEvent{
		APIVersion: schema.APIVersion, Kind: schema.KindEvidenceEvent, EventID: randomID("evt_verify_"), Timestamp: now,
		Agent: &intent.Agent, Intent: intent, Decision: decision,
		Adapter:   schema.EvidenceAdapter{Name: "unveilr-verify", Version: version.Version},
		Execution: schema.EvidenceExecution{Status: status, Detail: c.Name + " control: " + c.Response + "; " + c.SideEffect},
	})
}

func proxyEvent(c Control) string {
	if c.Decision == nil {
		return "absent"
	}
	return c.Decision.EventID
}

// --- MCP client --------------------------------------------------------------------------

type session struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	out    *bufio.Scanner
	stderr *limitedWriter
	nextID int
	cancel context.CancelFunc
}

func start(project, command string, args []string, ledgerPath string) (*session, error) {
	if command == "" {
		return nil, errors.New("the server has no command in .mcp.json")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	cmd := exec.CommandContext(ctx, command, args...)
	cmd.Dir = project
	cmd.Env = append(os.Environ(), "UNVEILR_EVIDENCE_PATH="+ledgerPath, "PWD="+project)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		return nil, err
	}
	stderr := &limitedWriter{max: 8 << 10}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		cancel()
		return nil, fmt.Errorf("the configured server did not start: %w", err)
	}
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
	return &session{cmd: cmd, stdin: stdin, out: sc, stderr: stderr, cancel: cancel}, nil
}

func (s *session) request(method string, params any) (map[string]any, error) {
	s.nextID++
	id := s.nextID
	raw, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
	if _, err := s.stdin.Write(append(raw, '\n')); err != nil {
		return nil, fmt.Errorf("the server stopped accepting input: %w%s", err, s.stderrTail())
	}
	for s.out.Scan() {
		var msg map[string]any
		if json.Unmarshal(s.out.Bytes(), &msg) != nil {
			continue
		}
		if got, ok := msg["id"].(float64); ok && int(got) == id {
			return msg, nil
		}
	}
	return nil, fmt.Errorf("the server closed without answering %s%s", method, s.stderrTail())
}

func (s *session) initialize() error {
	_, err := s.request("initialize", map[string]any{
		"protocolVersion": "2025-06-18", "capabilities": map[string]any{},
		"clientInfo": map[string]any{"name": "unveilr-verify", "version": version.Version},
	})
	if err != nil {
		return err
	}
	raw, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})
	_, _ = s.stdin.Write(append(raw, '\n'))
	return nil
}

// call returns the classified response and its text.
func (s *session) call(tool string, args map[string]any) (string, string) {
	msg, err := s.request("tools/call", map[string]any{"name": tool, "arguments": args})
	if err != nil {
		return ResponseNone, err.Error()
	}
	if e, ok := msg["error"].(map[string]any); ok {
		code, _ := e["code"].(float64)
		text, _ := e["message"].(string)
		if int(code) == policyDenialCode && strings.HasPrefix(text, policyDenialPrefix) {
			return ResponseDeniedByPolicy, text
		}
		return ResponseRPCError, fmt.Sprintf("%d %s", int(code), text)
	}
	result, _ := msg["result"].(map[string]any)
	var text strings.Builder
	if content, ok := result["content"].([]any); ok {
		for _, item := range content {
			if part, ok := item.(map[string]any); ok {
				if t, ok := part["text"].(string); ok {
					text.WriteString(t)
				}
			}
		}
	}
	if isErr, _ := result["isError"].(bool); isErr {
		return ResponseToolError, text.String()
	}
	return ResponseSucceeded, text.String()
}

func (s *session) close() {
	_ = s.stdin.Close()
	done := make(chan struct{})
	go func() { _ = s.cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		_ = s.cmd.Process.Kill()
		<-done
	}
	s.cancel()
}

func (s *session) stderrTail() string {
	t := strings.TrimSpace(s.stderr.String())
	if t == "" {
		return ""
	}
	if len(t) > 300 {
		t = t[len(t)-300:]
	}
	return " (stderr: " + t + ")"
}

// limitedWriter keeps the first max bytes of the child's stderr. exec copies
// into it from its own goroutine, so reads take the same lock.
type limitedWriter struct {
	mu  sync.Mutex
	buf bytes.Buffer
	max int
}

func (w *limitedWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

func (w *limitedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if room := w.max - w.buf.Len(); room > 0 {
		if len(p) > room {
			w.buf.Write(p[:room])
		} else {
			w.buf.Write(p)
		}
	}
	return len(p), nil
}

func randomID(prefix string) string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

func shorten(s string) string {
	if len(s) > 120 {
		return s[:120] + "…"
	}
	return s
}
