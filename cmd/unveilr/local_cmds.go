// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	mcpadapter "go.unveilr.ai/guard/internal/adapters/mcp"
	"go.unveilr.ai/guard/internal/aibom"
	"go.unveilr.ai/guard/internal/authority"
	"go.unveilr.ai/guard/internal/benchmark"
	"go.unveilr.ai/guard/internal/config"
	agentDiscovery "go.unveilr.ai/guard/internal/discovery/agent"
	mcpdiscovery "go.unveilr.ai/guard/internal/discovery/mcp"
	"go.unveilr.ai/guard/internal/evidence"
	"go.unveilr.ai/guard/internal/policy/evaluator"
	"go.unveilr.ai/guard/internal/policy/packs"
	"go.unveilr.ai/guard/internal/scanner/repo"
	"go.unveilr.ai/guard/internal/taskauth"
	"go.unveilr.ai/guard/internal/version"
	"go.unveilr.ai/guard/pkg/policy"
	"go.unveilr.ai/guard/pkg/schema"
)

func cmdBOM(args []string) int {
	fs := flag.NewFlagSet("bom", flag.ExitOnError)
	markdown := fs.Bool("markdown", false, "write Markdown instead of JSON")
	_ = fs.Parse(args)
	target := "."
	if fs.NArg() > 0 {
		target = fs.Arg(0)
	}
	findings, err := repo.Scan(target)
	if err != nil {
		fmt.Fprintf(os.Stderr, "bom: %v\n", err)
		return 1
	}
	agents := agentDiscovery.Detect()
	servers := mcpdiscovery.Scan()
	disc := buildDiscoveryResult(agents, servers, time.Now().UTC())
	bom := aibom.Build(disc.Agents, disc.MCPServers, findings, time.Now().UTC())
	if *markdown {
		fmt.Print(aibom.Markdown(bom))
		return 0
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(bom)
	return 0
}

func cmdAuthority(args []string) int {
	if len(args) == 0 || args[0] != "diff" {
		fmt.Fprintln(os.Stderr, "usage: unveilr authority diff --baseline PATH --proposed PATH [--format json|markdown|sarif]")
		return 2
	}
	fs := flag.NewFlagSet("authority diff", flag.ExitOnError)
	baseline := fs.String("baseline", "", "baseline tree")
	proposed := fs.String("proposed", "", "proposed tree")
	format := fs.String("format", "json", "json, markdown, or sarif")
	_ = fs.Parse(args[1:])
	if *baseline == "" || *proposed == "" {
		fmt.Fprintln(os.Stderr, "--baseline and --proposed are required")
		return 2
	}
	report, err := authority.Compare(*baseline, *proposed)
	if err != nil {
		fmt.Fprintf(os.Stderr, "authority diff: %v\n", err)
		return 2
	}
	switch *format {
	case "markdown":
		fmt.Print(authority.Markdown(report))
	case "sarif":
		raw, err := authority.SARIF(report)
		if err != nil {
			fmt.Fprintf(os.Stderr, "sarif: %v\n", err)
			return 2
		}
		fmt.Println(string(raw))
	case "json":
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
	default:
		fmt.Fprintf(os.Stderr, "unknown format %q\n", *format)
		return 2
	}
	return authority.ExitCode(report)
}

func cmdTask(args []string) int {
	if len(args) == 0 || args[0] != "check" {
		fmt.Fprintln(os.Stderr, "usage: unveilr task check --task FILE --tool NAME --session ID [--agent ID] [--path P] [--seen a,b]")
		return 2
	}
	fs := flag.NewFlagSet("task check", flag.ExitOnError)
	taskPath := fs.String("task", "", "task authorization")
	tool := fs.String("tool", "", "tool name")
	sessionID := fs.String("session", "", "session id")
	agentID := fs.String("agent", "", "agent id")
	path := fs.String("path", "", "resource path")
	seen := fs.String("seen", "", "comma-separated prior mediated tools")
	policyPath := fs.String("policy", "", "optional policy file")
	sessionPolicy := fs.String("session-policy", "", "optional session policy")
	_ = fs.Parse(args[1:])
	if *taskPath == "" || *tool == "" || *sessionID == "" {
		fmt.Fprintln(os.Stderr, "--task, --tool, and --session are required")
		return 2
	}
	raw, err := os.ReadFile(*taskPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "task: %v\n", err)
		return 1
	}
	task, err := taskauth.Parse(raw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "task: %v\n", err)
		return 1
	}
	var sequences []taskauth.SequenceRule
	if *sessionPolicy != "" {
		body, err := os.ReadFile(*sessionPolicy)
		if err != nil {
			fmt.Fprintf(os.Stderr, "session policy: %v\n", err)
			return 1
		}
		parsed, err := taskauth.ParseSession(body)
		if err != nil {
			fmt.Fprintf(os.Stderr, "session policy: %v\n", err)
			return 1
		}
		sequences = parsed.Rules
	}
	var policies []policy.Policy
	if *policyPath != "" {
		loaded, err := loaderLoad(*policyPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "policy: %v\n", err)
			return 1
		}
		policies = loaded
	}
	agent := *agentID
	if agent == "" {
		agent = task.Spec.AgentID
	}
	intent := schema.ActionIntent{
		APIVersion: schema.APIVersion, Kind: schema.KindActionIntent, ID: "act_taskcheck1",
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Agent:     schema.Agent{ID: agent, Type: "coding-assistant"},
		Action:    schema.Action{Type: schema.ActionMCPTool, Provider: "mcp", Name: *tool},
		Resource:  &schema.Resource{Type: "mcp.server", ID: "local"},
		Context:   map[string]any{"sessionId": *sessionID, "path": *path},
	}
	decision, err := evaluator.New(version.Version).Evaluate(context.Background(), intent, policies)
	if err != nil {
		fmt.Fprintf(os.Stderr, "policy: %v\n", err)
		return 1
	}
	var history []string
	if *seen != "" {
		history = strings.Split(*seen, ",")
	}
	decision = taskauth.Tighten(decision, intent, &task, history, sequences, time.Now())
	fmt.Printf("Decision : %s\n", decision.Effect)
	fmt.Printf("Reason   : %s\n", decision.Reason)
	if len(decision.ReasonCodes) > 0 {
		fmt.Printf("Codes    : %s\n", strings.Join(decision.ReasonCodes, ","))
	}
	if decision.Effect == schema.EffectDeny || !decision.SupportedLocally {
		return 1
	}
	return 0
}

func loaderLoad(path string) ([]policy.Policy, error) {
	loaded := mustLoadPolicies(config.Config{}, stringList{path})
	return loaded.Policies, nil
}

func cmdPolicyValidate(args []string) int {
	fs := flag.NewFlagSet("policy validate", flag.ExitOnError)
	var paths stringList
	fs.Var(&paths, "policy", "policy file or directory")
	_ = fs.Parse(args)
	if len(paths) == 0 && fs.NArg() > 0 {
		paths = append(paths, fs.Args()...)
	}
	if len(paths) == 0 {
		fmt.Fprintln(os.Stderr, "usage: unveilr policy validate --policy FILE")
		return 2
	}
	loaded := mustLoadPolicies(config.Config{}, paths)
	fmt.Printf("Valid    : %d policy file(s)\n", len(loaded.Files))
	for _, file := range loaded.Files {
		fmt.Printf("  %s\n", file)
	}
	return 0
}

func cmdPolicyExplain(cfg config.Config, args []string) int {
	fs := flag.NewFlagSet("policy explain", flag.ExitOnError)
	tool := fs.String("tool", "", "tool name")
	var paths stringList
	fs.Var(&paths, "policy", "policy file or directory")
	_ = fs.Parse(args)
	if *tool == "" {
		fmt.Fprintln(os.Stderr, "--tool is required")
		return 2
	}
	loaded := mustLoadPolicies(cfg, paths)
	intent := localPolicyIntent("local-mcp-server", *tool, map[string]any{})
	decision, err := evaluator.New(version.Version).Evaluate(context.Background(), intent, loaded.Policies)
	if err != nil {
		fmt.Fprintf(os.Stderr, "explain: %v\n", err)
		return 1
	}
	fmt.Printf("Decision : %s\nSupported: %v\nPolicy   : %s\nRule     : %s\nReason   : %s\n",
		decision.Effect, decision.SupportedLocally, decision.MatchedPolicy, decision.MatchedRule, decision.Reason)
	if !decision.SupportedLocally {
		fmt.Println("Enforced : no. The local proxy fail-closes unsupported effects. It does not collect an approval or issue a scoped token.")
	} else if decision.Effect == schema.EffectDeny {
		fmt.Println("Enforced : yes, when the call is made through `unveilr mcp proxy`. A direct tool call bypasses this proxy.")
	} else {
		fmt.Println("Enforced : the proxy will forward this call. Forwarding is not a sandbox of the destination.")
	}
	return 0
}

func cmdPolicyInit(args []string) int {
	fs := flag.NewFlagSet("policy init", flag.ExitOnError)
	out := fs.String("output", "", "write the pack to this file instead of stdout")
	short := fs.String("o", "", "alias for --output")
	pack, flagArgs := splitPolicyInitArgs(args)
	_ = fs.Parse(flagArgs)
	if *out == "" {
		out = short
	}
	if pack == "" && fs.NArg() > 0 {
		pack = fs.Arg(0)
	}
	if pack == "" || pack == "list" {
		for _, name := range packs.Names() {
			fmt.Println(name)
		}
		return 0
	}
	body, err := packs.Read(pack)
	if err != nil {
		fmt.Fprintf(os.Stderr, "policy init: %v\n", err)
		return 2
	}
	if *out == "" {
		fmt.Print(string(body))
		return 0
	}
	if err := os.WriteFile(*out, body, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "policy init: %v\n", err)
		return 1
	}
	fmt.Fprintf(os.Stderr, "wrote %s\n", *out)
	return 0
}

// splitPolicyInitArgs keeps flags working when the pack name comes first.
// The standard flag parser stops at the first non-flag and would ignore -o.
func splitPolicyInitArgs(args []string) (string, []string) {
	var pack string
	var flags []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if pack == "" && arg != "" && !strings.HasPrefix(arg, "-") {
			pack = arg
			continue
		}
		flags = append(flags, arg)
		if arg == "-o" || arg == "--o" || arg == "--output" || arg == "-output" {
			if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				i++
				flags = append(flags, args[i])
			}
		}
	}
	return pack, flags
}

func cmdEvidenceList(cfg config.Config, args []string) int {
	fs := flag.NewFlagSet("evidence list", flag.ExitOnError)
	path := fs.String("file", cfg.EvidencePath, "ledger path")
	_ = fs.Parse(args)
	file, err := os.Open(*path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "evidence list: %v\n", err)
		return 1
	}
	defer file.Close()
	sc := bufio.NewScanner(file)
	sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
	// ADAPTER says who wrote the record: mcp is the proxy's own decision,
	// unveilr-verify an observation by unveilr verify, unveilr-protect a change
	// to configuration. EXECUTION is what happened to the call.
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "SEQ\tADAPTER\tACTION\tRESOURCE\tEFFECT\tEXECUTION\tEVENT")
	for sc.Scan() {
		var rec evidence.Record
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
			tw.Flush()
			fmt.Fprintf(os.Stderr, "evidence list: malformed record\n")
			return 1
		}
		e := rec.Event
		resource := "-"
		if e.Intent.Resource != nil && e.Intent.Resource.ID != "" {
			resource = e.Intent.Resource.ID
		}
		scrub(&e, false)
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\t%s\n", rec.Sequence, e.Adapter.Name, e.Intent.Action.Name, resource, e.Decision.Effect, e.Execution.Status, e.EventID)
	}
	tw.Flush()
	fmt.Fprintln(os.Stderr, "Verification: local hash chain only. This is tamper-evident to a holder of the file, not independent attestation.")
	return 0
}

func cmdBenchmark(args []string) int {
	if len(args) == 0 || args[0] != "run" {
		fmt.Fprintln(os.Stderr, "usage: unveilr benchmark run")
		return 2
	}
	report := benchmark.RunReference()
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(report); err != nil {
		return 1
	}
	if report.FalseAllows > 0 || report.PreventionFailures > 0 {
		return 1
	}
	return 0
}

func bindTask(p *mcpadapter.Proxy, taskPath, sessionID, agentID, sessionPolicyPath string) error {
	if taskPath == "" && sessionPolicyPath == "" {
		return nil
	}
	if taskPath == "" {
		return fmt.Errorf("--session-policy requires --task")
	}
	raw, err := os.ReadFile(taskPath)
	if err != nil {
		return err
	}
	task, err := taskauth.Parse(raw)
	if err != nil {
		return err
	}
	if sessionID != "" && sessionID != task.Spec.SessionID {
		return fmt.Errorf("session %q does not match task session %q", sessionID, task.Spec.SessionID)
	}
	// Evidence names the agent the operator claims: --agent, or else the task's.
	// The tightener below changed only its own copy of the intent, so records
	// said unattributed-local-agent even with a task bound.
	p.AgentID = task.Spec.AgentID
	if agentID != "" {
		p.AgentID = agentID
	}
	var sequences []taskauth.SequenceRule
	if sessionPolicyPath != "" {
		body, err := os.ReadFile(sessionPolicyPath)
		if err != nil {
			return err
		}
		parsed, err := taskauth.ParseSession(body)
		if err != nil {
			return err
		}
		sequences = parsed.Rules
	}
	var history []string
	p.Tightener = func(intent schema.ActionIntent, decision schema.Decision) schema.Decision {
		if intent.Context == nil {
			intent.Context = map[string]any{}
		}
		intent.Context["sessionId"] = task.Spec.SessionID
		if agentID != "" {
			intent.Agent.ID = agentID
		} else {
			// The stdio proxy cannot see which IDE spawned it. The bound task
			// names the agent the operator claims. A different --agent is rejected.
			intent.Agent.ID = task.Spec.AgentID
		}
		out := taskauth.Tighten(decision, intent, &task, history, sequences, time.Now())
		if out.Effect != schema.EffectDeny && out.SupportedLocally {
			history = append(history, intent.Action.Name)
		}
		return out
	}
	return nil
}
