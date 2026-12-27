// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

// Command unveilr is the single public edge CLI: scan repositories, discover
// and shield local MCP servers, evaluate policy, and verify local evidence.
// Enterprise capabilities are activated by connecting the same binary; there
// is no separate Enterprise command surface.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	mcpadapter "go.unveilr.ai/guard/internal/adapters/mcp"
	"go.unveilr.ai/guard/internal/cloud/client"
	"go.unveilr.ai/guard/internal/config"
	agentDiscovery "go.unveilr.ai/guard/internal/discovery/agent"
	mcpdiscovery "go.unveilr.ai/guard/internal/discovery/mcp"
	"go.unveilr.ai/guard/internal/evidence"
	"go.unveilr.ai/guard/internal/policy/evaluator"
	"go.unveilr.ai/guard/internal/policy/loader"
	"go.unveilr.ai/guard/internal/risk"
	"go.unveilr.ai/guard/internal/version"
	"go.unveilr.ai/guard/pkg/schema"
)

const usage = `unveilr — Local Shield CLI (v%s)

Usage:
  unveilr setup [--observe] [--dry-run]  Protect Claude Code now: installs default rules
                                         and the hook, then checks that they block
  unveilr repo scan [path] [--json] [--fail-on tier]
                                         Scan a repository for AI-SDLC findings
                                         (secrets, injection, unsafe MCP config,
                                         PII). --fail-on: info|low|medium|high
                                         |critical|none (default critical).
  unveilr discover                      Discover local coding agents + MCP servers
  unveilr mcp discover                  Same discovery command, namespaced
  unveilr demo                          Run a safe, offline discover → block → verify tour
  unveilr doctor                        Check adapter, policy, evidence and cloud readiness
  unveilr mcp register [--all]          Register discovered servers with Enterprise
  unveilr mcp proxy [--policy FILE] [--server ID] -- CMD…
                                        Shield a local stdio MCP server. Local policy
                                        and evidence work offline; --server opts into
                                        Enterprise decisioning.
  unveilr mcp status                    Show config + SaaS connectivity
  unveilr policy test --tool <name> [--policy FILE] [--args JSON]
  unveilr policy validate|explain|init
  unveilr harness discover|coverage|scan [--project PATH] [--json]
                                        Coding-agent harnesses (Claude Code, Codex,
                                        Cursor): what is installed, what Unveilr
                                        controls at each boundary, and risky settings
  unveilr fixture init DIR               Create a synthetic project to test a protection against
  unveilr protect preview [PATH]         Propose a policy for an MCP write finding; changes nothing
  unveilr protect apply [PATH] --preview ID --yes
                                        Apply exactly that preview. Not verified until verify passes
  unveilr protect rollback [PATH] --yes  Remove the protection; restores .mcp.json when unchanged
  unveilr verify [PATH] [--baseline]     Run the negative and positive controls against the fixture
  unveilr verify compare [PATH]          Before/after report from the evidence ledger
  unveilr runtime install|status|uninstall [--scope user|project|managed]
                                        Add, check or remove the Unveilr hook in
                                        Claude Code settings. Uninstall restores the
                                        original file when it is unchanged
  unveilr hook claude-code [--mode enforce|observe] [--policy FILE]
                                        The PreToolUse hook Claude Code runs. Exit 2
                                        blocks the call; an allow prints nothing
  unveilr bom [--markdown] [path]       Write an agent bill of materials
  unveilr authority diff --baseline PATH --proposed PATH [--format json|markdown|sarif]
  unveilr task check --task FILE --tool NAME --session ID
  unveilr benchmark run                 Run the local UAAB reference adapter
  unveilr evidence verify|list [--file PATH]

Environment:
  UNVEILR_SAAS_URL    SaaS admin API base URL (default http://localhost:8080)
  UNVEILR_API_TOKEN   Tenant-bound bearer or service token (required online)
  UNVEILR_POLICY_PATHS  Local YAML files/directories separated by the OS path separator
  UNVEILR_EVIDENCE_PATH Local evidence ledger (default ~/.unveilr/evidence.jsonl)

"unveilr discover" finds agents and MCP servers. "unveilr repo scan" scans a
repository. "unveilr <path>" remains a compatibility alias for the repository scan.
"unveilr scan" is deprecated: it still runs discovery and will not become the
repository scan until a later major version.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Printf(usage, version.Version)
		os.Exit(1)
	}
	cfg := config.Load()
	switch os.Args[1] {
	case "discover":
		cmdScan(os.Args[2:])
	case "repo":
		os.Exit(cmdRepo(os.Args[2:]))
	case "mcp":
		cmdMCP(cfg, os.Args[2:])
	case "scan":
		fmt.Fprintln(os.Stderr, "warning: `unveilr scan` is deprecated; use `unveilr discover`.")
		fmt.Fprintln(os.Stderr, "         Repository scanning is `unveilr repo scan`.")
		cmdScan(os.Args[2:])
	case "demo":
		cmdDemo(os.Args[2:])
	case "doctor":
		os.Exit(cmdDoctor(cfg, os.Args[2:]))
	case "register":
		deprecated("unveilr register", "unveilr mcp register")
		requireOnlineAuth(cfg)
		cmdRegister(cfg, os.Args[2:])
	case "proxy":
		deprecated("unveilr proxy", "unveilr mcp proxy")
		cmdProxy(cfg, os.Args[2:])
	case "status":
		deprecated("unveilr status", "unveilr mcp status")
		cmdStatus(cfg)
	case "policy":
		cmdPolicy(cfg, os.Args[2:])
	case "bom":
		os.Exit(cmdBOM(os.Args[2:]))
	case "harness":
		os.Exit(cmdHarness(os.Args[2:]))
	case "hook":
		os.Exit(cmdHook(cfg, os.Args[2:], os.Stdin, os.Stderr))
	case "setup":
		os.Exit(cmdSetup(cfg, os.Args[2:]))
	case "runtime":
		os.Exit(cmdRuntime(os.Args[2:]))
	case "fixture":
		os.Exit(cmdFixture(os.Args[2:]))
	case "protect":
		os.Exit(cmdProtect(cfg, os.Args[2:]))
	case "verify":
		os.Exit(cmdVerify(cfg, os.Args[2:]))
	case "authority":
		os.Exit(cmdAuthority(os.Args[2:]))
	case "task":
		os.Exit(cmdTask(os.Args[2:]))
	case "benchmark":
		os.Exit(cmdBenchmark(os.Args[2:]))
	case "evidence":
		cmdEvidence(cfg, os.Args[2:])
	case "-h", "--help", "help":
		fmt.Printf(usage, version.Version)
	case "-v", "--version", "version":
		// Name the program and the edition, not just the number. This printed a
		// bare "dev" — no program, no edition — while the commercial CLI is also
		// invoked as `unveilr`, so a bug report pasting a version line could not
		// be attributed to either codebase. They have different licences and
		// different command sets; one line of output settles which one ran.
		fmt.Printf("unveilr %s (open source)\n", version.Version)
	default:
		// Compatibility alias for the pre-namespace repository scan. Only use
		// it when the argument resolves on disk, so a typo remains a command
		// error rather than becoming a confusing file-not-found scan.
		if _, err := os.Stat(os.Args[1]); err == nil {
			deprecated("unveilr <path>", "unveilr repo scan <path>")
			os.Exit(cmdInspect(os.Args[1], os.Args[2:]))
		}
		fmt.Fprintf(os.Stderr, "unknown command %q\n", os.Args[1])
		os.Exit(1)
	}
}

func deprecated(old, replacement string) {
	fmt.Fprintf(os.Stderr, "warning: `%s` is deprecated; use `%s` (supported through v0.x)\n", old, replacement)
}

func cmdRepo(args []string) int {
	if len(args) == 0 || args[0] != "scan" {
		fmt.Fprintln(os.Stderr, "usage: unveilr repo scan [path] [--json] [--fail-on tier]")
		return 2
	}
	target := "."
	rest := args[1:]
	if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		target = rest[0]
		rest = rest[1:]
	}
	return cmdInspect(target, rest)
}

func cmdMCP(cfg config.Config, args []string) {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: unveilr mcp discover|register|proxy|status ...")
		os.Exit(2)
	}
	switch args[0] {
	case "discover", "scan":
		cmdScan(args[1:])
	case "register":
		requireOnlineAuth(cfg)
		cmdRegister(cfg, args[1:])
	case "proxy":
		cmdProxy(cfg, args[1:])
	case "status":
		cmdStatus(cfg)
	default:
		fmt.Fprintf(os.Stderr, "unknown MCP command %q\n", args[0])
		os.Exit(2)
	}
}

func requireOnlineAuth(cfg config.Config) {
	if cfg.APIToken == "" {
		fmt.Fprintln(os.Stderr, "UNVEILR_API_TOKEN is required for online governance; Unveilr does not use tenant-spoofing development headers")
		os.Exit(1)
	}
}

func cmdScan(args []string) {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "output JSON")
	_ = fs.Parse(args)

	agents := agentDiscovery.Detect()
	servers := mcpdiscovery.Scan()

	if *asJSON {
		result := buildDiscoveryResult(agents, servers, time.Now())
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(result)
		return
	}

	scrub(&agents, false)
	scrub(&servers, false)
	if len(agents) == 0 {
		fmt.Println("No locally-installed coding agents found.")
	} else {
		fmt.Printf("Discovered %d coding agent(s):\n", len(agents))
		for _, a := range agents {
			fmt.Printf("  • %-20s (%s)\n", a.Name, a.Evidence)
		}
	}
	fmt.Println()
	if len(servers) == 0 {
		fmt.Println("No local MCP servers found in known config locations.")
		return
	}
	fmt.Printf("Discovered %d local MCP server(s):\n", len(servers))
	for _, s := range servers {
		target := s.URL
		if target == "" {
			target = s.Command
		}
		fmt.Printf("  • %-20s [%s] %s (%s)\n", s.Name, s.Transport, target, s.Source)
	}
}

func buildDiscoveryResult(agents []agentDiscovery.Agent, servers []mcpdiscovery.Server, observedAt time.Time) schema.DiscoveryResult {
	result := schema.DiscoveryResult{
		APIVersion: schema.APIVersion,
		Kind:       schema.KindDiscovery,
		ObservedAt: observedAt.UTC().Format(time.RFC3339),
		Agents:     make([]schema.DiscoveredAgent, 0, len(agents)),
		MCPServers: make([]schema.DiscoveredMCPServer, 0, len(servers)),
	}
	for _, a := range agents {
		result.Agents = append(result.Agents, schema.DiscoveredAgent{Name: a.Name, Evidence: a.Evidence})
	}
	for _, s := range servers {
		result.MCPServers = append(result.MCPServers, schema.DiscoveredMCPServer{
			Name: s.Name, Source: s.Source, Command: s.Command, Args: s.Args,
			URL: s.URL, Transport: s.Transport,
		})
	}
	return result
}

func cmdRegister(cfg config.Config, args []string) {
	fs := flag.NewFlagSet("register", flag.ExitOnError)
	all := fs.Bool("all", false, "register all discovered servers")
	_ = fs.Parse(args)

	api := client.New(cfg)
	servers := mcpdiscovery.Scan()
	if len(servers) == 0 {
		fmt.Println("Nothing to register (no local MCP servers discovered).")
		return
	}
	if !*all {
		fmt.Println("Pass --all to register the discovered servers:")
		for _, s := range servers {
			fmt.Printf("  • %s\n", s.Name)
		}
		return
	}
	for _, s := range servers {
		id, err := api.RegisterServer(s)
		if err != nil {
			fmt.Printf("  ✗ %-20s %v\n", s.Name, err)
			continue
		}
		fmt.Printf("  ✓ %-20s registered as %s (state: discovered — approve in the console)\n", s.Name, id)
	}
}

func cmdProxy(cfg config.Config, args []string) {
	fs := flag.NewFlagSet("proxy", flag.ExitOnError)
	serverID := fs.String("server", "", "registered Enterprise server id; omission keeps the proxy offline")
	evidencePath := fs.String("evidence", cfg.EvidencePath, "local evidence ledger path")
	mode := fs.String("mode", "enforce", "enforce or observe")
	taskPath := fs.String("task", "", "local task authorization YAML")
	sessionID := fs.String("session", "", "session id; must match the task when set")
	agentID := fs.String("agent", "", "declared agent id, recorded in evidence; checked against the task when --task is set")
	name := fs.String("name", "", "local server name recorded in evidence, such as its .mcp.json key")
	sessionPolicy := fs.String("session-policy", "", "multi-action session policy YAML")
	var policyPaths stringList
	fs.Var(&policyPaths, "policy", "local YAML policy file or directory (repeatable)")
	_ = fs.Parse(args)
	rest := fs.Args()
	if len(rest) == 0 {
		fmt.Fprintln(os.Stderr, "usage: unveilr mcp proxy [--policy FILE] [--server ID] -- <command> [args...]")
		os.Exit(1)
	}
	if *serverID != "" && cfg.APIToken == "" {
		fmt.Fprintln(os.Stderr, "UNVEILR_API_TOKEN is required when --server enables Enterprise governance")
		os.Exit(1)
	}
	loaded := mustLoadPolicies(cfg, policyPaths)
	ledger, err := evidence.Open(*evidencePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "open local evidence: %v\n", err)
		os.Exit(1)
	}
	if len(loaded.Policies) == 0 {
		fmt.Fprintln(os.Stderr, "[unveilr] no local policy loaded; built-in path and detection protections remain active")
	} else {
		fmt.Fprintf(os.Stderr, "[unveilr] loaded %d local policy file(s); evidence: %s\n", len(loaded.Files), ledger.Path())
	}
	p := mcpadapter.New(cfg, *serverID, loaded.Policies, ledger)
	if *mode != "enforce" && *mode != "observe" {
		fmt.Fprintln(os.Stderr, "--mode must be enforce or observe")
		os.Exit(2)
	}
	p.Mode = *mode
	p.Name = *name
	p.AgentID = *agentID
	if *mode == "observe" {
		fmt.Fprintln(os.Stderr, "[unveilr] observe mode records decisions and still forwards tool calls")
	}
	if err := bindTask(p, *taskPath, *sessionID, *agentID, *sessionPolicy); err != nil {
		fmt.Fprintf(os.Stderr, "task authorization: %v\n", err)
		os.Exit(1)
	}
	if err := p.Run(rest[0], rest[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "[unveilr] proxy exited: %v\n", err)
		os.Exit(1)
	}
}

func cmdStatus(cfg config.Config) {
	fmt.Printf("SaaS URL : %s\n", cfg.SaaSURL)
	authMode := "not configured"
	if cfg.APIToken != "" {
		authMode = "bearer token"
	}
	fmt.Printf("Auth     : %s\n", authMode)
	fmt.Printf("FS allow : %v\n", cfg.FilesystemAllowlist)
	fmt.Printf("Evidence : %s\n", cfg.EvidencePath)
	policyPaths := cfg.PolicyPaths
	if len(policyPaths) == 0 {
		policyPaths = loader.DiscoverDefaults()
	}
	fmt.Printf("Policies : %d local path(s)\n", len(policyPaths))
	if cfg.APIToken == "" {
		fmt.Println("SaaS     : not configured (offline mode)")
	} else {
		api := client.New(cfg)
		if err := api.Health(); err != nil {
			fmt.Printf("SaaS     : UNREACHABLE (%v)\n", err)
		} else {
			fmt.Println("SaaS     : reachable ✓")
		}
	}
	fmt.Printf("Local    : %d agent(s), %d MCP server(s) discovered\n", len(agentDiscovery.Detect()), len(mcpdiscovery.Scan()))
}

func cmdPolicy(cfg config.Config, args []string) {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: unveilr policy test|validate|explain|init ...")
		os.Exit(2)
	}
	switch args[0] {
	case "validate":
		os.Exit(cmdPolicyValidate(args[1:]))
	case "explain":
		os.Exit(cmdPolicyExplain(cfg, args[1:]))
	case "init":
		os.Exit(cmdPolicyInit(args[1:]))
	case "test":
	default:
		fmt.Fprintf(os.Stderr, "unknown policy command %q\n", args[0])
		os.Exit(2)
	}
	fs := flag.NewFlagSet("policy test", flag.ExitOnError)
	serverID := fs.String("server", "", "server id")
	tool := fs.String("tool", "", "tool name")
	argsJSON := fs.String("args", "{}", "tool arguments as JSON")
	auth := fs.String("auth", "aal1", "auth assurance level")
	remote := fs.Bool("remote", false, "test the Enterprise policy plane instead of local YAML")
	var policyPaths stringList
	fs.Var(&policyPaths, "policy", "local YAML policy file or directory (repeatable)")
	_ = fs.Parse(args[1:])

	if *tool == "" {
		fmt.Fprintln(os.Stderr, "--tool is required")
		os.Exit(1)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(*argsJSON), &parsed); err != nil {
		fmt.Fprintf(os.Stderr, "invalid --args JSON: %v\n", err)
		os.Exit(1)
	}
	if *remote {
		if *serverID == "" {
			fmt.Fprintln(os.Stderr, "--server is required with --remote")
			os.Exit(1)
		}
		requireOnlineAuth(cfg)
		api := client.New(cfg)
		res, err := api.Simulate(*serverID, *tool, parsed, []string{"mcp:call"}, []string{"developer"}, *auth)
		if err != nil {
			fmt.Fprintf(os.Stderr, "policy test failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Decision : %s\n", res.Authorization.Decision)
		fmt.Printf("Allowed  : %v\n", res.Authorization.Allowed)
		fmt.Printf("Risk     : %d (%s)\n", res.Detection.RiskScore, res.Detection.MaxSeverity)
		fmt.Printf("Reason   : %s\n", res.Authorization.Reason)
		if len(res.Authorization.RedactPaths) > 0 {
			fmt.Printf("Redact   : %v\n", res.Authorization.RedactPaths)
		}
		return
	}

	loaded := mustLoadPolicies(cfg, policyPaths)
	intent := localPolicyIntent(*serverID, *tool, parsed)
	decision, err := evaluator.New(version.Version).Evaluate(context.Background(), intent, loaded.Policies)
	if err != nil {
		fmt.Fprintf(os.Stderr, "local policy test failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Decision : %s\n", decision.Effect)
	fmt.Printf("Supported: %v\n", decision.SupportedLocally)
	fmt.Printf("Engine   : %s\n", decision.Engine.Name)
	fmt.Printf("Policy   : %s\n", decision.MatchedPolicy)
	fmt.Printf("Rule     : %s\n", decision.MatchedRule)
	fmt.Printf("Reason   : %s\n", decision.Reason)
}

func cmdEvidence(cfg config.Config, args []string) {
	if len(args) == 0 || (args[0] != "verify" && args[0] != "list") {
		fmt.Fprintln(os.Stderr, "usage: unveilr evidence verify|list [--file PATH]")
		os.Exit(2)
	}
	if args[0] == "list" {
		os.Exit(cmdEvidenceList(cfg, args[1:]))
	}
	fs := flag.NewFlagSet("evidence verify", flag.ExitOnError)
	path := fs.String("file", cfg.EvidencePath, "local evidence ledger")
	_ = fs.Parse(args[1:])
	summary, err := evidence.Verify(*path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "evidence verification failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Evidence : VERIFIED\nRecords  : %d\nLast hash: %s\n", summary.Records, summary.LastHash)
}

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, string(os.PathListSeparator)) }
func (s *stringList) Set(value string) error {
	*s = append(*s, value)
	return nil
}

func mustLoadPolicies(cfg config.Config, commandLine stringList) loader.Result {
	if cfg.Err != nil {
		fmt.Fprintf(os.Stderr, "configuration: %v\n", cfg.Err)
		os.Exit(1)
	}
	paths := []string(commandLine)
	if len(paths) == 0 {
		paths = cfg.PolicyPaths
	}
	if len(paths) == 0 {
		paths = loader.DiscoverDefaults()
	}
	loaded, err := loader.Load(paths)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load local policy: %v\n", err)
		os.Exit(1)
	}
	for _, warning := range loaded.Warnings {
		fmt.Fprintf(os.Stderr, "policy warning: %s\n", warning.String())
	}
	return loaded
}

func localPolicyIntent(serverID, tool string, args map[string]any) schema.ActionIntent {
	if serverID == "" {
		serverID = "local-mcp-server"
	}
	contextValues := map[string]any{"serverId": serverID}
	if path, ok := args["path"].(string); ok {
		contextValues["path"] = path
	}
	if paths := mcpadapter.PathArguments(args); len(paths) > 0 {
		contextValues["paths"] = paths
	}
	risk.Annotate(contextValues, risk.Other, args, "")
	now := time.Now().UTC().Format(time.RFC3339)
	return schema.ActionIntent{
		APIVersion: schema.APIVersion, Kind: schema.KindActionIntent,
		ID: "act_policytest1", Timestamp: now,
		Agent:    schema.Agent{ID: "unattributed-local-agent", Type: "coding-assistant"},
		Action:   schema.Action{Type: schema.ActionMCPTool, Provider: "mcp", Name: tool},
		Resource: &schema.Resource{Type: "mcp.server", ID: serverID},
		Context:  contextValues,
	}
}
