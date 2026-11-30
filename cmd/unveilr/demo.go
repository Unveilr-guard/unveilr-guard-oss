// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	mcpadapter "go.unveilr.ai/guard/internal/adapters/mcp"
	"go.unveilr.ai/guard/internal/config"
	agentDiscovery "go.unveilr.ai/guard/internal/discovery/agent"
	mcpdiscovery "go.unveilr.ai/guard/internal/discovery/mcp"
	"go.unveilr.ai/guard/internal/evidence"
	"go.unveilr.ai/guard/pkg/policy"
)

const demoPolicyYAML = `apiVersion: guard.unveilr.ai/v1alpha1
kind: Policy
metadata:
  name: demo-protect-credentials
spec:
  rules:
    - id: deny-file-read
      description: The demo agent may not use the file-read tool.
      match:
        action.name: read_file
      effect: deny
`

type demoResult struct {
	AgentsDiscovered int                     `json:"agentsDiscovered"`
	MCPDiscovered    int                     `json:"mcpServersDiscovered"`
	Attempt          map[string]any          `json:"attempt"`
	Decision         mcpadapter.CallDecision `json:"decision"`
	EvidencePath     string                  `json:"evidencePath"`
	Evidence         evidence.Summary        `json:"evidence"`
}

func cmdDemo(args []string) {
	fs := flag.NewFlagSet("demo", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "output JSON")
	evidencePath := fs.String("evidence", "", "write demo evidence to this path")
	_ = fs.Parse(args)

	result, err := runDemo(*evidencePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "unveilr demo: %v\n", err)
		os.Exit(1)
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(result)
		return
	}

	fmt.Println("Unveilr Guard — offline safety tour")
	fmt.Println()
	fmt.Printf("1. DISCOVER  %d coding agent(s), %d MCP server(s) found on this machine\n", result.AgentsDiscovered, result.MCPDiscovered)
	fmt.Printf("2. OBSERVE   demo agent requested read_file(%q)\n", result.Attempt["path"])
	if result.Decision.Blocked {
		fmt.Printf("3. ENFORCE   BLOCKED — %s\n", result.Decision.Message)
	} else {
		fmt.Println("3. ENFORCE   ERROR — the deliberately forbidden call was not blocked")
	}
	fmt.Printf("4. PROVE     %d evidence record verified; hash %s\n", result.Evidence.Records, shortHash(result.Evidence.LastHash))
	fmt.Printf("             %s\n", result.EvidencePath)
	fmt.Println()
	fmt.Println("Nothing was executed, no credential was read, and no network call was made.")
	fmt.Println("Next: run `unveilr mcp discover`, then `unveilr repo scan .` inside a repository.")
}

func runDemo(evidencePath string) (demoResult, error) {
	parsed, err := policy.Parse([]byte(demoPolicyYAML))
	if err != nil {
		return demoResult{}, fmt.Errorf("parse bundled policy: %w", err)
	}
	if problems := policy.Validate(parsed); policy.Fatal(problems) {
		return demoResult{}, fmt.Errorf("bundled policy is invalid: %v", problems)
	}

	if evidencePath == "" {
		dir, err := os.MkdirTemp("", "unveilr-demo-")
		if err != nil {
			return demoResult{}, fmt.Errorf("create demo directory: %w", err)
		}
		evidencePath = filepath.Join(dir, "evidence.jsonl")
	}
	ledger, err := evidence.Open(evidencePath)
	if err != nil {
		return demoResult{}, err
	}

	cfg := config.Config{
		SaaSURL:             "http://127.0.0.1:1",
		FilesystemAllowlist: []string{"/demo/workspace"},
	}
	proxy := mcpadapter.New(cfg, "", []policy.Policy{parsed}, ledger)
	attempt := map[string]any{"path": "/demo/workspace/.env"}
	decision := proxy.EvaluateToolCall("read_file", attempt)
	if !decision.Blocked {
		return demoResult{}, fmt.Errorf("bundled deny policy did not block its fixture")
	}
	summary, err := evidence.Verify(evidencePath)
	if err != nil {
		return demoResult{}, err
	}

	return demoResult{
		AgentsDiscovered: len(agentDiscovery.Detect()),
		MCPDiscovered:    len(mcpdiscovery.Scan()),
		Attempt:          attempt,
		Decision:         decision,
		EvidencePath:     evidencePath,
		Evidence:         summary,
	}, nil
}

func shortHash(hash string) string {
	if len(hash) <= 12 {
		return hash
	}
	return hash[:12] + "…"
}
