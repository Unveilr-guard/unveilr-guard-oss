// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"go.unveilr.ai/guard/internal/cloud/client"
	"go.unveilr.ai/guard/internal/config"
	agentDiscovery "go.unveilr.ai/guard/internal/discovery/agent"
	mcpdiscovery "go.unveilr.ai/guard/internal/discovery/mcp"
	"go.unveilr.ai/guard/internal/evidence"
	"go.unveilr.ai/guard/internal/policy/loader"
)

const (
	doctorSupported    = "SUPPORTED"
	doctorPartial      = "PARTIAL"
	doctorNotInstalled = "NOT INSTALLED"
	doctorError        = "ERROR"
)

type doctorCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

type doctorReport struct {
	Checks []doctorCheck `json:"checks"`
}

func cmdDoctor(cfg config.Config, args []string) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	report := runDoctor(cfg)
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
	} else {
		fmt.Println("Unveilr Guard readiness")
		fmt.Println()
		for _, check := range report.Checks {
			fmt.Printf("  %-12s %-14s %s\n", check.Name, check.Status, check.Detail)
		}
	}
	for _, check := range report.Checks {
		if check.Status == doctorError {
			return 1
		}
	}
	return 0
}

func runDoctor(cfg config.Config) doctorReport {
	agents := agentDiscovery.Detect()
	servers := mcpdiscovery.Scan()
	report := doctorReport{Checks: []doctorCheck{
		{Name: "Agents", Status: doctorPartial, Detail: fmt.Sprintf("%d installed agent(s) observed; discovery is not interception", len(agents))},
		{Name: "MCP proxy", Status: doctorSupported, Detail: fmt.Sprintf("authoritative for proxied stdio calls; %d configured server(s) discovered", len(servers))},
	}}

	paths := cfg.PolicyPaths
	if len(paths) == 0 {
		paths = loader.DiscoverDefaults()
	}
	loaded, err := loader.Load(paths)
	switch {
	case err != nil:
		report.Checks = append(report.Checks, doctorCheck{Name: "Policies", Status: doctorError, Detail: err.Error()})
	case len(loaded.Policies) == 0:
		report.Checks = append(report.Checks, doctorCheck{Name: "Policies", Status: doctorPartial, Detail: "no authored local policy; built-in path and detector protections remain active"})
	default:
		report.Checks = append(report.Checks, doctorCheck{Name: "Policies", Status: doctorSupported, Detail: fmt.Sprintf("%d valid policy file(s)", len(loaded.Files))})
	}

	if _, err := os.Stat(cfg.EvidencePath); os.IsNotExist(err) {
		report.Checks = append(report.Checks, doctorCheck{Name: "Evidence", Status: doctorNotInstalled, Detail: "ledger will be created by the first proxy run"})
	} else if err != nil {
		report.Checks = append(report.Checks, doctorCheck{Name: "Evidence", Status: doctorError, Detail: err.Error()})
	} else if summary, err := evidence.Verify(cfg.EvidencePath); err != nil {
		report.Checks = append(report.Checks, doctorCheck{Name: "Evidence", Status: doctorError, Detail: err.Error()})
	} else {
		report.Checks = append(report.Checks, doctorCheck{Name: "Evidence", Status: doctorSupported, Detail: fmt.Sprintf("%d record(s), hash chain verified", summary.Records)})
	}

	if cfg.APIToken == "" {
		report.Checks = append(report.Checks, doctorCheck{Name: "Enterprise", Status: doctorNotInstalled, Detail: "not configured; local workflows remain offline"})
	} else if err := client.New(cfg).Health(); err != nil {
		report.Checks = append(report.Checks, doctorCheck{Name: "Enterprise", Status: doctorError, Detail: err.Error()})
	} else {
		report.Checks = append(report.Checks, doctorCheck{Name: "Enterprise", Status: doctorSupported, Detail: "authenticated endpoint is reachable"})
	}
	return report
}
