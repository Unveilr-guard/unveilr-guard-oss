// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"go.unveilr.ai/guard/internal/harness"
	"go.unveilr.ai/guard/internal/output/sarif"
	"go.unveilr.ai/guard/internal/scanner/repo"
	"go.unveilr.ai/guard/internal/scanner/suppress"
	"go.unveilr.ai/guard/internal/version"
)

const harnessUsage = `usage: unveilr harness discover|coverage|scan [--project PATH] [--json]
  discover   Which coding-agent harnesses are here, their versions and configuration files
  coverage   What Unveilr can and does control at each boundary of each harness
  scan       Security findings in harness configuration (user, managed and project files)
             [--no-user] [--sarif] [--fail-on info|low|medium|high|critical|none] (default critical)
  --no-exec  Do not run "<harness> --version" to read versions`

// harnessScanKinds are the configuration kinds the scanner has rules for.
var harnessScanKinds = map[string]bool{
	repo.KindClaudeSettings: true, repo.KindCodexConfig: true, repo.KindCodexHooks: true,
	repo.KindCursorHooks: true, repo.KindCursorCLI: true, repo.KindMCP: true,
}

func cmdHarness(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, harnessUsage)
		return 2
	}
	verb := args[0]
	fs := flag.NewFlagSet("harness "+verb, flag.ContinueOnError)
	project := fs.String("project", ".", "repository whose project-level harness files are included")
	asJSON := fs.Bool("json", false, "output JSON")
	noExec := fs.Bool("no-exec", false, "do not run <harness> --version")
	noUser := fs.Bool("no-user", false, "scan: skip user and managed configuration")
	failOn := fs.String("fail-on", "critical", "scan: exit 1 at or above this severity")
	asSARIF := fs.Bool("sarif", false, "scan: output SARIF 2.1.0")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	root := *project
	if abs, err := filepath.Abs(root); err == nil {
		root = abs
	}
	env := harness.DefaultEnv(*noExec)
	installations := harness.Discover(env, root)

	switch verb {
	case "discover":
		return harnessDiscover(installations, *asJSON)
	case "coverage":
		return harnessCoverage(harness.Coverage(env, installations), *asJSON)
	case "scan":
		if *asJSON && *asSARIF {
			fmt.Fprintln(os.Stderr, "choose one of --json and --sarif")
			return 2
		}
		format := "text"
		if *asJSON {
			format = "json"
		} else if *asSARIF {
			format = "sarif"
		}
		return harnessScan(root, installations, *noUser, format, *failOn)
	default:
		fmt.Fprintf(os.Stderr, "unknown harness command %q\n%s\n", verb, harnessUsage)
		return 2
	}
}

type discoveredHarness struct {
	harness.Installation
	Declared harness.Adapter `json:"declared"`
}

func harnessDiscover(installations []harness.Installation, asJSON bool) int {
	if asJSON {
		var out []discoveredHarness
		for _, inst := range installations {
			adapter, _ := harness.ByID(inst.ID)
			out = append(out, discoveredHarness{Installation: inst, Declared: adapter})
		}
		writeJSON(map[string]any{"harnesses": out, "observedAt": time.Now().UTC().Format(time.RFC3339)})
		return 0
	}
	for _, inst := range installations {
		if !inst.Present {
			fmt.Printf("%-14s not found\n", inst.Name)
			continue
		}
		version := inst.Version
		if version == "" {
			version = "version unknown"
		}
		fmt.Printf("%-14s %s\n", inst.Name, version)
		if inst.Binary != "" {
			fmt.Printf("               binary  %s\n", inst.Binary)
		}
		for _, f := range inst.ConfigFiles {
			fmt.Printf("               %-7s %s (%s)\n", f.Scope, f.Display, f.Kind)
		}
	}
	fmt.Println("\nWhat each harness lets Unveilr do: unveilr harness coverage")
	return 0
}

func harnessCoverage(report []harness.HarnessCoverage, asJSON bool) int {
	if asJSON {
		writeJSON(map[string]any{"harnesses": report, "limits": harness.Limits})
		return 0
	}
	for _, hc := range report {
		if !hc.Present {
			continue
		}
		fmt.Printf("%s %s\n", hc.Name, hc.Version)
		for _, b := range hc.Boundaries {
			fmt.Printf("  %-20s %-34s %s\n", b.Status, b.Label, strings.Join(b.Reasons, " "))
		}
		if len(hc.MCPServers) > 0 {
			wrapped := 0
			for _, s := range hc.MCPServers {
				if s.Status != harness.StatusNotConfigured {
					wrapped++
				}
			}
			fmt.Printf("  MCP servers wrapped by unveilr mcp proxy: %d of %d\n", wrapped, len(hc.MCPServers))
		}
		fmt.Println()
	}
	for _, l := range harness.Limits {
		fmt.Println("Limit: " + l)
	}
	return 0
}

type harnessScanResult struct {
	Files    []harness.Found `json:"files"`
	Findings []repo.Finding  `json:"findings"`
}

func harnessScan(root string, installations []harness.Installation, noUser bool, format, failOn string) int {
	if _, ok := severityRank[failOn]; !ok && failOn != "none" {
		fmt.Fprintf(os.Stderr, "unveilr: unknown --fail-on value %q\n", failOn)
		return 2
	}
	sup, _ := suppress.Load(filepath.Join(root, ".unveilr-suppress.yaml"))
	now := time.Now()
	result := harnessScanResult{Files: []harness.Found{}, Findings: []repo.Finding{}}
	seen := map[string]bool{}
	for _, inst := range installations {
		for _, f := range inst.ConfigFiles {
			if !harnessScanKinds[f.Kind] || seen[f.Path] || (noUser && f.Scope != repo.ScopeProject && f.Scope != repo.ScopeLocal) {
				continue
			}
			seen[f.Path] = true
			result.Files = append(result.Files, f)
			for _, finding := range repo.ScanHarnessFile(f.Path, f.Display, f.Kind, f.Scope) {
				if ok, _ := sup.Match(finding.Rule, finding.File, now); ok {
					continue
				}
				result.Findings = append(result.Findings, finding)
			}
		}
	}
	sort.SliceStable(result.Findings, func(i, j int) bool {
		ri, rj := severityRank[result.Findings[i].Severity], severityRank[result.Findings[j].Severity]
		if ri != rj {
			return ri > rj
		}
		return result.Findings[i].File < result.Findings[j].File
	})
	switch format {
	case "json":
		writeJSON(result)
	case "sarif":
		raw, err := sarif.Encode(sarif.Tool{Name: "unveilr-harness", Version: version.Version, InformationURI: "https://go.unveilr.ai/guard"}, result.Findings)
		if err != nil {
			fmt.Fprintf(os.Stderr, "sarif: %v\n", err)
			return 2
		}
		fmt.Println(string(raw))
	default:
		if len(result.Findings) == 0 {
			fmt.Printf("No findings in %d harness configuration file(s).\n", len(result.Files))
		}
		for _, f := range result.Findings {
			fmt.Printf("  %-8s %-8s %s\n           %s\n           fix: %s\n\n", strings.ToUpper(f.Severity), f.Rule, f.Message, f.File, f.Remediation)
		}
	}
	if failOn == "none" {
		return 0
	}
	for _, f := range result.Findings {
		if severityRank[f.Severity] >= severityRank[failOn] {
			return 1
		}
	}
	return 0
}

func writeJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}
