// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

// Package authority compares two repository trees for changes that widen
// what an agent is declared able to do. It reuses the repository scanner.
package authority

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"go.unveilr.ai/guard/internal/scanner/repo"
	"go.unveilr.ai/guard/pkg/policy"
)

// Change is one authority delta.
type Change struct {
	Kind     string `json:"kind"`
	Severity string `json:"severity"`
	Path     string `json:"path,omitempty"`
	Summary  string `json:"summary"`
	Evidence string `json:"evidence,omitempty"`
}

// Report is the review result. Uncertainty is explicit.
type Report struct {
	Changes     []Change `json:"changes"`
	Uncertainty []string `json:"uncertainty"`
	Verdict     string   `json:"verdict"`
}

// Compare scans both trees and diffs declarations.
func Compare(baseline, proposed string) (Report, error) {
	baseFindings, err := repo.Scan(baseline)
	if err != nil {
		return Report{}, err
	}
	propFindings, err := repo.Scan(proposed)
	if err != nil {
		return Report{}, err
	}
	report := Report{
		Uncertainty: []string{
			"This review sees files in the two trees. It does not see live cloud IAM, installed IDE state, or calls that bypass a Guard proxy.",
		},
	}
	report.Changes = append(report.Changes, newFindings(baseFindings, propFindings)...)
	report.Changes = append(report.Changes, policyChanges(baseline, proposed)...)
	report.Changes = append(report.Changes, mcpServerChanges(baseline, proposed)...)
	if len(report.Changes) == 0 {
		report.Verdict = "no-authority-expansion"
	} else {
		report.Verdict = "authority-expansion"
	}
	sort.Slice(report.Changes, func(i, j int) bool {
		if report.Changes[i].Severity != report.Changes[j].Severity {
			return rank(report.Changes[i].Severity) > rank(report.Changes[j].Severity)
		}
		return report.Changes[i].Summary < report.Changes[j].Summary
	})
	return report, nil
}

func newFindings(base, proposed []repo.Finding) []Change {
	have := map[string]bool{}
	for _, f := range base {
		have[f.Rule+"|"+f.File] = true
	}
	var out []Change
	for _, f := range proposed {
		if have[f.Rule+"|"+f.File] {
			continue
		}
		out = append(out, Change{
			Kind: "new-finding", Severity: f.Severity, Path: f.File,
			Summary: f.Rule + ": " + f.Message, Evidence: f.Evidence,
		})
	}
	return out
}

func policyChanges(baseline, proposed string) []Change {
	base := denyRules(baseline)
	prop := denyRules(proposed)
	var out []Change
	for id := range base {
		if _, ok := prop[id]; !ok {
			out = append(out, Change{
				Kind: "policy-weakened", Severity: "high",
				Summary:  "deny rule removed: " + id,
				Evidence: "baseline had deny rule " + id,
			})
		}
	}
	baseApproval := approvalRules(baseline)
	propApproval := approvalRules(proposed)
	for id := range baseApproval {
		if _, ok := propApproval[id]; !ok {
			out = append(out, Change{
				Kind: "approval-removed", Severity: "high",
				Summary:  "require_approval rule removed: " + id,
				Evidence: "Local builds fail closed on require_approval. Removing the rule deletes that fail-closed control.",
			})
		}
	}
	return out
}

func denyRules(root string) map[string]struct{} {
	return rulesWithEffect(root, "deny")
}

func approvalRules(root string) map[string]struct{} {
	return rulesWithEffect(root, "require_approval")
}

func rulesWithEffect(root, effect string) map[string]struct{} {
	out := map[string]struct{}{}
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if !strings.HasSuffix(path, ".yaml") && !strings.HasSuffix(path, ".yml") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		parsed, err := policy.Parse(data)
		if err != nil {
			return nil
		}
		for _, rule := range parsed.Spec.Rules {
			if string(rule.Effect) == effect {
				out[parsed.Metadata.Name+"/"+rule.ID] = struct{}{}
			}
		}
		return nil
	})
	return out
}

func mcpServerChanges(baseline, proposed string) []Change {
	base := mcpNames(baseline)
	prop := mcpNames(proposed)
	var out []Change
	for name := range prop {
		if _, ok := base[name]; !ok {
			out = append(out, Change{
				Kind: "mcp-server-added", Severity: "medium",
				Summary: "MCP server added: " + name,
			})
		}
	}
	return out
}

func mcpNames(root string) map[string]struct{} {
	out := map[string]struct{}{}
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		base := strings.ToLower(filepath.Base(path))
		if base != "mcp.json" && base != ".mcp.json" {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		var doc map[string]any
		if json.Unmarshal(data, &doc) != nil {
			return nil
		}
		raw, _ := doc["mcpServers"].(map[string]any)
		for name := range raw {
			out[name] = struct{}{}
		}
		return nil
	})
	return out
}

func rank(sev string) int {
	switch sev {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	default:
		return 1
	}
}

// SARIF renders a minimal SARIF 2.1.0 document.
func SARIF(report Report) ([]byte, error) {
	type result struct {
		RuleID  string `json:"ruleId"`
		Level   string `json:"level"`
		Message struct {
			Text string `json:"text"`
		} `json:"message"`
	}
	results := make([]result, 0, len(report.Changes))
	for _, change := range report.Changes {
		var item result
		item.RuleID = change.Kind
		item.Level = "warning"
		if change.Severity == "high" || change.Severity == "critical" {
			item.Level = "error"
		}
		item.Message.Text = change.Summary
		results = append(results, item)
	}
	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []any{map[string]any{
			"tool":    map[string]any{"driver": map[string]any{"name": "unveilr-authority"}},
			"results": results,
		}},
	}
	return json.MarshalIndent(doc, "", "  ")
}

// Markdown renders a pull-request summary.
func Markdown(report Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Authority change review\n\nVerdict: `%s`\n\n", report.Verdict)
	if len(report.Changes) == 0 {
		b.WriteString("No added authority indicators were found in the compared trees.\n\n")
	} else {
		b.WriteString("| Severity | Kind | Summary |\n|---|---|---|\n")
		for _, c := range report.Changes {
			fmt.Fprintf(&b, "| %s | %s | %s |\n", c.Severity, c.Kind, strings.ReplaceAll(c.Summary, "|", "/"))
		}
		b.WriteString("\n")
	}
	b.WriteString("## Uncertainty\n\n")
	for _, line := range report.Uncertainty {
		b.WriteString("- " + line + "\n")
	}
	return b.String()
}

// ExitCode is 0 when no expansion is present and 1 when the proposed tree widens authority.
func ExitCode(report Report) int {
	if report.Verdict == "authority-expansion" {
		return 1
	}
	return 0
}
