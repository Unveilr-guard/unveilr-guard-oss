// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

// Package sarif writes static findings as SARIF 2.1.0, so code-scanning tools
// can show them next to the file they came from.
//
// A finding's stable id becomes a partial fingerprint, so a suppression or a
// dismissed alert follows the finding across runs. Files under the user's home
// directory are written relative to a HOME base rather than as absolute paths,
// which keeps the user's directory out of the report.
package sarif

import (
	"encoding/json"
	"net/url"
	"path/filepath"
	"sort"
	"strings"

	"go.unveilr.ai/guard/internal/scanner/repo"
)

// Tool identifies the program that produced the findings.
type Tool struct {
	Name           string
	Version        string
	InformationURI string
}

type message struct {
	Text string `json:"text"`
}

type artifactLocation struct {
	URI       string `json:"uri"`
	URIBaseID string `json:"uriBaseId,omitempty"`
}

type region struct {
	StartLine int `json:"startLine"`
}

type physicalLocation struct {
	ArtifactLocation artifactLocation `json:"artifactLocation"`
	Region           *region          `json:"region,omitempty"`
}

type location struct {
	PhysicalLocation physicalLocation `json:"physicalLocation"`
}

type result struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             message           `json:"message"`
	Locations           []location        `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	Properties          map[string]any    `json:"properties,omitempty"`
}

type rule struct {
	ID                   string         `json:"id"`
	ShortDescription     message        `json:"shortDescription"`
	Help                 message        `json:"help"`
	DefaultConfiguration map[string]any `json:"defaultConfiguration"`
	Properties           map[string]any `json:"properties,omitempty"`
}

// Level maps an Unveilr severity to a SARIF level.
func Level(severity string) string {
	switch strings.ToLower(severity) {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	default:
		return "note"
	}
}

// Encode writes one SARIF run. Rules are listed once each, sorted by id, so the
// output is stable for the same findings.
func Encode(tool Tool, findings []repo.Finding) ([]byte, error) {
	byRule := map[string]repo.Finding{}
	for _, f := range findings {
		if _, seen := byRule[f.Rule]; !seen {
			byRule[f.Rule] = f
		}
	}
	ids := make([]string, 0, len(byRule))
	for id := range byRule {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	index := map[string]int{}
	rules := make([]rule, 0, len(ids))
	for i, id := range ids {
		f := byRule[id]
		index[id] = i
		rules = append(rules, rule{
			ID:                   id,
			ShortDescription:     message{Text: f.Message},
			Help:                 message{Text: f.Remediation},
			DefaultConfiguration: map[string]any{"level": Level(f.Severity)},
			Properties:           map[string]any{"severity": f.Severity},
		})
	}

	results := make([]result, 0, len(findings))
	for _, f := range findings {
		loc := physicalLocation{ArtifactLocation: artifact(f.File)}
		if f.Line > 0 {
			loc.Region = &region{StartLine: f.Line}
		}
		r := result{
			RuleID: f.Rule, RuleIndex: index[f.Rule], Level: Level(f.Severity),
			Message:   message{Text: f.Message},
			Locations: []location{{PhysicalLocation: loc}},
			Properties: map[string]any{
				"severity": f.Severity, "confidence": f.Confidence,
				"verification": f.Verification, "limitations": f.Limitations,
				"remediation": f.Remediation,
			},
		}
		if f.ID != "" {
			r.PartialFingerprints = map[string]string{"unveilrFindingId/v1": f.ID}
		}
		results = append(results, r)
	}

	driver := map[string]any{"name": tool.Name, "rules": rules}
	if tool.Version != "" {
		driver["version"] = tool.Version
	}
	if tool.InformationURI != "" {
		driver["informationUri"] = tool.InformationURI
	}
	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []any{map[string]any{
			"tool":    map[string]any{"driver": driver},
			"results": results,
			"originalUriBaseIds": map[string]any{
				"HOME": map[string]any{"description": map[string]any{"text": "The home directory of the user who ran the scan."}},
			},
		}},
	}
	return json.MarshalIndent(doc, "", "  ")
}

// artifact turns a finding's display path into a SARIF location: relative paths
// stay relative, ~/ paths are relative to HOME, and absolute paths become file URIs.
func artifact(path string) artifactLocation {
	switch {
	case strings.HasPrefix(path, "~/"):
		return artifactLocation{URI: escape(strings.TrimPrefix(path, "~/")), URIBaseID: "HOME"}
	case filepath.IsAbs(path):
		u := url.URL{Scheme: "file", Path: filepath.ToSlash(path)}
		return artifactLocation{URI: u.String()}
	default:
		return artifactLocation{URI: escape(filepath.ToSlash(path))}
	}
}

func escape(p string) string {
	return (&url.URL{Path: p}).EscapedPath()
}
