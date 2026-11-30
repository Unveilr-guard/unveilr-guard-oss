// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

// Package aibom builds a local agent bill of materials.
// The document is a Guard inventory. It is not a CycloneDX or SPDX compliance claim.
package aibom

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
	"time"

	"go.unveilr.ai/guard/internal/scanner/repo"
	"go.unveilr.ai/guard/pkg/schema"
)

const SpecVersion = "guard-aibom-1"

// BOM is a deterministic inventory of agents, tools, and findings.
type BOM struct {
	APIVersion  string      `json:"apiVersion"`
	Kind        string      `json:"kind"`
	SpecVersion string      `json:"specVersion"`
	ContentHash string      `json:"contentHash"`
	GeneratedAt string      `json:"generatedAt"`
	Components  []Component `json:"components"`
	Limitations []string    `json:"limitations"`
}

// Component is one inventory entry. Credential values are never included.
type Component struct {
	ID         string `json:"id"`
	Type       string `json:"type"`
	Name       string `json:"name"`
	Version    string `json:"version,omitempty"`
	Location   string `json:"location,omitempty"`
	Provenance string `json:"provenance"`
	Confidence string `json:"confidence"`
}

// Diff is a component-level comparison.
type Diff struct {
	Added   []string `json:"added"`
	Removed []string `json:"removed"`
}

// Build assembles a BOM from discovery records and static findings.
func Build(agents []schema.DiscoveredAgent, servers []schema.DiscoveredMCPServer, findings []repo.Finding, at time.Time) BOM {
	var components []Component
	for _, agent := range agents {
		components = append(components, Component{
			Type: "agent", Name: agent.Name, Location: agent.Evidence,
			Provenance: "host-discovery", Confidence: "presence",
		})
	}
	for _, server := range servers {
		components = append(components, Component{
			Type: "mcp-server", Name: server.Name, Location: server.Source,
			Provenance: "declared-config", Confidence: "declared",
		})
		for _, tool := range server.Tools {
			components = append(components, Component{
				Type: "tool", Name: server.Name + "/" + tool.Name,
				Provenance: "declared-config", Confidence: "declared",
			})
		}
	}
	for _, finding := range findings {
		components = append(components, Component{
			Type: "finding", Name: finding.Rule, Location: finding.File,
			Provenance: "static-scan", Confidence: finding.Confidence,
		})
	}
	sort.Slice(components, func(i, j int) bool {
		if components[i].Type != components[j].Type {
			return components[i].Type < components[j].Type
		}
		if components[i].Name != components[j].Name {
			return components[i].Name < components[j].Name
		}
		return components[i].Location < components[j].Location
	})
	for i := range components {
		components[i].ID = componentID(components[i])
	}
	bom := BOM{
		APIVersion: schema.APIVersion, Kind: "AgentBillOfMaterials", SpecVersion: SpecVersion,
		GeneratedAt: at.UTC().Format(time.RFC3339), Components: components,
		Limitations: []string{
			"Presence and declared configuration are not confirmed runtime authority.",
			"This inventory is not a validated CycloneDX or SPDX document.",
			"Credential values are omitted. References may appear only as finding locations.",
		},
	}
	raw, _ := json.Marshal(components)
	sum := sha256.Sum256(raw)
	bom.ContentHash = hex.EncodeToString(sum[:])
	return bom
}

// Compare reports component ids present on only one side.
func Compare(left, right BOM) Diff {
	l := idSet(left)
	r := idSet(right)
	var diff Diff
	for id := range r {
		if _, ok := l[id]; !ok {
			diff.Added = append(diff.Added, id)
		}
	}
	for id := range l {
		if _, ok := r[id]; !ok {
			diff.Removed = append(diff.Removed, id)
		}
	}
	sort.Strings(diff.Added)
	sort.Strings(diff.Removed)
	return diff
}

// Markdown renders a human inventory.
func Markdown(b BOM) string {
	var buf strings.Builder
	buf.WriteString("# Agent bill of materials\n\n")
	buf.WriteString("Spec " + b.SpecVersion + " · hash `" + b.ContentHash + "`\n\n")
	buf.WriteString("| Type | Name | Location | Confidence |\n|---|---|---|---|\n")
	for _, c := range b.Components {
		buf.WriteString("| " + c.Type + " | " + c.Name + " | " + c.Location + " | " + c.Confidence + " |\n")
	}
	buf.WriteString("\n")
	for _, line := range b.Limitations {
		buf.WriteString("- " + line + "\n")
	}
	return buf.String()
}

func componentID(c Component) string {
	sum := sha256.Sum256([]byte(c.Type + "|" + c.Name + "|" + c.Location))
	return "cmp_" + hex.EncodeToString(sum[:8])
}

func idSet(b BOM) map[string]struct{} {
	out := map[string]struct{}{}
	for _, c := range b.Components {
		out[c.ID] = struct{}{}
	}
	return out
}
