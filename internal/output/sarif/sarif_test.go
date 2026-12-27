// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package sarif

import (
	"encoding/json"
	"testing"

	"go.unveilr.ai/guard/internal/scanner/repo"
)

type doc struct {
	Schema  string `json:"$schema"`
	Version string `json:"version"`
	Runs    []struct {
		Tool struct {
			Driver struct {
				Name  string `json:"name"`
				Rules []struct {
					ID                   string         `json:"id"`
					DefaultConfiguration map[string]any `json:"defaultConfiguration"`
				} `json:"rules"`
			} `json:"driver"`
		} `json:"tool"`
		Results []struct {
			RuleID    string `json:"ruleId"`
			RuleIndex int    `json:"ruleIndex"`
			Level     string `json:"level"`
			Message   struct {
				Text string `json:"text"`
			} `json:"message"`
			Locations []struct {
				PhysicalLocation struct {
					ArtifactLocation struct {
						URI       string `json:"uri"`
						URIBaseID string `json:"uriBaseId"`
					} `json:"artifactLocation"`
					Region *struct {
						StartLine int `json:"startLine"`
					} `json:"region"`
				} `json:"physicalLocation"`
			} `json:"locations"`
			PartialFingerprints map[string]string `json:"partialFingerprints"`
		} `json:"results"`
	} `json:"runs"`
}

func findings() []repo.Finding {
	return []repo.Finding{
		{ID: "f1", Rule: "UVR-1813", Severity: "critical", Message: "Codex runs with no sandbox", File: "~/.codex/config.toml", Remediation: "fix"},
		{ID: "f2", Rule: "UVR-1802", Severity: "high", Message: "any shell", File: ".claude/settings.json", Line: 3},
		{ID: "f3", Rule: "UVR-1805", Severity: "low", Message: "fails open", File: "/etc/claude-code/managed settings.json"},
		{ID: "f4", Rule: "UVR-1802", Severity: "high", Message: "any shell again", File: "svc/.claude/settings.json"},
	}
}

func TestEncodeIsStructurallyValidSARIF210(t *testing.T) {
	raw, err := Encode(Tool{Name: "unveilr-harness", Version: "1.2.3"}, findings())
	if err != nil {
		t.Fatal(err)
	}
	var d doc
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	if d.Version != "2.1.0" || d.Schema == "" || len(d.Runs) != 1 || d.Runs[0].Tool.Driver.Name != "unveilr-harness" {
		t.Fatalf("header: %+v", d)
	}
	run := d.Runs[0]
	if len(run.Tool.Driver.Rules) != 3 {
		t.Fatalf("each rule is listed once: %+v", run.Tool.Driver.Rules)
	}
	for i := 1; i < len(run.Tool.Driver.Rules); i++ {
		if run.Tool.Driver.Rules[i-1].ID >= run.Tool.Driver.Rules[i].ID {
			t.Fatal("rules are sorted, so the same findings give the same document")
		}
	}
	if len(run.Results) != 4 {
		t.Fatalf("every finding is a result: %d", len(run.Results))
	}
	for _, r := range run.Results {
		if run.Tool.Driver.Rules[r.RuleIndex].ID != r.RuleID {
			t.Errorf("ruleIndex %d does not point at %s", r.RuleIndex, r.RuleID)
		}
		if r.Message.Text == "" || len(r.Locations) != 1 || r.Locations[0].PhysicalLocation.ArtifactLocation.URI == "" {
			t.Errorf("result %s needs a message and a location", r.RuleID)
		}
		if r.PartialFingerprints["unveilrFindingId/v1"] == "" {
			t.Errorf("result %s needs its stable id as a fingerprint", r.RuleID)
		}
	}
}

func TestLocationsAndLevels(t *testing.T) {
	raw, _ := Encode(Tool{Name: "t"}, findings())
	var d doc
	_ = json.Unmarshal(raw, &d)
	results := d.Runs[0].Results
	home := results[0].Locations[0].PhysicalLocation.ArtifactLocation
	if home.URI != ".codex/config.toml" || home.URIBaseID != "HOME" || results[0].Level != "error" {
		t.Fatalf("a home file is relative to HOME, never the user's absolute path: %+v %s", home, results[0].Level)
	}
	project := results[1].Locations[0].PhysicalLocation
	if project.ArtifactLocation.URI != ".claude/settings.json" || project.ArtifactLocation.URIBaseID != "" || project.Region == nil || project.Region.StartLine != 3 {
		t.Fatalf("a project file keeps its relative path and line: %+v", project)
	}
	system := results[2].Locations[0].PhysicalLocation.ArtifactLocation.URI
	if system != "file:///etc/claude-code/managed%20settings.json" || results[2].Level != "note" {
		t.Fatalf("an absolute path is an escaped file URI: %s %s", system, results[2].Level)
	}
	if Level("medium") != "warning" || Level("info") != "note" || Level("CRITICAL") != "error" {
		t.Fatal("level mapping")
	}
}

func TestNoFindingsIsStillAValidRun(t *testing.T) {
	raw, err := Encode(Tool{Name: "t"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var d doc
	if err := json.Unmarshal(raw, &d); err != nil || d.Runs[0].Results == nil {
		t.Fatalf("an empty scan must still be a run with an empty results array: %s", raw)
	}
}
