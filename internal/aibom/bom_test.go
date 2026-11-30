// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package aibom

import (
	"strings"
	"testing"
	"time"

	"go.unveilr.ai/guard/internal/scanner/repo"
	"go.unveilr.ai/guard/pkg/schema"
)

func TestBuildIsDeterministicAndOmitsSecretValues(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	agents := []schema.DiscoveredAgent{{Name: "cursor", Evidence: "path:/tmp/cursor"}}
	findings := []repo.Finding{{Rule: "UVR-1003", File: "a.env", Confidence: "high", Evidence: "AKIA[REDACTED]"}}
	first := Build(agents, nil, findings, at)
	second := Build(agents, nil, findings, at)
	if first.ContentHash != second.ContentHash || first.ContentHash == "" {
		t.Fatalf("hash %q / %q", first.ContentHash, second.ContentHash)
	}
	raw := Markdown(first)
	if strings.Contains(raw, "AKIAIOSFODNN7EXAMPLE") {
		t.Fatal("markdown contained a secret")
	}
	extra := Build(append(agents, schema.DiscoveredAgent{Name: "claude-code", Evidence: "binary:claude"}), nil, findings, at)
	diff := Compare(first, extra)
	if len(diff.Added) != 1 {
		t.Fatalf("added %#v", diff.Added)
	}
}
