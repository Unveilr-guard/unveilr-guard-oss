// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"path/filepath"
	"testing"
)

func TestDemoBlocksWithoutExecutingAndVerifiesEvidence(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "demo-evidence.jsonl")
	result, err := runDemo(path)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Decision.Blocked {
		t.Fatal("demo did not block its deliberately forbidden call")
	}
	if result.Evidence.Records != 1 || result.Evidence.LastHash == "" {
		t.Fatalf("demo did not produce verifiable evidence: %+v", result.Evidence)
	}
	if result.EvidencePath != path {
		t.Fatalf("evidence path = %q, want %q", result.EvidencePath, path)
	}
}

func TestShortHash(t *testing.T) {
	t.Parallel()
	if got := shortHash("1234567890abcdef"); got != "1234567890ab…" {
		t.Fatalf("shortHash = %q", got)
	}
}
