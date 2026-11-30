// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	agentDiscovery "go.unveilr.ai/guard/internal/discovery/agent"
	mcpdiscovery "go.unveilr.ai/guard/internal/discovery/mcp"
	"go.unveilr.ai/guard/pkg/schema"
)

func TestPolicyInitWritesThePackWhenTheNameComesFirst(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.yaml")
	if got := cmdPolicyInit([]string{"read-only-coding", "-o", path}); got != 0 {
		t.Fatalf("exit %d", got)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "name: read-only-coding") {
		t.Fatalf("wrote %s", body)
	}
}

func TestRepoNamespaceUsesTheExistingScanner(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := cmdRepo([]string{"scan", dir, "--fail-on", "none"}); got != 0 {
		t.Fatalf("unveilr repo scan exit = %d", got)
	}
	if got := cmdRepo(nil); got != 2 {
		t.Fatalf("missing repo verb exit = %d, want 2", got)
	}
}

func TestDiscoveryResultUsesTheSharedVersionedContract(t *testing.T) {
	when := time.Date(2026, 8, 9, 12, 0, 0, 0, time.UTC)
	result := buildDiscoveryResult(
		[]agentDiscovery.Agent{{Name: "cursor", Evidence: "binary:cursor"}},
		[]mcpdiscovery.Server{{Name: "fs", Source: "project", Transport: "stdio", Command: "npx"}},
		when,
	)
	if result.APIVersion != schema.APIVersion || result.Kind != schema.KindDiscovery {
		t.Fatalf("discovery contract = %q/%q", result.APIVersion, result.Kind)
	}
	if result.ObservedAt != "2026-08-09T12:00:00Z" {
		t.Fatalf("observedAt = %q", result.ObservedAt)
	}
	if len(result.Agents) != 1 || len(result.MCPServers) != 1 {
		t.Fatalf("discovery data lost: %+v", result)
	}
}
