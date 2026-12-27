// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package mcp

import (
	"strings"
	"testing"
)

func TestCredentialsInsideURLsAreRedacted(t *testing.T) {
	args := RedactArgs([]string{"-y", "server-postgres", "postgresql://app:hunter2pw@db/x", "postgres://app:hunter2pw@db/x?sslmode=require",
		"--url=https://u:hunter2pw@h/mcp", "github_pat_hunter2pw", "https://example.com/mcp", "--dir=/srv/a"})
	joined := strings.Join(args, " ")
	if strings.Contains(joined, "hunter2pw") {
		t.Fatalf("leaked: %s", joined)
	}
	if !strings.Contains(joined, "db/x") || args[6] != "https://example.com/mcp" || args[7] != "--dir=/srv/a" {
		t.Fatalf("redacted too much: %s", joined)
	}
	if got := RedactURL("https://u:hunter2pw%zz@h/mcp"); strings.Contains(got, "hunter2pw") {
		t.Fatalf("a URL that does not parse leaked: %s", got)
	}
}
