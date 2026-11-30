// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestREADMEOnlyAdvertisesImplementedLocalTrustCommands(t *testing.T) {
	t.Parallel()
	path := filepath.Join("..", "..", "README.md")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	readme := string(raw)
	for _, required := range []string{
		"unveilr demo",
		"unveilr repo scan",
		"unveilr mcp discover",
		"unveilr mcp proxy --policy",
		"unveilr policy test --policy",
		"unveilr evidence verify",
	} {
		if !strings.Contains(readme, required) {
			t.Errorf("README is missing the implemented workflow %q", required)
		}
	}
	for _, phantom := range []string{
		"unveilr cloud sync",
		"telemetry.enabled",
	} {
		if strings.Contains(readme, phantom) {
			t.Errorf("README advertises unimplemented behavior %q", phantom)
		}
	}
}
