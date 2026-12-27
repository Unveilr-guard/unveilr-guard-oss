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

// Every command the quickstart shows is one scripts/activation-quickstart.sh
// runs and checks, and the script runs nothing the quickstart does not show.
// Install commands (git, make, tar, sha256sum) are outside this check.
func TestQuickstartPublishesOnlyTestedCommands(t *testing.T) {
	t.Parallel()
	doc, err := os.ReadFile(filepath.Join("..", "..", "docs", "quickstart.md"))
	if err != nil {
		t.Fatal(err)
	}
	script, err := os.ReadFile(filepath.Join("..", "..", "scripts", "activation-quickstart.sh"))
	if err != nil {
		t.Fatal(err)
	}
	documented := map[string]bool{}
	for _, line := range strings.Split(string(doc), "\n") {
		if cmd, ok := strings.CutPrefix(line, "$ unveilr "); ok {
			cmd = strings.TrimSpace(strings.SplitN(cmd, "#", 2)[0])
			documented[strings.ReplaceAll(cmd, "<PREVIEW-ID>", `"$preview"`)] = true
		}
	}
	tested := map[string]bool{}
	for _, line := range strings.Split(string(script), "\n") {
		if _, cmd, ok := strings.Cut(line, ` -- "$bin" `); ok && strings.HasPrefix(line, "step ") {
			tested[strings.TrimSpace(cmd)] = true
		}
	}
	if len(tested) < 10 {
		t.Fatalf("found only %d steps in the script", len(tested))
	}
	for cmd := range documented {
		if !tested[cmd] {
			t.Errorf("docs/quickstart.md shows `unveilr %s`, which the quickstart script does not run", cmd)
		}
	}
	for cmd := range tested {
		if !documented[cmd] {
			t.Errorf("the quickstart script runs `unveilr %s`, which docs/quickstart.md does not show", cmd)
		}
	}
}
