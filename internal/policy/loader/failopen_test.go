// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package loader

import (
	"os"
	"path/filepath"
	"testing"
)

const onePolicy = `apiVersion: guard.unveilr.ai/v1alpha1
kind: Policy
metadata: {name: a}
spec:
  rules:
    - {id: r, match: {action.name: shell}, effect: deny}
`

func TestASecondDocumentIsNotSilentlyIgnored(t *testing.T) {
	file := filepath.Join(t.TempDir(), "p.yaml")
	if err := os.WriteFile(file, []byte(onePolicy+"---\n"+onePolicy), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load([]string{file}); err == nil {
		t.Fatal("the second policy in the file never applies, and nothing said so")
	}
	if err := os.WriteFile(file, []byte("---\n"+onePolicy+"---\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load([]string{file}); err != nil {
		t.Fatalf("a trailing separator is harmless: %v", err)
	}
}

func TestANamedDirectoryWithoutPoliciesIsAnError(t *testing.T) {
	if _, err := Load([]string{t.TempDir()}); err == nil {
		t.Fatal("an operator who names a policy directory must hear that it holds none")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := os.MkdirAll(filepath.Join(home, ".unveilr", "policies"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(DiscoverDefaults()); err != nil {
		t.Fatalf("an empty default directory is a normal first run: %v", err)
	}
}
