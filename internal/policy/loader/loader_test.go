// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package loader_test

import (
	"os"
	"path/filepath"
	"testing"

	"go.unveilr.ai/guard/internal/policy/loader"
)

const validPolicy = `apiVersion: guard.unveilr.ai/v1alpha1
kind: Policy
metadata:
  name: protect-local
spec:
  rules:
    - id: deny-sensitive-read
      match:
        action.name: read_file
      effect: deny
`

func TestLoadDirectoryIsSortedAndValidated(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for _, name := range []string{"z.yaml", "a.yml"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(validPolicy), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "README.txt"), []byte("ignored"), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := loader.Load([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Policies) != 2 || len(got.Files) != 2 {
		t.Fatalf("loaded %d policies from %d files", len(got.Policies), len(got.Files))
	}
	if filepath.Base(got.Files[0]) != "a.yml" || filepath.Base(got.Files[1]) != "z.yaml" {
		t.Fatalf("files are not stable-sorted: %v", got.Files)
	}
}

func TestLoadRejectsFatalValidationProblems(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(path, []byte("kind: Policy\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loader.Load([]string{path}); err == nil {
		t.Fatal("invalid policy was accepted")
	}
}

func TestLoadRejectsMissingExplicitPath(t *testing.T) {
	t.Parallel()
	if _, err := loader.Load([]string{filepath.Join(t.TempDir(), "missing.yaml")}); err == nil {
		t.Fatal("missing explicit policy path was ignored")
	}
}
