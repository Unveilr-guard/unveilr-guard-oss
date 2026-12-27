// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestABrokenConfigFileIsReported(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := Load().Err; err != nil {
		t.Fatalf("no file is a normal first run: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".unveilr"), 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(home, ".unveilr", "config.json")
	for raw, bad := range map[string]bool{
		`{"policyPaths":["p.yaml"],}`:        true, // the comma used to drop every setting
		`{"policyPaths":"p.yaml"}`:           true,
		`{"apiUrl":"https://h","token":"t"}`: false, // the enterprise CLI keeps its settings here too
		`{"policyPaths":["p.yaml"]}`:         false,
		`{"filesystemAllowlist":["./a"]}`:    false,
	} {
		if err := os.WriteFile(file, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := Load().Err; (err != nil) != bad {
			t.Errorf("%s: %v", raw, err)
		}
	}
}
