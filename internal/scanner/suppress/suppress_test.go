// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package suppress

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAMisspelledExpiryIsAnError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.yaml")
	for body, ok := range map[string]bool{
		"suppressions:\n  - {rule: R, path: a, reason: x, expires: 2020-01-01}\n": true,
		"suppressions:\n  - {rule: R, path: a, reason: x, expire: 2020-01-01}\n":  false,
		"": true,
	} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); (err == nil) != ok {
			t.Errorf("%q: %v", body, err)
		}
	}
}
