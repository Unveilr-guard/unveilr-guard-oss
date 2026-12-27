// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package evidence

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.unveilr.ai/guard/pkg/schema"
)

func TestVerifyRejectsFieldsTheHashDoesNotCover(t *testing.T) {
	path := filepath.Join(t.TempDir(), "e.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append(schema.EvidenceEvent{EventID: "evt_1", Execution: schema.EvidenceExecution{Status: "blocked", Detail: "a<b"}}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	for name, edit := range map[string]string{
		"added field":     strings.Replace(string(raw), `{`, `{"approvedBy":"ciso",`, 1),
		"shadowed status": strings.Replace(string(raw), `"status":"blocked"`, `"status":"allowed","status":"blocked"`, 1),
	} {
		if err := os.WriteFile(path, []byte(edit), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Verify(path); err == nil {
			t.Errorf("%s: an edited ledger verified", name)
		}
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(path); err != nil {
		t.Fatalf("the untouched ledger: %v", err)
	}
}
