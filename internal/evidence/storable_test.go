// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package evidence_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.unveilr.ai/guard/internal/evidence"
)

func TestTheLedgerKeepsNoCredentialFromAURL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "e.jsonl")
	l, err := evidence.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ev := event("evt_1")
	original := "https://user:pw12345@h.example/x?api_key=SECRET1&page=2#access_token=SECRET2"
	ev.Intent.Context = map[string]any{"url": original, "bad": "a\xffb", "big": uint64(12345678901234567890)}
	if _, err := l.Append(ev); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	for _, secret := range []string{"pw12345", "SECRET1", "SECRET2"} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("the ledger holds %s", secret)
		}
	}
	if !strings.Contains(string(raw), "h.example") {
		t.Error("the host was lost")
	}
	if ev.Intent.Context["url"] != original {
		t.Error("the caller's event was changed")
	}
	if _, err := evidence.Verify(path); err != nil {
		t.Fatalf("a record does not verify: %v", err)
	}
}
