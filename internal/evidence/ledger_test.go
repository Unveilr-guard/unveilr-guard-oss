// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package evidence_test

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"go.unveilr.ai/guard/internal/evidence"
	"go.unveilr.ai/guard/pkg/schema"
)

func event(id string) schema.EvidenceEvent {
	return schema.EvidenceEvent{
		APIVersion: schema.APIVersion,
		Kind:       schema.KindEvidenceEvent,
		EventID:    id,
		Timestamp:  "2026-08-08T00:00:00Z",
		Intent: schema.ActionIntent{
			APIVersion: schema.APIVersion,
			Kind:       schema.KindActionIntent,
			ID:         "act_12345678",
			Timestamp:  "2026-08-08T00:00:00Z",
			Agent:      schema.Agent{ID: "local-agent"},
			Action:     schema.Action{Type: schema.ActionMCPTool, Name: "read_file"},
		},
		Decision: schema.Decision{
			APIVersion:       schema.APIVersion,
			Kind:             schema.KindDecision,
			IntentID:         "act_12345678",
			Timestamp:        "2026-08-08T00:00:00Z",
			Effect:           schema.EffectDeny,
			SupportedLocally: true,
			Engine:           schema.Engine{Name: "test", Version: "test"},
		},
		Adapter:   schema.EvidenceAdapter{Name: "mcp", Authoritative: true},
		Execution: schema.EvidenceExecution{Status: schema.ExecutionBlocked},
	}
}

func TestAppendAndVerifyHashChain(t *testing.T) {
	t.Parallel()
	path := t.TempDir() + "/evidence.jsonl"
	ledger, err := evidence.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	first, err := ledger.Append(event("evt_12345678"))
	if err != nil {
		t.Fatal(err)
	}
	second, err := ledger.Append(event("evt_abcdefgh"))
	if err != nil {
		t.Fatal(err)
	}
	if second.PreviousHash != first.Hash {
		t.Fatal("second record is not linked to the first")
	}
	summary, err := evidence.Verify(path)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Records != 2 || summary.LastHash != second.Hash {
		t.Fatalf("unexpected summary: %+v", summary)
	}
}

func TestVerifyDetectsTampering(t *testing.T) {
	t.Parallel()
	path := t.TempDir() + "/evidence.jsonl"
	ledger, err := evidence.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ledger.Append(event("evt_12345678")); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(raw), "read_file", "delete_file", 1)
	if err := os.WriteFile(path, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := evidence.Verify(path); err == nil {
		t.Fatal("tampered evidence was accepted")
	}
}

func TestOpenRejectsTamperedExistingLedger(t *testing.T) {
	t.Parallel()
	path := t.TempDir() + "/evidence.jsonl"
	if err := os.WriteFile(path, []byte("not-json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := evidence.Open(path); err == nil {
		t.Fatal("invalid existing ledger was accepted")
	}
}

func TestConcurrentLedgerHandlesShareOneValidChain(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "evidence.jsonl")
	first, err := evidence.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	second, err := evidence.Open(path)
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	errors := make(chan error, 20)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ledger := first
			if i%2 == 1 {
				ledger = second
			}
			_, err := ledger.Append(event("evt_concurrent" + string(rune('A'+i))))
			errors <- err
		}(i)
	}
	wg.Wait()
	close(errors)
	for err := range errors {
		if err != nil {
			t.Fatal(err)
		}
	}
	summary, err := evidence.Verify(path)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Records != 20 {
		t.Fatalf("records = %d, want 20", summary.Records)
	}
}

func TestOpenRejectsSymlinkLedger(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation is privilege-dependent on Windows")
	}
	t.Parallel()
	dir := t.TempDir()
	target := filepath.Join(dir, "target.jsonl")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "evidence.jsonl")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := evidence.Open(link); err == nil {
		t.Fatal("symbolic-link evidence ledger was accepted")
	}
}
