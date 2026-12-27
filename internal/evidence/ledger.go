// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

// Package evidence stores local, append-only, hash-chained evidence records.
package evidence

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	mcpdiscovery "go.unveilr.ai/guard/internal/discovery/mcp"
	"go.unveilr.ai/guard/pkg/schema"
)

const recordSchemaVersion = 1

const (
	lockRetryInterval = 10 * time.Millisecond
	lockTimeout       = 5 * time.Second
	staleLockAge      = 30 * time.Second
)

// Record wraps a public EvidenceEvent with local ledger chain metadata.
type Record struct {
	SchemaVersion int                  `json:"schemaVersion"`
	Sequence      uint64               `json:"sequence"`
	PreviousHash  string               `json:"previousHash,omitempty"`
	Event         schema.EvidenceEvent `json:"event"`
	Hash          string               `json:"hash"`
}

// Summary is returned by verification and is safe to print.
type Summary struct {
	Records  uint64 `json:"records"`
	LastHash string `json:"lastHash,omitempty"`
}

// Ledger is one process's append handle. Append is serialized within the
// process; opening an existing ledger verifies it before adding another link.
type Ledger struct {
	path     string
	mu       sync.Mutex
	sequence uint64
	lastHash string
}

// Open creates or verifies a ledger. The containing directory and file are
// private to the current user because evidence can still contain metadata.
func Open(path string) (*Ledger, error) {
	if path == "" {
		return nil, errors.New("evidence path is empty")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create evidence directory: %w", err)
	}
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("evidence ledger must not be a symbolic link")
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open evidence ledger: %w", err)
	}
	if err := file.Close(); err != nil {
		return nil, fmt.Errorf("close evidence ledger: %w", err)
	}
	_ = os.Chmod(path, 0o600)

	summary, err := Verify(path)
	if err != nil {
		return nil, err
	}
	return &Ledger{path: path, sequence: summary.Records, lastHash: summary.LastHash}, nil
}

// Path returns the ledger location for diagnostics.
func (l *Ledger) Path() string { return l.path }

// Append adds one hash-chained JSON record and syncs it before returning.
func (l *Ledger) Append(event schema.EvidenceEvent) (Record, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	release, err := acquireLock(l.path + ".lock")
	if err != nil {
		return Record{}, err
	}
	defer release()

	// Re-read the head under the cross-process lock. Multiple MCP proxy
	// processes commonly share the default ledger; cached sequence state alone
	// would let both write the same next sequence and corrupt the chain.
	summary, err := Verify(l.path)
	if err != nil {
		return Record{}, err
	}
	l.sequence = summary.Records
	l.lastHash = summary.LastHash

	event, err = storable(event)
	if err != nil {
		return Record{}, err
	}
	record := Record{
		SchemaVersion: recordSchemaVersion,
		Sequence:      l.sequence + 1,
		PreviousHash:  l.lastHash,
		Event:         event,
	}
	hash, err := recordHash(record)
	if err != nil {
		return Record{}, err
	}
	record.Hash = hash
	line, err := json.Marshal(record)
	if err != nil {
		return Record{}, fmt.Errorf("encode evidence record: %w", err)
	}

	file, err := os.OpenFile(l.path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return Record{}, fmt.Errorf("append evidence ledger: %w", err)
	}
	defer file.Close()
	if _, err := file.Write(append(line, '\n')); err != nil {
		return Record{}, fmt.Errorf("write evidence ledger: %w", err)
	}
	if err := file.Sync(); err != nil {
		return Record{}, fmt.Errorf("sync evidence ledger: %w", err)
	}

	l.sequence = record.Sequence
	l.lastHash = record.Hash
	return record, nil
}

// Verify checks the full sequence, previous-hash links, and record hashes.
func Verify(path string) (Summary, error) {
	file, err := os.Open(path)
	if err != nil {
		return Summary{}, fmt.Errorf("open evidence ledger: %w", err)
	}
	defer file.Close()

	var summary Summary
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 8*1024*1024)
	lineNumber := 0
	for scanner.Scan() {
		lineNumber++
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var record Record
		if err := json.Unmarshal(scanner.Bytes(), &record); err != nil {
			return Summary{}, fmt.Errorf("evidence line %d: decode: %w", lineNumber, err)
		}
		if record.SchemaVersion != recordSchemaVersion {
			return Summary{}, fmt.Errorf("evidence line %d: unsupported schema version %d", lineNumber, record.SchemaVersion)
		}
		if record.Sequence != summary.Records+1 {
			return Summary{}, fmt.Errorf("evidence line %d: sequence %d follows %d", lineNumber, record.Sequence, summary.Records)
		}
		if record.PreviousHash != summary.LastHash {
			return Summary{}, fmt.Errorf("evidence line %d: previous hash does not match", lineNumber)
		}
		want, err := recordHash(record)
		if err != nil {
			return Summary{}, fmt.Errorf("evidence line %d: %w", lineNumber, err)
		}
		if record.Hash != want {
			return Summary{}, fmt.Errorf("evidence line %d: hash does not match", lineNumber)
		}
		// The hash covers the decoded record. Added or repeated keys vanish in decoding,
		// so the line itself must be exactly what Append wrote.
		if written, err := json.Marshal(record); err != nil || !bytes.Equal(written, line) {
			return Summary{}, fmt.Errorf("evidence line %d: holds data the hash does not cover", lineNumber)
		}
		summary.Records = record.Sequence
		summary.LastHash = record.Hash
	}
	if err := scanner.Err(); err != nil && !errors.Is(err, io.EOF) {
		return Summary{}, fmt.Errorf("read evidence ledger: %w", err)
	}
	return summary, nil
}

// maxEventSize is far below the longest line Verify reads. One longer line would make
// the whole ledger unreadable and stop every later record.
const maxEventSize = 1 << 20

// storable returns the event as it can be kept: without credentials in its URL, short
// enough to read back, and equal to what decoding its JSON gives, so its hash verifies.
func storable(event schema.EvidenceEvent) (schema.EvidenceEvent, error) {
	if raw, ok := event.Intent.Context["url"].(string); ok {
		clean := make(map[string]any, len(event.Intent.Context))
		for key, value := range event.Intent.Context {
			clean[key] = value
		}
		clean["url"] = mcpdiscovery.RedactURL(raw)
		event.Intent.Context = clean
	}
	data, err := json.Marshal(event)
	if err != nil {
		return event, fmt.Errorf("encode evidence event: %w", err)
	}
	if len(data) > maxEventSize {
		event.Intent.Context = map[string]any{"truncated": true}
		event.Intent.Action.Name = short(event.Intent.Action.Name)
		event.Decision.Reason = short(event.Decision.Reason)
		event.Execution.Detail = short(event.Execution.Detail)
		if data, err = json.Marshal(event); err != nil {
			return event, fmt.Errorf("encode evidence event: %w", err)
		}
		if len(data) > maxEventSize {
			return event, errors.New("the evidence event is too large to record")
		}
	}
	var stored schema.EvidenceEvent
	if err := json.Unmarshal(data, &stored); err != nil {
		return event, fmt.Errorf("decode evidence event: %w", err)
	}
	return stored, nil
}

func short(s string) string {
	const limit = 1024
	if len(s) <= limit {
		return s
	}
	return strings.ToValidUTF8(s[:limit], "") + "... (truncated)"
}

func recordHash(record Record) (string, error) {
	record.Hash = ""
	canonical, err := json.Marshal(record)
	if err != nil {
		return "", fmt.Errorf("encode evidence hash input: %w", err)
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

func acquireLock(path string) (func(), error) {
	deadline := time.Now().Add(lockTimeout)
	for {
		file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			_, _ = fmt.Fprintf(file, "%d\n", os.Getpid())
			_ = file.Close()
			return func() { _ = os.Remove(path) }, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("acquire evidence lock: %w", err)
		}
		if info, statErr := os.Stat(path); statErr == nil && time.Since(info.ModTime()) > staleLockAge {
			_ = os.Remove(path)
			continue
		}
		if time.Now().After(deadline) {
			return nil, errors.New("timed out waiting for another evidence writer")
		}
		time.Sleep(lockRetryInterval)
	}
}

// ReadRecords returns the records with a sequence greater than after, in order.
// A missing ledger has no records. It does not verify the chain; Verify does.
func ReadRecords(path string, after uint64) ([]Record, error) {
	file, err := os.Open(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	sc := bufio.NewScanner(file)
	sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
	var out []Record
	for sc.Scan() {
		var rec Record
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
			return out, fmt.Errorf("malformed evidence record: %w", err)
		}
		if rec.Sequence > after {
			out = append(out, rec)
		}
	}
	return out, sc.Err()
}

// LastSequence is the sequence of the newest record, or 0 for an empty ledger.
func LastSequence(path string) (uint64, error) {
	records, err := ReadRecords(path, 0)
	if err != nil || len(records) == 0 {
		return 0, err
	}
	return records[len(records)-1].Sequence, nil
}
