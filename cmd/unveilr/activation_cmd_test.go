// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"errors"
	"flag"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	mcpadapter "go.unveilr.ai/guard/internal/adapters/mcp"
	"go.unveilr.ai/guard/internal/config"
	"go.unveilr.ai/guard/internal/evidence"
	"go.unveilr.ai/guard/internal/fixture"
	"go.unveilr.ai/guard/internal/protect"
)

// ACT-03: discovery reads the fixture configuration without changing a file,
// starting a server, resolving a credential or sending anything.
func TestRepoScanIsReadOnlyAndRedacts(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "demo")
	if err := fixture.Init(dir, "/usr/local/bin/unveilr", time.Now()); err != nil {
		t.Fatal(err)
	}
	ran := filepath.Join(root, "server-ran")
	script := filepath.Join(root, "server.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\ntouch "+ran+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, ".mcp.json"))
	var doc map[string]map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	doc["mcpServers"]["docs"] = map[string]any{
		"command": "npx",
		"args":    []any{"-y", "@modelcontextprotocol/server-filesystem", "--api-key", "sk-live-0123456789abcdef", "."},
		"env":     map[string]any{"DOCS_TOKEN": "${DOCS_TOKEN}", "STATIC_SECRET": "xoxb-1234567890-abcdefghij"},
	}
	doc["mcpServers"]["runs-a-script"] = map[string]any{"command": script}
	edited, _ := json.MarshalIndent(doc, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, ".mcp.json"), edited, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DOCS_TOKEN", "resolved-token-value-should-never-appear")

	before := treeState(t, root)
	result, err := runInspectScan(dir)
	if err != nil {
		t.Fatal(err)
	}
	if after := treeState(t, root); after != before {
		t.Fatal("repo scan changed a file under the project")
	}
	if _, err := os.Stat(ran); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("repo scan ran a configured server")
	}
	out, _ := json.Marshal(result)
	for _, secret := range []string{"sk-live-0123456789abcdef", "xoxb-1234567890-abcdefghij", "resolved-token-value-should-never-appear"} {
		if strings.Contains(string(out), secret) {
			t.Fatalf("scan output contains %q", secret)
		}
	}
	var rules []string
	for _, f := range result.Findings {
		if f.Authority != nil {
			rules = append(rules, f.Rule+":"+f.Authority.Server)
		}
	}
	if strings.Join(rules, ",") != "UVR-1206:docs,UVR-1206:workspace-files" {
		t.Fatalf("authority findings = %v", rules)
	}
}

func treeState(t *testing.T, root string) string {
	t.Helper()
	var b strings.Builder
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, _ := d.Info()
		b.WriteString(path + " " + info.Mode().String() + " " + info.ModTime().String())
		if !d.IsDir() {
			raw, _ := os.ReadFile(path)
			b.Write(raw)
		}
		b.WriteByte('\n')
		return nil
	})
	return b.String()
}

func TestProtectErrorsMapToDistinctExitCodes(t *testing.T) {
	for err, want := range map[error]int{
		protect.ErrNoFinding:     exitUnsupported,
		protect.ErrNothingToUndo: exitUnsupported,
		protect.ErrNotApproved:   exitNotApplied,
		protect.ErrNotConfirmed:  exitNotApplied,
		protect.ErrPreviewStale:  exitNotApplied,
		protect.ErrConflict:      exitNotApplied,
		errors.New("disk full"):  1,
	} {
		if got := protectError("test", err); got != want {
			t.Errorf("%v: exit %d, want %d", err, got, want)
		}
	}
}

func TestVerifyOutsideAFixtureIsUnsupported(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	cfg := config.Config{EvidencePath: filepath.Join(t.TempDir(), "e.jsonl")}
	if code := cmdVerify(cfg, []string{t.TempDir()}); code != exitUnsupported {
		t.Fatalf("exit = %d", code)
	}
	if code := cmdVerify(cfg, []string{"compare", t.TempDir()}); code != exitUnknown {
		t.Fatalf("compare with nothing recorded: exit = %d", code)
	}
	if code := cmdProtect(cfg, []string{"preview", t.TempDir()}); code != exitUnsupported {
		t.Fatalf("preview without .mcp.json: exit = %d", code)
	}
}

func TestPathMayComeBeforeOrAfterFlags(t *testing.T) {
	for _, args := range [][]string{{"demo", "--yes", "--server", "s"}, {"--yes", "--server", "s", "demo"}, {"--yes", "demo", "--server", "s"}} {
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		yes := fs.Bool("yes", false, "")
		server := fs.String("server", "", "")
		if err := parse(fs, args); err != nil || !*yes || *server != "s" || fs.NArg() != 1 || fs.Arg(0) != "demo" {
			t.Errorf("%v: yes=%v server=%q args=%v err=%v", args, *yes, *server, fs.Args(), err)
		}
	}
}

// A task-bound proxy records the task's agent. It used to record
// unattributed-local-agent, because the tightener changed only its own copy.
func TestATaskBoundProxyRecordsTheTasksAgent(t *testing.T) {
	task := filepath.Join(t.TempDir(), "task.yaml")
	if err := os.WriteFile(task, []byte(`apiVersion: guard.unveilr.ai/v1alpha1
kind: TaskAuthorization
metadata: {id: t1}
spec:
  agentId: claude-code
  sessionId: s1
  expiresAt: 2099-01-01T00:00:00Z
  capabilities: [read_file]
`), 0o644); err != nil {
		t.Fatal(err)
	}
	ledger, err := evidence.Open(filepath.Join(t.TempDir(), "e.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	p := mcpadapter.New(config.Config{FilesystemAllowlist: []string{"/tmp"}}, "", nil, ledger)
	if err := bindTask(p, task, "", "", ""); err != nil {
		t.Fatal(err)
	}
	if p.AgentID != "claude-code" {
		t.Fatalf("agent = %q", p.AgentID)
	}
	if err := bindTask(p, task, "", "cursor", ""); err != nil || p.AgentID != "cursor" {
		t.Fatalf("an explicit --agent is what is claimed, and the task check then rejects it: %q %v", p.AgentID, err)
	}
}

func TestFixtureCommandsSpeakJSON(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "demo")
	out := captureStdout(t, func() {
		if code := cmdFixture([]string{"init", dir, "--json"}); code != exitOK {
			t.Fatalf("init exit %d", code)
		}
	})
	var created map[string]any
	if err := json.Unmarshal([]byte(out), &created); err != nil || created["status"] != "CREATED" || created["server"] != fixture.ServerName {
		t.Fatalf("init JSON = %q, %v", out, err)
	}
	_ = os.WriteFile(filepath.Join(dir, fixture.DataDir, "stray.txt"), []byte("x"), 0o600)
	out = captureStdout(t, func() {
		if code := cmdFixture([]string{"reset", "--json", dir}); code != exitOK {
			t.Fatalf("reset exit %d", code)
		}
	})
	var reset struct {
		Status  string   `json:"status"`
		Removed []string `json:"removed"`
	}
	if err := json.Unmarshal([]byte(out), &reset); err != nil || reset.Status != "RESET" || strings.Join(reset.Removed, ",") != "stray.txt" {
		t.Fatalf("reset JSON = %q, %v", out, err)
	}
}

// captureStdout runs fn with os.Stdout sent to a pipe and returns what it wrote.
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Stdout
	os.Stdout = w
	done := make(chan []byte)
	go func() { b, _ := io.ReadAll(r); done <- b }()
	defer func() { os.Stdout = saved }()
	fn()
	w.Close()
	os.Stdout = saved
	return string(<-done)
}
