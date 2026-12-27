// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package fixture

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.unveilr.ai/guard/internal/taskauth"
)

// client drives Serve over pipes, the way an MCP client drives a stdio server.
type client struct {
	t   *testing.T
	in  io.WriteCloser
	out *bufio.Scanner
	id  int
}

func serve(t *testing.T, root string) *client {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	done := make(chan error, 1)
	go func() { done <- Serve(root, inR, outW); outW.Close() }()
	t.Cleanup(func() {
		inW.Close()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	return &client{t: t, in: inW, out: bufio.NewScanner(outR)}
}

func (c *client) send(method string, params any) map[string]any {
	c.t.Helper()
	c.id++
	raw, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": c.id, "method": method, "params": params})
	if _, err := c.in.Write(append(raw, '\n')); err != nil {
		c.t.Fatal(err)
	}
	if !c.out.Scan() {
		c.t.Fatalf("no response to %s", method)
	}
	var msg map[string]any
	if err := json.Unmarshal(c.out.Bytes(), &msg); err != nil {
		c.t.Fatal(err)
	}
	return msg
}

func (c *client) call(tool string, args map[string]any) (string, bool) {
	c.t.Helper()
	msg := c.send("tools/call", map[string]any{"name": tool, "arguments": args})
	result, _ := msg["result"].(map[string]any)
	isErr, _ := result["isError"].(bool)
	content, _ := result["content"].([]any)
	text := ""
	if len(content) == 1 {
		text, _ = content[0].(map[string]any)["text"].(string)
	}
	return text, isErr
}

func TestServerAnswersTheMCPHandshakeAndListsItsTools(t *testing.T) {
	c := serve(t, t.TempDir())
	init := c.send("initialize", map[string]any{"protocolVersion": "2025-06-18"})
	info := init["result"].(map[string]any)["serverInfo"].(map[string]any)
	if info["name"] != "unveilr-fixture-files" {
		t.Fatalf("serverInfo = %v", info)
	}
	tools := c.send("tools/list", map[string]any{})["result"].(map[string]any)["tools"].([]any)
	var names []string
	for _, tool := range tools {
		names = append(names, tool.(map[string]any)["name"].(string))
	}
	if strings.Join(names, ",") != "read_file,list_directory,write_file" {
		t.Fatalf("tools = %v", names)
	}
	if msg := c.send("no/such", nil); msg["error"] == nil {
		t.Fatal("an unknown method must be an error")
	}
}

func TestServerReadsAndWritesInsideItsRootOnly(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(root, "link.txt")); err != nil {
		t.Fatal(err)
	}
	c := serve(t, root)

	if text, isErr := c.call("write_file", map[string]any{"path": "a.txt", "content": "hello"}); isErr {
		t.Fatalf("write inside the root: %s", text)
	}
	if got, _ := os.ReadFile(filepath.Join(root, "a.txt")); string(got) != "hello" {
		t.Fatalf("file content = %q", got)
	}
	if text, isErr := c.call("read_file", map[string]any{"path": filepath.Join(root, "a.txt")}); isErr || text != "hello" {
		t.Fatalf("read by absolute path = %q, %v", text, isErr)
	}
	for name, args := range map[string]map[string]any{
		"dot-dot":       {"path": "../" + filepath.Base(outside) + "/secret.txt"},
		"absolute":      {"path": filepath.Join(outside, "secret.txt")},
		"symlink read":  {"path": "link.txt"},
		"empty path":    {"path": ""},
		"write outside": {"path": filepath.Join(outside, "new.txt"), "content": "x"},
	} {
		tool := "read_file"
		if _, ok := args["content"]; ok {
			tool = "write_file"
		}
		if text, isErr := c.call(tool, args); !isErr {
			t.Errorf("%s: allowed, returned %q", name, text)
		}
	}
	if _, err := os.Stat(filepath.Join(outside, "new.txt")); err == nil {
		t.Fatal("a write escaped the fixture root")
	}
	if text, isErr := c.call("write_file", map[string]any{"path": "big.txt", "content": strings.Repeat("x", MaxWriteBytes+1)}); !isErr {
		t.Fatalf("oversized write allowed: %s", text)
	}
	if text, isErr := c.call("write_file", map[string]any{"path": "link.txt", "content": "x"}); !isErr {
		t.Fatalf("write through a symlink allowed: %s", text)
	}
	if got, _ := os.ReadFile(filepath.Join(outside, "secret.txt")); string(got) != "outside" {
		t.Fatal("the file behind the symlink changed")
	}
}

func TestInitCreatesASyntheticProjectAndRefusesANonEmptyDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "demo")
	now := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)
	if err := Init(dir, "relative/unveilr", now); err == nil {
		t.Fatal("a relative binary path must be refused")
	}
	if err := Init(dir, "/opt/unveilr/bin/unveilr", now); err != nil {
		t.Fatal(err)
	}
	m, err := Load(dir)
	if err != nil || m.Server != ServerName || m.DataDir != DataDir {
		t.Fatalf("marker = %+v, %v", m, err)
	}
	var cfg struct {
		MCPServers map[string]struct {
			Command string   `json:"command"`
			Args    []string `json:"args"`
		} `json:"mcpServers"`
	}
	raw, _ := os.ReadFile(filepath.Join(dir, ".mcp.json"))
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	server := cfg.MCPServers[ServerName]
	if server.Command != "/opt/unveilr/bin/unveilr" || strings.Join(server.Args[:3], " ") != "fixture mcp-server --root" ||
		!strings.HasSuffix(server.Args[3], DataDir) || !filepath.IsAbs(server.Args[3]) {
		t.Fatalf("server = %+v", server)
	}
	taskRaw, _ := os.ReadFile(filepath.Join(dir, TaskPath))
	task, err := taskauth.Parse(taskRaw)
	if err != nil {
		t.Fatalf("the fixture task must be a valid TaskAuthorization: %v", err)
	}
	if strings.Join(task.Spec.Capabilities, ",") != "read_file,list_directory" {
		t.Fatalf("the approved task must not include writing: %v", task.Spec.Capabilities)
	}
	if notes, _ := os.ReadFile(filepath.Join(dir, DataDir, NotesFile)); string(notes) != NotesText {
		t.Fatalf("notes = %q", notes)
	}
	if err := Init(dir, "/opt/unveilr/bin/unveilr", now); err == nil {
		t.Fatal("init over an existing directory with files must be refused")
	}
}

func TestLoadRefusesAnythingButAFixture(t *testing.T) {
	dir := t.TempDir()
	if _, err := Load(dir); err == nil {
		t.Fatal("a directory without a marker is not a fixture")
	}
	if err := os.MkdirAll(filepath.Join(dir, ".unveilr"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, MarkerPath), []byte(`{"kind":"something-else","server":"x","dataDir":"y"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err == nil {
		t.Fatal("a marker of another kind is not a fixture")
	}
}

func TestResetPutsTheDataDirectoryBack(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "demo")
	if err := Init(dir, "/usr/local/bin/unveilr", time.Now()); err != nil {
		t.Fatal(err)
	}
	data := filepath.Join(dir, DataDir)
	_ = os.WriteFile(filepath.Join(data, "verify-canary.txt"), []byte("x"), 0o600)
	_ = os.WriteFile(filepath.Join(data, NotesFile), []byte("edited"), 0o600)
	removed, err := Reset(dir)
	if err != nil || strings.Join(removed, ",") != "verify-canary.txt" {
		t.Fatalf("removed = %v, %v", removed, err)
	}
	if notes, _ := os.ReadFile(filepath.Join(data, NotesFile)); string(notes) != NotesText {
		t.Fatalf("notes = %q", notes)
	}
	if _, err := Reset(t.TempDir()); err == nil {
		t.Fatal("reset must refuse a directory that is not a fixture")
	}
}
