// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package mcp

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.unveilr.ai/guard/pkg/policy"
	"go.unveilr.ai/guard/pkg/schema"
)

// send runs client lines through the proxy and returns what the server and the client received.
func send(t *testing.T, p *Proxy, lines ...string) (child, client string) {
	t.Helper()
	var toChild, toClient bytes.Buffer
	p.out = bufio.NewWriter(&toClient)
	p.clientToChild(strings.NewReader(strings.Join(lines, "\n")+"\n"), bufferCloser{&toChild})
	return toChild.String(), toClient.String()
}

// Every line here reaches some MCP server as a call to the denied tool.
func TestADeniedCallCannotBeHiddenInItsEncoding(t *testing.T) {
	call := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{}}}`
	for name, line := range map[string]string{
		"batch":                     `[` + call + `]`,
		"not strict JSON":           `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"x":NaN}}}`,
		"method key in other case":  `{"jsonrpc":"2.0","id":1,"Method":"tools/call","params":{"name":"read_file","arguments":{}}}`,
		"params key in other case":  `{"jsonrpc":"2.0","id":1,"method":"tools/call","Params":{"name":"read_file"},"params":{"name":"ok"}}`,
		"name key in other case":    `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ok","Name":"read_file"}}`,
		"name key in unicode case":  `{"jsonrpc":"2.0","id":1,"method":"tools/call","param\u017f":{"name":"read_file"},"params":{"name":"ok"}}`,
		"name is missing":           `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"arguments":{}}}`,
		"arguments are not a table": `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ok","arguments":"read_file"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			p, _ := testProxy(t, []policy.Policy{testPolicy(t, denyReadPolicy)}, []string{t.TempDir()})
			child, client := send(t, p, line)
			if child != "" {
				t.Fatalf("reached the server: %s", child)
			}
			if !strings.Contains(client, `"error"`) {
				t.Fatalf("the client was not told: %q", client)
			}
		})
	}
}

// Servers disagree on which duplicate wins, so the server must get the one that was checked.
func TestTheServerGetsTheMessageThatWasChecked(t *testing.T) {
	p, _ := testProxy(t, []policy.Policy{testPolicy(t, denyReadPolicy)}, []string{t.TempDir()})
	child, _ := send(t, p,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","method":"ping"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","name":"ok","arguments":{"n":12345678901234567890,"s":"a<b"}}}`)
	if strings.Contains(child, "read_file") || strings.Count(child, "tools/call") != 1 {
		t.Fatalf("a shadowed duplicate reached the server: %s", child)
	}
	if !strings.Contains(child, "12345678901234567890") || !strings.Contains(child, `a<b`) {
		t.Fatalf("values changed on the way: %s", child)
	}
}

func TestOrdinaryTrafficStillPasses(t *testing.T) {
	p, _ := testProxy(t, nil, []string{t.TempDir()})
	child, client := send(t, p, "", `{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":"a","method":"tools/list"}`, `{"jsonrpc":"2.0","id":3,"result":{"roots":[]}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"now"}}`)
	if strings.Count(child, "\n") != 4 || client != "" {
		t.Fatalf("server got %q, client got %q", child, client)
	}
}

func TestEveryPathArgumentIsHeldToTheAllowlist(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", filepath.Join(root, "home"))
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(root); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(cwd) }()
	in := filepath.Join(root, "a.txt")
	p, _ := testProxy(t, nil, []string{"./"})
	for name, tc := range map[string]struct {
		args    map[string]any
		allowed bool
	}{
		"inside":               {map[string]any{"path": in}, true},
		"inside, several":      {map[string]any{"paths": []any{in, "b.txt"}}, true},
		"inside, move":         {map[string]any{"source": in, "destination": "b.txt"}, true},
		"file URI inside":      {map[string]any{"path": "file://" + in}, true},
		"one of several":       {map[string]any{"paths": []any{in, "/etc/hosts"}}, false},
		"move destination":     {map[string]any{"source": in, "destination": "/etc/x"}, false},
		"move source":          {map[string]any{"source": "/etc/hosts", "destination": in}, false},
		"file_path":            {map[string]any{"file_path": "/etc/hosts"}, false},
		"filePath":             {map[string]any{"filePath": "/etc/hosts"}, false},
		"key in other case":    {map[string]any{"Path": "/etc/hosts"}, false},
		"shadowed by a second": {map[string]any{"path": in, "file_path": "/etc/hosts"}, false},
		"file URI outside":     {map[string]any{"path": "file:///etc/hosts"}, false},
		"another user's home":  {map[string]any{"path": "~root/x"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			if blocked, resp := p.enforce(toolCall("t", tc.args)); blocked == tc.allowed {
				t.Fatalf("blocked=%v %v", blocked, resp)
			}
		})
	}
	outside, _ := testProxy(t, nil, []string{filepath.Join(root, "work")})
	if blocked, _ := outside.enforce(toolCall("t", map[string]any{"path": "~/secret"})); !blocked {
		t.Fatal("~ was read as a folder name; servers expand it to the home directory")
	}
	t.Setenv("HOME", t.TempDir())
	if blocked, _ := p.enforce(toolCall("t", map[string]any{"path": "~/secret"})); !blocked {
		t.Fatal("~ outside the allowlist was allowed")
	}
}

func TestDotDotAfterALinkIsResolvedAsTheKernelDoes(t *testing.T) {
	root, elsewhere := t.TempDir(), t.TempDir()
	if err := os.Mkdir(filepath.Join(elsewhere, "deep"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(elsewhere, "deep"), filepath.Join(root, "link")); err != nil {
		t.Skip(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(elsewhere, "not-yet"), filepath.Join(root, "dangling")); err != nil {
		t.Fatal(err)
	}
	p, _ := testProxy(t, nil, []string{root})
	if p.pathAllowed(root + "/dangling") {
		t.Fatal("writing through a dangling link creates its target outside the allowlist")
	}
	if p.pathAllowed(root + "/link/../secret") {
		t.Fatal("link/../secret opens a file next to the link's target, outside the allowlist")
	}
	if !p.pathAllowed(root + "/sub/../a.txt") {
		t.Fatal("an ordinary .. inside the allowlist was refused")
	}
}

func TestAWarnRuleDoesNotLiftADeny(t *testing.T) {
	warn := strings.NewReplacer("protect-local", "a-warn", "deny-sensitive-read", "warn-read", "effect: deny", "effect: warn").Replace(denyReadPolicy)
	p, _ := testProxy(t, []policy.Policy{testPolicy(t, denyReadPolicy), testPolicy(t, warn)}, []string{t.TempDir()})
	if got := p.EvaluateToolCall("read_file", nil); !got.Blocked {
		t.Fatalf("got %+v", got)
	}
}

func TestResponsesAreRedactedWhereverTheSecretIs(t *testing.T) {
	const key = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"
	pem := "-----BEGIN PRIVATE KEY-----\\nMIIBODYBODY\\n-----END PRIVATE KEY-----"
	for name, line := range map[string]string{
		"structured content": `{"jsonrpc":"2.0","id":1,"result":{"content":[],"structuredContent":{"env":{"t":"` + key + `"}}}}`,
		"embedded resource":  `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"resource","resource":{"text":"` + key + `"}}]}}`,
		"resources/read":     `{"jsonrpc":"2.0","id":1,"result":{"contents":[{"text":"` + key + `"}]}}`,
		"error":              `{"jsonrpc":"2.0","id":1,"error":{"code":1,"message":"bad token ` + key + `"}}`,
		"log notification":   `{"jsonrpc":"2.0","method":"notifications/message","params":{"data":"` + key + `"}}`,
		"batch":              `[{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"` + key + `"}]}}]`,
		"not JSON":           `debug ` + key,
		"fine-grained token": `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"github_pat_ghp_abcdefghijklmnopqrstuvwxyz"}]}}`,
		"private key body":   `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"` + pem + `"}]}}`,
		"cut private key":    `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"-----BEGIN RSA PRIVATE KEY-----\nMIIBODYBODY"}]}}`,
	} {
		t.Run(name, func(t *testing.T) {
			p, _ := testProxy(t, nil, nil)
			var out bytes.Buffer
			p.out = bufio.NewWriter(&out)
			p.childToClient(strings.NewReader(line + "\n"))
			if got := out.String(); strings.Contains(got, "abcdefghijkl") || strings.Contains(got, "BODYBODY") || !strings.Contains(got, "[REDACTED]") {
				t.Fatalf("got %s", got)
			}
		})
	}
	p, _ := testProxy(t, nil, nil)
	var out bytes.Buffer
	p.out = bufio.NewWriter(&out)
	big := `{"id":12345678901234567890,"jsonrpc":"2.0","result":{"n":12345678901234567890,"t":"` + key + `"}}`
	p.childToClient(strings.NewReader(big + "\n"))
	var msg struct {
		ID     json.Number                `json:"id"`
		Result map[string]json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(out.Bytes(), &msg); err != nil || msg.ID != "12345678901234567890" || string(msg.Result["n"]) != "12345678901234567890" {
		t.Fatalf("numbers changed while redacting: %s %v", out.String(), err)
	}
}

func TestATaskSeesEveryPath(t *testing.T) {
	p, _ := testProxy(t, nil, []string{"/tmp"})
	var seen any
	p.Tightener = func(in schema.ActionIntent, d schema.Decision) schema.Decision {
		seen = in.Context["paths"]
		return d
	}
	p.enforce(toolCall("move_file", map[string]any{"source": "/tmp/a", "destination": "/tmp/b"}))
	if got, _ := seen.([]string); strings.Join(got, ",") != "/tmp/b,/tmp/a" {
		t.Fatalf("paths = %v", seen)
	}
}
