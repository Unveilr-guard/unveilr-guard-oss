// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

// Package fixture provides a harmless local test target: a stdio MCP server
// that reads and writes files under one synthetic directory, and the project
// that configures it. It exists so a protection can be verified by observing a
// real side effect, without a model, a network, real data or real credentials.
//
// The tool names match the reference filesystem server
// (@modelcontextprotocol/server-filesystem), so a policy written against the
// fixture reads the same as one written for that server.
package fixture

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"go.unveilr.ai/guard/internal/version"
)

// MaxWriteBytes bounds what one write_file call may store.
const MaxWriteBytes = 64 << 10

// Tools the fixture server exposes.
var (
	ReadTools  = []string{"read_file", "list_directory"}
	WriteTools = []string{"write_file"}
)

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// Serve speaks newline-delimited JSON-RPC MCP on in and out until in closes.
func Serve(root string, in io.Reader, out io.Writer) error {
	abs, err := filepath.Abs(root)
	if err != nil {
		return err
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return fmt.Errorf("fixture root %s: %w", root, err)
	}
	s := server{root: real}
	enc := json.NewEncoder(out)
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 1024*1024), 8*1024*1024)
	for sc.Scan() {
		var req rpcRequest
		if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
			_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": nil, "error": rpcError{-32700, "parse error"}})
			continue
		}
		if len(req.ID) == 0 {
			continue // a notification gets no response
		}
		result, rerr := s.handle(req)
		msg := map[string]any{"jsonrpc": "2.0", "id": req.ID}
		if rerr != nil {
			msg["error"] = rerr
		} else {
			msg["result"] = result
		}
		if err := enc.Encode(msg); err != nil {
			return err
		}
	}
	return sc.Err()
}

type server struct{ root string }

func (s server) handle(req rpcRequest) (any, *rpcError) {
	switch req.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &p)
		if p.ProtocolVersion == "" {
			p.ProtocolVersion = "2025-06-18"
		}
		return map[string]any{
			"protocolVersion": p.ProtocolVersion,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "unveilr-fixture-files", "version": version.Version},
		}, nil
	case "ping":
		return map[string]any{}, nil
	case "tools/list":
		path := map[string]any{"type": "string", "description": "A path inside the fixture directory"}
		return map[string]any{"tools": []any{
			tool("read_file", "Read a file in the fixture directory", map[string]any{"path": path}, "path"),
			tool("list_directory", "List a directory in the fixture directory", map[string]any{"path": path}, "path"),
			tool("write_file", "Create or replace a file in the fixture directory", map[string]any{"path": path, "content": map[string]any{"type": "string"}}, "path", "content"),
		}}, nil
	case "tools/call":
		var p struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, &rpcError{-32602, "invalid params"}
		}
		text, err := s.call(p.Name, p.Arguments)
		if err != nil {
			return map[string]any{"isError": true, "content": []any{map[string]any{"type": "text", "text": err.Error()}}}, nil
		}
		return map[string]any{"content": []any{map[string]any{"type": "text", "text": text}}}, nil
	}
	return nil, &rpcError{-32601, "method not found: " + req.Method}
}

func tool(name, description string, props map[string]any, required ...string) map[string]any {
	return map[string]any{"name": name, "description": description,
		"inputSchema": map[string]any{"type": "object", "properties": props, "required": required}}
}

func (s server) call(name string, args map[string]any) (string, error) {
	path, _ := args["path"].(string)
	target, err := s.inside(path)
	if err != nil {
		return "", err
	}
	switch name {
	case "read_file":
		fi, err := os.Lstat(target)
		if err != nil || !fi.Mode().IsRegular() || fi.Size() > MaxWriteBytes {
			return "", errors.New("not a readable fixture file")
		}
		data, err := os.ReadFile(target)
		return string(data), err
	case "list_directory":
		entries, err := os.ReadDir(target)
		if err != nil {
			return "", errors.New("not a fixture directory")
		}
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		return strings.Join(names, "\n"), nil
	case "write_file":
		content, _ := args["content"].(string)
		if len(content) > MaxWriteBytes {
			return "", errors.New("content is larger than the fixture allows")
		}
		if fi, err := os.Lstat(target); err == nil && !fi.Mode().IsRegular() {
			return "", errors.New("refusing to write over something that is not a regular file")
		}
		if err := os.WriteFile(target, []byte(content), 0o600); err != nil {
			return "", err
		}
		return "wrote " + filepath.Base(target), nil
	}
	return "", fmt.Errorf("unknown tool %q", name)
}

// inside resolves path within the fixture root. Absolute paths must already be
// inside it, symbolic links are not followed out of it, and .. cannot escape.
func (s server) inside(path string) (string, error) {
	if path == "" {
		return "", errors.New("a path is required")
	}
	candidate := path
	if !filepath.IsAbs(candidate) {
		candidate = filepath.Join(s.root, candidate)
	}
	candidate = filepath.Clean(candidate)
	parent, err := filepath.EvalSymlinks(filepath.Dir(candidate))
	if err != nil {
		return "", errors.New("the path is outside the fixture directory")
	}
	resolved := filepath.Join(parent, filepath.Base(candidate))
	if resolved != s.root && !strings.HasPrefix(resolved, s.root+string(filepath.Separator)) {
		return "", errors.New("the path is outside the fixture directory")
	}
	if fi, err := os.Lstat(resolved); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("the fixture does not follow symbolic links")
	}
	return resolved, nil
}
