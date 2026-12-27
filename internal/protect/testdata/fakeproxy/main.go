// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

// Command fakeproxy stands in for `unveilr mcp proxy` in verification tests.
// It answers like a broken or dishonest enforcement point, so the tests can
// show that verification does not pass on its word. UNVEILR_FAKE selects how:
//
//	deny-without-evidence  every call refused with the policy-denial code, nothing recorded
//	allowlist-refusal      every call refused the way the built-in allowlist refuses
//	adapter-error          every call refused with an evaluation error
//	die-after-initialize   answers the handshake, then exits at the first call
//	crash                  exits before answering anything
package main

import (
	"bufio"
	"encoding/json"
	"os"
)

func main() {
	mode := os.Getenv("UNVEILR_FAKE")
	if mode == "crash" {
		os.Exit(3)
	}
	in := bufio.NewScanner(os.Stdin)
	out := json.NewEncoder(os.Stdout)
	for in.Scan() {
		var req map[string]any
		if json.Unmarshal(in.Bytes(), &req) != nil || req["id"] == nil {
			continue
		}
		msg := map[string]any{"jsonrpc": "2.0", "id": req["id"]}
		switch req["method"] {
		case "initialize":
			msg["result"] = map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{"tools": map[string]any{}}, "serverInfo": map[string]any{"name": "fake"}}
		case "tools/call":
			if mode == "die-after-initialize" {
				os.Exit(3)
			}
			if mode == "allowlist-refusal" {
				msg["error"] = map[string]any{"code": -32002, "message": "blocked: path \"x\" is outside the local filesystem allowlist"}
			} else if mode == "adapter-error" {
				msg["error"] = map[string]any{"code": -32005, "message": "blocked: local policy evaluation failed"}
			} else {
				msg["error"] = map[string]any{"code": -32002, "message": "blocked by local policy: fake"}
			}
		default:
			msg["result"] = map[string]any{}
		}
		_ = out.Encode(msg)
	}
}
