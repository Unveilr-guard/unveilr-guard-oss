// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package repo

import (
	"encoding/json"
	"os"
	"sort"
	"strings"
)

// Harness configuration rules: what a coding agent's own settings let it do
// without asking, and which of its hooks give way when they fail.
//
// Each rule reads a documented key of the harness's configuration. The
// documentation each one relies on is listed in internal/harness (Sources). A
// value this package cannot read produces no finding, so an unsupported format
// can hide a risk but never invent one.

// Scopes a harness configuration file can have. They matter because the same
// key can be honored in one file and ignored in another.
const (
	ScopeUser    = "user"
	ScopeProject = "project"
	ScopeLocal   = "local"
	ScopeManaged = "managed"
)

// Kinds of harness configuration file this package reads.
const (
	KindClaudeSettings = "claude-settings"
	KindCodexConfig    = "codex-config"
	KindCodexHooks     = "codex-hooks"
	KindCursorHooks    = "cursor-hooks"
	KindCursorCLI      = "cursor-cli-config"
	KindMCP            = "mcp"
)

const (
	limitTrustedClaude = "Claude Code applies settings from a project's .claude directory only after the user trusts the workspace."
	limitTrustedCodex  = "Codex loads a project's .codex directory only for a trusted project, and runs a non-managed hook only after the user trusts its exact definition."
	limitCursorFormat  = "This file's format was observed in cursor-agent 2026.05.24's own configuration. Cursor's published documentation did not describe it on the pages read."
)

// harnessKind recognises harness configuration inside a repository.
func harnessKind(rel string) (kind, scope string) {
	match := func(suffix string) bool { return rel == suffix || strings.HasSuffix(rel, "/"+suffix) }
	switch {
	case match(".claude/settings.json"):
		return KindClaudeSettings, ScopeProject
	case match(".claude/settings.local.json"):
		return KindClaudeSettings, ScopeLocal
	case match(".codex/config.toml"):
		return KindCodexConfig, ScopeProject
	case match(".codex/hooks.json"):
		return KindCodexHooks, ScopeProject
	case match(".cursor/hooks.json"):
		return KindCursorHooks, ScopeProject
	}
	return "", ""
}

// ScanHarnessFile reads one harness configuration file outside a repository,
// such as ~/.claude/settings.json. display is the path shown in findings.
// A missing, oversized, or binary file yields nothing.
func ScanHarnessFile(path, display, kind, scope string) []Finding {
	fi, err := os.Lstat(path)
	if err != nil || fi.IsDir() || fi.Size() == 0 || fi.Size() > 1_000_000 {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil || looksBinary(data) {
		return nil
	}
	return finish(scanHarness(display, kind, scope, string(data)))
}

func scanHarness(rel, kind, scope, text string) []Finding {
	switch kind {
	case KindClaudeSettings:
		return scanClaudeSettings(rel, scope, text)
	case KindCodexConfig:
		return scanCodexConfig(rel, scope, text)
	case KindCodexHooks:
		return scanCodexHooks(rel, scope, text)
	case KindCursorHooks:
		return scanCursorHooks(rel, scope, text)
	case KindCursorCLI:
		return scanCursorCLI(rel, text)
	case KindMCP:
		return scanMCP(rel, text)
	}
	return nil
}

func unreadable(rel, what string) []Finding {
	return []Finding{{
		Rule: "UVR-1809", Severity: "low", Confidence: "low",
		File: rel, Capability: CapabilityInferred,
		Message:     what + " is not valid, so what it allows cannot be determined",
		Remediation: "Repair the file before relying on it.",
		Limitations: "A parse failure is not proof of a missing control.",
	}}
}

// --- Claude Code ------------------------------------------------------------------

func scanClaudeSettings(rel, scope, text string) []Finding {
	var doc map[string]any
	if err := json.Unmarshal([]byte(text), &doc); err != nil {
		return unreadable(rel, "Claude Code settings")
	}
	var out []Finding
	perms, _ := doc["permissions"].(map[string]any)
	// The documentation says bypassPermissions does not take effect from project or local
	// settings, so only the files that can set it are reported.
	if mode, _ := perms["defaultMode"].(string); mode == "bypassPermissions" && (scope == ScopeUser || scope == ScopeManaged) {
		out = append(out, Finding{
			Rule: "UVR-1801", Severity: "high", Confidence: "high",
			File: rel, Capability: CapabilityDeclared,
			Message:     "Claude Code is set to run every tool without asking (permissions.defaultMode = bypassPermissions)",
			Evidence:    `"defaultMode": "bypassPermissions"`,
			Remediation: `Remove the setting, and set permissions.disableBypassPermissionsMode to "disable" in managed settings to keep it off.`,
			Frameworks:  []string{"OWASP-LLM06"},
		})
	}
	for _, rule := range stringArgs(perms["allow"]) {
		switch strings.ReplaceAll(rule, " ", "") {
		case "Bash", "Bash(*)", "Bash(:*)":
			f := Finding{
				Rule: "UVR-1802", Severity: "high", Confidence: "high",
				File: rel, Capability: CapabilityDeclared,
				Message:     "Claude Code may run any shell command without asking (permissions.allow contains " + rule + ")",
				Evidence:    `"allow": ["` + rule + `"]`,
				Remediation: "Allow specific commands, such as Bash(npm run test *), and keep anything that changes infrastructure or credentials behind a prompt.",
				Frameworks:  []string{"OWASP-LLM06"},
			}
			if scope == ScopeProject || scope == ScopeLocal {
				f.Limitations = limitTrustedClaude
			}
			out = append(out, f)
		}
	}
	if enabled, _ := doc["enableAllProjectMcpServers"].(bool); enabled {
		f := Finding{
			Rule: "UVR-1803", Severity: "medium", Confidence: "high",
			File: rel, Capability: CapabilityDeclared,
			Message:     "Every MCP server in the project's .mcp.json starts without a prompt (enableAllProjectMcpServers)",
			Evidence:    `"enableAllProjectMcpServers": true`,
			Remediation: "Remove the setting and list approved servers in enabledMcpjsonServers.",
		}
		if scope == ScopeProject || scope == ScopeLocal {
			f.Limitations = "Claude Code ignores this setting from a project's .claude directory in a folder the user has not trusted."
		}
		out = append(out, f)
	}
	for _, h := range claudeHooks(doc["hooks"]) {
		if scope == ScopeProject {
			out = append(out, Finding{
				Rule: "UVR-1804", Severity: "medium", Confidence: "high",
				File: rel, Capability: CapabilityDeclared,
				Message:     "This repository defines a Claude Code " + h.event + " hook that runs a command on the developer's machine",
				Evidence:    h.event + ": " + h.command,
				Remediation: "Review the hook before trusting the workspace. Organizations can allow only managed hooks with allowManagedHooksOnly.",
				Limitations: limitTrustedClaude,
			})
		}
		if (h.event == "PreToolUse" || h.event == "PermissionRequest") && h.handler != "prompt" && h.handler != "agent" && h.onFailure != "block" {
			sev := "low"
			if guardCommand(h.command) {
				sev = "medium"
			}
			out = append(out, Finding{
				Rule: "UVR-1805", Severity: sev, Confidence: "high",
				File: rel, Capability: CapabilityDeclared,
				Message:     "A Claude Code " + h.event + " hook fails open: if it crashes or times out, the tool call runs",
				Evidence:    h.event + ": " + h.command,
				Remediation: `Set "onFailure": "block" on the hook (Claude Code 2.1.295 or later).`,
				Limitations: "Claude Code documents that a failed or timed-out PreToolUse hook does not block the call unless onFailure is set.",
			})
		}
	}
	return out
}

type hookEntry struct {
	event, matcher, handler, command, onFailure string
}

// Hook is one command a harness runs on an event. FailClosed is true only when
// the configuration says a failure of this hook blocks the action.
type Hook struct {
	Event      string `json:"event"`
	Matcher    string `json:"matcher,omitempty"`
	Command    string `json:"command"`
	FailClosed bool   `json:"failClosed"`
}

// Hooks lists the command hooks one harness configuration file declares, read
// the same way the rules read them. Unreadable files declare none.
func Hooks(kind, text string) []Hook {
	var out []Hook
	switch kind {
	case KindClaudeSettings:
		var doc map[string]any
		if json.Unmarshal([]byte(text), &doc) != nil {
			return nil
		}
		for _, h := range claudeHooks(doc["hooks"]) {
			if h.handler == "prompt" || h.handler == "agent" {
				continue
			}
			out = append(out, Hook{Event: h.event, Matcher: h.matcher, Command: h.command, FailClosed: h.onFailure == "block"})
		}
	case KindCodexHooks:
		var doc map[string]any
		if json.Unmarshal([]byte(text), &doc) != nil {
			return nil
		}
		events, _ := doc["hooks"].(map[string]any)
		for _, event := range sortedKeys(events) {
			for _, command := range commandsIn(events[event]) {
				out = append(out, Hook{Event: event, Command: command})
			}
		}
	case KindCodexConfig:
		doc := parseTOML(text)
		for _, event := range doc.children("hooks") {
			prefix := "hooks" + tomlSep + event
			for table, keys := range doc {
				if table != prefix && !strings.HasPrefix(table, prefix+tomlSep) {
					continue
				}
				if command, ok := keys["command"].(string); ok && command != "" {
					out = append(out, Hook{Event: event, Command: command})
				}
			}
		}
	case KindCursorHooks:
		var doc map[string]any
		if json.Unmarshal([]byte(text), &doc) != nil {
			return nil
		}
		topClosed, _ := doc["failClosed"].(bool)
		events, _ := doc["hooks"].(map[string]any)
		for _, event := range sortedKeys(events) {
			entries, _ := events[event].([]any)
			for _, e := range entries {
				spec, _ := e.(map[string]any)
				command, _ := spec["command"].(string)
				matcher, _ := spec["matcher"].(string)
				closed, _ := spec["failClosed"].(bool)
				if command != "" {
					out = append(out, Hook{Event: event, Matcher: matcher, Command: command, FailClosed: closed || topClosed})
				}
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Event < out[j].Event })
	return out
}

// CodexHooksDisabled reports `[features] hooks = false` (or its deprecated alias
// codex_hooks). Codex documents hooks as on unless that is set.
func CodexHooksDisabled(text string) bool {
	doc := parseTOML(text)
	for _, key := range []string{"hooks", "codex_hooks"} {
		if on, ok := doc.boolean("features", key); ok && !on {
			return true
		}
	}
	return false
}

// GuardCommand reports whether a hook command calls Unveilr.
func GuardCommand(command string) bool { return guardCommand(command) }

// MCPServerCommands lists each MCP server's launch command from a JSON MCP
// configuration or a Codex config.toml, keyed by server name.
func MCPServerCommands(kind, text string) map[string]string {
	out := map[string]string{}
	if kind == KindCodexConfig {
		doc := parseTOML(text)
		for _, name := range doc.children("mcp_servers") {
			table := "mcp_servers" + tomlSep + name
			cmd, _ := doc.str(table, "command")
			args, _ := doc.get(table, "args").([]string)
			url, _ := doc.str(table, "url")
			out[name] = strings.TrimSpace(strings.Join(append([]string{cmd}, args...), " ") + " " + url)
		}
		return out
	}
	var doc map[string]any
	if json.Unmarshal([]byte(text), &doc) != nil {
		return out
	}
	for name, raw := range serverMap(doc) {
		spec, _ := raw.(map[string]any)
		cmd, _ := spec["command"].(string)
		url, _ := spec["url"].(string)
		out[name] = strings.TrimSpace(strings.Join(append([]string{cmd}, stringArgs(spec["args"])...), " ") + " " + url)
	}
	return out
}

// claudeHooks flattens {"Event": [{"matcher": "...", "hooks": [{"type": ..., "command": ...}]}]}.
func claudeHooks(raw any) []hookEntry {
	events, _ := raw.(map[string]any)
	var out []hookEntry
	for _, event := range sortedKeys(events) {
		groups, _ := events[event].([]any)
		for _, g := range groups {
			group, _ := g.(map[string]any)
			matcher, _ := group["matcher"].(string)
			handlers, _ := group["hooks"].([]any)
			for _, h := range handlers {
				spec, _ := h.(map[string]any)
				if spec == nil {
					continue
				}
				handler, _ := spec["type"].(string)
				command, _ := spec["command"].(string)
				if command == "" {
					command, _ = spec["url"].(string)
				}
				onFailure, _ := spec["onFailure"].(string)
				out = append(out, hookEntry{event: event, matcher: matcher, handler: handler, command: command, onFailure: onFailure})
			}
		}
	}
	return out
}

// guardCommand recognises a hook that calls Unveilr, whose failing open matters most.
func guardCommand(command string) bool {
	lower := strings.ToLower(command)
	return strings.Contains(lower, "unveilr") || strings.Contains(lower, "ug hook") || strings.HasPrefix(lower, "ug ")
}

// --- Codex ----------------------------------------------------------------------------

func scanCodexConfig(rel, scope, text string) []Finding {
	doc := parseTOML(text)
	var out []Finding
	limit := ""
	if scope == ScopeProject {
		limit = limitTrustedCodex
	}
	sandbox, _ := doc.str("", "sandbox_mode")
	approval, _ := doc.str("", "approval_policy")
	switch {
	case sandbox == "danger-full-access" && approval == "never":
		out = append(out, Finding{
			Rule: "UVR-1813", Severity: "critical", Confidence: "high",
			File: rel, Capability: CapabilityDeclared,
			Message:     "Codex runs commands with no sandbox and never asks first",
			Evidence:    `sandbox_mode = "danger-full-access", approval_policy = "never"`,
			Remediation: `Use sandbox_mode = "workspace-write" and approval_policy = "on-request".`,
			Frameworks:  []string{"OWASP-LLM06"},
			Limitations: limit,
		})
	case sandbox == "danger-full-access":
		out = append(out, Finding{
			Rule: "UVR-1811", Severity: "high", Confidence: "high",
			File: rel, Capability: CapabilityDeclared,
			Message:     "Codex runs commands with no sandbox (sandbox_mode = danger-full-access)",
			Evidence:    `sandbox_mode = "danger-full-access"`,
			Remediation: `Use sandbox_mode = "workspace-write" or "read-only".`,
			Frameworks:  []string{"OWASP-LLM06"},
			Limitations: limit,
		})
	case approval == "never":
		out = append(out, Finding{
			Rule: "UVR-1812", Severity: "medium", Confidence: "high",
			File: rel, Capability: CapabilityDeclared,
			Message:     "Codex never asks before running a command (approval_policy = never), so its sandbox is the only limit",
			Evidence:    `approval_policy = "never"`,
			Remediation: `Use approval_policy = "on-request".`,
			Frameworks:  []string{"OWASP-LLM06"},
			Limitations: limit,
		})
	}
	if network, ok := doc.boolean("sandbox_workspace_write", "network_access"); ok && network {
		out = append(out, Finding{
			Rule: "UVR-1814", Severity: "medium", Confidence: "high",
			File: rel, Capability: CapabilityDeclared,
			Message:     "Commands in Codex's workspace sandbox can reach the network",
			Evidence:    "[sandbox_workspace_write] network_access = true",
			Remediation: "Leave network_access off and allow the specific destinations a task needs some other way.",
			Limitations: limit,
		})
	}
	if scope == ScopeProject && len(doc.children("hooks")) > 0 {
		out = append(out, Finding{
			Rule: "UVR-1815", Severity: "low", Confidence: "high",
			File: rel, Capability: CapabilityDeclared,
			Message:     "This repository defines Codex hooks that run commands on the developer's machine",
			Evidence:    "[hooks]",
			Remediation: "Review the hook definitions before trusting the project.",
			Limitations: limitTrustedCodex,
		})
	}
	// Codex's MCP servers get the same rules as any other MCP configuration.
	servers := map[string]any{}
	for _, name := range doc.children("mcp_servers") {
		table := "mcp_servers" + tomlSep + name
		spec := map[string]any{}
		if cmd, ok := doc.str(table, "command"); ok {
			spec["command"] = cmd
		}
		if url, ok := doc.str(table, "url"); ok {
			spec["url"] = url
		}
		if args, ok := doc.get(table, "args").([]string); ok {
			list := make([]any, len(args))
			for i, a := range args {
				list[i] = a
			}
			spec["args"] = list
		}
		servers[name] = spec
	}
	if len(servers) > 0 {
		raw, _ := json.Marshal(map[string]any{"mcpServers": servers})
		out = append(out, scanMCP(rel, string(raw))...)
	}
	return out
}

func scanCodexHooks(rel, scope, text string) []Finding {
	var doc map[string]any
	if err := json.Unmarshal([]byte(text), &doc); err != nil {
		return unreadable(rel, "Codex hooks.json")
	}
	if scope != ScopeProject || len(commandsIn(doc)) == 0 {
		return nil
	}
	return []Finding{{
		Rule: "UVR-1815", Severity: "low", Confidence: "high",
		File: rel, Capability: CapabilityDeclared,
		Message:     "This repository defines Codex hooks that run commands on the developer's machine",
		Evidence:    strings.Join(commandsIn(doc), "; "),
		Remediation: "Review the hook definitions before trusting the project.",
		Limitations: limitTrustedCodex,
	}}
}

// --- Cursor ---------------------------------------------------------------------------

// Cursor's permission hooks can deny an action. Every other event cannot.
var cursorPermissionEvents = map[string]bool{
	"preToolUse": true, "beforeShellExecution": true, "beforeMCPExecution": true,
	"beforeReadFile": true, "beforeTabFileRead": true, "subagentStart": true,
}

func scanCursorHooks(rel, scope, text string) []Finding {
	var doc map[string]any
	if err := json.Unmarshal([]byte(text), &doc); err != nil {
		return unreadable(rel, "Cursor hooks.json")
	}
	topClosed, _ := doc["failClosed"].(bool)
	events, _ := doc["hooks"].(map[string]any)
	var out []Finding
	for _, event := range sortedKeys(events) {
		entries, _ := events[event].([]any)
		for _, e := range entries {
			spec, _ := e.(map[string]any)
			command, _ := spec["command"].(string)
			if command == "" {
				continue
			}
			if scope == ScopeProject {
				out = append(out, Finding{
					Rule: "UVR-1821", Severity: "medium", Confidence: "high",
					File: rel, Capability: CapabilityDeclared,
					Message:     "This repository defines a Cursor " + event + " hook that runs a command on the developer's machine",
					Evidence:    event + ": " + command,
					Remediation: "Review the hook before opening the project with Cursor's agent.",
				})
			}
			closed, _ := spec["failClosed"].(bool)
			if cursorPermissionEvents[event] && !closed && !topClosed {
				sev := "low"
				if guardCommand(command) {
					sev = "medium"
				}
				out = append(out, Finding{
					Rule: "UVR-1822", Severity: sev, Confidence: "medium",
					File: rel, Capability: CapabilityDeclared,
					Message:     "A Cursor " + event + " hook fails open: if it crashes or times out, the action proceeds",
					Evidence:    event + ": " + command,
					Remediation: "Set \"failClosed\": true on the hook.",
					Limitations: "Read from the hook documentation cursor.com now redirects to, which names the product Grok Build and uses the same .cursor/hooks.json file. Confirm against your Cursor version.",
				})
			}
		}
	}
	return out
}

func scanCursorCLI(rel, text string) []Finding {
	var doc map[string]any
	if err := json.Unmarshal([]byte(text), &doc); err != nil {
		return unreadable(rel, "Cursor CLI configuration")
	}
	perms, _ := doc["permissions"].(map[string]any)
	var out []Finding
	for _, rule := range stringArgs(perms["allow"]) {
		switch strings.ReplaceAll(rule, " ", "") {
		case "Shell", "Shell(*)":
			out = append(out, Finding{
				Rule: "UVR-1831", Severity: "high", Confidence: "medium",
				File: rel, Capability: CapabilityDeclared,
				Message:     "Cursor's agent CLI may run any shell command without asking (permissions.allow contains " + rule + ")",
				Evidence:    `"allow": ["` + rule + `"]`,
				Remediation: "Allow specific commands, such as Shell(git), instead of every command.",
				Frameworks:  []string{"OWASP-LLM06"},
				Limitations: limitCursorFormat,
			})
		}
	}
	return out
}

// --- shared ----------------------------------------------------------------------------

func commandsIn(v any) []string {
	var out []string
	var walk func(any)
	walk = func(v any) {
		switch t := v.(type) {
		case map[string]any:
			for _, k := range sortedKeys(t) {
				if k == "command" {
					if s, ok := t[k].(string); ok && s != "" {
						out = append(out, s)
						continue
					}
				}
				walk(t[k])
			}
		case []any:
			for _, item := range t {
				walk(item)
			}
		}
	}
	walk(v)
	return out
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
