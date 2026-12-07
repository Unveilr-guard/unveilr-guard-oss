// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

// Package harness describes the coding-agent harnesses Unveilr can work with:
// where each keeps its configuration, and what a third party can actually do
// at each boundary. Every statement comes from the vendor's documentation or,
// where it says so, from an installed version's own files. Nothing here is a
// claim that Unveilr is installed or enforcing. That is what Coverage reports.
package harness

// Offer is what a harness lets a third party do at one boundary.
type Offer string

const (
	// A hook runs before the action and can deny it, and a documented setting
	// makes a failing hook deny too.
	OfferBlockingFailClosed Offer = "blocking_hook_fail_closed"
	// A hook runs before the action and can deny it, but a hook that crashes or
	// times out lets the action proceed, and no setting changes that.
	OfferBlockingFailOpen Offer = "blocking_hook_fail_open"
	// The harness reports the action afterwards. Nothing can stop it.
	OfferPostEventOnly Offer = "post_event_only"
	// The harness has its own setting for this, and no hook for a third party.
	OfferHarnessSetting Offer = "harness_setting"
	// The harness documents no way for a third party to act here.
	OfferNone Offer = "none"
	// The documentation read does not say.
	OfferUnknown Offer = "unknown"
)

// Boundary ids, shared by every adapter so coverage can be compared.
const (
	BoundaryToolCall    = "tool_call"
	BoundaryShell       = "shell"
	BoundaryMCP         = "mcp"
	BoundaryFileRead    = "file_read"
	BoundaryPrompt      = "prompt"
	BoundaryNetwork     = "network"
	BoundaryCredentials = "credentials"
)

// Boundaries is the order every report uses.
var Boundaries = []string{
	BoundaryToolCall, BoundaryShell, BoundaryMCP, BoundaryFileRead, BoundaryPrompt, BoundaryNetwork, BoundaryCredentials,
}

// BoundaryLabel is the plain description shown to people.
var BoundaryLabel = map[string]string{
	BoundaryToolCall:    "Any tool call, before it runs",
	BoundaryShell:       "A shell command, before it runs",
	BoundaryMCP:         "An MCP tool call, before it runs",
	BoundaryFileRead:    "A file read, before it happens",
	BoundaryPrompt:      "A prompt, before the model sees it",
	BoundaryNetwork:     "Network access from commands",
	BoundaryCredentials: "Credentials already available to the agent",
}

// Capability is one adapter's offer at one boundary.
type Capability struct {
	Boundary string   `json:"boundary"`
	Offer    Offer    `json:"offer"`
	Events   []string `json:"events,omitempty"`
	// Matchers that narrow a tool-call event to this boundary, when the harness uses one event for several.
	Matchers []string `json:"matchers,omitempty"`
	Note     string   `json:"note,omitempty"`
}

// ConfigFile is a configuration location, relative to a base.
type ConfigFile struct {
	Base  string `json:"base"`  // home, codex_home, claude_config, project, or system
	Path  string `json:"path"`  // relative to the base, or absolute for system
	Kind  string `json:"kind"`  // a repo.Kind* value, or "mcp" / "instructions"
	Scope string `json:"scope"` // user, project, local, or managed
	OS    string `json:"os,omitempty"`
}

// Source is where a fact came from, and when it was read.
type Source struct {
	URL  string `json:"url"`
	Read string `json:"read"`
	Kind string `json:"kind"` // vendor_docs or installed_version
	Note string `json:"note,omitempty"`
}

// Adapter is one harness, as documented.
type Adapter struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Binaries []string `json:"binaries"`
	// Home directories whose presence means the harness has been used here.
	HomeDirs     []string     `json:"homeDirs"`
	ConfigFiles  []ConfigFile `json:"configFiles"`
	Instructions []string     `json:"instructions"`
	Extensions   []string     `json:"extensions"`
	Capabilities []Capability `json:"capabilities"`
	// FailClosedSince is the first version with a fail-closed hook setting, when one exists.
	FailClosedSince string   `json:"failClosedSince,omitempty"`
	HookTrust       string   `json:"hookTrust"`
	Limitations     []string `json:"limitations"`
	Sources         []Source `json:"sources"`
}

const readOn = "2026-12-06"

// Registry returns the documented harnesses. The order is stable.
func Registry() []Adapter {
	return []Adapter{claudeCode(), codex(), cursor()}
}

// ByID finds an adapter.
func ByID(id string) (Adapter, bool) {
	for _, a := range Registry() {
		if a.ID == id {
			return a, true
		}
	}
	return Adapter{}, false
}

// Capability returns the adapter's offer at a boundary.
func (a Adapter) Capability(boundary string) Capability {
	for _, c := range a.Capabilities {
		if c.Boundary == boundary {
			return c
		}
	}
	return Capability{Boundary: boundary, Offer: OfferUnknown}
}

func claudeCode() Adapter {
	pre := []string{"PreToolUse"}
	return Adapter{
		ID: "claude-code", Name: "Claude Code",
		Binaries: []string{"claude"},
		HomeDirs: []string{".claude"},
		ConfigFiles: []ConfigFile{
			{Base: "claude_config", Path: "settings.json", Kind: "claude-settings", Scope: "user"},
			{Base: "project", Path: ".claude/settings.json", Kind: "claude-settings", Scope: "project"},
			{Base: "project", Path: ".claude/settings.local.json", Kind: "claude-settings", Scope: "local"},
			{Base: "system", Path: "/Library/Application Support/ClaudeCode/managed-settings.json", Kind: "claude-settings", Scope: "managed", OS: "darwin"},
			{Base: "system", Path: "/etc/claude-code/managed-settings.json", Kind: "claude-settings", Scope: "managed", OS: "linux"},
			{Base: "system", Path: `C:\Program Files\ClaudeCode\managed-settings.json`, Kind: "claude-settings", Scope: "managed", OS: "windows"},
			{Base: "project", Path: ".mcp.json", Kind: "mcp", Scope: "project"},
		},
		Instructions: []string{"CLAUDE.md", "CLAUDE.local.md", ".claude/rules/*.md", "~/.claude/CLAUDE.md"},
		Extensions:   []string{".claude/agents/*.md", ".claude/skills/<name>/SKILL.md", ".claude/commands/*.md", "~/.claude/plugins"},
		Capabilities: []Capability{
			{Boundary: BoundaryToolCall, Offer: OfferBlockingFailClosed, Events: pre},
			{Boundary: BoundaryShell, Offer: OfferBlockingFailClosed, Events: pre, Matchers: []string{"Bash"}},
			{Boundary: BoundaryMCP, Offer: OfferBlockingFailClosed, Events: pre, Matchers: []string{"mcp__"}},
			{Boundary: BoundaryFileRead, Offer: OfferBlockingFailClosed, Events: pre, Matchers: []string{"Read"}},
			{Boundary: BoundaryPrompt, Offer: OfferBlockingFailClosed, Events: []string{"UserPromptSubmit"}},
			{Boundary: BoundaryNetwork, Offer: OfferHarnessSetting, Note: "Claude Code's own sandbox setting (sandbox.enabled, off by default) limits commands. It is not a hook."},
			{Boundary: BoundaryCredentials, Offer: OfferNone, Note: "Credentials in the user's environment and files are available to the commands the agent runs."},
		},
		FailClosedSince: "2.1.295",
		HookTrust:       "Hooks in a project's .claude/settings.json apply after the user trusts the workspace. Managed settings with allowManagedHooksOnly block user, project, local and plugin hooks.",
		Limitations: []string{
			"A hook that fails or times out lets the action run unless the hook sets \"onFailure\": \"block\" (2.1.295 or later).",
			"Hooks in user or project settings can be edited by the user the agent runs as. Only managed settings keep them in place.",
			"Bash permission prefixes do not cover other forms of the same command, such as sh -c or a full path.",
			"A process the agent starts outside Claude Code's tools is not seen by its hooks.",
			"`claude --bare` skips hooks (claude --help, 2.1.150), so whoever can start Claude Code can start it without them.",
		},
		Sources: []Source{
			{URL: "https://code.claude.com/docs/en/settings", Read: readOn, Kind: "vendor_docs"},
			{URL: "claude --help", Read: readOn, Kind: "installed_version", Note: "Claude Code 2.1.150: --bare skips hooks; -p skips the workspace trust dialog"},
			{URL: "https://code.claude.com/docs/en/permissions", Read: readOn, Kind: "vendor_docs"},
			{URL: "https://code.claude.com/docs/en/hooks", Read: readOn, Kind: "vendor_docs"},
			{URL: "https://code.claude.com/docs/en/managed-settings", Read: readOn, Kind: "vendor_docs"},
			{URL: "https://code.claude.com/docs/en/mcp", Read: readOn, Kind: "vendor_docs"},
			{URL: "https://code.claude.com/docs/en/claude-directory", Read: readOn, Kind: "vendor_docs"},
		},
	}
}

func codex() Adapter {
	pre := []string{"PreToolUse"}
	return Adapter{
		ID: "codex", Name: "OpenAI Codex",
		Binaries: []string{"codex"},
		HomeDirs: []string{".codex"},
		ConfigFiles: []ConfigFile{
			{Base: "codex_home", Path: "config.toml", Kind: "codex-config", Scope: "user"},
			{Base: "codex_home", Path: "hooks.json", Kind: "codex-hooks", Scope: "user"},
			{Base: "project", Path: ".codex/config.toml", Kind: "codex-config", Scope: "project"},
			{Base: "project", Path: ".codex/hooks.json", Kind: "codex-hooks", Scope: "project"},
			{Base: "system", Path: "/etc/codex/hooks.json", Kind: "codex-hooks", Scope: "managed", OS: "darwin"},
			{Base: "system", Path: "/etc/codex/hooks.json", Kind: "codex-hooks", Scope: "managed", OS: "linux"},
		},
		Instructions: []string{"AGENTS.md", "AGENTS.override.md", "~/.codex/AGENTS.md"},
		Extensions:   []string{"~/.codex/skills", "plugin hooks/hooks.json"},
		Capabilities: []Capability{
			{Boundary: BoundaryToolCall, Offer: OfferBlockingFailOpen, Events: pre},
			{Boundary: BoundaryShell, Offer: OfferBlockingFailOpen, Events: pre},
			{Boundary: BoundaryMCP, Offer: OfferBlockingFailOpen, Events: pre},
			{Boundary: BoundaryFileRead, Offer: OfferUnknown, Note: "The pages read do not say whether file reads pass through a hookable tool call."},
			{Boundary: BoundaryPrompt, Offer: OfferUnknown, Events: []string{"UserPromptSubmit"}, Note: "The pages read do not say whether this event can block."},
			{Boundary: BoundaryNetwork, Offer: OfferHarnessSetting, Note: "Codex's own sandbox setting ([sandbox_workspace_write] network_access, off by default). It is not a hook."},
			{Boundary: BoundaryCredentials, Offer: OfferNone, Note: "Credentials in the user's environment and files are available to the commands the agent runs, depending on the sandbox."},
		},
		HookTrust: "Codex runs a non-managed hook only after the user reviews and trusts its exact definition (/hooks). Managed hooks from system, MDM, cloud or requirements.toml are trusted by policy. --dangerously-bypass-hook-trust skips review.",
		Limitations: []string{
			"Codex documents that a PreToolUse error, timeout or malformed response can let the tool run, and documents no fail-closed setting.",
			"Hooks are on by default; [features] hooks = false in config.toml or requirements.toml turns them off.",
			"Whether a non-managed hook has been trusted is recorded inside Codex and is not visible to this scan.",
			"A process the agent starts outside Codex's tools is not seen by its hooks.",
		},
		Sources: []Source{
			{URL: "https://learn.chatgpt.com/docs/config-file/config-reference", Read: readOn, Kind: "vendor_docs", Note: "developers.openai.com/codex redirects here"},
			{URL: "https://learn.chatgpt.com/codex/agent-approvals-security", Read: readOn, Kind: "vendor_docs"},
			{URL: "https://learn.chatgpt.com/codex/hooks", Read: readOn, Kind: "vendor_docs"},
			{URL: "https://learn.chatgpt.com/codex/agent-configuration/agents-md", Read: readOn, Kind: "vendor_docs"},
		},
	}
}

func cursor() Adapter {
	return Adapter{
		ID: "cursor", Name: "Cursor",
		Binaries: []string{"cursor-agent", "cursor"},
		HomeDirs: []string{".cursor"},
		ConfigFiles: []ConfigFile{
			{Base: "home", Path: ".cursor/hooks.json", Kind: "cursor-hooks", Scope: "user"},
			{Base: "home", Path: ".cursor/mcp.json", Kind: "mcp", Scope: "user"},
			{Base: "home", Path: ".cursor/cli-config.json", Kind: "cursor-cli-config", Scope: "user"},
			{Base: "project", Path: ".cursor/hooks.json", Kind: "cursor-hooks", Scope: "project"},
			{Base: "project", Path: ".cursor/mcp.json", Kind: "mcp", Scope: "project"},
			{Base: "system", Path: "/Library/Application Support/Cursor/hooks.json", Kind: "cursor-hooks", Scope: "managed", OS: "darwin"},
			{Base: "system", Path: "/etc/cursor/hooks.json", Kind: "cursor-hooks", Scope: "managed", OS: "linux"},
			{Base: "system", Path: `C:\ProgramData\Cursor\hooks.json`, Kind: "cursor-hooks", Scope: "managed", OS: "windows"},
		},
		Instructions: []string{".cursor/rules/*.mdc", "AGENTS.md", ".cursorrules"},
		Extensions:   []string{".cursor/mcp.json"},
		Capabilities: []Capability{
			{Boundary: BoundaryToolCall, Offer: OfferBlockingFailClosed, Events: []string{"preToolUse"}},
			{Boundary: BoundaryShell, Offer: OfferBlockingFailClosed, Events: []string{"beforeShellExecution"}},
			{Boundary: BoundaryMCP, Offer: OfferBlockingFailClosed, Events: []string{"beforeMCPExecution"}},
			{Boundary: BoundaryFileRead, Offer: OfferBlockingFailClosed, Events: []string{"beforeReadFile"}},
			{Boundary: BoundaryPrompt, Offer: OfferBlockingFailOpen, Events: []string{"beforeSubmitPrompt"}, Note: "Can stop a prompt with continue: false. failClosed is documented for permission hooks, which this is not."},
			{Boundary: BoundaryNetwork, Offer: OfferUnknown, Note: "cursor-agent's own configuration has a sandbox.networkAccess key; its values are not documented on the pages read."},
			{Boundary: BoundaryCredentials, Offer: OfferNone},
		},
		HookTrust: "Hook files are read from enterprise, team, project and user locations, in that priority. The pages read do not describe a trust prompt for project hooks.",
		Limitations: []string{
			"cursor.com's documentation now redirects to docs.grok.com, which names the product Grok Build. The .cursor/hooks.json, .cursor/mcp.json and .cursor/rules formats were read there. Confirm them against your Cursor version.",
			"A hook that crashes or times out lets the action proceed unless it sets \"failClosed\": true.",
			"The cursor-agent CLI permission file format was observed in an installed version, not read in documentation.",
			"A process the agent starts outside Cursor's tools is not seen by its hooks.",
		},
		Sources: []Source{
			{URL: "https://docs.grok.com/build/agents-window/hooks", Read: readOn, Kind: "vendor_docs", Note: "cursor.com/docs/agent/hooks redirects here; the page names Grok Build"},
			{URL: "https://docs.grok.com/build/agents-window/rules", Read: readOn, Kind: "vendor_docs", Note: "cursor.com/docs/context/rules redirects here"},
			{URL: "https://docs.grok.com/build/agents-window/mcp", Read: readOn, Kind: "vendor_docs", Note: "cursor.com/docs/context/mcp redirects here"},
			{URL: "file:~/.cursor/cli-config.json", Read: readOn, Kind: "installed_version", Note: "cursor-agent 2026.05.24-dda726e"},
		},
	}
}
