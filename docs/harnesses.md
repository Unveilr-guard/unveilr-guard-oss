<!--
SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
SPDX-License-Identifier: AGPL-3.0-only
-->

# Coding-agent harnesses

What each harness lets a third party do at each boundary, as its vendor documents it. This is a
statement about the harness. Whether anything is installed on a given machine is what
`unveilr harness coverage` reports. `internal/harness/harness_test.go` fails if this table and
the registry in `internal/harness/harness.go` disagree.

Read on 2026-12-06. Sources are listed at the end.

## What each harness offers

| Boundary | Claude Code | OpenAI Codex | Cursor |
|---|---|---|---|
| tool_call | blocking_hook_fail_closed | blocking_hook_fail_open | blocking_hook_fail_closed |
| shell | blocking_hook_fail_closed | blocking_hook_fail_open | blocking_hook_fail_closed |
| mcp | blocking_hook_fail_closed | blocking_hook_fail_open | blocking_hook_fail_closed |
| file_read | blocking_hook_fail_closed | unknown | blocking_hook_fail_closed |
| prompt | blocking_hook_fail_closed | unknown | blocking_hook_fail_open |
| network | harness_setting | harness_setting | unknown |
| credentials | none | none | none |

| Offer | Meaning |
|---|---|
| `blocking_hook_fail_closed` | A hook runs before the action and can deny it, and a documented setting makes a failing hook deny too |
| `blocking_hook_fail_open` | A hook can deny the action, but a hook that crashes or times out lets it proceed, and no setting changes that |
| `harness_setting` | The harness has its own setting for this, and no hook a third party can use |
| `none` | The harness documents no way for a third party to act here |
| `unknown` | The documentation read does not say |

## What `unveilr harness coverage` reports

| Status | Meaning |
|---|---|
| `ENFORCED` | An Unveilr hook blocks before the action, fails closed, and sits in managed configuration the agent's user cannot change |
| `INTERCEPTED` | An Unveilr hook blocks before the action, and the reasons listed can still let it through |
| `VALIDATION_REQUIRED` | An Unveilr hook is present, and whether it runs depends on a decision this scan cannot see, such as workspace or hook trust |
| `NOT_CONFIGURED` | The harness offers a way to act here, and no Unveilr hook uses it |
| `UNSUPPORTED` | The harness offers no way for Unveilr to act here |
| `UNKNOWN` | The documentation read does not say |

A hook that is present is not proof that it ran. Coverage describes the harness paths only: a
process the agent starts some other way, and credentials it already holds, are not covered.

## Details that change the answer

**Claude Code.** A failed or timed-out hook lets the action run unless it sets
`"onFailure": "block"`, available from 2.1.295. `bypassPermissions` and `auto` modes do not take
effect from project or local settings. Project hooks apply after the user trusts the workspace.
Managed settings files live at `/Library/Application Support/ClaudeCode/managed-settings.json`
(macOS), `/etc/claude-code/managed-settings.json` (Linux and WSL) and
`C:\Program Files\ClaudeCode\managed-settings.json` (Windows). They can also come from MDM, the
registry or the server, which `unveilr harness` does not read. `allowManagedHooksOnly` stops
user, project, local and plugin hooks.

**OpenAI Codex.** Hooks are on by default and `[features] hooks = false` turns them off. A
non-managed hook runs only after the user trusts its exact definition with `/hooks`. Codex
documents that a PreToolUse error, timeout or malformed response can let the tool run, and no
setting that changes it, so no Codex boundary can be `ENFORCED`.

**Cursor.** cursor.com's documentation now redirects to docs.grok.com, which names the product
Grok Build and documents the same `.cursor/hooks.json`, `.cursor/mcp.json` and `.cursor/rules`
files. Confirm against your Cursor version. The `cursor-agent` permission file
(`~/.cursor/cli-config.json`) was read from an installed copy, not from documentation.

## Scanning harness configuration

`unveilr harness scan` reads every harness configuration file discovery found: user, managed and,
with `--project`, the repository's own. `--no-user` limits it to the repository, `--json` and
`--sarif` (SARIF 2.1.0) are machine-readable, and `--fail-on` sets the CI gate as in
`unveilr repo scan`. In SARIF a file under the home directory is written relative to a `HOME`
base, so the report does not carry the user's absolute path. Each finding's stable id is its
`partialFingerprints.unveilrFindingId/v1`.

## The Claude Code hook

`unveilr setup` installs the default rules and this hook, and checks them. `unveilr runtime install` installs
only the hook, with policies you name. It writes one PreToolUse entry, `matcher: "*"`, into Claude Code's user
settings (or `--scope project`, or prints it for `--scope managed`). Claude Code then runs
`unveilr hook claude-code` before every tool call.

| Hook outcome | What Claude Code does |
|---|---|
| Local policy denies, the detector scores 80 or more, or the effect needs an approval this machine cannot give | Exit 2. Claude Code does not run the tool and shows the reason to the model |
| The input or the policy cannot be read | Exit 2, in enforce mode |
| Anything else | Exit 0 with no output, so Claude Code's own permission prompt still decides |
| Observe mode | Always exit 0. The ledger says what would have been blocked |

`onFailure: block` is added only for Claude Code 2.1.295 or later (`--fail-closed always`
overrides). Uninstall restores the settings file byte for byte when nobody has changed it since,
and otherwise removes only the Unveilr entry. The install record and backups live in
`~/.unveilr/runtime` (`UNVEILR_RUNTIME_DIR`).

Policies match these fields of a Claude Code tool call:

| Field | Values |
|---|---|
| `action.type` | `shell.exec` (Bash), `fs.read` (Read, Glob, Grep, LS), `fs.write` (Write, Edit, MultiEdit, NotebookEdit), `mcp.tool`, `web.fetch`, `harness.tool` (anything else) |
| `action.name` | The tool name, or the MCP tool's own name |
| `resource.id`, `context.serverId` | The MCP server, for `mcp__<server>__<tool>` |
| `context.program` | Every program a command runs, including those after `;`, in `$(...)` and in `sh -c '...'` |
| `context.risk` | What the call would do: `delete-outside-project`, `git-discard`, `git-overwrite-remote`, `disk-write`, `permissions-outside-project`, `database-drop`, `infrastructure-delete`, `credential-read`, `guard-change`, `unchecked-command`. Also set by the MCP proxy |
| `context.path` | Every file the call names, resolved against the session's directory, and where links lead |
| `context.url` | A web tool's `url` |

Matching is exact. The ledger stores none of the tool's arguments.

## Sources

- Claude Code: code.claude.com/docs/en/ settings, permissions, hooks, managed-settings, mcp, claude-directory
- OpenAI Codex: learn.chatgpt.com/docs/config-file/config-reference; learn.chatgpt.com/codex/ agent-approvals-security, hooks, agent-configuration/agents-md
- Cursor: docs.grok.com/build/agents-window/ hooks, rules, mcp; cursor-agent 2026.05.24's own `~/.cursor/cli-config.json`
