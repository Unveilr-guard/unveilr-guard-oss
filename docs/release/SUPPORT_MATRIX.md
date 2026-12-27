<!--
SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
SPDX-License-Identifier: AGPL-3.0-only
-->

# Support matrix

Three levels, never merged into one:

- **Verified enforcement**: Guard sits in the execution path, refuses the action before its
  side effect, and `unveilr verify` (or a recorded live run) observed it.
- **Decision-only**: Guard evaluates the action, or is configured to, but this repository
  has no repeatable check that the action was stopped.
- **Discovery-only**: Guard finds and assesses the configuration. Nothing is stopped.

The per-stage evidence is in the [activation tracker](oss-v1-activation-tracker.md#integration-qualification-matrix).

## Integrations

| Integration | Level | What is stopped | What is not |
|---|---|---|---|
| Stdio MCP server in a project `.mcp.json`, wrapped by `unveilr mcp proxy` (the bundled fixture server) | **Verified enforcement** | `tools/call` requests the policy denies; the request is not written to the server | Anything that does not go through this server |
| Same, for `@modelcontextprotocol/server-filesystem` (tool list of 2.4.2) | Decision-only | The proxy is the same code, but `verify` does not run against this server | As above |
| Claude Code PreToolUse hook (`unveilr runtime install`), 2.1.150 | Decision-only in this matrix | A denied tool call exits 2 and Claude Code does not run it: observed by hand on 2026-12-06, and on 2026-12-26 with the default rules (`cat .env` and `git reset --hard` refused) | No repeatable verification; fails open below 2.1.295 unless `onFailure: block`; `claude --bare` skips hooks |
| Codex | Discovery-only | Nothing | Hooks are reported by `harness coverage`; no installer |
| Cursor | Discovery-only | Nothing | As above |
| Claude Desktop, GitHub Copilot MCP configuration | Discovery-only | Nothing | `protect` edits only project `.mcp.json` |
| HTTP/SSE MCP servers | Discovery-only | Nothing | The proxy speaks stdio only |
| `unveilr repo scan`, `harness scan`, `authority diff`, `bom` | Discovery-only (report) | Nothing | — |

## MCP clients

| Client | Status |
|---|---|
| `unveilr verify` (acts as the client, protocol 2025-06-18) | Verified for the fixture |
| Claude Code 2.1.150 | Two live runs, 2026-12-07: the protected fixture loaded from project scope (server approved in `.claude/settings.local.json`, no `--mcp-config`), and with `--mcp-config`. Both times the write was refused and recorded and the read worked. The interactive approval prompt itself was not exercised |
| Other clients | Not checked |

## Platforms

| Platform | Status |
|---|---|
| macOS 26.4 arm64 | Quickstart passed from source and from an archive installed with `install.sh` (this workstation, not a clean VM) |
| Linux arm64 (Debian 12) | Quickstart passed from an archive in a clean container with no Go and no network |
| Linux amd64 (Debian 12) | As above, under emulation |
| Linux arm64, Go 1.22.12 | Built from source; full test suite and `make trust` passed |
| macOS amd64 | Quickstart passed from an archive under Rosetta 2 on this workstation (not native Intel hardware) |
| Windows amd64 | Built by `make dist` and CI. Not run: no Windows host |

Building from source needs Go 1.22 or later. The archives are statically linked
(`CGO_ENABLED=0`).
