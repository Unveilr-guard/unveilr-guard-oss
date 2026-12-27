# Enforcement coverage

| Path | Mode | What is actually stopped |
|---|---|---|
| `unveilr mcp proxy` stdio `tools/call` | enforce (default) | Matching deny, unsupported effect, task/session tighten, filesystem allowlist miss, high-risk detector score. The request bytes are not written to the child. |
| `unveilr mcp proxy --mode observe` | observe | Nothing. The decision is recorded and the call is forwarded. |
| `unveilr protect apply` | configuration | Nothing by itself. It starts the server through `unveilr mcp proxy` in enforce mode with a generated deny policy. Reported as `APPLIED_NOT_VERIFIED`. |
| `unveilr verify` | verification | Nothing. It starts the fixture server as `.mcp.json` configures it, requests a write and a read, and passes only if the proxy denied the write by policy under the configured revision, the file was not created, and the read worked. A crash or error is `UNKNOWN`, never a pass. |
| `unveilr policy test` | simulation | Nothing is executed. |
| `unveilr repo scan` | report | Nothing is blocked. |
| Direct MCP, shell, or cloud API | uncovered | Not visible to this binary. |
| Claude Code PreToolUse hook (`unveilr runtime install`, `unveilr hook claude-code`) | enforce (default) | A tool call that local policy denies, or the detector scores high, exits 2 and Claude Code does not run it. `require_approval` and other effects this machine cannot honor also block. Verified in Claude Code 2.1.150 on 2026-12-06, including under `--permission-mode bypassPermissions`. The hook fails open if it crashes or times out unless `onFailure: block` is set, which needs 2.1.295 or later. `claude --bare` skips hooks. A process started outside Claude Code's tools is not seen. |
| `unveilr hook claude-code --mode observe` | observe | Nothing. The ledger records the call as allowed, with what would have been blocked. |
| Cursor, Codex, Copilot hooks | not shipped | Discovery and `unveilr harness coverage` report them. There is no installer for them in this repository. |
| `unveilr harness scan` | report | Nothing is blocked. It reports harness settings that let an agent act without asking, and hooks that fail open. |
| `unveilr harness coverage` | report | Nothing is blocked. It reads which hooks are configured, including ones another tool installed, and says per boundary whether they are ENFORCED, INTERCEPTED, VALIDATION_REQUIRED, NOT_CONFIGURED, UNSUPPORTED or UNKNOWN. See [docs/harnesses.md](../harnesses.md). |
| HTTP/SSE MCP | not shipped | Do not point those clients at this proxy and expect coverage. |

Policy packs that use `require_approval` fail closed at the proxy. They do not create an approval request.

A policy that names a tool does not protect a resource the proxy never sees.
