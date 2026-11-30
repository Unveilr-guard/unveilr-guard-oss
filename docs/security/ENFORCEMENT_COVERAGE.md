# Enforcement coverage

| Path | Mode | What is actually stopped |
|---|---|---|
| `unveilr mcp proxy` stdio `tools/call` | enforce (default) | Matching deny, unsupported effect, task/session tighten, filesystem allowlist miss, high-risk detector score. The request bytes are not written to the child. |
| `unveilr mcp proxy --mode observe` | observe | Nothing. The decision is recorded and the call is forwarded. |
| `unveilr policy test` | simulation | Nothing is executed. |
| `unveilr repo scan` | report | Nothing is blocked. |
| Direct MCP, shell, or cloud API | uncovered | Not visible to this binary. |
| Claude Code, Cursor, Copilot hooks | not shipped | Discovery can see install evidence. There is no hook installer in this repository. |
| HTTP/SSE MCP | not shipped | Do not point those clients at this proxy and expect coverage. |

Policy packs that use `require_approval` fail closed at the proxy. They do not create an approval request.

A policy that names a tool does not protect a resource the proxy never sees.
