# OSS architecture

Unveilr Guard OSS is one Go binary, `unveilr`. It does not embed the commercial control plane.

```text
coding agent
    |
    | stdio MCP (only when launched through the proxy)
    v
unveilr mcp proxy
    |-- filesystem allowlist
    |-- content detector
    |-- local policy evaluator (allow / deny / warn)
    |-- optional task + session tightener
    |-- evidence append
    |
    +-- deny: JSON-RPC error returned to the client, request not written to the child
    +-- allow: newline-delimited JSON forwarded to the child MCP server
```

Repository scan and discovery do not sit on that path. They read files and local install evidence. A finding is not a blocked action.

## Decision model

`ActionIntent` is the normalized request. The evaluator is forbid-overrides and deterministic. Adding a policy cannot widen access.

Task authorization runs after policy and can only tighten the result. An empty capability list is rejected at parse time. A missing task does not change a decision unless the caller required one.

Effects other than `allow`, `deny`, and `warn` are recognized and reported unsupported. The proxy blocks them. It does not turn `require_approval` into an approval dialog or into an allow.

## What is trusted

The operator's policy files, task file, and the binary they ran. Agent text inside a repository is untrusted input to the scanner. It is not a grant.

## What is not a sandbox

The proxy sees MCP `tools/call` messages on its stdio streams. It does not see shell commands, browser traffic, or API calls the agent makes directly. Observe mode records a denial and still forwards.
