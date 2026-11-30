# Threat model

## Assets

Local source, credentials on the workstation, MCP tool calls that actually pass through the proxy, and the local evidence file.

## Attacker assumptions

- Repository content, MCP tool descriptions, and agent instructions may be hostile.
- The developer user can change their own config, unset the proxy, and read the evidence file.
- The OSS binary does not have a trusted path to cloud IAM, GitHub tokens, or IDE internals unless the user routes a specific stdio server through it.

## In scope

- Static indicators for committed secrets, dangerous MCP declarations, workflow permission wideners, and instruction-override text.
- Deterministic deny of mediated tool calls that match a local policy or task rule.
- Redaction of credential-shaped values in discovery and repository evidence snippets.
- Detecting a local edit to the hash-chained ledger.

## Out of scope

- Stopping a process that never connects to the proxy.
- Proving an agent used a credential that merely appears in a file.
- Independent third-party attestation of the ledger.
- Human approval collection, credential brokering, and organization-wide inventory. Those belong to Enterprise and are not simulated here.
- Malicious code the user chooses to run as the MCP child after an allow.

## Residual risk

A same-user attacker who can rewrite `~/.unveilr/evidence.jsonl` and every hash can produce a new chain. Verification detects an edit that breaks the chain. It does not detect a full rewrite by someone who recomputes hashes. That limitation is why the ledger is described as tamper-evident, not immutable and not independently verified.
