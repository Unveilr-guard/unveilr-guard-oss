# Privacy and network behavior

Unveilr Guard's local workflows are designed for repositories and workstations
that may contain credentials, source code, prompts and private agent
configuration.

## No-account local workflows

These commands require no account and make no intentional network request:

- `unveilr demo`
- `unveilr mcp discover`
- `unveilr repo scan <path>`
- `unveilr policy test` without `--remote`
- `unveilr mcp proxy` without `--server`
- `unveilr evidence verify`

The OSS binary contains no product telemetry client.

## Explicit Enterprise workflows

Network access is limited to operations the user selects:

- `unveilr mcp register --all`
- `unveilr policy test --remote --server <id>`
- `unveilr mcp proxy --server <id> -- ...`
- `unveilr mcp status` when `UNVEILR_API_TOKEN` is configured

Those calls use `UNVEILR_SAAS_URL` and a tenant-bound bearer token. Enterprise
proxy mode submits MCP tool metadata and arguments to the policy simulation
endpoint because they are the object being governed. Do not select Enterprise
mode when that data must remain on the workstation.

## Local evidence

The proxy writes a mode-`0600`, append-only JSONL ledger. Records are
hash-chained so editing, reordering or removing an interior retained record is
detected by `unveilr evidence verify`.

Raw tool arguments are omitted from persisted evidence. Evidence contains the
tool name, MCP server identifier, decision, matching policy/rule, execution
status and redaction metadata. File paths used for local path policy can appear
in evaluation context; configure the ledger location and retention accordingly.

Local tamper evidence does not prevent a user who controls the workstation from
deleting the entire ledger or truncating an unanchored suffix. Enterprise adds
centrally retained evidence and organization-level controls.
