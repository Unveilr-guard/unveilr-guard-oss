# Changelog

## Unreleased

Added:

- `unveilr setup` protects Claude Code in one step: it writes default rules, installs the hook, and checks that the hook blocks.
- The `safe-defaults` pack blocks mass deletes, lost Git work, force pushes, disk and system damage, database and cloud deletes, credential reads, and changes to the guard itself.
- Policies can match `context.risk`, which says what a command would do. `context.program` now matches every program a command runs.
- A hook installed from Homebrew keeps working after an upgrade.

Security:

- Task `resources` now hold as directories. A path containing `..` is refused, and `/repo/src` no longer covers `/repo/src-secrets`. Before this, `repo/../.env` passed a task limited to `repo/`.
- A task with `resources` that relied on a partial name, such as `repo/file-`, no longer matches. Name the directory or the exact file.
- An action with no agent id is refused when a task is bound. The shipped commands always set one.
- A `warn` rule no longer cancels a `deny` rule that matches the same action. Before this, the action ran.
- The proxy refuses batched messages, invalid JSON, and keys that differ from the protocol only in letter case. Before this, some of these reached the server without a check. The server now receives the message the proxy checked, re-encoded.
- The filesystem allowlist covers `path`, `paths`, `file_path`, `filePath`, `notebook_path`, `directory`, `source`, and `destination`. Before this, `read_multiple_files` and `move_file` could leave the allowlist. `~`, `file:` URLs, links followed by `..`, and dangling links are resolved or refused.
- The proxy redacts credentials in every server response, including errors, and removes the whole body of a private key, not only its first line.
- Credentials inside connection URLs are redacted in discovery output. More key and token formats are detected.
- An unreadable or invalid config file, a second document in a policy file, an unknown key in a task file, and a named policy directory with no YAML are now errors. Before this, they were ignored and rules could be missing without notice.
- `unveilr evidence verify` rejects a record with added or repeated keys.
- The Claude Code hook recognizes the program in a command such as `A=/x curl ...`.
- The detector reads arguments as the tool will, not as JSON text. Before this, a line break before `rm -rf` hid the command.
- The Claude Code hook checks every path a call names, not only the first. A rule on `context.path` also matches a longer spelling of the file, a link to it, and any of several paths.
- The proxy no longer passes `UNVEILR_API_TOKEN` to the MCP server it starts.
- One very long argument could make the evidence file unreadable or hang the proxy. Paths over 4096 bytes and calls with too many paths are refused, and oversized records are shortened.
- Credentials in a URL are removed before the URL is written to evidence.
- The API token is sent only over https, or to this machine. Redirects are not followed.
- `repo scan` says how many findings the scanned repository's own `.unveilr-suppress.yaml` hides, and reports an error instead of a partial result. An unknown key in that file, such as a misspelled `expires`, makes the file ignored with a message.
- Control characters in names from a scanned repository are replaced before they are printed.
- `unveilr protect apply` does not write through a linked `.unveilr` folder.
- An empty value in a policy `match` is an error, because it never matches.

These changes can refuse calls that used to run. Check policy, task, and config files before you upgrade.

## 0.9.0-rc.1

Release candidate. Not v1.0.0.

- Repository authority rules with stable `UVR-*` ids, redacted evidence, and suppressions.
- Agent bill of materials (`unveilr bom`) without a CycloneDX compliance claim.
- Policy validate, explain, and init, plus ten local packs.
- Task authorization and session sequence checks that can only tighten a decision.
- Authority diff for two trees, including JSON, Markdown, and SARIF.
- Evidence list. Verification remains a local hash chain.
- UAAB reference runner (`unveilr benchmark run`). No third-party scores.
- Twenty executable public scenarios.
- Proxy observe mode, documented as non-enforcing.
- Denied stdio `tools/call` messages are not written to the child.

## Earlier

Local discovery, content scanning, policy evaluation, stdio proxy, and hash-chained evidence landed before this candidate. See git history for those commits.
