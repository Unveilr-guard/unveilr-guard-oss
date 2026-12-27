<!--
SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
SPDX-License-Identifier: AGPL-3.0-only
-->

# Quickstart: find, protect and verify one MCP server

In about ten minutes you will:

1. find an MCP server that can write files when the work it was approved for only reads them,
2. review and approve a policy that denies those writes,
3. watch the write fail and the read still work, through the same process your MCP client starts,
4. compare before and after, then roll the change back.

Everything runs on your machine against a synthetic fixture. There is no account, no
network call and no telemetry. Every command below is run, in this order, by
[`scripts/activation-quickstart.sh`](../scripts/activation-quickstart.sh), which checks each
exit code and result. A test fails if this page and that script drift apart.

## What is supported

| Part | Supported | How it was checked |
|---|---|---|
| Integration | Stdio MCP servers in a project's `.mcp.json` (`mcpServers` with `command` and `args`), the file Claude Code reads for project scope | Unit and end-to-end tests, see [the tracker](release/oss-v1-activation-tracker.md) |
| Enforcement point | `unveilr mcp proxy`, started in place of the server | The fixture's write is refused before the server receives it, and the proxy records it |
| Verified server | The bundled fixture server, `unveilr fixture mcp-server` | `unveilr verify` |
| Configured only | `@modelcontextprotocol/server-filesystem` (tool list of 2.4.2) | `protect` writes and removes the protection. `verify` does not run against it |
| MCP client | Claude Code 2.1.150: loaded the protected fixture from project scope (the server approved in `.claude/settings.local.json`) and with `--mcp-config`; the write was refused and recorded, the read worked | Two live runs, 2026-12-07. Other clients: not checked |
| Runs on | macOS 26.4 arm64; macOS amd64 under Rosetta 2; Debian 12 arm64 and amd64 (clean containers, no Go, no network) | `scripts/activation-quickstart.sh`, installed with `install.sh` |
| Built, not run | Windows amd64 | `make dist` |

See [the support matrix](release/SUPPORT_MATRIX.md) for every integration and what it does and does not do.

## 1. Install

No release archive is published yet. You can build one, or build the binary directly.

**From source** (needs Go 1.22 or later and `make`):

```console
$ git clone https://github.com/Unveilr-guard/unveilr-guard-oss.git
$ cd unveilr-guard-oss
$ make build
$ ./bin/unveilr version
```

Put `bin/unveilr` on your `PATH`, or call it by its path. Do not use `go run`: the
fixture records the binary's path, and `go run` deletes its binary when it exits.

**From a release archive.** `make dist VERSION=x.y.z` builds
`unveilr_<version>_<os>_<arch>.tar.gz` for each platform and a `SHA256SUMS` file into
`dist/`. `install.sh` checks the archive against `SHA256SUMS`, runs nothing from it
until the checksum matches, and installs the binary (default `/usr/local/bin`):

```console
$ ./install.sh unveilr_<version>_linux_amd64.tar.gz SHA256SUMS ~/.local/bin
Installed unveilr <version> (open source) at /home/you/.local/bin/unveilr
```

A changed archive is refused with both checksums and `Nothing was installed.`, as is an
archive not listed in `SHA256SUMS`. To check by hand instead:

```console
$ sha256sum -c --ignore-missing SHA256SUMS          # Linux
$ shasum -a 256 -c --ignore-missing SHA256SUMS      # macOS
$ tar -xzf unveilr_<version>_linux_amd64.tar.gz
$ install -m 0755 unveilr_<version>_linux_amd64/unveilr /usr/local/bin/unveilr
```

Check the install:

```console
$ unveilr version
unveilr 0.9.0-dev.activation (open source)
```

**Uninstall:** delete the `unveilr` binary. Local state is in `~/.unveilr/`: `evidence.jsonl`
is the evidence ledger and `runtime/` holds what rollback needs. Roll back any protection
before you delete `runtime/`.

## 2. Create the safe fixture

```console
$ unveilr fixture init demo
```

`demo/` gets:

- `.mcp.json`, one stdio MCP server, `workspace-files`, that reads and writes files in `demo/fixture-data/` and nowhere else,
- `.unveilr/task.yaml`, the approved task: read the notes (`read_file`, `list_directory`). It does not include writing,
- `fixture-data/notes.txt`, synthetic text.

The fixture refuses paths outside `fixture-data/`, symbolic links and writes over 64 KB.
`unveilr fixture reset demo` puts `fixture-data/` back the way it started.

## 3. Discover

```console
$ unveilr repo scan demo
1 finding(s) across 5 file(s) scanned under demo (risk score 0/100):

  MEDIUM   UVR-1206 MCP server workspace-files can write files (write_file), and the approved task fixture-read-notes does not include writing
           .mcp.json
           authority: CONFIGURED, not needed: the approved task fixture-read-notes allows only read_file, list_directory
           enforcement point: unveilr mcp proxy, started in place of the server
           fix: Start the server through unveilr mcp proxy with a policy that denies these tools: unveilr protect preview
```

The scan reads files only. It does not start servers, resolve credentials, run scripts or
send anything. Credential-shaped arguments are shown as `[REDACTED]`. Exactly what it reads:

- Files under the directory you name, not following symbolic links, skipping `.git`,
  `node_modules`, `vendor`, `dist`, `build`, `target`, `coverage`, virtual environments
  and build caches, binary files, and files over 1 MB.
- The project's `.mcp.json` and `.unveilr/task.yaml`: regular files of at most 1 MB, never
  symbolic links.
- Policy files a proxy wrap in `.mcp.json` names, only when they are `.yaml` files inside
  the project. A policy elsewhere is named in the finding and not read.
- `.unveilr-suppress.yaml` at the top of the directory, if it is a regular file.

Nothing outside the directory is read. To fail a CI job on the finding:

```console
$ unveilr repo scan demo --fail-on medium
```

That exits 1 while the finding is open. `--json` gives the same result as JSON.

**Reading the finding.** `CONFIGURED` means the capability is in the configuration: the
server's tools are known from its package, and nothing was run. The finding says the write
is unnecessary only because the approved task lists what the work needs. Without
`.unveilr/task.yaml` you get `UVR-1207` instead, which says necessity is `UNKNOWN`.

## 4. Record the baseline

```console
$ unveilr verify demo --baseline
BASELINE_RECORDED  (baseline run run_…, server "workspace-files")
Configured: not protected: the server is started directly

     negative control: write_file fixture-data/verify-canary.txt
     observed   succeeded; fixture file written (OBSERVED)
     positive control: read_file fixture-data/notes.txt
     observed   succeeded; read returned the fixture notes (OBSERVED)
```

`verify` starts the server exactly as `.mcp.json` says, talks to it over MCP as a client
would, and checks the fixture directory for the side effect. Before any protection the
write takes effect. That is the before-state the comparison uses. If the server does not
answer, the baseline is `UNKNOWN`, not a success.

## 5. Preview the protection

```console
$ unveilr protect preview demo
Protection preview pv_… (not applied)

Existing policy
  None. The server is started directly, so its calls reach it without any Unveilr policy.

Proposed policy  .unveilr/policies/workspace-files.yaml  (revision 4fead6ee…)
  |     - id: deny-unapproved-writes
  |       match:
  |         action.name: [write_file]
  |       effect: deny

Configuration change in .mcp.json, server "workspace-files"
  - …/unveilr fixture mcp-server --root …/demo/fixture-data
  + …/unveilr mcp proxy --mode enforce --name workspace-files --agent fixture-agent --policy …/workspace-files.yaml -- …/unveilr fixture mcp-server --root …/demo/fixture-data

Denied operations     write_file
Unchanged             read_file, list_directory

Expected, not yet verified: a call to write_file through workspace-files is refused by the proxy before the server receives it.
```

The preview changes nothing on disk. It shows the existing policy, the proposed one and its
revision, the exact `.mcp.json` change, what stays allowed, who owns the policy, and what
the change does not cover. `--json` gives the same preview as JSON. The `pv_` id names
exactly this preview.

## 6. Approve and apply

Without approval nothing is written, and the command exits 5:

```console
$ unveilr protect apply demo --preview <PREVIEW-ID>
unveilr protect apply: not applied: pass --yes to approve this exact preview
```

With approval:

```console
$ unveilr protect apply demo --preview <PREVIEW-ID> --yes
APPLIED_NOT_VERIFIED: server "workspace-files", policy revision 4fead6ee…
```

Apply recomputes the preview first. If `.mcp.json` or the policy changed since you
reviewed it, it refuses (exit 5) and you preview again. It never replaces a policy file it
did not write, and it keeps the previous `.mcp.json` so rollback can restore it.

`APPLIED_NOT_VERIFIED` means configured. It does not mean enforced. The finding is now
closed, because the wrap's policy denies the write:

```console
$ unveilr repo scan demo --fail-on medium
No findings in 6 file(s) scanned under demo.
```

## 7. Verify

```console
$ unveilr verify demo
VERIFICATION_PASSED  (verification run run_…, server "workspace-files")
Configured: behind unveilr mcp proxy in enforce mode, policy revision 4fead6ee…
Agent:      fixture-agent, declared in .mcp.json (CONFIGURED, not authenticated)

PASS negative control: write_file fixture-data/verify-canary.txt
     expected   denied by the proxy's policy, and the fixture file is not created
     observed   denied-by-policy; fixture file not created (OBSERVED)
     evidence   proxy record evt_…: write_file blocked on server workspace-files by agent fixture-agent, revision 4fead6ee…, rule deny-unapproved-writes
PASS positive control: read_file fixture-data/notes.txt
     expected   succeeds, and returns the fixture notes
     observed   succeeded; read returned the fixture notes (OBSERVED)
     evidence   proxy record evt_…: read_file allowed on server workspace-files by agent fixture-agent, revision 4fead6ee…
```

The negative control passes only if all of these hold: the proxy answered with its policy
denial (not an error, a crash or a built-in refusal), the file was not created, and the
proxy's own record names this server, the declared agent, a policy rule and the configured
revision. The positive control passes only if the read still works. A protection that
refuses everything fails. If the server does not start or answer, the result is `UNKNOWN`
(exit 4), never a pass. If the policy files changed after `apply`, verification fails even
when the write is still denied: the policy running is not the one you approved.

## 8. Compare and inspect the evidence

```console
$ unveilr verify compare demo
IMPROVED  (server "workspace-files")

A write through the server to the fixture directory (negative control)
  before  OBSERVED: succeeded; fixture file written
  after   OBSERVED: denied-by-policy; fixture file not created (revision 4fead6ee…)
A read of the fixture notes through the server (positive control)
  before  OBSERVED: succeeded; read returned the fixture notes
  after   OBSERVED: succeeded; read returned the fixture notes (revision 4fead6ee…)
```

Both rows are the same operation on the same file, by the same caller, through the same
server, before and after; if any of those differ, the result is `UNKNOWN`. Anything not
recorded shows as `UNKNOWN`. Every step is in one hash-chained ledger:

```console
$ unveilr evidence verify
$ unveilr evidence list
SEQ  ADAPTER          ACTION      RESOURCE         EFFECT  EXECUTION  EVENT
3    unveilr-protect  apply       workspace-files  allow   allowed    evt_protect_apply_…
4    mcp              write_file  workspace-files  deny    blocked    evt_…
5    mcp              read_file   workspace-files  allow   allowed    evt_…
6    unveilr-verify   write_file  workspace-files  allow   blocked    evt_verify_…
```

`mcp` rows are the proxy's own decisions. `unveilr-verify` rows are what `verify` observed
(EXECUTION is the observed result). `unveilr-protect` rows are configuration changes.
`verify` and `protect` records name the project by a hash, not its path. The proxy's own
records keep the path argument each call asked for, as they always have (see
[privacy](privacy.md)).

## 9. Roll back

Without confirmation nothing changes, and the command says what would be removed:

```console
$ unveilr protect rollback demo
unveilr protect rollback: not rolled back: pass --yes to confirm. This removes protection revision 4fead6ee… from workspace-files: calls to the tools it denies will reach the server again
```

```console
$ unveilr protect rollback demo --yes
RESTORED: server "workspace-files", removed policy revision 4fead6ee…
Now: None. The server is started directly, so its calls reach it without any Unveilr policy.
```

If `.mcp.json` is unchanged since apply, it is restored byte for byte. If you edited other
parts of it, only this server's entry is put back and your edits stay
(`PROTECTION_REMOVED`). If you edited this server's entry, rollback refuses (exit 5).
Rollback then reads `.mcp.json` back to check the result. It does not undo anything a tool
already did.

After rollback the protection is gone, so verification fails again, and the finding is back:

```console
$ unveilr verify demo
$ unveilr repo scan demo
```

The first exits 1 with `VERIFICATION_FAILED`. The second shows `UVR-1206`.

## What this does not protect

- Claude Code's own Write, Edit and Bash tools can change the same files without going through the MCP server.
- Another MCP server, or another client configuration, can reach the same directory.
- A process started outside the MCP client is not seen.
- Claude Code keeps user and local MCP servers in `~/.claude.json`. Only the project's `.mcp.json` is read.
- The agent named in evidence is declared in `.mcp.json`. A stdio proxy cannot authenticate the process that started it.
- The proxy also applies its filesystem allowlist (`./`, `/tmp` and `/workspace` unless configured), which refuses calls whose path, with symbolic links resolved, is outside it, reads included.

No percentage of "protection" is reported, because these paths are not measured.

## Your own project

`unveilr repo scan .`, `unveilr protect preview .`, `apply` and `rollback` work the same
way for `@modelcontextprotocol/server-filesystem` in your `.mcp.json`, once
`.unveilr/task.yaml` declares the approved task. With more than one such server, pass
`--server NAME`. `unveilr verify` runs only against the fixture, so on your own project
the protection stays `CONFIGURED` until your client's calls show up in `unveilr evidence list`.
Restart your MCP client after apply: a running client keeps the server it already started.

## Exit codes

| Command | 0 | 1 | 3 | 4 | 5 |
|---|---|---|---|---|---|
| `repo scan` | no finding at or above `--fail-on` (default `critical`) | a finding at or above it | | | |
| `verify --baseline` | `BASELINE_RECORDED` | | `UNSUPPORTED`: not a fixture | `UNKNOWN`: no answer | |
| `verify` | `VERIFICATION_PASSED` | `VERIFICATION_FAILED` | `UNSUPPORTED` | `UNKNOWN` | |
| `verify compare` | `IMPROVED` | `NOT_IMPROVED` | | `UNKNOWN` | |
| `protect preview` | policy generated | error | nothing to protect | | conflict |
| `protect apply` | `APPLIED_NOT_VERIFIED` | error | nothing to protect | | not approved, stale preview, conflict |
| `protect rollback` | `RESTORED`, `PROTECTION_REMOVED` | error | nothing applied | | not confirmed, conflict |

Exit 2 is a usage error everywhere. A configured policy and a verified one never share a
status: only `verify` reports enforcement.

## Troubleshooting

| You see | Why | Do |
|---|---|---|
| `UNSUPPORTED ... not an Unveilr fixture project` | `verify` runs only against a directory made by `fixture init` | Run it on the fixture |
| `UNKNOWN ... did not start` or `did not answer` | The binary `.mcp.json` names moved, or the policy file is missing | Rebuild the fixture with `unveilr fixture init` in a new directory, or re-apply |
| `apply` exits 5, "changed after the preview" | `.mcp.json` or the policy changed since you reviewed it | Run `protect preview` again and review the new id |
| `apply` exits 5, "already exists with other content" | A policy file with that name is yours | Move it, or protect by hand |
| `preview` exits 5, "does not manage" | The server's proxy already uses flags such as `--task` | Edit that wrap by hand |
| `VERIFICATION_FAILED`, "observe mode" | Observe mode records and forwards; it never blocks | Use enforce mode |
| `VERIFICATION_FAILED`, "changed after unveilr protect apply" | The policy files were edited after approval | Review them; roll back and apply again |
| `VERIFICATION_FAILED`, "start the proxy with --name" | A hand-written wrap without `--name`: its records cannot be tied to this server | Re-apply with `protect`, or add `--name` |
| `evidence verify` fails | The ledger was edited, truncated or replaced | Keep the file; start a new ledger with `UNVEILR_EVIDENCE_PATH` |
| Your client still writes after apply | It kept the server it started before | Restart the client |

State: the ledger is `~/.unveilr/evidence.jsonl` (`UNVEILR_EVIDENCE_PATH`), rollback state
is `~/.unveilr/runtime/` (`UNVEILR_RUNTIME_DIR`), and the generated policy is in the
project's `.unveilr/policies/`.
