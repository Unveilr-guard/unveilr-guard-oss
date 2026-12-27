<!--
SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
SPDX-License-Identifier: AGPL-3.0-only
-->

# Unveilr Guard

**See what your coding agent can reach, block what it shouldn't, and prove it.**

Unveilr Guard sits in front of Claude Code's tools and in front of your MCP servers. It
refuses destructive commands and reads of credential files before they run, and keeps a
local record of each decision. No account and no telemetry.

## Protect Claude Code

You need Go 1.22 or later and `make`. No binary is published yet.

```console
$ git clone https://github.com/Unveilr-guard/unveilr-guard-oss.git
$ cd unveilr-guard-oss && make build
$ sudo install -m 0755 bin/unveilr /usr/local/bin/unveilr
$ unveilr setup
Rules  ~/.unveilr/policies/safe-defaults.yaml (new)
Hook   ~/.claude/settings.json (installed)

Checking the installed hook. None of these are run:
  rm -rf ~                  blocked
  git push --force          blocked
  read ~/.aws/credentials   blocked
  git status                allowed

Claude Code sessions you start from now on are protected.
```

`unveilr setup --dry-run` shows the changes first. `unveilr setup --observe` records what
would be blocked and blocks nothing. `unveilr runtime uninstall` puts your settings back.

| Blocked by default | Still allowed |
|---|---|
| `rm -rf` of the project, its `.git`, your home, or a folder outside the project | `rm -rf node_modules`, `rm -rf /tmp/x` |
| `git push --force`, `git reset --hard`, `git clean -f`, `git stash clear`, `git branch -D` | `git push --force-with-lease`, `git reset HEAD~1` |
| Formatting or overwriting a disk, `chmod -R` outside the project | `chmod -R u+x scripts` |
| `DROP TABLE` in a database client, `terraform destroy`, `kubectl delete ns`, `aws ... delete-*` | `terraform plan`, `kubectl delete pod x` |
| Reading `.env`, SSH private keys, AWS, Google Cloud, Kubernetes, Docker and GitHub CLI credentials | `.env.example`, `*.pub`, `ssh -i KEY`, `docker run --env-file .env` |
| Changing Unveilr's rules or Claude Code's user settings | Reading them |

Commands inside `sh -c`, `$(...)`, `sudo`, `eval`, pipes to a shell and here-documents
are checked too. The rules are a short YAML file: delete a rule to allow what it blocks.

**What it does not stop.** It reads the command, not what a program does. A Python script
that deletes your files is not seen, and neither is a process outside Claude Code. It
stops mistakes and simple attacks. It is not a sandbox. Claude Code before 2.1.295 runs
the tool if the hook crashes or times out. See [Limitations](#limitations).

## Other commands

```console
$ unveilr discover              # what agents and MCP servers exist on this machine
$ unveilr repo scan .           # what AI-SDLC risk is in this repository
$ unveilr mcp proxy --policy guard.yaml -- <command> # shield a local MCP server
$ unveilr protect preview demo  # review a policy for a finding; changes nothing
$ unveilr evidence list         # what was allowed and blocked
$ unveilr harness coverage      # what Claude Code, Codex and Cursor let Unveilr control here
$ unveilr bom .                 # agent bill of materials
$ unveilr demo                  # safe offline tour
```

[docs/quickstart.md](docs/quickstart.md) protects one MCP server and verifies it, step by
step, in about ten minutes.

---

## Why this exists

AI coding agents run with your credentials. A single agent on a developer laptop
typically has: a cloud identity that can assume other roles, MCP servers rooted
above the project directory, a shell, and long-lived keys sitting in `~/.aws`.

Most teams cannot answer three questions about that:

- **how many agents do we have?**
- **what can they reach?**
- **who owns them?**

Unveilr Guard answers those from the machine the agents run on, explains why a
path is dangerous, and — where it sits authoritatively in the call path — refuses
the action.

## Status

**Release candidate, not v1.0.0.** Schemas are versioned `v1alpha1`. The local
commands below run without an account. Stable v1.0.0 is blocked on independent
usability testing and maintainer release authorization. See
[docs/release/RELEASE_READINESS.md](docs/release/RELEASE_READINESS.md), the
[support matrix](docs/release/SUPPORT_MATRIX.md) and the
[activation tracker](docs/release/oss-v1-activation-tracker.md).

## Install from an archive

`make dist VERSION=x.y.z` builds archives and `SHA256SUMS` for Linux, macOS and Windows.
`./install.sh ARCHIVE SHA256SUMS [DIR]` checks one and installs it. No archive is
published yet. See [docs/quickstart.md](docs/quickstart.md#1-install).

## What it does

### Discover (`unveilr discover`, also `unveilr mcp discover`)

Fingerprints locally-installed coding agents (Claude Code, Claude Desktop,
Cursor, GitHub Copilot — presence evidence only) and finds locally-configured
MCP servers across those same clients plus project `.mcp.json`.

**Credential values are never returned, printed, logged or stored.** Any
credential-shaped value in a server's arguments or URL is replaced with
`[REDACTED]` before it leaves the process — the flag or parameter name
survives ("this server holds an API key" is the useful signal), only the
value is stripped.

### Inspect (`unveilr repo scan <path>`)

Runs detectors over a repository and reports findings — secrets, prompt
injection, command/SQL injection, path traversal, PII — with a stable rule ID,
severity, and the message that explains it. The explicit namespace keeps a
repository scan distinct from MCP discovery for humans and automation.

```console
$ unveilr repo scan . --fail-on high
1 finding(s) across 12 file(s) scanned under . (risk score 40/100):

  CRITICAL SEC-AWS  AWS access key id
           handler.py
```

`--json` for machine output, `--fail-on <severity>` to gate CI on it (exit
non-zero at or above the threshold; default `critical`).

[docs/findings/catalog.yaml](docs/findings/catalog.yaml) documents 29 rules
under `UVR-XXXX` IDs — that catalogue is the target shape, not the shipped
one: the detector currently implements 12 rules under a different scheme
entirely (`SEC-AWS`, `PI-001`, `CI-002`, …, see
[internal/scanner/detect/detect.go](internal/scanner/detect/detect.go)).
Neither the ID format nor the coverage match yet.

### Guard

A local MCP gateway that evaluates each tool call against your policy before
forwarding it upstream.

```
Agent ──MCP──▶ Unveilr Guard ──▶ policy ──▶ allow ──▶ upstream server
                              └──▶ deny  ──▶ controlled error + evidence
```

Policies are YAML, evaluated deterministically:

```yaml
apiVersion: guard.unveilr.ai/v1alpha1
kind: Policy
metadata:
  name: protect-local-files
spec:
  rules:
    - id: protect-file-tools
      description: This MCP server may not expose file-read tools.
      match:
        action.type: mcp.tool
        action.name: [read_file, read_multiple_files]
      effect: deny
```

Save that document as `guard.yaml`, test it without executing anything, then
place the proxy in front of a stdio MCP server:

```console
unveilr policy test --policy guard.yaml --tool read_file
unveilr mcp proxy --policy guard.yaml -- your-mcp-server
```

`--policy` accepts a file or directory and is repeatable. Without it, Unveilr
loads configured policy paths, then existing `~/.unveilr/policy.yaml`,
`~/.unveilr/policy.yml`, and `~/.unveilr/policies/`. With no policy, the proxy
still applies its built-in filesystem allowlist and high-risk detector, and says
clearly that no authored policy was loaded.

Authoritative proxy decisions are written to a private, hash-chained local
ledger; an append failure is surfaced on stderr. Raw tool arguments are omitted
from persisted evidence. Verify the retained chain at any time:

```console
unveilr evidence verify
```

Local mode makes no network calls. Supplying both `--server <enterprise-id>` and
`UNVEILR_API_TOKEN` explicitly adds central Enterprise decisioning; when that
mode is selected, loss of the control plane fails closed.

## Limitations

Read this section. It is the part most tools leave out.

- **Runtime enforcement is adapter-specific.** Unveilr Guard blocks actions on
  paths where it sits authoritatively — today, the MCP gateway. It does not
  intercept everything an agent does, and it never claims to.
- **A local guard can be bypassed** by any process that does not route through
  its interception path.
- **Discovery is not proof of exploitability.** Finding that an agent *can* reach
  something is not evidence that it has, or that an attacker could.
- **Credential discovery does not imply exfiltration.** We detect that a
  credential is reachable, nothing more.
- **Privilege analysis may be incomplete.** Where conditional IAM cannot be fully
  resolved, findings say so and carry a lower confidence.
- **This is not a replacement** for CSPM, EDR, IAM, SIEM or sandboxing. It
  answers a narrower question: what can this agent do, and should it.
- **Organisation-wide correlation requires the commercial control plane.** A
  single workstation cannot see the organisation, and this tool will not pretend
  otherwise.

## Open source vs Enterprise

The open-source product is not a demo, a trial, or an installer for something
else. It is designed to be genuinely useful with no account.

| | Unveilr Guard (this repo, AGPL) | Unveilr Guard Enterprise |
|---|---|---|
| Discover · inventory · assess · explain | ✓ | ✓ |
| Policy-as-code, local evaluation | ✓ | ✓ |
| Local enforcement (supported adapters) | ✓ | ✓ |
| Local evidence | ✓ | ✓ |
| Organisation-wide identity graph | — | ✓ |
| Cross-workstation / cross-account correlation | — | ✓ |
| Central decisioning, approvals, step-up | — | ✓ |
| Distributed enforcement, containment | — | ✓ |
| Tamper-evident central evidence, retention | — | ✓ |

Enterprise is reached over **HTTPS**. The AGPL binary never links proprietary
code — see [ADR-002](docs/architecture/adr/ADR-002-agpl-and-network-boundary.md)
and [ADR-007](docs/architecture/adr/ADR-007-no-proprietary-imports.md).

**We do not remove capability from the OSS product to create Enterprise value.**
The split is organisational scope, not artificial crippling.

## Privacy

- Core local workflows work offline.
- This build contains no product telemetry client.
- Network access occurs only in explicit Enterprise workflows: `mcp register`,
  `policy test --remote`, `mcp proxy --server`, and the connectivity portion of
  `mcp status` when an API token is configured.
- Secret values, source code, prompts, environment variable values and file
  contents are not uploaded by local workflows.

See [docs/privacy.md](docs/privacy.md).

## Contributing

New detection rules are especially welcome, and there is a bar: a rule needs a
threat, preconditions, evidence, severity and confidence rationale, likely false
positives, remediation, and a test fixture. See
[CONTRIBUTING.md](CONTRIBUTING.md).

## Security

Please do not open public issues for vulnerabilities. Email security@unveilr.ai. See
[SECURITY.md](SECURITY.md).

## License

[AGPL-3.0-only](LICENSE). The AGPL **permits commercial use**; this is not a
non-commercial licence. If you need to embed or redistribute Unveilr Guard inside
a proprietary product, see [COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md).

"Unveilr" and "Unveilr Guard" are trademarks — see [TRADEMARKS.md](TRADEMARKS.md).
The licence covers the software, not the marks.

> Licensing, plugin, embedding, combined-work, trademark, CLA, and commercial
> licensing terms should be reviewed by qualified legal counsel before public
> release.
