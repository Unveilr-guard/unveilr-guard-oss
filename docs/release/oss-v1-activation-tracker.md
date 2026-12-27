<!--
SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
SPDX-License-Identifier: AGPL-3.0-only
-->

# OSS v1 activation tracker

The goal of OSS v1: **one real risk discovered, one reviewed protection applied, one
independently verified security improvement**, in one local session, with no account.

This file tracks that goal by user journey. It is the authoritative record for v1
activation. [`docs/roadmap/OSS_RELEASE_TRACKER.md`](../roadmap/OSS_RELEASE_TRACKER.md)
remains the per-capability evidence log for the rest of the CLI. The two link to each other
rather than duplicating rows.

Last updated 2026-12-07. Status values: VERIFIED, PARTIAL, MISSING, UNKNOWN, BLOCKED.
VERIFIED always names the test or run that established it. "Owner" is the OSS CLI
maintainers for every row: no named person is assigned yet, and that assignment is open.

**Release verdict: not release-ready.** The workflow is implemented and locally verified
end to end. Two release gates stay open: no published release artifact (ACT-01) and no
independent tester (ACT-15). See [Release gate](#release-gate).

## Integration qualification matrix

Assessed separately per stage, from the code and tests in this repository. Discovery
support is not read as enforcement support.

| Integration | Versions assessed | Discovery | Config assessment | Policy generation | Preview | Application | Enforcement | Independent verification | Evidence correlation | Rollback |
|---|---|---|---|---|---|---|---|---|---|---|
| **Stdio MCP in project `.mcp.json` via `unveilr mcp proxy`** | Fixture server; `@modelcontextprotocol/server-filesystem` 2.4.2 tool list; Claude Code 2.1.150 as client | VERIFIED: `TestRepoScanIsReadOnlyAndRedacts`, `TestFixtureProjectYieldsTheUnneededWriteFinding` | VERIFIED: UVR-1206/1207, `authority_test.go`. Servers without a known tool list are not assessed | VERIFIED: `TestPreviewExplainsTheChangeAndWritesNothing` | VERIFIED: same test, no file changes | VERIFIED: `TestApply*`, `TestProtectWorksOnTheReferenceFilesystemServer` | VERIFIED for the fixture: `TestTheJourneyAgainstTheRealBinary`; two live Claude Code runs. PARTIAL for server-filesystem: configured, not executed | VERIFIED for the fixture: `unveilr verify`. MISSING for any other server | VERIFIED: proxy record names server, operation, rule, revision and declared agent. Agent is declared, not attested | VERIFIED: `TestRollback*`, `TestAnObserveWrapComesBackExactlyAsItWas` |
| Claude Code PreToolUse hook (`runtime install`, `hook claude-code`) | 2.1.150 (fail-closed needs 2.1.295, not available here) | VERIFIED: `internal/harness` tests | VERIFIED: UVR-18xx `harness scan` | PARTIAL: `policy init` packs, not derived from a finding | PARTIAL: `--dry-run` prints the settings; no preview id bound to approval | VERIFIED: `TestInstallAddsOneHookAndKeepsEverythingElse` | VERIFIED once, manually, 2026-12-06 (needs a model session). Fails open below 2.1.295 | MISSING: no repeatable check without a model | PARTIAL: ledger records the call; no verifier correlation | VERIFIED: `TestUninstallRestoresTheOriginalBytes` |
| Codex (hooks, `config.toml`) | Not pinned: vendor docs as read 2026-12-06; no local binary | VERIFIED: `internal/discovery/agent`, `harness discover` | VERIFIED: Codex UVR-18xx rules | MISSING | MISSING | MISSING: no installer | MISSING. Codex hooks have no fail-closed setting | MISSING | MISSING | MISSING |
| Cursor (hooks, agent CLI) | Not pinned: docs as read 2026-12-06 (cursor.com redirects to docs.grok.com) | VERIFIED: `harness discover` | VERIFIED: Cursor UVR-18xx rules | MISSING | MISSING | MISSING | MISSING | MISSING | MISSING | MISSING |
| Claude Desktop, Copilot MCP configs | Not pinned: config file formats only | VERIFIED: `unveilr discover` (presence) | PARTIAL: UVR-12xx/14xx static rules | MISSING | MISSING | MISSING: `protect` edits only project `.mcp.json` | MISSING (a hand-written proxy wrap works, untested here) | MISSING | MISSING | MISSING |
| HTTP/SSE MCP servers | Not applicable | PARTIAL: URL found and flagged (UVR-1401) | PARTIAL | MISSING | MISSING | MISSING | MISSING: the proxy is stdio only | MISSING | MISSING | MISSING |

**Selected for v1: stdio MCP in project `.mcp.json`, protected by `unveilr mcp proxy`.**
It is the only integration where Guard sits in the execution path, can be exercised
without a model or an account, and whose result can be observed independently: the side
effect on disk, the client's response, and the proxy's own record. The Claude Code hook
also enforces, but proving it needs a model session and it fails open on versions before
2.1.295. Popularity was not a factor.

## Requirements by journey

Columns: ID · requirement and acceptance · versions · existing → change · depends on ·
tests · evidence · status · limitations · blocks release. Owner: OSS CLI maintainers
(unassigned) for every row.

### J1 Install

| ID | Requirement and acceptance | Versions | Existing → change | Depends | Tests | Evidence | Status | Limitations | Blocks |
|---|---|---|---|---|---|---|---|---|---|
| J1.1 | Versioned archives with checksums for each supported platform | Go 1.22+; linux/darwin amd64/arm64, windows amd64 | Release workflow built bare binaries → `make dist` / `scripts/dist.sh`: `go mod verify`, `-trimpath`, version stamped, tar.gz, `SHA256SUMS`, no macOS metadata | Go | `make dist VERSION=0.9.0-dev.activation` | 5 archives | VERIFIED (local) | Not signed. Byte-identical rebuilds not claimed | No |
| J1.2 | Clean environment installs the archive, checks it and its version (ACT-01) | Debian 12 arm64/amd64; macOS 26.4 arm64; macOS amd64 (Rosetta 2) | `install.sh` installed a nonexistent Git tag → installs an archive only after its checksum matches; clear refusals | J1.1 | Containers with no Go and `--network none`; macOS both architectures | Tampered, unlisted and misnamed archives refused, nothing written, no temp files left; quickstart passed on all four | PARTIAL: archive built locally | No published release exists to install | **Yes** (BLOCKED on publication) |
| J1.3 | Source build works on the CI toolchain | Go 1.22.12 | `make build` → unchanged | Go 1.22 | `golang:1.22` container: build, vet, `go test -race ./...`, `make trust` | All packages ok | VERIFIED | Needs network for one module | No |
| J1.4 | Release pipeline builds, installs and runs the quickstart before anything ships | ubuntu-22.04, macos-14 runners | `release-candidate.yml` built binaries only → `make check`, `make trust`, `dist.sh`, then `install.sh` + quickstart on two runners; actions pinned by SHA | J1.1, J1.2 | YAML parsed; job logic run locally | — | PARTIAL: never run on GitHub | Not run until a maintainer dispatches it | No |
| J1.5 | Uninstall documented | all | None → `install.sh` and quickstart say how | J1.2 | — | — | VERIFIED (doc) | Removal not run in a container: a safety check blocks scripted `rm` there | No |
| J1.6 | Windows | windows/amd64 | Built only | J1.1 | none | none | BLOCKED: no Windows host | — | No |

### J2 Discover and assess

| ID | Requirement and acceptance | Versions | Existing → change | Depends | Tests | Evidence | Status | Limitations | Blocks |
|---|---|---|---|---|---|---|---|---|---|
| J2.1 | Read-only discovery: no writes, no execution, no credential resolution, no upload (ACT-03) | `.mcp.json` stdio | `repo scan` contract kept; dependency test added | none | `TestRepoScanIsReadOnlyAndRedacts`, `TestScannerCannotExecuteOrUpload` | Scanner imports neither `os/exec` nor `net` | VERIFIED | Static read only | No |
| J2.2 | Discovery stays inside the requested scope | all | Content scan followed symbolic links out of the tree; wrap policies outside the project were read → links skipped; only in-project `.yaml` policies read, others named | J2.1 | `TestRunInspectScanDoesNotFollowSymlinksOutOfTheTree`, `TestDiscoveryReadsOnlyPoliciesInsideTheProject`, `TestARelativeProjectPathStillFindsItsOwnPolicy`, `TestProjectServersRefusesLinksAndHugeFiles` | — | VERIFIED | A deny only outside the project leaves the finding open | No |
| J2.3 | Exactly which sources are inspected is documented | all | None → [quickstart, Discover](../quickstart.md#3-discover) and [privacy](../privacy.md) | J2.2 | — | — | VERIFIED (doc) | — | No |
| J2.4 | Finding with identity, capability, evidence, consequence, restriction, enforcement point, unmanaged paths, classification (ACT-04) | fixture; server-filesystem 2.4.2 | None → UVR-1206 and UVR-1207 with `authority` detail | J2.1 | `TestFixtureProjectYieldsTheUnneededWriteFinding`, `TestWithoutATaskNecessityIsUnknownNotExcessive` | Quickstart step 3 | VERIFIED | Known tool lists only | No |
| J2.5 | Sensitive values redacted in findings | all | Only AWS/GitHub/key patterns → MCP argument and URL redactor reused | J2.4 | `TestFindingEvidenceRedactsCredentialArguments`, `TestRepoScanIsReadOnlyAndRedacts` | Fixed a pre-existing leak: UVR-1401/1201/1203 printed raw `--api-key` values | VERIFIED | Pattern-based | No |

### J3 Baseline

| ID | Requirement and acceptance | Versions | Existing → change | Depends | Tests | Evidence | Status | Limitations | Blocks |
|---|---|---|---|---|---|---|---|---|---|
| J3.1 | Synthetic, isolated, resettable fixture | fixture | None → `unveilr fixture init|reset|mcp-server`, with `--json` | none | `internal/fixture` tests; `TestFixtureCommandsSpeakJSON` | — | VERIFIED | One write tool | No |
| J3.2 | Comparable baseline observed, not assumed (ACT-05) | fixture | None → `unveilr verify --baseline` | J3.1 | `TestTheJourneyAgainstTheRealBinary` | `BASELINE_RECORDED` | VERIFIED | No answer gives UNKNOWN | No |

### J4 Review and protect

| ID | Requirement and acceptance | Versions | Existing → change | Depends | Tests | Evidence | Status | Limitations | Blocks |
|---|---|---|---|---|---|---|---|---|---|
| J4.1 | Preview shows existing and proposed policy, operation, resources, unchanged capabilities, ownership, boundary, limitations; writes nothing (ACT-06) | fixture; server-filesystem 2.4.2 | None → `unveilr protect preview` | J2.4 | `TestPreviewExplainsTheChangeAndWritesNothing` | Quickstart step 5 | VERIFIED | Re-encodes `.mcp.json` key order | No |
| J4.2 | Apply only with approval of that exact preview (ACT-07) | same | None → `protect apply --preview ID --yes` | J4.1 | `TestApplyWithoutApprovalChangesNothing`, `TestApplyRefusesAPreviewOfAnotherState` | Exit 5 without `--yes` | VERIFIED | — | No |
| J4.3 | Validation, revision, atomic write, backup, conflict detection, no overwrite of other policies | same | None → one read of `.mcp.json`, plan from those bytes, refuse existing policy file, re-load written policy, effective revision recorded, re-read before the rename | J4.2 | `TestApplyNeverReplacesAnotherPolicyFile`, `TestPreviewRefusesAWrapItDoesNotManage`, `TestApplyRefusesAChangeMadeWhileApplying` | `APPLIED_NOT_VERIFIED` record | VERIFIED | The rename itself is not locked against other writers | No |
| J4.4 | A failed apply leaves nothing behind and says so truthfully | same | Policy file stayed after a failed backup while saying "nothing was changed" → every later failure removes it; a failed rollback record undoes the change | J4.3 | `TestApplyThatCannotKeepABackupChangesNothing` | — | VERIFIED | — | No |

### J5 Enforce and verify

| ID | Requirement and acceptance | Versions | Existing → change | Depends | Tests | Evidence | Status | Limitations | Blocks |
|---|---|---|---|---|---|---|---|---|---|
| J5.1 | Restricted operation prevented before its side effect at the real boundary (ACT-08) | fixture; Claude Code 2.1.150 | Proxy denies before forwarding (existing) | J4.3 | `TestTheJourneyAgainstTheRealBinary`; two live Claude Code runs | Canary absent, `-32002 blocked by local policy`, proxy record `blocked` | VERIFIED | Fixture server only | No |
| J5.2 | Legitimate operation still succeeds (ACT-09) | same | — | J5.1 | same; `refuses everything` case fails | Notes returned, record `allowed` | VERIFIED | — | No |
| J5.3 | Record names correct agent, operation, resource, revision (ACT-10) | same | Proxy recorded `local-mcp-server` and dropped the task's agent → `--name`, declared `--agent`, task agent recorded | J5.1 | `TestRecordsNameTheServerAndTheDeclaredAgent`, `TestATaskBoundProxyRecordsTheTasksAgent`, `TestTheNegativeControlNeedsTheRightRecord` | Live records: `server=workspace-files agent=fixture-agent rule=deny-unapproved-writes rev=4fead6ee…` | VERIFIED | Agent declared in `.mcp.json`, not authenticated: a stdio proxy cannot know its caller | No |
| J5.4 | Broken or unavailable adapter never passes (ACT-14) | fixture | None → 10 cases with the real binary and a fake enforcement point | J5.1 | `TestBrokenEnforcementPointsDoNotPass` | 6 FAILED, 4 UNKNOWN, 0 passed | VERIFIED | — | No |
| J5.5 | Observe mode never reports prevention | fixture | Fixed in H2a → verify fails observe wraps | — | `TestObserveModeSealsWhatActuallyHappened`, `observe mode` case | — | VERIFIED | — | No |
| J5.6 | Policy integrity: an edited policy is not the approved one | fixture | None → apply records the effective revision; verify fails when the loaded revision differs | J4.3 | `TestAnEditedPolicyIsNotTheApprovedOne` | — | VERIFIED | Only for protections `protect apply` made | No |
| J5.7 | Allowlist cannot be bypassed through symbolic links | all | Compared paths as written → links resolved on both sides | — | `TestAllowlistFollowsLinksBeforeComparing` | — | VERIFIED | — | No |

### J6 Compare and evidence

| ID | Requirement and acceptance | Versions | Existing → change | Depends | Tests | Evidence | Status | Limitations | Blocks |
|---|---|---|---|---|---|---|---|---|---|
| J6.1 | Same property compared under the same conditions; CONFIGURED/OBSERVED/UNKNOWN kept apart (ACT-11) | fixture | None → `unveilr verify compare`, requires equal operation, resource, caller and server | J3.2, J5 | `TestTheJourneyAgainstTheRealBinary`, `TestCompareNeedsTheSameTestConditions`, `TestCompareWithoutRunsIsUnknown` | `IMPROVED` | VERIFIED | Latest runs only | No |
| J6.2 | One existing ledger; records carry agent, adapter version, resource, operation, revision, decision, result, method, timestamp, id | all | Ledger reused; verification context in `intent.context` (public schema unchanged), now with `method` and `approvedRevision` | — | journey test asserts `method` | `evidence verify` VERIFIED | VERIFIED | Proxy records keep the requested path (existing). Tamper-evident to the file holder only | No |
| J6.3 | Unmanaged paths disclosed, no protection percentage (ACT-12) | all | None → listed in finding, preview, verify, compare | — | `TestPreviewExplainsTheChangeAndWritesNothing`, `TestCompareWithoutRunsIsUnknown` | — | VERIFIED | — | No |
| J6.4 | Evidence inspection names who wrote each record | all | `evidence list` showed no adapter → ADAPTER, ACTION, RESOURCE columns | — | quickstart step | — | VERIFIED | — | No |

### J7 Roll back

| ID | Requirement and acceptance | Versions | Existing → change | Depends | Tests | Evidence | Status | Limitations | Blocks |
|---|---|---|---|---|---|---|---|---|---|
| J7.1 | Confirmed rollback restores, keeps unrelated edits, refuses changed entries, records and re-checks state (ACT-13) | fixture; server-filesystem 2.4.2 | None → `protect rollback --yes` | J4.3 | `TestRollbackRestoresTheOriginalBytes`, `TestRollbackKeepsUnrelatedEdits`, `TestRollbackLeavesAHandEditedServerAlone`, `TestAnObserveWrapComesBackExactlyAsItWas` | `RESTORED`, then `VERIFICATION_FAILED` | VERIFIED | Does not undo what a tool did | No |

### J8 Release

| ID | Requirement and acceptance | Versions | Existing → change | Depends | Tests | Evidence | Status | Limitations | Blocks |
|---|---|---|---|---|---|---|---|---|---|
| J8.1 | Canonical quickstart with only tested commands | all | None → `docs/quickstart.md` + `scripts/activation-quickstart.sh` + `TestQuickstartPublishesOnlyTestedCommands` | all | script on 4 platforms | 17 steps, 0 to 3 s machine time | VERIFIED | Machine time, not human time | No |
| J8.2 | Independent tester completes the quickstart (ACT-15) | — | none | J8.1, J1.2 | none | none | BLOCKED: no participant | — | **Yes** |
| J8.3 | No analytics; activation = local `VERIFICATION_PASSED` | all | ADR-009 already forbids telemetry → privacy doc updated | — | `TestREADMEOnlyAdvertisesImplementedLocalTrustCommands` | — | VERIFIED | No completion rates exist to report | No |
| J8.4 | Regression preserved (ACT-16) | Go 1.22, 1.26 | — | — | `make check`, `make trust`, Go 1.22 container | all green | VERIFIED | — | No |
| J8.5 | Team adoption contract written, not built | — | none → [team-adoption-contract.md](team-adoption-contract.md) | — | — | — | VERIFIED (doc) | Next release | No |
| J8.6 | Named owners for each requirement | — | none | — | — | — | MISSING: needs a maintainer decision | — | No |

## Acceptance tests

| Test | Status | Established by |
|---|---|---|
| ACT-01 Clean installation | PARTIAL / BLOCKED | Locally built archives installed with `install.sh` and version-checked in clean Debian 12 arm64 and amd64 containers and on macOS arm64 and amd64. No published artifact exists; publishing needs maintainer authorization |
| ACT-02 Standalone operation | VERIFIED | Quickstart in containers with `--network none`, no account, empty HOME |
| ACT-03 Read-only discovery | VERIFIED | `TestRepoScanIsReadOnlyAndRedacts`, `TestScannerCannotExecuteOrUpload`, `TestDiscoveryReadsOnlyPoliciesInsideTheProject` |
| ACT-04 Reproducible finding | VERIFIED | `TestFixtureProjectYieldsTheUnneededWriteFinding` |
| ACT-05 Safe baseline | VERIFIED | `TestTheJourneyAgainstTheRealBinary` |
| ACT-06 Policy preview | VERIFIED | `TestPreviewExplainsTheChangeAndWritesNothing` |
| ACT-07 Explicit application | VERIFIED | `TestApplyWithoutApprovalChangesNothing` |
| ACT-08 Negative verification | VERIFIED | `TestTheJourneyAgainstTheRealBinary`; two Claude Code 2.1.150 live runs |
| ACT-09 Positive verification | VERIFIED | same |
| ACT-10 Evidence correlation | VERIFIED, agent declared | `TestTheNegativeControlNeedsTheRightRecord`, `TestRecordsNameTheServerAndTheDeclaredAgent` |
| ACT-11 Before/after comparison | VERIFIED | `TestTheJourneyAgainstTheRealBinary`, `TestCompareNeedsTheSameTestConditions` |
| ACT-12 Unmanaged paths | VERIFIED | `TestPreviewExplainsTheChangeAndWritesNothing` |
| ACT-13 Rollback | VERIFIED | `TestRollback*` |
| ACT-14 Failure handling | VERIFIED | `TestBrokenEnforcementPointsDoNotPass` (10 cases), `TestAnEditedPolicyIsNotTheApprovedOne` |
| ACT-15 Public quickstart | BLOCKED | No independent tester. The scripted run is not a substitute |
| ACT-16 Regression preservation | VERIFIED | `make check`, `make trust`, Go 1.22.12 container |

`make activation` runs the ACT-03 to ACT-14 packages. `make trust` includes it, so the
`local-trust` CI job runs them.

## Release gate

| Gate | State |
|---|---|
| One integration completes the workflow | Met (stdio MCP, fixture) |
| Supported versions documented | Met: quickstart and support matrix |
| Managed operation independently verified | Met for the fixture |
| Negative and positive controls pass | Met |
| Before/after evidence comparable | Met |
| Rollback works | Met |
| Unmanaged paths disclosed | Met |
| Installation reproducible | Met locally on four platforms; no published artifact |
| Quickstart succeeds in a clean environment | Met by script; **not** by an independent person |
| No cloud account required | Met |
| No critical release-blocking security defects | None known. Fixed during this work: credential values in MCP finding evidence; discovery reading through symbolic links and outside the project; the proxy allowlist bypassable through symbolic links; unrecorded server and agent identity; rollback turning observe into enforce; apply racing `.mcp.json` edits and leaving its policy after a failure; a data race in verify |
| Maintainer release authorization | **Open** |

## Mutation checks

Every guard added for this workflow was removed in turn, and each removal must make a
test fail. All 16 do: approval, preview id, the stale check before the rewrite, rollback
confirmation, rule check, denial classification, correlation, unanswered control, observe-mode wrap, backup
cleanup, policy integrity, comparison conditions, discovery scope, relative paths, symlink
skipping, and allowlist resolution. Four were caught only after tests were added for them.

## Test log

| Date | Command | Result |
|---|---|---|
| 2026-12-06 | `make check`, `make trust` (macOS, Go 1.26.4) | pass |
| 2026-12-06 | `golang:1.22` container: build, vet, `go test -race ./...`, `make trust`, quickstart | pass |
| 2026-12-07 | Debian 12 arm64/amd64, `--network none`, `install.sh` + `scripts/activation-quickstart.sh` | pass; tampered, unlisted and misnamed archives refused |
| 2026-12-07 | macOS 26.4 arm64 and amd64 (Rosetta 2), `install.sh` + quickstart | pass |
| 2026-12-07 | Claude Code 2.1.150, `claude -p --mcp-config .mcp.json` | write refused `-32002`, canary absent, read returned notes, records correlated. An earlier attempt ended on an API socket error before any tool call |
| 2026-12-07 | Claude Code 2.1.150, project scope (`enabledMcpjsonServers` in `.claude/settings.local.json`, no `--mcp-config`) | same result |
| 2026-12-07 | After gap closure: `make check`, `make trust`, `make quickstart` (macOS, Go 1.26.4); `golang:1.22` container: `go vet`, `go test -race ./...`, `make trust`, quickstart | all pass |
