# OSS release tracker

Updated for the local candidate `0.9.0-rc.1`. This is an evidence log, not a release announcement.

## Product boundary

| Tree | Role |
|---|---|
| `unveilr-guard-oss` (this repo) | AGPL local CLI: discovery, scan, policy, stdio MCP proxy, evidence, benchmark |
| `unveilr-guard` | Proprietary control plane, gateway, console, and commercial docs site |

Local commands do not require `UNVEILR_API_TOKEN`. Enterprise decisioning runs only when `--server` and a token are both set.

OSS v1 activation (find, protect, verify one MCP server) is tracked by user journey in
[docs/release/oss-v1-activation-tracker.md](../release/oss-v1-activation-tracker.md).

## Capability evidence

| Capability | Status | Evidence |
|---|---|---|
| Agent presence discovery | Implemented, host-dependent | `internal/discovery/agent`, `go test ./internal/discovery/agent` |
| Harness adapter registry and coverage (Claude Code, Codex, Cursor) | Unit tested, 2026-12-06. Vendor facts sourced per adapter. No hook installer, so coverage reports other tools' hooks | `internal/harness`, `unveilr harness discover\|coverage`, `docs/harnesses.md` |
| Claude Code PreToolUse hook and installer | Live tested in Claude Code 2.1.150, 2026-12-06: a denied Bash call did not run, also under bypassPermissions; an allowed one did. Fails open below 2.1.295 | `internal/adapters/claudecode`, `internal/harness/install.go`, `unveilr runtime install\|status\|uninstall` |
| SARIF 2.1.0 for `harness scan` | Unit tested; real output validated against the published schema (jsonschema 4.26, draft-07), 2026-12-06 | `internal/output/sarif` |
| Codex in `unveilr discover` | Unit tested, including a relocated `CODEX_HOME` | `internal/discovery/agent` |
| Observe-mode proxy evidence | Fixed 2026-12-06: a forwarded call is sealed as allowed, with what would have been blocked, and not authoritative. It was sealed as blocked | `internal/adapters/mcp/proxy.go`, `TestObserveModeSealsWhatActuallyHappened` |
| Harness configuration rules (`UVR-18xx`) | Unit tested, 2026-12-06. Also picked up by `repo scan`, `bom` and `authority diff` | `internal/scanner/repo/harness.go`, `unveilr harness scan` |
| MCP config discovery | Implemented | `internal/discovery/mcp` |
| MCP authority finding (UVR-1206/1207), protect, verify, compare, rollback | Locally verified, 2026-12-06/07 | `internal/protect`, `internal/fixture`, `docs/release/oss-v1-activation-tracker.md` |
| Repository content rules (`SEC-*`, `PI-*`) | Implemented | `internal/scanner/detect`, `cmd/unveilr/inspect_test.go` |
| Repository authority rules (`UVR-*` marked implemented in the catalog) | Implemented as static indicators | `internal/scanner/repo`, `scan_test.go` |
| Catalog rules still marked `planned` | Not advertised as detectors | `docs/findings/catalog.yaml` |
| Local policy allow/deny/warn | Implemented | `internal/policy/evaluator`, conformance fixtures |
| Unsupported effects | Fail closed in the proxy | `proxy.go` `SupportedLocally` |
| stdio MCP proxy | Implemented | `internal/adapters/mcp`, denied call is not written to the child |
| Other MCP transports | Not implemented | Documented limitation |
| Task authorization | Implemented, operator-supplied | `internal/taskauth` |
| Session sequence rules | Implemented for mediated history | `task_test.go` |
| Authority diff | Implemented for two local trees | `internal/authority` |
| AI-BOM | Implemented, not a CycloneDX claim | `internal/aibom` |
| Evidence hash chain | Implemented, local tamper-evidence | `internal/evidence` |
| Independent attestation | Absent | Ledger verification does not contact a witness |
| UAAB reference adapter | Implemented | `internal/benchmark` |
| Competitive benchmark scores | Not produced | No other product was measured |
| IDE hooks for Claude, Cursor, Copilot | Not in this repo | Discovery only |
| Public website deploy | Not done | Site source is outside this repo; no publish authorization |
| Signed release artifacts | Not published | Workflow builds on dispatch and uploads CI artifacts only |
| Independent usability test | Pending | No external participants |

## Tests recorded with this candidate

Command: `go test -count=1 ./...`

Result: pass, exit 0, on this workstation. Not a multi-OS live agent test.

## Release gates

| Gate | State |
|---|---|
| G1 Architecture documented | Met in `docs/architecture/OSS_ARCHITECTURE.md` |
| G2 Advertised local commands exist | Met for the README command list |
| G3 Deterministic policy | Met by evaluator tests and conformance fixtures |
| G4 Destination not invoked on deny | Met for stdio `tools/call` bytes in `proxy_test.go` |
| G5 Install from a verified published artifact | Not met. Versioned archives with checksums build (`make dist`) and install in clean containers; none is published |
| G6 IDE integrations independently reproduced | Not met |
| G7 Task and session controls | Met in unit tests. Proxy identity is operator-declared |
| G8 CI authority review | Met as a local diff and an example workflow. Not a live GitHub check |
| G9 Evidence verify | Met locally. Not independent verification |
| G10 Public scenarios | 20 executable cases in `internal/scenarios` |
| G11 Benchmark reproducibility | Reference adapter only |
| G12 Security review | Targeted tests added. No external audit |
| G13 Docs examples | Local binary `7c1a287` ran demo, bom, policy init, and scan on this workstation. Not a clean VM. `policy init <pack> -o file` ignored `-o` until the follow-up fix |
| G14 Release artifacts | Not published |
| G15 OSS/Enterprise boundary | Proprietary modules are not imported. `make license-check` remains the CI check |
| G16 Independent usability | Pending |
| G17 Maintainer release authorization | Pending |

v1.0.0 is therefore not claimed.
