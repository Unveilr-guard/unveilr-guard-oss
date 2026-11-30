# Known limitations

- Enforcement is the stdio MCP proxy. Everything else is advisory.
- Observe mode does not block.
- Discovery reports presence, not a running session and not confirmed permissions.
- Repository rules are static. Declared filesystem roots and credential paths are not proven reads.
- The content detector and the `UVR-*` catalog use different identifiers. `repo scan` keeps `SEC-*` for credential matches so one secret stays one finding. `UVR-1003` is still produced by the repository scanner used for the bill of materials.
- Task agent identity on the proxy is the task file plus optional `--agent`. The proxy cannot see which IDE spawned it.
- Session history is prior mediated tool names in that process, not every action on the machine.
- Evidence verification recomputes a local hash chain. A holder of the file can rewrite it.
- AI-BOM is a Guard inventory. CycloneDX and SPDX compatibility were not validated.
- Benchmark numbers are the reference adapter only.
- Windows is built in CI when the matrix includes it. It was not executed as a live agent integration here.
- Policy packs do not mediate resources by themselves.
