# Release readiness

Candidate: `0.9.0-rc.1`. Not v1.0.0.

## Ready for a local evaluation

- `go test ./...` passed in the candidate workspace.
- README commands for demo, discover, scan, policy test, proxy, and evidence verify exist.
- Additional commands: `bom`, `policy validate|explain|init`, `authority diff`, `task check`, `benchmark run`, `evidence list`.
- Denied stdio tool calls are not forwarded.
- No account is required for those local commands.

## OSS v1 activation

The workflow in [docs/quickstart.md](../quickstart.md) (discover, preview, approve, apply,
verify, compare, roll back) is implemented and locally verified for stdio MCP servers in a
project `.mcp.json`. ACT-02 to ACT-14 and ACT-16 pass; see the
[activation tracker](oss-v1-activation-tracker.md). ACT-01 (a published artifact) and
ACT-15 (an independent tester) are open.

## Not ready for a stable public release

- No signed, checksum-verified release archive has been published.
- No clean-machine install of a published binary was run. Locally built archives were installed and run in clean Debian 12 containers (arm64, amd64) with no Go and no network.
- IDE hook coverage is not implemented.
- Independent testers have not run the quickstart.
- Maintainer release authorization has not been recorded.

Ship this tree as a release candidate only after a maintainer asks for a tag. Do not tag `v1.0.0` while gates G5, G6, G14, G16, and G17 are open.
