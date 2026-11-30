# Roadmap

Unveilr Guard is pre-1.0. The roadmap is ordered by user trust and local utility,
not by the number of features.

## Available now (0.9.0-rc.1, not v1.0.0)

- Offline repository and workstation discovery
- Deterministic local policy evaluation wired into the MCP proxy
- Local hash-chained evidence and verification
- Static `UVR-*` rules whose catalog status is `implemented`
- Agent bill of materials, task checks, session sequence rules, and authority diff
- Reference UAAB runner
- Shared security conformance contracts across OSS and Enterprise

## In active development

- Signed, checksum-verified release archives and a clean-machine install test
- IDE hook installers only where a client actually supports a fail-closed hook
- Live GitHub pull-request execution of `authority diff`

## Next: five-minute adoption

- Signed release binaries and checksums for macOS, Linux and Windows
- Homebrew and package-manager installation
- GitHub Action with SARIF output and pull-request annotations
- Local HTML report and guided remediation
- Additional MCP transports and adapter capability diagnostics

## Later: community ecosystem

- Versioned public rule packs and contribution fixtures
- Adapter SDK and compatibility suite
- CycloneDX AI-BOM export
- Explicit, previewable import of local state into Enterprise

Organization-wide identity, ownership, cross-workstation correlation, central
approvals, containment, retained evidence, SSO/SCIM and compliance workflows are
Enterprise capabilities rather than artificially disabled local features.
