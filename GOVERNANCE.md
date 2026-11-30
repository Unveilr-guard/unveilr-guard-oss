# Governance

The maintainers listed in MAINTAINERS.md review changes to the policy evaluator, the MCP proxy, evidence, and the public catalog. A change that alters a decision outcome needs a test that fails before the change.

Releases are tagged only after RELEASE_CHECKLIST.md and an explicit maintainer authorization. v1.0.0 additionally needs the open gates in docs/roadmap/OSS_RELEASE_TRACKER.md to be closed.

Extensions compile into a binary. The project does not run code fetched from a pull request or a remote URL at startup.
