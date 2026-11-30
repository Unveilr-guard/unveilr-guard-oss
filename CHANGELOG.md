# Changelog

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
