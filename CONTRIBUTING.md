# Contributing

Thank you for helping make agent security usable without an account.

## Before opening a change

- Use GitHub Private Vulnerability Reporting for security vulnerabilities; do
  not open a public issue.
- Keep the AGPL binary independent of proprietary Enterprise packages. Run
  `make license-check` before submitting.
- Run `make check` and `make conformance`.

## Detection rules

Every rule contribution must include:

- threat and attacker preconditions;
- evidence the detector actually observes;
- severity and confidence rationale;
- likely false positives;
- actionable remediation; and
- positive and negative test fixtures.

Stable rule IDs are public API. Do not rename an existing ID to improve wording.

## Shared security behavior

Policy-effect precedence and discovery redaction are shared with Enterprise via
the fixtures in `conformance/`. Change the OSS fixture first, update every
implementation, vendor the byte-identical contract into Enterprise, and update
the pinned hash in one coordinated change. A security fix applied to only one
distribution is incomplete.

By contributing, you agree to the terms in [CLA.md](CLA.md).
