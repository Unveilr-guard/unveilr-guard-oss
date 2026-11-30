# ADR-009 — No product telemetry in the OSS binary

**Status:** accepted · **Date:** 2026-08-08

## Context

The tool runs where secrets, source code and prompts are. Default-on telemetry
would be disqualifying for the buyer this is aimed at.

## Decision

The OSS binary contains no product telemetry client and no anonymous install
identifier. Local workflows do not make analytics calls.

Explicit Enterprise operations may send the documented governance payload to
the configured tenant endpoint, authenticated by `UNVEILR_API_TOKEN`. That is
product operation, not hidden analytics. Prompts, source files, environment
values and credential secret values are excluded from local evidence and
discovery uploads.

## Consequences

- Adoption metrics are weaker. Accepted deliberately.
- Adding telemetry requires a replacement ADR, an explicit user control, a
  complete field-level disclosure, and tests proving local commands remain
  network-silent by default.
