# Next AI technical validation

## Problem

Coding agents and MCP tools run with the user's credentials. Teams often cannot list those tools, cannot say which actions are allowed, and cannot show a local record of a denial.

## Architecture that exists

One AGPL CLI. Discovery and repository scanning are offline. Authorization is a deterministic evaluator over `ActionIntent`, with a task document that can only tighten the decision. The stdio proxy enforces allow, deny, and warn, and fail-closes unsupported effects. Evidence is a local hash chain.

No foundation model grants authority. Pattern detectors are regular expressions. There is no RAG retrieval step in this repository.

## OSS scope

Local discovery, repository scanning, AI-BOM export, policy evaluation and packs, stdio enforcement, task and session tightening, authority diff, local evidence, twenty scenario tests, and the UAAB reference adapter.

## Enterprise, not in this binary

Central inventory, shared policy administration, approval workflows, credential brokering, isolated execution, cross-provider verification, and SSO. Connecting them is explicit (`--server` plus a token) and fails closed if the control plane is selected and unreachable.

## Novelty worth validating

The local product separates a policy decision from prevention. A deny is scored as prevention in UAAB only when the reference path records that the destination was not invoked. Task text from an agent is not accepted as a grant. Unsupported effects do not become allows.

## Evidence

`go test -count=1 ./...` passed while building `0.9.0-rc.1`. That is one workstation. It is not a published multi-platform attestation and not a user study.

## Limitations

See `docs/release/KNOWN_LIMITATIONS.md`. Roadmap items and the adoption targets below are not traction.

## Benchmark

`unveilr benchmark run` executes the in-process reference adapter and prints raw results, including latency and limitations. No other vendor is scored.

## Adoption

Proposed 90-day targets, not measurements: 1,000 downloads, 500 GitHub stars, 100 external testers, 10 external contributors, 20 scenarios (the scenario tests exist), three enterprise pilot conversations. There is no telemetry to count these.

## Independent validation still open

Clean-machine install of a published artifact, live IDE hook coverage, and five external quickstart runs.

## Commercial path

OSS remains useful offline. Enterprise is a separate control plane the user opts into. This candidate does not require that opt-in.
