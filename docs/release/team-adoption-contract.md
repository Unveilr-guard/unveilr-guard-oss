<!--
SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
SPDX-License-Identifier: AGPL-3.0-only
-->

# Team adoption contract (next release, not implemented)

This defines what connecting a locally protected agent to a team workspace must do. None
of it is built. OSS v1 activation ends at a local `VERIFICATION_PASSED`. Connecting to a
team and protecting a second agent are conversion milestones, not activation requirements.

## Ownership

| Policy | Owner | Where it lives |
|---|---|---|
| Local protection made by `unveilr protect` | The person who approved the preview | The project's `.unveilr/policies/`, named in `.mcp.json` |
| Team policy | Workspace administrators | The workspace, pulled to the machine as files with a revision |
| Organization baseline | Security owner | The workspace, marked as mandatory |

Ownership is recorded in the policy metadata and shown in every preview.

## Precedence

1. A deny from any source wins. A team policy can never turn a local deny into an allow.
2. Mandatory organization rules apply even when a local file says otherwise.
3. Local rules may tighten team rules. They may not loosen a mandatory one.
4. Effects the local proxy cannot honor (`require_approval`, `step_up`, transformations)
   fail closed, as they do today.

The effective policy is the union of all sources, evaluated by the same local evaluator,
with one combined revision (`policy.SetHash` over every loaded file).

## Conflict detection

Connecting must compute, before any change, for each protected server:

- the local policy revision and the team policy revision,
- every operation whose effect would change, and in which direction,
- local rules that a mandatory rule overrides.

A conflict is shown as a preview with an id, and is applied only with explicit approval,
the same way `unveilr protect apply` works.

## Effective policy visibility

`unveilr protect preview`, `unveilr verify` and the workspace must all show the same
effective revision for a server. A verification records which sources made up the revision
it observed.

## Migration

- Connecting never moves, rewrites or deletes local policy files.
- A local policy can be proposed to the workspace as a team policy. That is a separate,
  explicit action.
- Existing evidence stays in the local ledger. Upload, if any, is opt-in, per ledger, and
  never includes paths, payloads or prompt contents (see [privacy](../privacy.md)).

## Disconnection

- Disconnecting removes the team and organization sources and keeps every local file.
- The effective revision changes. `unveilr verify` must be run again, and the comparison
  shows the change.
- If the workspace is unreachable, the last pulled revision stays in force. A missing or
  unloadable team policy blocks the proxy from starting (as an unloadable local policy does
  today); it does not silently drop to local-only.

## Local protection preservation

Nothing that connects to a workspace may weaken a local protection without a preview and
an approval. A test for each rule above is required before this ships.
