# Main branch ruleset proposal

**Date:** 2026-12-05
**Status:** Implemented — `protect-main` is active as repository ruleset `28807928`

## Agreed design

Create one GitHub branch ruleset named `protect-main` targeting the default branch `main`.

| Setting | Decision | Reason |
|---|---|---|
| Require a pull request before merging | **On** | Mechanically prevents direct pushes while preserving self-merge PRs |
| Required approvals | **0 while there is only one active maintainer** | Keeps the protection lightweight without impossible review friction |
| Approval escalation trigger | Raise to 1 when another active maintainer with write access can review or merge | External contributors alone do not count; a maintainer already controls whether their PRs merge |
| Require status checks | **On once `validate` is proven** | Makes repository validation a hard gate rather than a memory |
| Require branches to be up to date | **Off initially** | Avoids needless rebase churn in a low-contention repository |
| Block force pushes | **On** | Protects release and review history |
| Block deletions | **On** | Protects the default branch |
| Require linear history | **Off initially** | Do not encode merge shape before choosing a merge convention |
| Require signed commits | **Off initially** | Useful later, but not part of the lightweight first ruleset |
| Bypass list | **Empty initially** | Even urgent hotfixes go through PRs; no accidental direct-push escape hatch |

Use a GitHub branch ruleset rather than classic branch protection. Rulesets are the current model, make bypass behavior explicit, and avoid splitting policy across two systems.

## Enforcement path and sequence

The original enforcement path was to keep the repository private and upgrade to GitHub Pro. The maintainer ultimately made the repository public instead, which unlocked rulesets without the plan upgrade. Repository visibility and licensing remain distribution decisions outside this proposal.

Before mechanical enforcement existed, all changes used pull requests as a convention. Now the ruleset enforces that flow mechanically.

Activation sequence:

1. Add the `validate` workflow. **Done.**
2. Observe it passing on at least one real pull request. **Done in PR #42.**
3. Copy the exact matrix check names from that green PR. **Done: `validate (ubuntu-latest)` and `validate (windows-latest)`.**
4. Manually upgrade GitHub Pro. **Superseded: the repository was made public instead.**
5. Create and activate `protect-main` with the agreed rules and the two exact required check names. **Done: ruleset `28807928` is active.**

## Validation workflow decision

Add a `validate` workflow before enforcing the ruleset:

- **Triggers:** pull requests targeting `main`, pushes to `main`, and manual dispatch.
- **Platforms:** Ubuntu and Windows.
- **Python:** 3.10 on both platforms, matching the documented minimum supported version.
- **Command:** `python tools/validate-sec-review-plugin.py`.
- **Required checks:** `validate (ubuntu-latest)` and `validate (windows-latest)`. Do not add a separate aggregate job; with only two platforms, direct required checks are simpler.

Required status checks do not support matrix wildcards, so the exact names matter. If the workflow or job names change, update the ruleset at the same time.

## Deferred or out of scope

- Linear-history enforcement, pending an explicit merge convention.
- Signed commits.
- A break-glass bypass actor. If one is ever added, prefer pull-request-only bypass over unrestricted direct-push bypass.
- Tag protection. Release-tag immutability belongs with [`plugin-release-packaging-proposal-2026-12-05.md`](plugin-release-packaging-proposal-2026-12-05.md), not this proposal.
- Repository visibility and licensing. Those are distribution decisions, not branch-protection decisions.

## Activated configuration

GitHub UI path: **Settings → Rules → Rulesets → `protect-main`**.

Verified readback:

- **Name:** `protect-main`
- **Enforcement status:** Active
- **Target branches:** default branch (`main`)
- **Bypass actors:** none
- **Rules:** pull request required with zero approvals; the two proven `validate` matrix checks required; block force pushes; block deletions
