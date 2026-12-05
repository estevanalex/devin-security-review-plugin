# Main branch ruleset proposal

**Date:** 2026-12-05
**Status:** Draft — for grilling; not enforced

## Recommendation

Create one lightweight branch ruleset named `protect-main` targeting the default branch `main`:

| Setting | Proposed value | Why |
|---|---|---|
| Require a pull request before merging | **On** | Prevents direct pushes while preserving self-merge PRs |
| Required approvals | **0 while solo**; raise to 1 when regular collaborators join | Keeps the rule lightweight for a maintainer-only repo |
| Require status checks | **`validate` after CI exists** | Makes the repository validator a merge gate rather than a memory |
| Require branches to be up to date | **Off initially** | Avoids needless rebase churn in a low-contention repo |
| Block force pushes | **On** | Protects release and review history |
| Block deletions | **On** | Protects the default branch |
| Require linear history | Optional | Enable only if squash/rebase merging becomes the stated convention |
| Require signed commits | **Off initially** | Useful later, but too much setup for the first ruleset |
| Bypass list | **Empty** | Avoids an accidental direct-push escape hatch; add an emergency actor only deliberately |

If using classic branch protection instead of rulesets, use the same posture: require a pull request, do not require approvals while solo, and explicitly disallow bypassing the settings. Classic protection already treats force pushes and deletions as restricted unless bypassed.

## Current constraint

This repository is private on a plan that does not expose branch protection/ruleset configuration: the GitHub API returned `Upgrade to GitHub Pro or make this repository public to enable this feature` for both rulesets and branch protection. The choices are:

1. upgrade the plan and enforce the ruleset privately;
2. make the repository public and enforce it on the free plan; or
3. keep PR-only movement as convention until one of the first two is acceptable.

## Setup once available

GitHub UI path: **Settings → Rules → Rulesets → New ruleset → New branch ruleset**.

Suggested initial configuration:

- **Name:** `protect-main`
- **Enforcement status:** Active
- **Target branches:** default branch (`main`)
- **Bypass actors:** none
- **Rules:** pull request required; `validate` status check once present; block force pushes; block deletions

## Questions to grill

1. Is zero approval enough protection for a solo repository, or should every change require a second reviewer even when that slows maintenance?
2. Should there be an emergency bypass actor? If yes, prefer **for pull requests only** over unrestricted direct-push bypass.
3. Should the required `validate` check run on Ubuntu only, or on Ubuntu plus Windows because this plugin documents Windows-specific behavior?
4. Should linear history be required now, or only after the merge convention is documented?
