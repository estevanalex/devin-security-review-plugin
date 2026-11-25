# Reviewing platform-enforced controls

Much of a system's security posture is declared in the repository but enforced somewhere else — a deploy script, a pipeline resource command, IaC, application configuration, a runbook. Earlier versions inventoried those files and then declared them out of scope, which is a capability gap dressed as a scope boundary.

Every control now sorts into one of three tiers:

| Tier | Where the control lives | Posture |
|---|---|---|
| **Declared and enforced in the repo** | Middleware, attributes, row-level security | Normal analysis |
| **Declared in the repo, enforced by the platform** | Deploy scripts, pipeline commands, IaC, app config, runbooks | **Reviewed.** The declaration is evidence, and a missing or contradictory one is a finding |
| **Only in deployed state** | Console-set values, WAF rules, live role grants | Out of scope — recorded as a named assumption with the question to ask the owner |

What that produces, all statically and with no SAST, SCA or DAST:

- **Controls disabled by configuration.** A control that returns early when its config value is empty, whose deployment sets that value empty, is *off*. Two cited lines make it confirmed, not inferred. A late empty assignment overriding a vault reference is the common shape, and it reads like wiring.
- **Unpinned exposure.** An imperative deployment pins only what it names. A script that configures a resource without stating its exposure or isolation property leaves it to inherited state — reported as drift, never as a claim about the live value.
- **Secret indirection defects.** Sibling keys using a vault reference while this one does not, override collisions, and keys the code reads that the substitution step does not cover.
- **Entitlement mismatches, both directions.** A policy the code enforces that nothing grants, and a role granted that no code checks. Plus the mechanism: substring scope matching, case sensitivity, and entitlements read from a header or query rather than a validated token.
- **Identity wiring.** Issuer, audience, signing key and lifetime validation — including switches that turn them off — shared versus per-service credentials, and token-exchange endpoints treated as trust hinges.
- **Declared exposure in documentation.** A runbook stating a component is publicly reachable with anonymous access is evidence of intent. Corroborated, contradicted (drift) or unverifiable — never discarded.

Trust boundaries carry a **class** as well as a control: enforced, unverified, partial, unpinned, disabled or absent. `enforced` is earned — the control's `guarantee` is stated and a recorded falsification attempt held (`result: "verified"`); a mechanism whose bypass surface was never exercised is `unverified`, and one bypassable on a documented path or overbroad in one dimension is `partial`. Presence and strictness are separate axes: a validator that runs but accepts `*` is `partial`, not `enforced`. A control the DFD marked unpinned, disabled, unverified or partial may not be credited as holding when scoring reachability, so a surface behind a disabled filter scores as unauthenticated.
