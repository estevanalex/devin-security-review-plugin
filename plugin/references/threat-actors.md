# Threat Actors

**Vocabulary version:** 1.0
**Status:** closed vocabulary — extend deliberately, never ad hoc.

Every finding declares `reachable_by`: the canonical actors that can reach the defect,
and the boundary crossings that let them.

## Why this exists

Likelihood was previously scored on a general impression of reachability, which is
not reproducible: two reviewers, or the same reviewer on two repositories, would not
land on the same band. "Reachable by an unauthenticated internet caller with no
working control in path" is a testable statement. "Seems fairly likely" is not.

Anchoring likelihood to a fixed actor set makes `High` mean the same thing twice, and
makes the register comparable across repositories and across runs.

## The canonical eight

| ID | Starts in | Holds | Typical reachability |
|---|---|---|---|
| `anon_internet` | `public` | Nothing | Public routes, unauthenticated webhooks, published assets, anonymous storage |
| `tenant_user` | `authenticated` | A valid token for their own tenant | Any authenticated route; their own objects |
| `other_tenant` | `authenticated` | A valid token for a *different* tenant | The cross-tenant question: everything `tenant_user` reaches, minus correct scoping |
| `low_priv_employee` | `internal` | SSO, no administrative role | Internal tools, admin surfaces missing a role check, internal networks |
| `ci_principal` | `pipeline` | Deployment credentials, registry write | Build and deploy paths, production secrets a stage can read, artifact publication |
| `compromised_dependency` | `build` | Package publish rights, install-time execution | Anything the build runs; anything a shipped package can reach at runtime |
| `compromised_model` | `agent_runtime` | Tool-invocation rights held by an agent | Every tool in the registry, agent memory, downstream systems the tools reach |
| `network_adjacent` | `internal_network` | Nothing, but sits inside the perimeter | Services with no authentication because "the network protects them" |

## Trust zones

Zones are ordered by default trust. An edge crossing from a lower zone to a higher one
is a trust boundary and must name its enforcing control.

```
public  <  authenticated  <  internal  <  internal_network  <  pipeline  <  agent_runtime
```

`agent_runtime` sits high not because it is trusted, but because an agent typically
holds delegated authority over several systems at once. Treat `compromised_model` as a
privileged insider whose instructions come from untrusted text.

## Assigning `reachable_by`

For each finding, ask: **which actors can arrive at this defect, and through which
boundary?** Record every actor that can, not only the worst.

Rules:

1. **Name the crossing.** `reachable_by: ["anon_internet"]` is only defensible with the
   boundary it crossed and the citation showing no working control there.
2. **A control classified `unpinned`, `disabled`, `absent`, `unverified` or `partial`
   in the DFD does not count as holding.** If the only authentication in front of a
   surface never runs — or its guarantee was never falsification-checked, or it
   demonstrably fails on a documented path — the surface is
   reachable by `anon_internet` for scoring purposes. Say so in the rationale rather
   than crediting a control that does not execute. `check_actor_consistency.py`
   flags the reverse contradiction mechanically: an external actor claimed reachable
   across a boundary classed `enforced`/`partial` is an adjudication item, not an
   authored value to trust.
3. **`other_tenant` is the tenancy test.** In any multi-tenant system, ask it of every
   data path. A finding reachable by `tenant_user` but *not* `other_tenant` is scoped
   correctly; the difference between those two answers is usually the whole finding.
4. **Reachability is transitive across an attack path.** If `anon_internet` can obtain
   the credential that `ci_principal` holds, then defects reachable by `ci_principal`
   are reachable by `anon_internet` *via that path* — which is exactly what the
   `### Attack Paths` section exists to state. Record the direct actor on the finding
   and let the path carry the escalation.
5. **No actor means no finding.** If nothing in the canonical set can reach it, the
   condition is a hardening observation, not a scored finding. Record it as such.
6. **Absent wiring is a caveat, not a rejection.** An actor "reaches" a defect at
   design time when the repository *grants* the capability — a tool in a bound
   tool list, an unsanitised ingestion sink, a permission flag — even when the
   component that would exercise it (an executor, dispatcher, caller, or ingress)
   is absent from the repository. The missing wiring is deployment context: it
   belongs in `coverage_gaps` and platform assumptions, and it may justify an
   `Inferred, not confirmed` label or a one-notch likelihood reduction — it does
   not make the grant itself unfindable. A defect you can cite is a finding;
   reject only when the repository's own code removes the path.
7. **A named role rests on the route's authorization evidence, not on the
   route's existence.** When a finding names who can reach a defect — a
   canonical actor in `reachable_by[]`, or a role named in prose (an
   administrator, any authenticated tenant, the service account) — the claim
   rests on the route-level authorization evidence that admits them: the
   guard, middleware, or decorator that performs the check, or the cited
   absence of one. A route that exists says nothing about who can call it;
   the check on it does. Where the check is absent or bypassed, cite that —
   it is the finding — but a "role X reaches this" claim resting on the
   route alone is an ungrounded claim.
8. **A reachability bound is part of the claim.** Where the evidence limits
   who can reach a defect — a network position (`network_adjacent` inside the
   perimeter), a direct peer, a precondition the repository does not grant —
   the bound stays attached wherever the claim is restated: `reachable_by[]`,
   the likelihood rationale, `description`, attack-path steps, and the
   register's `Actor` cell. A bound dropped in rewriting widens the claim
   into reachability the evidence does not show. The same holds for the
   `Inferred, not confirmed` label: an exploitability claim the repository
   cannot verify keeps its label through every merge, rewrite, and render —
   a rewrite that drops the label upgrades the claim to a confirmation the
   evidence does not support.

## Likelihood mapping

`references/risk-matrix.md` ("Likelihood anchors — actor-relative") holds the
single authoritative mapping from actor to likelihood band. Do not restate it
here — a second copy is how the two documents drift out of sync. The escalation
rule ("a lower-privileged actor obtaining a higher-privileged actor's position
scores at the lower-privileged actor's band, citing the path ID") is rule 4 above
and is also stated in `risk-matrix.md` for a reader who starts there instead.

## Not in the vocabulary, deliberately

- **Named APT groups.** A static repository review cannot evidence attribution, and
  naming one implies threat intelligence the review does not have.
- **"Malicious insider" as a catch-all.** Split into `low_priv_employee` and
  `ci_principal`, because they reach entirely different things and the distinction
  changes the remediation.
- **"Sophisticated attacker".** Capability is not a starting position. Model where an
  actor begins and what they hold; sophistication is not a scoring axis.
