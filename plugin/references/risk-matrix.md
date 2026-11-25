# Risk Scoring — Likelihood × Impact Matrix

**Method:** 3 × 3 Likelihood × Impact. No CVSS.

Every finding must be scored. An unscored finding fails the QA gate. Scores must
be reproducible: two reviewers applying these anchors to the same evidence should
land on the same rating, or within one band with a stated reason.

## Matrix

| | Impact: Low | Impact: Medium | Impact: High |
|---|---|---|---|
| **Likelihood: High** | Medium | High | **Critical** |
| **Likelihood: Medium** | Low | Medium | High |
| **Likelihood: Low** | Low | Low | Medium |

Resulting ratings: `Critical`, `High`, `Medium`, `Low`.

## Likelihood anchors — actor-relative

Likelihood is about **how readily the condition can be reached and exploited in
this codebase as it stands** — not about how common the vulnerability class is in
general, and not about whether an attacker would bother.

This is anchored to `reachable_by`, the canonical actor set in
`references/threat-actors.md`, rather than to a general impression of
reachability. This is the single authoritative mapping from actor to likelihood
band; `threat-actors.md` cross-references this table rather than duplicating it.

| Level | Condition | Anchors |
|---|---|---|
| **High** | Reachable by `anon_internet` or `other_tenant`, with no working control in path | Unauthenticated endpoint with the defect; secret committed in the default branch; missing tenant filter on a handler `other_tenant` can call; injection sink directly fed by a request parameter |
| **Medium** | Reachable by `tenant_user`, `low_priv_employee` or `network_adjacent`; or reachable by a higher-privileged actor (`ci_principal`, `compromised_dependency`, `compromised_model`) with a partial control in path | Requires authenticated tenant access; needs a valid object ID that is not guessable; a partial control exists (input length limit, WAF, framework default escaping) but is bypassable; requires an internal network position |
| **Low** | Requires `ci_principal`, `compromised_dependency` or `compromised_model` — privileges an attacker does not ordinarily hold — with no working path from a lower-privileged actor, or an unlikely chain of preconditions | Requires existing CI/deploy privileges with no demonstrated path to obtain them; requires compromising a separate system first; theoretical without a demonstrated path; control present and only defeatable in a corner case |

A finding with no actor in `reachable_by` from the canonical set is not a scored
finding at all — see `threat-actors.md` rule 5, "no actor means no finding". Record
it as a hardening observation instead.

**Modifiers.** Raise likelihood one band where the entry point is internet-facing
and unauthenticated. Lower one band where a documented, evidenced control
materially interrupts the path — cite the control's `path:line` when you do.
State any modifier applied in the rationale.

**Escalation via attack path.** Where an attack path shows a lower-privileged
actor obtaining a higher-privileged actor's position (e.g. `anon_internet` reaching
a defect otherwise reachable only by `ci_principal`), score at the
lower-privileged actor's likelihood band and cite the path ID in the rationale —
per `threat-actors.md` rule 4. Record the direct actor on the finding itself; let
the path carry the escalation.

**No conditional severity under confirmed exposure.** Where the review's own
evidence already establishes the reachability a score depends on — a confirmed
internet-facing endpoint, a committed credential, a declared deployment — the
likelihood band applies it directly. "Would be High if exposed" on a finding
whose exposure is confirmed is a miscalibration, not caution: the conditional
deflates the score by smuggling an already-answered question back in as a
precondition. Reserve conditional phrasing for genuinely unresolved
reachability, and say what is unresolved.

## Impact anchors

Impact is the **consequence if exploited**, scoped to what this system actually
holds and does. Cross-reference the data classification from Discovery — impact
claims should follow the classification, not intuition.

| Level | Definition | Anchors |
|---|---|---|
| **High** | Cross-tenant or bulk compromise of sensitive data; full authentication or authorization bypass; remote code execution; destruction of production data; production credential disclosure; regulated data exposure (PII at scale, financial, health, credentials) | Cross-tenant data access; RCE; committed live production credential; ability to deploy arbitrary code to production; deletion of a production data store |
| **Medium** | Single-tenant or limited-scope data exposure; privilege escalation within a tenant; integrity loss requiring manual correction; availability loss of a significant function; internal-only information disclosure | One tenant's non-regulated data; horizontal escalation within a tenant; corrupted records recoverable from backup; a core feature made unavailable |
| **Low** | Non-sensitive information disclosure; minor integrity or availability effect; defense-in-depth weakening with no direct consequence; requires an additional unmitigated defect to matter | Framework version disclosed; verbose error without sensitive content; missing security header with no exploitable consequence; dead credential for a decommissioned system |

**Declared asset criticality (optional, human-owned input).** A
`context.json` `fields.assets[]` entry may declare `criticality` —
`crown-jewel`, `standard`, or `low` — which `identify_assets.py` carries onto
the matching `arch-graph.json` asset for the Threat Model and QA passes to
see. It is a statement about *business* importance — what the asset is worth
to the organization — and is deliberately not named `high`/`medium`/`low`:
those words already mean the risk ratings this matrix produces, and reusing
them would collide two different signals.

- `crown-jewel` — compromise carries business consequence beyond what the
  data classes alone show (contractual, regulatory, or revenue exposure the
  classification does not capture). Where a finding's affected asset is
  crown-jewel, the Impact rationale must name the asset and its declared
  criticality, and may score **one band above** what the classification
  alone would give — with the business reason stated, not just the label.
- `standard` — a normally important business asset; no adjustment. This is
  scoring-equivalent to an asset with no declared criticality, but records
  that a human assessed it.
- `low` — the asset's compromise is commercially minor. It can support a
  **one-band reduction** only where the data classification and evidence
  already point that way; criticality never rescues an unsupported impact
  claim, and never pulls Impact below what the classified data warrants.

Criticality is user-maintained input, not something the review infers:
absent means current behavior, and where no `context.json` criticality was
available the report discloses that rather than implying the assets were
assessed. The label never appears in `findings.json` — it informs the prose
rationale and the register's ordering through the Impact rating only.

**Secrets guidance — liveness-dependent floor.** A committed secret's impact
depends on what it authenticates to and whether it is live. Apply this floor:

| Liveness | Floor | Examples |
|---|---|---|
| `live` (credential plausibly works) | High | Real-format key for a production system, no evidence of rotation |
| `live-unknown` (cannot tell) | Medium | Real-format value, scope and rotation state unverifiable |
| `dead` / `placeholder` (evidenced) | Low | Decommissioned-system credential; documentation-example values (`AKIAIOSFODNN7EXAMPLE`, `sk_test_...EXAMPLE`, `changeme`) |

State which liveness applies and cite the evidence per the contract. The floor is a
minimum, not a ceiling — a placeholder value embedded in a pipeline that would
still be trusted can rate higher.

**Direct impact, not bundled impact.** Impact scores the consequence *of this
defect exploited on its own*. An information-disclosure finding does not
inherit the impact of a second defect the disclosed information might feed —
that amplification is exactly what attack paths exist to carry, and bundling
it into the finding double-counts the chain. When you find yourself writing
"and this could then enable…", move the continuation to `description` or an
attack path and score the disclosure itself.

**Peer consistency.** Findings that share defect class, `reachable_by`, and
affected data classification should land on the same rating — or within one
band with the differentiator stated in the rationale (different actor
precondition, different control in path, different asset classification). A
peer group scored at two non-adjacent bands with no stated reason is a
calibration defect the QA pass must catch. The aggregate task file's
`peer_groups[]` clusters peers mechanically for exactly this check.

## Mandatory rationale

Every finding states its scoring rationale in the form:

> **Likelihood: <level>** — <reachability, preconditions, controls present or absent, modifiers applied>
> **Impact: <level>** — <what is compromised, whose data, what classification, blast radius>
> **Rating: <Critical|High|Medium|Low>**

Bare scores are non-compliant with the contract. "High/High — critical issue" is not a
rationale; it restates the score.

## Anti-patterns

| Anti-pattern | Why it is wrong |
|---|---|
| Scoring by vulnerability class reputation | "SQL injection is always Critical" ignores whether this instance is reachable and what the data is worth |
| Inflating everything to High | If everything is High, nothing is prioritized, and the register stops being useful |
| Deflating findings because a fix is hard | Effort belongs in the effort estimate, not the score |
| Scoring on likelihood alone | An easily-reached defect over public reference data is not High risk |
| Impact claims unsupported by classification | If Discovery found no PII in that store, the finding cannot claim PII exposure |
| Bundling adjacent impact into the score | A disclosure finding rated for the *second* defect its output might enable double-counts the chain — attack paths carry amplification |
| Conditional severity on confirmed facts | "Would be High if exposed" on a confirmed-exposure finding hides the answer inside a precondition |
| Using "Critical" as a fifth likelihood/impact value | Critical is a *result* of High × High only |

## Effort estimate

Separate from risk. Estimates the change needed to close the gap, given the
existing patterns in the repository.

| Effort | Meaning |
|---|---|
| **S** | Localised change following an existing pattern — add a predicate to a query, apply an existing middleware, rotate a secret, change a config value |
| **M** | Multiple files or a new shared component consistent with existing architecture — add a validation layer, introduce a scoped credential, extend an existing authorization helper across handlers |
| **L** | Architectural change, new infrastructure, or cross-cutting refactor — introduce a secrets manager, re-model tenancy, add an isolation boundary that does not yet exist |

Where no existing pattern can be extended, flag the recommendation
**"greenfield control, no existing pattern to extend"** per the contract.
