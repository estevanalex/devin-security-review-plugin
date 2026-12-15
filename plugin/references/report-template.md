# Report Template

Canonical skeleton for the assembled report. Section order is fixed and
validated by `scripts/validate_report.py`. Placeholders are in `<angle brackets>`.

Headings must match exactly — the validator matches on them.

---

```markdown
# Security Architecture Review — <repo-name>

<!-- The Classification line is guaranteed mechanically: finalize_report.py
inserts it directly under the title when the authored header lacks a
CONFIDENTIAL line. If you write it yourself, keep the wording verbatim. -->
**Classification:** CONFIDENTIAL — this report contains security-sensitive findings; do not commit it to a repository or publish it outside the authorized review audience.

**Repository:** `<absolute-repo-path>`
**Review date:** <YYYY-MM-DD>
**Commit:** `<short-sha>`
**Branch:** `<branch-name>`
**Session:** `<session-id>` — use `session_id` from the preflight JSON verbatim. This is the one identifier a reader can quote back to reference this exact run: it also names the report file (`security-review-<YYYYMMDD>-<session-id>.md`), the session archive (`sessions/<session-id>/`), and the `review.session_id` field in `findings.json`.
**Discovery mode:** <full | sampled | diff>  ·  **Scope:** <full repository | changed files since `<basis-ref>` (`<basis-short-sha>`)>
**Plugin version:** <x.y.z — use `plugin_version` from the preflight JSON; never guess it or read it from the requirements document>

<!-- On a re-run, state the architecture graph diff (`scripts/diff_graph.py`'s
output: nodes/edges/controls changed) alongside the findings delta, and state any
`advisory_snapshot_date` change SEPARATELY from both. -->

## Executive Summary

<4-6 bullets, no more. Written by the orchestrator from section manifests and
delta counts. No new claims may be introduced here — everything must already be
evidenced in a section below.>

- **Scope.** <mode, path, diff ref if used, and what was not covered>
- **Attack paths.** <N confirmed chains; the highest-value one, actor -> terminal
  asset, in one sentence, or "No confirmed cross-component chains this run">
- **Architecture.** <one sentence: what this system is>
- **Risk posture.** <Critical: n · High: n · Medium: n · Low: n>
- **Highest-risk findings.** <the 2-3 Critical/High findings by ID and title>
- **Delta since last review.** <New: n · Persisting: n · Resolved: n (retired r · superseded s · accepted-risk a · false-positive f) · Not observed: m · Accepted: a — omit if first run. Every count is `findings-delta.json`'s `delta_summary` verbatim: `Resolved` covers every dispositioned exit (`retired`+`superseded`+`accepted_risk`+`false_positive` — the human dispositions keep their own names so an accepted risk never reads as fixed), and `Not observed` is its own count — a prior finding that simply was not re-derived is never folded into the resolved claim.>
- **Frameworks applied.** <list with pinned versions>

<!-- The residual-risk roll-up that follows the bullets is inserted
mechanically by finalize_report.py from scripts/residual_risk_rollup.py's
computation over findings.json — counts by current risk_rating vs expected
risk_after_mitigation if every mitigation lands. It is never
hand-written; an unset risk_after_mitigation lands in the visible
`Not assessed` column, never in an expected rating. -->

## Scope and Context

<!-- This subsection always opens with the tracked-state scope statement:
the review covers git-tracked files at the reviewed commit; untracked
working-tree files are out of scope. Then one line per
`preflight.json` `scope_notes` entry (submodule coverage gaps, target
agent instruction files, `--allow-target-agent-config` override), then
the mode-specific subsections below. -->
### Business Context
### Business Context Age
### Deferred Work
### Platform Assumptions
<!-- Copied verbatim by the orchestrator from Architecture Discovery's
"Deployment and Configuration Plane" section's platform-assumptions table (agents/discovery-subagent.md) --
this is the one subsection of Scope and Context sourced from a subagent's own
table rather than a manifest field (platform assumptions have no structured
manifest representation — only a scalar count does). Because it is
promoted here, the Deployment and Configuration Plane section itself carries
only a one-line cross-reference to this subsection in the final assembled
report, not a second copy of the table -- see skills/review/SKILL.md's
"Assembling Scope and Context". -->
### Language Coverage
### Candidates Not Fully Reviewed
### Diff Scope
<!-- Present only when the run's discovery mode is `diff` (a `--since` review):
basis ref and resolved short SHA from diff-scope.json, the changed-file count,
and the count + names of components excluded from new-finding derivation
(`groups.excluded`). Structural discovery stays full in diff mode — this
subsection states what new-finding derivation did NOT cover. Omit the
subsection entirely on non-diff runs. -->

## Architecture Discovery

### Component and Technology Inventory
<!-- One row per distinct component from Discovery's components[] array
(services, bounded contexts, shared libraries, frontend shells, standalone
tools, data stores, infrastructure, CI/CD). Fixed column order:
| Component | Surface | Type and Technology | Evidence |
`Surface` is the component's exposed surface -- how a caller or the runtime
reaches it (public HTTP API, webhook endpoint, message consumer, packaged
library, CI pipeline job, static site). Not free-text paragraphs -- see
agents/discovery-subagent.md rule 13 and
the contract. Test-only components (test_only/is_test) are excluded from the
table -- state their count in one line beneath it instead. Components
sharing identical type and technology (e.g. a large family of generated
frontend micro-apps) are consolidated into one row with a count and a
representative citation, not one row per instance -- this is a technology
inventory, not an asset registry; components[] itself still carries every
instance for downstream steps. -->
### Secrets and Credentials
### Deployment and Configuration Plane
### High-level Component and Trust-boundary Diagram
<!-- One diagram: the deterministic trust-boundary diagram, rendered by
render_dfd.py from the post-merge arch-graph.json (numbered trust zones,
control-class edge tags [OK|PART|UNVER|ABSENT], finding ids on non-OK edges,
legend) and spliced mechanically by finalize_report.py between
arch-graph-diagram markers — no hand-drawn substitute. Discovery authors the
surrounding prose: node/edge counts and omitted/collapsed counts from the
preview render, plus what the figure reveals. See
agents/discovery-subagent.md rule 12 and
references/dfd/mermaid-conventions.md "Canonical visual grammar". -->
### Layered Technology and Dependency Architecture
<!-- One row per layer (Backend, Frontend, Middleware if present, Data,
Infrastructure, CI/CD, AI/ML if present). Fixed column order:
| Layer | Components and Dependencies | Security Observation |
"Components and Dependencies" is what that layer relies on and what it
delivers, each item cited. "Security Observation" is a stated fact or gap
about that layer, not a scored verdict (scoring belongs to the Threat
Model) -- e.g. "unpinned: caret range, no lockfile pin" or "TLS/network
posture not declared in repository", each cited. See
agents/discovery-subagent.md Step 1 and the contract. -->
### Tenancy Model
<!-- Model statement, then the mandatory negative test as a table,
one row per data store, fixed column order:
| Data Store | Isolation Mechanism | Negative Test Result | Finding |
Not a bold-paragraph block per store -- see
references/discovery/tenancy-isolation-patterns.md Step 3. Discovery leaves
Finding as "—" on every row (it runs before any finding has an ID);
scripts/link_tenancy_findings.py fills it in after Step 3f for any row an
unscoped path was found on, from discovery-manifest.json's
tenancy_negative_test[] matched against the finalized register. -->
### Data Classification and Handling
### Evidence Log — Architecture Discovery

## Data Flow Diagrams
<!-- Every `### * Flows` subsection that documents a flow embeds at least one
Mermaid diagram covering its documented flows, immediately after the
annotation block (flowchart LR; sequenceDiagram for multi-step handshakes).
Flow entries open with their manifest flow_id (`**F1 — name.**`) and every
diagram is followed by a `*Covers: F<n>…*` caption naming the flow_ids it
draws. The annotation table is the analysis; the diagram is the deliverable —
a flow documented only as text is a gate failure, not a summary style. An
absent category states "none found" with its search and carries no diagram.
See references/dfd/mermaid-conventions.md "Required diagrams" and
agents/discovery-subagent.md DFD rule D8. -->
### Flow Inventory by Category
### Authentication Flows
### Authorization Flows
### API Consumption / CRUD Flows
### Micro-Frontend / Shared Runtime Flows
### Realtime and Async Flows
### Webhook Flows
### Third-party and SaaS Outbound Flows
### Tenant Lifecycle Flows
### Operational and Pipeline Flows
### Trust-boundary Assessment
### Evidence Log — Data Flow Diagrams

## Threat Model

### Framework Application
### Pinned Reference Versions
### Controls Observed
### Attack Paths
<!-- One subsection per confirmed attack path: actor, numbered
steps citing finding IDs, terminal asset (or terminal data class, when no
arch-graph.json asset models the destination), blast radius, cheapest
break, and the card fields the chain record carries -- preconditions,
attack technique, per-step and chain rating, detection point, and the
mechanically-derived default-deployment flag. The section also opens with
the combined attack graph -- the union of every confirmed chain, injected
under this heading by render_attack_graph.py at assembly. Confirmed paths are
identified by the threat-model QA subagent while
correlating findings against the code -- there is no deterministic
candidate walk (retired; see decisions.md). A run with zero confirmed
attack paths is a legitimate "None identified" outcome -- say so
explicitly, and never omit the section. See
agents/threat-model-qa-subagent.md step 4. -->
### Blast Radius
### Scoring Rationale
### Evidence Log — Threat Model
<!-- Citations for cross-cutting/methodological claims made in this section's
own prose (Framework Application, Scoring Rationale) -- not one bullet per
finding restating its own Evidence/Mitigation cells, which already exist in
the Findings Register two sections later. See
agents/threat-model-qa-subagent.md's comment on this heading. -->

## Findings Register

### Active Findings
### Components Assessed — No Findings
### Accepted and Suppressed Findings
### Resolved Since Last Review

## So What? — Recommendations
<!-- The report's synthesis layer: what to do about the register. Written by
threat-model-qa (the only stage that sees the whole register and attack paths
together) into <work_dir>/recommendations.md. Every recommendation cites the
`SR-*` finding IDs it retires — this section introduces no new evidence, only
a plan over evidence already in the register. `validate_report.py` errors on
a cited ID that does not resolve and on an active Critical/High finding no
recommendation names. See agents/threat-model-qa-subagent.md's
recommendations step. -->
### Priority Actions
### Systemic Changes
### Acceptance Candidates

## Appendix

### Methodology
### Coverage and Limitations
### Outstanding QA Defects
### Artifacts
```

---

## Section requirements

### Executive Summary
Introduces no new claims. If something belongs in the summary, it must already be
evidenced in a section below. Risk counts must reconcile exactly with the
Findings Register — a mismatch fails the QA gate.

The section ends with the **residual-risk roll-up**: a deterministic two-column
table counting active findings by current `risk_rating` vs expected
`risk_after_mitigation` if every mitigation lands (e.g. 7 High now, 2 High
expected post-mitigation). It is computed from `findings.json` by
`scripts/residual_risk_rollup.py` and inserted by `finalize_report.py` — never
written by hand — and `Resolved`/`Accepted` findings are excluded because they
live in their own register subsections. A finding with no
`risk_after_mitigation` counts at its current rating.

### Scope and Context

Assembled mechanically by the orchestrator at Step 5 from files already on disk —
not written by a subagent — the same ownership model as the Executive Summary
("written by the orchestrator from section manifests and delta counts"). Every
subpoint below is required even when there is nothing to report for it: a section
that says "No units deferred this run" is doing its job; a section that omits the
subpoint is not (the `Honesty about coverage` rules in the agent profiles and this
document).

**Business Context** — a table of `context.json`'s `fields` (`application_type`,
`exposure`, `operators`, `data_classes`, and `assets` when present): value,
`source` (`confirmed`/`inferred`), and the confirmation date if confirmed. A
field with `source: inferred` states plainly that confirmation is outstanding,
rather than presenting the inference as settled. If `context.json` does not
exist yet, state "No confirmed business context — this run used Discovery's
inference only" rather than omitting the table. Where `fields.assets` entries
declare `criticality` (`crown-jewel`/`standard`/`low`), state each asset's
declared value — it is user-owned business judgment that informed Impact
reasoning, deliberately distinct from the risk rating, and where no asset
declares criticality say so rather than letting the reader assume the assets
were assessed.

**Business Context Age** — days between `context.json`'s `confirmed_on` and the review
date, or "never confirmed" if `confirmed_on` is null.

**Deferred Work** — every entry in `review-plan.json`'s `deferred_units[]`: unit
ID, `exposure_score`, and the stated `reason`. If `review-plan.json` has no deferred units, or does not exist,
state "No units deferred this run".

**Language Coverage** — one row per `language_coverage[]` entry from the
discovery manifest: language, `routes` status, `auth` status, and the `note`
explaining any status that is not `succeeded`.

**Candidates Not Fully Reviewed** — every `coverage_gaps` entry the threat-model manifests declared:
components, flows, or candidates that could not be fully assessed, each with the stated reason. The
field is freeform — report what was declared; do not invent a type/location breakdown the manifests do
not carry. When manifests carry `rejected_candidates` records, add a short **Rejected at adjudication**
paragraph summarizing them by class with counts; omit it when none exist. State "No adjudication
shortfall this run" if no gaps were declared.

**Diff Scope** — diff-mode (`--since`) runs only. States the basis ref and
resolved short SHA (`diff-scope.json`'s `basis_ref`/`basis_short_sha`), the
changed-file count, and the count + names of components excluded from
new-finding derivation (`groups.excluded` — their whole threat-model group was
skipped because no member component intersects the changed-file set). The
subsection is omitted entirely on `full`/`sampled` runs; omitting it on a diff
run violates the contract.

### Controls Observed

A table of every `arch-graph.json` `controls[]` entry with `status: "enforced"`:
name, `kind`, an evidence citation, the **guarantee** it was falsification-
checked against, and what depends on it — `enforces_edges[]` described in
terms a reader understands (e.g. "protects the `/admin` route from anonymous
access") rather than as raw edge-identifier strings.

A control only earns `enforced` — and a row here — when a falsification
attempt was made and held (`controls[].falsification.result == "verified"`):
someone tried the input or sequence that would defeat the stated guarantee
and the code held. A mechanism that is merely *present* is `unverified`, not
`enforced`; a control that holds on some paths is `partial`. Those two
statuses are listed separately below — they are coverage disclosures, not
observed controls.

```markdown
| Control | Kind | Guarantee | Evidence | Protects |
|---|---|---|---|---|
| Session revocation on password reset | authn | "No pre-reset session token survives a successful reset" | `src/auth/service.py:88-120` | Protects all authenticated sessions from stolen-credential persistence |
```

### Controls Not Fully Verified

`arch-graph.json` `controls[]` entries with `status: "unverified"` or
`"partial"` are listed here with their guarantee and what was or was not
falsification-checked — the row states the property that could not be
verified rather than presenting an untested mechanism as a working control.
A `partial` control's uncovered path is usually also a finding; name the
finding ID when one exists.

This section exists so a later re-run can report a control was *removed*, via
`scripts/diff_graph.py`'s `controls_removed` comparison, as a first-class signal
rather than something a reader has to notice was silently missing.

A control observed as `unpinned`, `disabled`, or `absent` is **not** listed
here — that is the absence of a working control, and belongs in the relevant
finding, not in a section titled "Controls Observed".

### Findings Register table

Column order is fixed. `Defect Class` and `Actor` sit after `Category` and before
`Finding`; `Narrative` sits immediately after `Finding` and before `Evidence`:

```markdown
| ID | Status | Component | Category | Defect Class | Actor | Finding | Narrative | Evidence | L | I | Risk | Mitigation | Effort |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| SR-a3f81b2c04 | New | Order API | API1:2023, A01:2025 | missing-tenant-predicate | other_tenant | **Order lookup accepts caller-supplied ID with no tenant predicate.** | The order detail route selects by `id` alone with no tenant or ownership check, so an authenticated caller can read another tenant's order by guessing or enumerating IDs. | `src/api/orders.ts:118` | High | High | **Critical** | Add the tenant predicate used at `OrderRepository.cs:132` to the lookup path; alert on the order-read audit log when the resolved `tenant_id` differs from the caller's | S |
```

- `L` = Likelihood, `I` = Impact. Keep the abbreviations; full words make the table unreadable.
- `Risk` is bolded for `Critical` and `High` only.
- `Defect Class` is the closed-vocabulary value from `findings.json`'s `defect_class`
  (`references/defect-classes.md`) — never free text and never omitted.
- `Actor` shows every entry in `findings.json`'s `reachable_by[]`, comma-separated,
  when more than one canonical actor can reach the defect (e.g. "other_tenant,
  tenant_user"). A finding with no actor is not a scored finding at all
  (`references/threat-actors.md` rule 5) and must not appear in this table.
- **Actor key.** The `Actor` column shows canonical IDs, so follow the register
  table with a one-line-per-actor key covering every distinct ID the table uses:
  `- `other_tenant` — authenticated user of a *different* tenant.` Take the plain
  descriptions from `references/threat-actors.md`; list only IDs that appear.
- **`Finding` is a bare title.** Render `findings.json`'s `title`, bolded, and nothing
  else — no narrative, no `<br/>`. The narrative lives in the `Narrative` column instead
  (below), not appended to this cell.
- **`Narrative` carries the architectural context.** Render `findings.json`'s
  `description` (already required, `minLength: 20`, and already written as "what the
  issue is and why it matters in this system") verbatim. This is the same detail a
  separate by-component narrative section would otherwise carry, attached directly to
  the row a reader is scanning instead of cross-referenced into a section they have to
  leave the table to find. Where a finding sits alongside sibling findings that share an
  architectural theme (e.g. three gaps in the same authentication gate), `description`
  names the sibling `ID`s so the connection is visible without a separate section. There
  is no "Threat Narrative by Component" section to expand into — this cell is the full
  narrative, not a summary of one. Never leave this cell empty or restate `Finding` in
  different words.
- **`Mitigation` carries detection guidance.** Every row names the detection signal
  that would evidence exploitation or its recurrence — a concrete log line, metric,
  alert, or detection rule grounded in the repository's actual logging and telemetry
  surfaces — or states explicitly that no detection surface applies, with the
  justification. The clause rides inside the existing cell: the register gains no
  column and `findings.json` gains no field. See "Detection guidance" in
  `references/evidence-rules.md`.
- Every row's `ID` must exist in `findings.json`, and vice versa.
- Where a finding affects several locations that each need their own fix, the `Evidence` cell carries two or three citations plus `and N further, listed in <section>`. The complete list is mandatory in `findings.json` `evidence[]` and in the affected-locations table below the register — the table's width budget is never a reason to leave a location unnamed. See "Illustrative evidence vs exhaustive scope" in `references/evidence-rules.md`.
- A literal `|` inside a table cell (for example inside `local|ci` or a code token) must be escaped as `&#124;` or wrapped in `<code>...</code>`, or the validator will report an extra column — this rule still applies with the wider table.
- `findings.json` also carries an optional `components[]` array on every finding: every component it is attributed to, each an *exact* name from `component-groups.json`, never the `component` cell's composite display string (e.g. `"X and 3 peers"`). This is what makes `### Components Assessed — No Findings` a mechanical set-difference instead of a free-text claim — see that section below.

### Components Assessed — No Findings

A component that was modeled and found clean is a legitimate, valuable outcome —
distinct from a component that was never looked at — and this section is where
that gets stated, once, compactly, instead of as a heading-and-paragraph per
component in the body of the Threat Model (retired; see decision in `decisions.md`
for why a by-component narrative section did not survive at scale). Computed
mechanically by `scripts/list_assessed_without_findings.py` from
`component-groups.json` (the full assessed set, test components already excluded)
minus every component named in a surviving finding's `components[]`/`component`:

```markdown
| Component | Group |
|---|---|
| Acme.Orders.ApplicationServices | acme-orders-applicationservices__application-services |
```

No third "Coverage basis" column: the prose sentence above the table already
states the method once ("each was walked against the control-family checklist
using its group's static-analysis evidence"), and a column repeating that
same sentence on every row, varying only by the group-type word the Group
column's own `<slug>__<type>` suffix already carries, adds width with no new
information — the same boilerplate-per-row pattern this table exists to
avoid at heading granularity (see the retirement note above).

If the coverage script had to fall back to matching a finding's bare `component`
string because `components[]` was absent (an older `findings.json`, or a subagent
that did not populate it), state the fallback count in a sentence above the table
rather than presenting the list as if every match were exact. If every assessed
component has at least one finding, state that plainly instead of an empty table.

### Attack Paths

One subsection per confirmed chain: actor, numbered steps each citing a real
finding ID, terminal asset (or terminal data class), blast radius, and
cheapest break. Chains considered and rejected are listed beneath the
confirmed subsections with their one-line rejection reasons — an unexplained
candidate count is an audit-trail defect. Rejecting a chain rejects the
*hand-off composition*, not the defects it stood on: every constituent defect
of a rejected chain must still be accounted for — either a surviving finding
ID or a stated not-a-defect reason — and the rejection line states that
accounting where it is not obvious from the register.

Where the chain record carries them (`attack_paths[]` card fields —
`references/findings-schema.json`), the subsection also states the chain's
**preconditions** (what must hold for the path to be viable), the **attack
technique** (a bundled-corpus ATT&CK/ATLAS technique id with its name), the
chain's own **risk rating** and a rating on each step (the combination may
outscore every step), the **detection point** (where the walk surfaces in
telemetry, naming the step it lands on), and **default deployment** — the
`default_deployed` flag `qa_consolidate_findings.py` derives mechanically
from the terminal asset's deployable signal: `yes`/`no` when a signal
resolved, "no deployment signal" when it did not.

Each `#### AP-<id>` subsection gets a `flowchart LR` diagram of its chain,
injected under the heading at assembly time by `render_attack_paths.py` —
the drawing is generated from `attack_paths[]` so every node and edge stays
inside the register's evidence. The section itself opens with the combined
attack graph — one `flowchart LR` union of every confirmed chain (nodes
deduplicated by finding id, choke points carrying their path count),
injected under the `### Attack Paths` heading by `render_attack_graph.py`
between `attack-graph-diagram` markers. Do not author Mermaid in this
section, and keep the `#### AP-<id>` heading exactly in that form: the
injector and the QA gate both key on it.

```markdown
#### AP-3a7c02f19b — ci_principal to Financial Data Store

1. `SR-0e7553d466` — obtains the committed database credential from the pipeline config.
2. `SR-445563acc5` — uses the credential to read any tenant's order data.

**Terminal asset:** Financial Data Store (`asset-1`)
**Blast radius:** every tenant's order data is exposed, not only the tenant the credential names.
**Cheapest break:** `SR-0e7553d466` — rotating the credential and moving it to a secret store closes the chain at its cheapest point.
```

A chain whose destination has no `arch-graph.json` `assets[]` entry states
**Terminal data class** instead of **Terminal asset**:

```markdown
#### AP-91cd4a7e21 — anon_internet to Financial; PII

1. `SR-1a2b3c4d5e` — reaches the generic dispatch route with no outer authentication (`AllowAnonymous`).
2. `SR-6f7a8b9c0d` — the permission enforcer's exception path fails open, so the request proceeds regardless.

**Terminal data class:** Financial; PII (no arch-graph.json asset models this destination)
**Blast radius:** ...
**Cheapest break:** ...
```

- Every step must cite an existing, real finding ID from the Findings Register.
  A step with no corresponding finding is not a step this review can defend and
  must not appear.
- A run with zero confirmed attack paths is a legitimate outcome, not a gap
  in coverage — but the section must say so explicitly ("None identified")
  rather than being silently absent.

### Blast Radius

Shared components by consumer fan-in, sourced from `arch-graph.json`
`shared_library` nodes' `consumed_by[]`, cross-referenced with which findings
are anchored in that shared component — a finding whose `component` matches the
shared library affects every listed consumer, not only the deployable under
direct analysis in a per-group narrative. This is why blast radius is modeled
once and stated explicitly here, rather than left for a reader to infer from
several separate per-group sections.

```markdown
| Shared component | Consumer fan-in | Consuming deployables | Propagating findings |
|---|---|---|---|
| `@acme/auth-core` | 4 | api, worker, admin, reporting | `SR-a3f81b2c04` (missing tenant predicate) affects all 4 |
```

### Affected locations table

Required directly below the Findings Register (under `### Active Findings`,
immediately after the table) for any finding whose scope is exhaustive — a
group risk rating is derived from its worst member, so the reader needs to see the
members without leaving the register.

```markdown
**`SR-a3f81b2c04` — affected locations (7).** Rating driven by
`Controllers/GlReportingController.cs:19-27` (Financial read).

| Location | Data class | Operation |
|---|---|---|
| `Controllers/GlReportingController.cs:19-27` | Financial | read |
| `Controllers/CompanyOptionsController.cs:52` | Configuration | write |
```

Where a member's classification does not support the group rating, state that on
the row or immediately below the table.

### Accepted and Suppressed Findings
Findings with a baseline decision. Never omitted — a reader who did not make the
triage decision needs to see what was accepted, by whom, and why.

```markdown
| ID | Component | Finding | Risk | Decision | Owner | Reason | Date | Review by |
|---|---|---|---|---|---|---|---|---|
```

### Resolved Since Last Review
Rendered mechanically by `scripts/render_prior_findings.py` from
`findings-delta.json` and inserted by `finalize_report.py` — never
hand-written, so the subsection cannot drift from the register. `Resolved`
here means "left the active register"; the subsection splits that
population into buckets so an absent finding is never silently
presented as fixed:

- **Retired by triage decision** — `resolution_kind: retired`: a human
  baseline decision of `resolved` dispositioned the finding — the fix
  claim. One row per finding: ID, component, title, risk, and the
  recorded decision/owner/date/reason.
- **Accepted as residual risk** — `resolution_kind: accepted-risk`: a
  human baseline decision accepted the risk — the defect is still live,
  borne knowingly, not fixed. Rows additionally carry `review_by`.
- **Dispositioned as false positive** — `resolution_kind: false-positive`:
  a human baseline decision found the finding was never a real defect.
- **Superseded by a successor finding** — `resolution_kind: superseded`:
  the defect re-derived under a new stable ID. The row names
  `superseded_by` and the link basis (`qa-declared` or `deterministic`).
- **Not observed this run** — `resolution_kind: not-observed` (or a
  missing/unrecognised kind): the finding was not derived again, which is
  an explicit uncertainty state, not evidence of a fix. The row carries
  `not_observed_since` and `unobserved_runs` so a carried-forward absence
  stays visible until superseded or human-dispositioned.

The subsection opens with the accounting line — total exits and the
per-bucket counts — and states that every dispositioned kind (retired,
accepted-risk, false-positive, superseded) counts toward `Resolved`,
matching `delta_summary` exactly. Empty buckets are
omitted; when nothing left the register the subsection states the honest
reason (first run, a clean re-run, or an unreadable previous register).

### So What? — Recommendations
The report's synthesis layer — written by threat-model-qa into
`recommendations.md`, placed after the Findings Register it summarizes. Every
recommendation cites the `SR-*` finding IDs it retires; the section introduces
no new evidence — it is a plan over evidence already in the register.

- `### Priority Actions` — at most five, ordered by leverage (risk retired
  per fix), not severity alone. Each names the action, the finding IDs it
  retires, the expected risk delta (from `risk_after_mitigation`), and why it
  lands first — a confirmed attack path's `cheapest_break` outranks a lone
  High.
- `### Systemic Changes` — a recurring `defect_class` or component pattern
  mapped to the single architectural lever that retires it, citing every
  finding covered. "None — no pattern repeats across the register" is the
  legitimate empty state.
- `### Acceptance Candidates` — findings where acceptance may be rational,
  each with the compensating control or monitoring that implies. "None —
  every active finding warrants remediation" is the legitimate empty state.

`validate_report.py` gates it: a cited `SR-*` ID that does not resolve
against `findings.json` is an error, and every active (`New`/`Persisting`)
Critical/High finding must be named by at least one recommendation —
a register with no plan for its top findings is the defect this section
exists to prevent.

### Coverage and Limitations
States: any analysis degradation encountered (unreadable sources, a content
scan that hit its sampled-mode cap, subagent coverage gaps declared in
manifests) and any limitation a reader needs to weigh the findings against —
stated plainly rather than silently absent.

Every run also carries the dependency-vulnerability disclosure here, whether
or not any dependency finding exists: dependency-vulnerability assessment is
**out of scope** — the `reachable-vulnerable-dependency` and
`known-exploited-dependency` defect classes are deprecated because the plugin
performs no advisory lookups. The third-party package inventory *is*
captured — `arch-graph.json` `package` nodes carry `package_coordinates`
(ecosystem, name, version, direct vs transitive, `dep_kind`, `resolved_via`,
integrity `hashes`, observed `usage` import/reference sites split
prod/test) — and the
intended path is the SBOM export (`export_sbom.py`, CycloneDX JSON) consumed
by a downstream vulnerability scanner. State plainly that the absence of
dependency findings in this report must not be read as the absence of
vulnerable dependencies; `validate_report.py` fails a report whose Coverage
and Limitations subsection does not carry this disclosure.

Every run also carries the exec-call telemetry disclosure, inserted
mechanically by `finalize_report.py` at assembly time: how many `exec` tool
calls the session's `PreToolUse` hook recorded while the review was active —
or an explicit **unavailable on this surface** statement when the platform
did not deliver exec events to hooks (never a fabricated number). The
disclosure states the guardrail boundary: writes are guarded, exec calls are
counted and disclosed only, and target-code execution remains instruction-bound,
not mechanically enforced. The orchestrator must not write or restate this
count itself; `validate_report.py` fails a report whose Coverage and
Limitations subsection lacks the disclosure.

The same subsection carries the **mechanically rendered coverage accounting**
inserted at assembly: (a) the per-family sweep disposition — every control
family and generic defect shape recorded as `hits`, `swept — none found`, or
`not swept` with the declared reason, aggregated from the manifests'
`sweep_disposition[]` records; and (b) the flow-property checklist outcome —
every security-category flow's `flow_checks[]` rows summarized, with
`violated` rows naming their findings and `not-checked` rows named outright
rather than silently absent. An empty sweep-disposition table means the
manifests recorded nothing — the coverage claim is then a gap, not a clean
bill.

### Outstanding QA Defects
Defects the QA gate raised that were not fixed in the remediation round, recorded
verbatim. If the gate passed clean, state "QA gate passed — no
outstanding defects". If the validator could not run, state "QA validator
unavailable — structural checks not performed".

This section exists so the report cannot quietly ship having failed its own
quality bar.

### Artifacts

```markdown
- Report: `<output-dir>/security-review-<YYYYMMDD>-<session-id>.md`
- Session: `<session-id>` (also `sessions/<session-id>/` — this run's archived artifacts)
- Findings register: `<output-dir>/findings.json`
- Baseline: `<repo-root>/.devin/sec-review/baseline.json`
- Work directory: `<output-dir>/.work/`
```

## Mermaid conventions

See `references/dfd/mermaid-conventions.md`. Every diagram must:

- Open with ` ```mermaid ` and close with ` ``` ` — unbalanced fences fail the validator
- Use `subgraph` for trust boundaries, labeled with the enforcing control
- Avoid `(`, `)`, `:`, and `,` inside node labels unless quoted, since they break parsing
- Be preceded by one sentence stating what the diagram shows
