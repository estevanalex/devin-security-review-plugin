# Roadmap Grilling Session — 2026-09-30

Session objective: assess the plugin against its stated objectives
(`security-architecture-review-plugin-requirements.md`, OUT-1…OUT-20), identify
what is **missing from the objectives** — not just unfinished implementation —
and grill the owner until the gaps are shaped into a roadmap.

Status: **Complete — frontier empty, shared understanding reached.**
All three rounds settled "as recommended" 2026-09-30. Consolidated into
`ROADMAP.md` at the repository root.

---

## 1. What the objectives already cover

The requirements doc is outcome-based and unusually disciplined: every
requirement names its enforcing check. Coverage today:

- **Output contract** (OUT-1…4): one Markdown report, `findings.json`
  (schema_version 2.0, compatibility contract), stable content-hash IDs with
  re-run delta, user-owned triage `baseline.json`.
- **Content** (OUT-5…10): evidence/citation floor, closed vocabularies, 3×3
  scoring, smallest-change mitigations, dedup + scope honesty, per-section
  content rules.
- **Boundaries** (OUT-11…15): fail-closed write containment, no execution, no
  live access, untrusted repo text, no network.
- **Honesty** (OUT-16…17): coverage disclosure, deterministic + audit quality
  gate.
- **Interface** (OUT-18…19): `--interactive`, `--out`, `context.json`;
  consumers = humans (Markdown) + machines (`findings.json`).
- **Evaluation** (OUT-20) and non-gated quality goals (§7).

## 2. Verified state of recorded debt

`evaluation/baseline.json` `pipeline_defects_found` and `decisions.md` open
items were re-checked against the current tree (2026-09-30):

**Already fixed** (verified in code):

- `findings_state.py` remaps `cheapest_break.step_finding_id` (was: dangling
  SR-PENDING refs on every run with attack paths).
- `repair_citations.py` handles extensionless `Dockerfile:N` citations and
  drops ambiguous basenames instead of guessing wrong files.
- `T1190` now exists in `references/frameworks/mitre-attack-subset.md`.
- OWASP 2025 numbering consistent (`A02:2025` Misconfiguration, `A05:2025`
  Injection) across taxonomy, defect-classes, reference and subagent profile.
- `compute_chains.py` attack-path generator cut (was ~1% confirmed yield).

**Still open:**

- Finding-ID stability measured at ~50%; `findings_state.py` anchors on
  `evidence[0]` — order is load-bearing. Anchor-normalisation design call
  pending (decisions.md Open Items).
- `model: swe` did not prevent an Adaptive-routed orchestrator in the field —
  likely a CLI defect to raise, not plugin-side.
- Framework reference `review-by` currency review never scheduled.
- `permissions.deny Fetch(domain:…)` scoping found in CLI grammar, unexercised.
- `evaluation/baseline.json` unmeasured list: `expect_id_stability` (needs a
  second run per corpus), `expected_units`/`derived_units` (harness reads a
  field `findings.json` does not emit), and four unrun corpora
  (`agentic-langgraph`, `dotnet-solution`, `mono-node-ts`, `python-fastapi`).
- `verify_threat_groups.py` row-count false positive on 'Affected locations'
  subtables and the `finalize_report.py` 5000-char dedup window — recorded at
  baseline; fix status not verified this session.

## 3. Gaps in the objectives (roadmap candidates)

### 3.1 Consumers & distribution — OUT-19 is the thinnest section

- **SARIF export.** `findings.json` is a bespoke schema; SARIF is the
  interchange that code-scanning UIs (GitHub code scanning, Azure DevOps, IDE
  integrations) already consume. An exporter is a pure schema transform off an
  artefact the plugin already guarantees.
- **CI / headless invocation.** No objective covers non-interactive use.
  `devin -p` plus defined exit-code semantics (e.g. non-zero on new High
  findings, on gate failure, on `previous_missing`) would make the review a
  pipeline gate rather than a desk activity.
- **Work-item integration.** Findings → Azure Boards/Jira tickets; the stable
  ID + delta status model is designed for exactly this loop and nothing
  consumes it yet.
- **Portfolio view.** Per-repo only; no cross-repo aggregation of
  `findings.json` registers.

### 3.2 Scope expansions — previously cut or never scoped

- **`--since` diff-aware mode** (cut in 1.0.0). PR-time incremental review is
  the highest-value cut candidate: review the delta, keep the full run as the
  baseline authority.
- **Controlled egress for dependency advisories** (cut with the allowlist).
  OUT-14 explicitly reserves this: re-adding is an *allowlisted requirement
  amendment*, not a discovered channel. Needs a concrete source + policy.
- **External-tool ingest** (cut). Correlating SAST/SCA output into the register
  would reduce duplicate triage across toolchains.
- **Cloud-session surface.** Plugin hooks and custom subagents load in local
  agents only (CLI/Desktop), and plugin hooks are documented best-effort
  *fail-open* — which contradicts OUT-11's fail-closed guarantee anywhere the
  hook doesn't load. The objectives never declare a supported-surface scope.

### 3.3 Operational lifecycle

- **Triage UX.** `baseline.json` is hand-edited JSON; no guided accept/resolve
  flow exists despite delta statuses making the workflow obvious.
- **Framework currency.** A declared periodic `review-by` obligation with no
  mechanism, owner, or calendar.
- **Team rollout.** No objective for org-wide distribution
  (`requiredPlugins` governance, version pinning guidance).
- **Cost visibility.** ACU is unreportable by design (no API); per-phase
  token/run telemetry could still be an objective without claiming currency.

### 3.4 Domain-model observations (sharpened during session)

- **"baseline" is overloaded**: `<repo>/.devin/sec-review/baseline.json`
  (human triage decisions) vs `evaluation/baseline.json` (accepted corpus
  scores). Same word, different owners, different lifecycle. Filenames are
  contract — recommend canonical terms "triage baseline" vs "evaluation
  baseline" in prose and docs.
- **"gate"** is used for both hard CI failures (`evaluate.py`) and the
  fail-soft reporting-quality gate (OUT-17 explicitly *not* fail-closed).
  Worth pinning "hard gate" vs "quality gate" as distinct terms.

---

## 4. Grilling — Round 1 (frontier)

Each question names my recommended answer. Answers reshape the tree; dependent
questions wait for the next round.

- **Q1 — Roadmap frame & audience.** Is this roadmap the next few minor
  versions for the APAC team's own use, or the longer-term platform direction
  (CI gates, cloud sessions, portfolio reporting)?
  ➡️ Frame explicitly as two horizons: v1.x correctness/adoption, v2.0
  platform surface (CI/SARIF/cloud/work-items).
- **Q2 — Debt before features.** Does the roadmap gate new capability on
  finishing the declared-but-unmeasured evaluation work (4 corpora, ID-
  stability measurement, `expected_units` field)?
  ➡️ Yes — "a number is never baselined unexplained" is the plugin's own
  rule; unmeasured gates are debt the requirements doc already acknowledges.
- **Q3 — ID-anchor redesign.** Rebase finding IDs on a file-level or
  canonicalised evidence anchor, invalidating every existing ID and baseline
  decision?
  ➡️ Yes, bundled with a `schema_version` bump and migration notes per the
  OUT-2 compatibility contract. 50% stability makes delta tracking and the
  triage baseline nearly decorative.
- **Q4 — `--since` resurrection.** Bring back diff-aware incremental review
  for PR-time use?
  ➡️ Yes — highest-value new surface; scoped to delta findings with the full
  run remaining the baseline authority.
- **Q5 — SARIF + exit codes.** Adopt SARIF export and defined exit-code
  semantics for CI?
  ➡️ Yes — cheapest large capability on the list; pure transform of
  `findings.json`, and exit codes are an interface contract addition (OUT-18).
- **Q6 — Egress re-opening.** Amend OUT-14 to allowlist a dependency-advisory
  feed now, or keep no-network absolute?
  ➡️ Keep absolute. Re-opening a boundary is the most expensive change class;
  only pay it when a concrete advisory source and freshness policy are chosen.
- **Q7 — Cloud-surface honesty.** Declare local-only (CLI/Desktop) as the
  supported surface in the objectives, or invest in cloud-compatible
  degradation?
  ➡️ Declare local-only for v1.x. A cloud run cannot honour OUT-11 while
  plugin hooks fail open there — stating the limit beats half-supporting it.
- **Q8 — Triage loop.** Build a guided triage flow over `baseline.json`
  before work-item export?
  ➡️ Yes — it completes the user-owned-baseline loop that already exists; ADO
  export follows once SARIF/CI exist to carry the IDs.
- **Q9 — Vocabulary disambiguation.** Pin "triage baseline" vs "evaluation
  baseline", "hard gate" vs "quality gate" as canonical terms?
  ➡️ Yes — docs-only change, no contract break, removes a real ambiguity a
  new maintainer will hit in the first week.

## 5. Round 1 — settled (all "as recommended", 2026-09-30)

| Q | Decision |
|---|---|
| Q1 | Two horizons: v1.x = correctness/adoption; v2.0 = platform surface (SARIF, CI, cloud, work-items). |
| Q2 | New capability gates on finishing the unmeasured evaluation work. |
| Q3 | ID anchors rebase to file-level/canonical anchor — bundled with a `schema_version` bump + migration notes per OUT-2. |
| Q4 | `--since` diff-aware incremental review returns. |
| Q5 | SARIF export + defined CI exit-code semantics. |
| Q6 | OUT-14 stays absolute — no egress re-opening. |
| Q7 | Local-only (CLI/Desktop) declared as the supported surface for v1.x. |
| Q8 | Guided triage flow over `baseline.json` precedes work-item export. |
| Q9 | Canonical terms pinned: "triage baseline" / "evaluation baseline"; "hard gate" / "quality gate". |

## 6. Grilling — Round 2 (frontier)

Dependents unblocked by Round 1; the advisory-feed source question dropped
off the tree when Q6 closed egress.

- **Q10 — Corpus run order.** Sequence for the four unrun corpora
  (`agentic-langgraph`, `dotnet-solution`, `mono-node-ts`, `python-fastapi`)?
  ➡️ `agentic-langgraph` first — it is the only corpus exercising the agentic
  framework stack (ATLAS, MAESTRO, LLM/Agentic OWASP); then `dotnet-solution`
  (new ecosystem), `python-fastapi`, `mono-node-ts`.
- **Q11 — Schema 3.0 bundling.** Land the ID-anchor rebase,
  `expected_units`/`derived_units`, and any SARIF-required fields in one
  `schema_version` "3.0" bump?
  ➡️ Yes — one bump, one migration note. Two bumps means two migrations for
  the same consumer.
- **Q12 — `--since` contract.** Flag on `review` vs a separate skill, and the
  diff basis?
  ➡️ A `review` flag extending OUT-18; default basis = merge-base against the
  upstream/target branch with an explicit ref override; new-finding
  derivation scoped to the diff while delta statuses still compute against
  the triage baseline.
- **Q13 — Adaptive-orchestrator defect.** Raise upstream via `/bug`, or work
  around it in `preflight.py`?
  ➡️ Raise it — the field evidence points at plugin-cached skills losing the
  `model:` field (or explicit `--model` precedence), which is CLI-side. Keep
  the detect-and-warn as the honest interim.
- **Q14 — Triage surface.** Separate `triage` skill vs folding into
  `review --interactive`?
  ➡️ Separate skill — post-run human adjudication is a different job with a
  different entry point; folding it in muddies review's checkpoint lifecycle.
- **Q15 — SARIF scope.** Findings only, or attempt attack-path mapping?
  ➡️ Findings only — stable IDs as `fingerprints`, evidence anchors as
  `locations`. Attack paths have no clean SARIF representation; they stay
  report-only.
- **Q16 — Exit-code semantics.** What fails a CI pipeline?
  ➡️ Non-zero on quality-gate failure or any *new* finding at/above a
  severity threshold (default High+). `Persisting`, `Resolved`, `Accepted`
  and `previous_missing` warn, never fail. Threshold flag if a second user
  asks for it.
- **Q17 — Surface declaration mechanics.** New `OUT-*` boundary requirement
  vs docs-only?
  ➡️ New OUT in §3 Boundaries — "supported surface" is a boundary claim and
  belongs in the contract; AGENTS.md routes outcome-contract changes to the
  requirements doc anyway.
- **Q18 — Portfolio scope.** Keep cross-repo aggregation inside the v2.0
  horizon or leave it beyond-roadmap?
  ➡️ Keep in the v2.0 backlog, unscheduled — real need across the org's
  repos, but it composes on top of the SARIF/work-item plumbing rather than
  standing alone.

## 7. Round 2 — settled (all "as recommended", 2026-09-30)

| Q | Decision |
|---|---|
| Q10 | Corpus order: `agentic-langgraph` → `dotnet-solution` → `python-fastapi` → `mono-node-ts`. |
| Q11 | One `schema_version` "3.0" bump: ID-anchor rebase + `expected_units`/`derived_units` + SARIF fields; single migration note. |
| Q12 | `--since` is a `review` flag (OUT-18); default basis = merge-base vs upstream/target, explicit ref override; new-finding derivation scoped to the diff; delta statuses still against triage baseline. |
| Q13 | Adaptive-orchestrator defect raised upstream via `/bug`; detect-and-warn stays as interim. |
| Q14 | Triage is a separate skill. |
| Q15 | SARIF = findings only; stable IDs as `fingerprints`, evidence as `locations`. |
| Q16 | CI non-zero on quality-gate failure or any *new* finding ≥ High; Persisting/Resolved/Accepted/`previous_missing` warn only. |
| Q17 | Local-only surface gets a new OUT-* in §3 Boundaries. |
| Q18 | Portfolio aggregation stays in the v2.0 backlog, unscheduled. |

## 8. Grilling — Round 3 (final frontier)

- **Q19 — Work-package sequencing.** Order the roadmap?
  ➡️ **WP-A** (v1.x, debt): run the four corpora in Q10 order, measure
  `expect_id_stability`, close the two unverified script defects (Q22).
  **WP-B** (v1.x, contract): schema 3.0 bundle (Q11) + baseline migration
  tool (Q23) + vocabulary pinning (Q9) + local-surface OUT (Q17) + framework
  currency mechanism (Q25) + `/bug` upstream (Q13). **WP-C** (v1.x/v2.0
  bridge): `--since` (Q12/Q20) + `triage` skill (Q14/Q21). **WP-D** (v2.0):
  SARIF + exit codes + work-item export; portfolio from the backlog.
- **Q20 — `--since` contract placement.** Does it touch `findings.json`
  schema or only the disclosure contract?
  ➡️ Disclosure only: a third discovery mode `diff` in OUT-16's list, with
  the basis ref recorded alongside the mode. `findings.json` needs no new
  fields — the 3.0 bump is unaffected by it.
- **Q21 — Triage command shape.** `/triage <id> <decision> [--reason]` vs
  interactive walkthrough?
  ➡️ Both, layered: bare `/security-architecture-review:triage` walks the
  pending New/Persisting findings interactively; the flag form
  (`--id SR-… --decision accepted-risk --reason … --owner …`) scripts single
  decisions. Same `baseline.json` append path either way.
- **Q22 — Defect-closure criteria.** What counts as "verified" for the two
  unverified baseline defects (`verify_threat_groups.py` row-count FP,
  `finalize_report.py` dedup window)?
  ➡️ A regression test each under `tests/` reproducing the recorded failure
  mode (subtable not counted as register row; Components-Assessed >5000
  chars after the heading not duplicated) — if it already passes, the defect
  is closed and the test guards the fix; plus a `decisions.md` note.
- **Q23 — Baseline migration.** When the 3.0 anchor rebase lands, do
  existing triage-baseline decisions get a remap path or accept loss?
  ➡️ Ship a one-shot remap (the `migrate_baseline.py` precedent): recompute
  each stored ID from old→new anchor where evidence still resolves; IDs that
  can't be re-derived are preserved verbatim and disclosed as `legacy`, never
  dropped — OUT-4 forbids overwriting human decisions.
- **Q24 — Roadmap artefact.** Where does the consolidated roadmap live?
  ➡️ `ROADMAP.md` at the repository root — dev-only material like
  `decisions.md`, never shipped to `plugin/`. OUT amendments land in the
  requirements doc only when the corresponding work package ships, keeping
  the contract clean of unbuilt promises.
- **Q25 — Framework currency mechanism.** How does the `review-by`
  obligation get teeth?
  ➡️ A validator warning when any bundled framework file's `review-by` has
  passed — self-enforcing through the existing `tools/` gate, plus a refresh
  checklist in `docs/extending.md`.

## 9. Round 3 — settled (all "as recommended", 2026-09-30)

| Q | Decision |
|---|---|
| Q19 | WP-A debt → WP-B contract → WP-C `--since`/`triage` bridge → WP-D platform; portfolio in backlog. |
| Q20 | `--since` is disclosure-only: `diff` mode added to OUT-16; no `findings.json` fields. |
| Q21 | `triage` is layered: interactive walkthrough + flag form; both append to triage baseline. |
| Q22 | Defect closure = a `tests/` regression test reproducing the recorded failure; passing closes it, plus a `decisions.md` note. |
| Q23 | Baseline migration ships: recompute old→new where resolvable; underivable IDs preserved + disclosed `legacy`. |
| Q24 | `ROADMAP.md` at repo root; OUT amendments land only when the work ships. |
| Q25 | `tools/` validator warns on expired framework `review-by`; refresh checklist in `docs/extending.md`. |

## 10. Outcome

The design tree is fully visited — every question asked carries an accepted
recommendation, and the deferred list is empty. The consolidated roadmap
lives in `ROADMAP.md` (WP-A…WP-D plus the explicitly-excluded list). This
file remains as the session record; `ROADMAP.md` is the working artefact.
