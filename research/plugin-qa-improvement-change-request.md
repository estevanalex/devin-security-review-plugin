# Change Request — Plugin Quality Improvements from `research/plugin-qa-improvement-2026-11-20.md`

**Status:** proposal for approval — no implementation yet
**Source:** `research/plugin-qa-improvement-2026-11-20.md` (comparison of `security-review-2026-11-19-b18b63d3.md` vs an independent Devin Security Scan)
**Scope:** raises the security-assessment quality of the review pipeline. Every item below is mapped to a gap archetype (G1–G7) and to the concrete plugin files it changes.

---

## 1. How the archetypes map to the current pipeline

| Gap | Why it can happen today | Where it is fixed |
|---|---|---|
| G1 — enforced control credited on presence, not falsification | `arch-graph.json` `controls[]` has `status: enforced` + `evidence` but no `guarantee`/`falsification` fields. `threat-model-subagent` emits `enforced` when it "can cite real code or configuration evidence" — a presence check. `merge_threat_graph_annotations.py` resolves conflicting statuses to the *strongest* (`enforced` wins), which actively suppresses a weaker truth. | CR-1 (schema + contract), CR-2 (merge rule), CR-6 (mechanical gate) |
| G2 — rejected chain drops constituent defects | `attack_paths_rejected[]` is `{"summary", "reason"}` only; nothing requires the steps' defects to survive as findings or be ruled out. | CR-4 (decision contract + consolidation gate) |
| G3 — flow checked for one defect class | `flows[]` in `discovery-manifest.json` has no per-flow property checklist; `flow-categories.md`'s "questions to answer" are for flow *detection*, and no outcome is recorded. `flows_used` only counts flows that produced findings. | CR-3 (flow-checklist contract + gate) |
| G4 — canonicalization blind spot | `targeted-sast-checklists.md` §2 covers resolved-IP recheck, IPv6, decimal/octal encodings, nip.io — but not IPv6 transition prefixes (`64:ff9b::/96`, `2002::/16`, `::ffff:0:0/96`), hex/octal/trailing-dot literals, or IDNA/punycode explicitly. | CR-5 (checklist + taxonomy update) |
| G5 — presence vs strictness axis | Family-4 anti-patterns cover permissive validation, but "cast-only with no schema" (`req.body as T`, `[FromBody]` + no validation attribute, `Deserialize<T>` + no validator call) is not a named sweep item. | CR-5 |
| G6 — severity miscalibration | `validate_report.py` checks only `Critical == High×High`; a `Medium×Medium` rated `High` passes. No peer-consistency check, no "conditional severity" rule, no impact-bundling rule. | CR-7 (validator + QA instructions) |
| G7 — control evidence = defect evidence | Nothing cross-references `controls[].evidence` ranges against finding `evidence` ranges. `merge_threat_graph_annotations.py` "strongest status wins" makes it worse — a control can merge up to `enforced` over the very code a finding cites. | CR-2 (conflict check), CR-6 (gate) |

Cross-cutting (report §3): citation re-verification currently samples (100% Critical/High, every 5th Medium, 0% Low); `reachable_by` is trusted, not re-derived; counter-evidence and doc-vs-code reverse checks are not required anywhere.

---

## 2. Contract & schema changes (Phase A — land first)

These change outcome contracts, so `security-architecture-review-plugin-requirements.md` is updated (OUT-9, OUT-10, OUT-16; a new OUT for per-flow checklists and control-falsification evidence).

### CR-1. `arch-graph-schema.json` — control guarantees and falsification records

In `controls[]`:

- Add optional `guarantee` (string): one testable sentence — "token X cannot be redeemed twice", "no cookie-auth route under prefix P skips CSRF".
- Add optional `falsification` object: `{attempt, result, evidence}` — the input/sequence that would defeat the guarantee, whether it was checked (`"verified" | "violated" | "not-attempted"`), and the citation backing the result.
- Extend `status` enum with `"unverified"` and `"partial"` (additive; keeps `enforced`, `unpinned`, `disabled`, `absent`). `unverified` = mechanism present, falsification not attempted; `partial` = holds for some paths/members only. `verify_graph.py` minimum-count checks unchanged.
- Edge `boundary_class` gains `"unverified"` for parallelism (a boundary whose control was seen but not falsified).

Mechanical consequence: **`status: "enforced"` may only be emitted with a `falsification` record whose result is `"verified"`** — enforced-by-presence is reclassified as `unverified`. This is the single highest-leverage rule in the set (report's own words).

### CR-2. `merge_threat_graph_annotations.py` — merge semantics + contradiction surfacing

- Update `CONTROL_STATUS_ORDER` to include the new statuses: `enforced(4) > partial(3) > unverified(2.5) > unpinned(2) > disabled(1) > absent(0)`. On merge, a control cannot be promoted to `enforced` unless some contributor carried `falsification.result == "verified"`; otherwise the merged status caps at `unverified`.
- New output field in the merge summary: `control_finding_overlaps[]` — mechanically compute overlap between `enforced`/`unverified`/`partial` control evidence line-ranges and any aggregated finding's `evidence` line-ranges (same file, overlapping/adjacent range). This is the G7 detector; emit it so `aggregate_threat_groups.py` can carry it into the QA task file.

### CR-3. Per-flow property checklist (new machine-readable field)

For multi-step security flows (categories: Authentication, Authorization, Tenant lifecycle, Webhooks, plus any flow the DFD flags `multi_step`/`security_flow`), `flows[]` entries — or a parallel `flow_checks[]` array in the discovery/threat-model manifest — carry:

```json
{"flow_id": "F3", "property": "flow-state-bound-to-initiator", "disposition": "verified|violated|not-applicable", "evidence": "path:line"}
```

Canonical checklist (from the report, adapted to existing vocabulary): flow-state binding to initiating party; atomic single-use credentials (consume-and-check in one operation); server-side expiry on time-bound values; sibling-session/token revocation on credential change; redirect/callback allowlist validation; no secret in URL/query/referrer/log; destination scheme/transport constraint; unauthenticated-initiation resource bounds.

Every flow in the security categories needs one row per property — including `verified`/`not-applicable`, because the *absence* of a checklist row is exactly how G2/G3 happened. `violated` rows become `security_finding_candidates`.

### CR-4. `attack_paths_rejected[]` — constituent-defect accounting

Extend the `qa-decisions.json` contract: each rejected chain records `constituent_defects[]` — one entry per step-level defect considered `{summary, disposition: "finding_id" | "not_a_defect", reason}`. `qa_consolidate_findings.py` validates: every constituent defect either names a surviving `findings[]` id or carries a `not_a_defect` reason; a rejected chain with unaccounted defects fails consolidation (exit 1, printed defect list) or records it as `coverage_gaps`-style debt at warn level for the first release.

### CR-5. References — canonicalization and boundary-shape sweeps

`references/discovery/targeted-sast-checklists.md`:

- §2 egress: add IPv6 transition prefixes (NAT64 `64:ff9b::/96`, 6to4 `2002::/16`, IPv4-mapped `::ffff:0:0/96`), hex/octal/decimal and trailing-dot IP literals, IDNA/punycode — the "name-vs-address" guard test: any check comparing the *written* identifier must be falsified against every canonical form the resolver accepts.
- New generic-shapes subsection (the report's §2.3 list): check-then-act read→throw→write (TOCTOU) in auth/token/quota/inventory code; cast-only boundaries (`req.body as T`, `[FromBody]` without validation attributes, `Deserialize<T>` with no validator call); prefix/suffix boundary matching; `MAP[key] ?? allow` default-permit; unbounded accumulation on unauthenticated paths; secrets in URL/log fields; deprecated-path bypasses.
- `security-control-taxonomy.md` family 4 anti-patterns: "no schema at all" as distinct from "permissive schema" — presence and strictness are separate axes (G5).
- `flow-categories.md` (or a new `references/dfd/flow-property-checklist.md`): the per-flow property checklist from CR-3, keyed by flow category.

No new `defect_class` values are strictly required — check-then-act maps to `authorisation-other`/`boundary-other`, canonicalization to `boundary-control-bypassable-by-path-shape`, cast-only to `input-validation-other`. If the sweeps prove out, a later CR may add dedicated classes (vocabulary is closed but extensible by design); do not add them speculatively.

### CR-6. `report-template.md` — Controls Observed + coverage accounting

- `### Controls Observed` gains a **Falsification** column (or a second table "Controls Not Fully Verified"): every `enforced` row shows its falsification record; `unverified`/`partial` controls are listed with the guarantee that could not be verified — they are no longer silent absences but they do not read as enforced.
- `### Candidates Not Fully Reviewed` / `### Coverage and Limitations`: mechanically rendered per-family sweep disposition ("swept, N hits / swept, none / not swept, with reason") and per-flow checklist outcomes (CR-3), produced by a deterministic step (like `list_assessed_without_findings.py`), not by authored prose.
- `### Attack Paths`: rejected-chain entries state their constituent-defect accounting (CR-4).

### CR-7. `risk-matrix.md` — calibration rules

- Add "no conditional severity": where `context.json` confirms exposure (e.g. `exposure: internet-facing` confirmed), likelihood/impact must apply it — "would be X if exposed" phrasing on a confirmed-exposure finding is a defect.
- Add "direct impact, not bundled": impact reflects the direct consequence; amplification and downstream chains live in `description` and attack paths. (Complements the existing "impact follows data classification" rule 3.)
- Document the peer-consistency expectation: same (defect_class, reachable_by, primary data class) findings should land within one band of each other or name the differentiator.

---

## 3. Deterministic gates (Phase B — `plugin/scripts/`)

| # | Change | Gate behavior |
|---|---|---|
| S1 | `validate_report.py` — **full matrix recompute**: today only `Critical == High×High` is enforced; extend to all 9 L×I cells (error on mismatch) | error |
| S2 | `validate_report.py` — **enforced-requires-falsification**: every `enforced` control in `arch-graph.json` (and every `enforced` row in the Controls Observed table) must carry `falsification.result == "verified"` | error (warn for one release if preferred) |
| S3 | `validate_report.py` or `merge_threat_graph_annotations.py` — **control/finding evidence overlap** (G7): any remaining overlap between `enforced`-control evidence ranges and finding evidence ranges at report time is flagged — either the control downgrades or the finding is wrong | warn→error |
| S4 | `validate_report.py` — **flow checklist completeness**: every `flows[]` entry in a security category has all checklist properties dispositioned | error |
| S5 | `validate_report.py` — **sweep disposition completeness**: every control family / defect-shape family has `hits`/`none`/`not-swept` accounting in the manifest; an entire defect family absent from the register with no "swept, none" record is a missing-family audit warning | warn |
| S6 | `qa_consolidate_findings.py` — **rejected-AP constituent accounting**: `attack_paths_rejected[].constituent_defects` all dispositioned (CR-4) | error |
| S7 | `verify_threat_groups.py` — per-group manifest gains `sweep_disposition[]`/`flow_checks[]` presence checks for its scoped flows | warn |
| S8 | `aggregate_threat_groups.py` — emit `control_conflicts[]` (overlap list from CR-2) and `peer_groups[]` (findings clustered by defect_class + reachable_by + data class for the QA calibration pass) into `threat-qa-task.json`, the same way `duplicate_clusters[]` works today | data |
| S9 | New `check_actor_consistency.py` (or fold into validate_report): for each finding with `rationale.graph_edge`, compare `reachable_by` against the edge's `boundary_class` — `anon_internet`/`other_tenant` reachable across a boundary whose only control is `enforced` is a contradiction to adjudicate; `other_tenant` absent from a tenant-scoped data path is flagged | warn |
| S10 | New `extract_citation_quotes.py` (or `validate_citations.py --emit-quotes`): for every finding evidence ref, copy the cited line range verbatim into the report-qa task file — deterministic, cheap, lets the audit verify *content support* on every citation instead of a sample | data |
| S11 | `finalize_report.py` — **register reconciliation**: recompute the register's mechanical cells (Status, Component, Actor, Defect Class, L, I, Risk) from `findings.json` at assembly rather than trusting authored cells — generalize `verify_threat_groups.py::_rebuild_active_table` so authored and machine fields can never disagree (the report's "extend the Status-column recompute" item) | mechanical rewrite + error on residual mismatch |
| S12 | `finalize_report.py` — render **sweep-disposition table** + **flow-checklist table** + **control ledger** (enforced/partial/unverified with falsification status) into the Appendix mechanically | mechanical insert |
| S13 | `check_adjudication_coverage.py` — extend the starvation check: a group whose scoped flows needed checklists but produced none is a starved group, same handling as `candidates_processed == 0` | error |

All new scripts get `plugin/docs/scripts.md` rows and, where they emit machine-readable files, a `plugin/references/*-schema.json` schema (per AGENTS.md catalog rule).

---

## 4. Agent & skill instruction changes (Phase C — pairs kept in sync)

| File | Change |
|---|---|
| `plugin/agents/threat-model-subagent.md` + `plugin/skills/threat-model/SKILL.md` | **Falsification rule**: `status: "enforced"` on a control requires a recorded falsification attempt (`guarantee` + `falsification` in `graph-annotations.json`); otherwise emit `unverified`. **Generic defect-shape sweep**: the CR-5 canonical list applied to internet-facing and data-touching code, in addition to component-specific analysis; each family gets `hits`/`none`/`not-swept` in `sweep_disposition[]`. **Flow checklists**: every scoped security-category flow gets all CR-3 properties dispositioned; `violated` becomes a candidate. **Severity**: no conditional severity under confirmed exposure; direct impact only (no bundling); peer consistency within (defect_class, actors, data class). |
| `plugin/agents/discovery-subagent.md` + `plugin/skills/discovery/SKILL.md` | `security_finding_candidates` records retain `bypass_path` (it *is* the falsification input) — promote it into the control/finding record so falsification attempts have a stated input to try. Presence-vs-strictness sweep rule for validation; canonicalization checklist applied wherever a guard compares written identifier form. |
| `plugin/agents/threat-model-qa-subagent.md` + `plugin/skills/threat-model-qa/SKILL.md` | Step 4 (attack paths): rejected chains carry `constituent_defects[]` accounting — rejecting the chain never deletes a defect. New adjudication work items: `control_conflicts[]` (downgrade control or fix finding — never ignore) and `peer_groups[]` (severity calibration pass). Step 5 gains `reachable_by` re-derivation from route guards + deployment topology, and counter-evidence search (grep for the remediation pattern existing elsewhere in the repo — confirms the defect and points `mitigation.existing_pattern`). |
| `plugin/agents/report-qa-subagent.md` + `plugin/skills/report-qa/SKILL.md` | Checklist additions: (a) every citation re-verified verbatim against `citation_quotes[]` from S10 (replacing the sample where feasible; the sampling policy stays declared for the remainder); (b) enforced-control/finding overlap adjudicated; (c) doc-vs-code **reverse** direction — code contradicting doc/comment claims ("restricted in production" comments with no enforcement) is a finding, not corroboration; (d) every rejected AP's constituent defects accounted; (e) peer-consistency spot-check. |
| `plugin/agents/*-subagent.md` (all) + `plugin/skills/*/SKILL.md` | Keep pairs in sync per AGENTS.md; taxonomy-family changes to `security-control-taxonomy.md` also sync the family table in `threat-model-subagent.md` and `threat-model/SKILL.md`. |

---

## 5. Driver wiring (Phase D — `sec_review.py`)

- Step 3c/3d region: run `merge_threat_graph_annotations.py` (already runs) → new overlap/falsification gate before aggregation.
- Step 3e task file (`threat-qa-task.json`): gains `control_conflicts[]`, `peer_groups[]` (from S8).
- Step 3f/5: register reconciliation (S11) before assembly; new mechanical inserts (S12) in `finalize_report.py`.
- Step 6 task file (`qa-task.json`): gains `citation_quotes[]` (S10), control-conflict disposition records, and the coverage-accounting artifacts so report-qa audits real data.

---

## 6. Tests (Phase E — `tests/`, per AGENTS.md)

| Test | Covers |
|---|---|
| `test_matrix_recompute.py` | S1: all 9 L×I cells, not just Critical |
| `test_control_falsification.py` | S2: enforced-without-falsification fails; unverified passes |
| `test_control_finding_overlap.py` | S3/CR-2: range-overlap detection incl. adjacent ranges, `path:start-end` vs `path:line` forms |
| `test_ap_constituent_accounting.py` | S6: rejected chain with unaccounted defect fails consolidation |
| `test_flow_checklist.py` | S4/S7: security-category flow without checklist outcome flagged; `not-applicable` rows accepted |
| `test_sweep_disposition.py` | S5: missing-family audit warn; `not-swept` surfaces in coverage accounting |
| `test_actor_consistency.py` | S9: actor-vs-boundary-class contradiction detection |
| `test_register_reconciliation.py` | S11: authored register cell differing from findings.json is rewritten/flagged |
| Corpus additions (`evaluation/corpora/`) | A repo exercising G1–G7 archetypes (enforced-credited control with a same-lines defect; a rejected chain hiding a defect; a flow checked for one property only; canonicalization guard; cast-only handler; severity peer cluster) so `evaluate.py` regression-checks the whole gate |

---

## 7. Documentation & versioning (Phase F)

- `security-architecture-review-plugin-requirements.md`: OUT-9/OUT-10/OUT-16 updates; new outcome requirements for (a) enforced-requires-falsification, (b) per-flow property checklist, (c) rejected-AP constituent accounting, (d) per-family sweep disposition disclosure.
- `decisions.md`: merge-status semantics, mechanical contradiction checks, register-reconciliation ownership, new scripts.
- `CHANGELOG.md`, `plugin/README.md`, `plugin/.devin-plugin/plugin.json`, `version` in every `plugin/skills/*/SKILL.md` — minor bump (0.7.0 → 0.8.0 suggested; additive schema fields + new gates).
- `plugin/docs/scripts.md`: new script rows; `plugin/docs/findings-baseline-and-quality.md` if QA-gate behavior changes user-visibly.
- `plugin/references/*-schema.json`: new schemas for `flow_checks`, `sweep_disposition`, `control ledger` artifacts (catalog rule).

---

## 8. Back-compat & rollout notes

- **No `findings.json` schema change.** New data lives in `arch-graph.json`, manifests, and new work-dir artifacts — machine consumers of the register are unaffected; `schema_version` stays `3.0`.
- `arch-graph-schema.json` additions are optional fields + two enum values — additive; older graphs still validate (new statuses simply absent). `merge_threat_graph_annotations.py`'s status ordering must be updated *before* new statuses are emitted, or unknown statuses fall to `-1` and merge as `absent` — sequencing dependency.
- Baseline/delta tracking unaffected (IDs unchanged; no finding-ID basis touched).
- Recommended sequencing: Phase A contracts → Phase B gates → Phase C agent instructions → Phase D driver → Phase E tests → Phase F docs/version. S2/S3 could ship warn-level for one release before promoting to error if a staged rollout is preferred.
- Guardrail preserved: no new stage performs network access or executes target code; all checks are static evidence cross-referencing.

---

## 9. What I deliberately did *not* propose

- **No changes to `findings-schema.json`/`schema_version`** — everything lands in graphs, manifests, and new artifacts; machine consumers unaffected.
- **No new defect classes yet** — the `-other` family members cover the new shapes; a dedicated class for check-then-act/canonicalization should only follow if the sweep dispositions show recurring volume.
- **No CVSS or external rubric** — the report itself names the plugin's L×I matrix as the anchor; OUT-7 already forbids a parallel score.
- **No full-coverage citation re-verification as a hard gate** — S10 supplies verbatim quotes for *every* citation to the audit cheaply; whether the audit samples or checks all is a budget decision, and the declaration discipline already exists.
