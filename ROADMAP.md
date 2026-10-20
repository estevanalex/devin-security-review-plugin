# Security Architecture Review Plugin — Roadmap

Consolidated from the roadmap grilling session of 2026-09-30
(`todo/roadmap-grilling-session.md`). Development-only material like
`decisions.md` — never ships to `plugin/`.

Two horizons, settled at Q1:

- **v1.x — correctness and adoption.** Finish declared-but-unmeasured
  evaluation work, consolidate the contract, close recorded defects.
- **v2.0 — platform surface.** SARIF, CI exit codes, work-item export,
  portfolio backlog.

Governing decisions:

- **Debt before features** (Q2): new capability gates on finishing the
  unmeasured evaluation work.
- **Contract hygiene** (Q24): OUT amendments land in
  `security-architecture-review-plugin-requirements.md` only when the
  corresponding work package ships — no unbuilt promises in the contract.
- **OUT-14 stays absolute** (Q6): no egress re-opening; the advisory-feed
  question is off the tree.
- **Supported surface is local** (Q7/Q17): CLI and Devin Desktop only for
  v1.x, formalised as a new OUT-* boundary requirement — plugin hooks are
  documented fail-open elsewhere, which would silently void OUT-11.
- **Canonical vocabulary** (Q9): "triage baseline" (user decisions) vs
  "evaluation baseline" (accepted corpus scores); "hard gate" (CI) vs
  "quality gate" (OUT-17's explicitly fail-soft reporting gate).
- **Release branch** (2026-10-05): all work for this release accumulates on
  `release/1.1.0`; no PR merges to `main` — the release is merged manually
  after live testing. Every PR targets `release/1.1.0`.
- **Adjudication ruling** (2026-10-05): a defect the repository grants is a
  finding even when nothing in the repository exercises it — absent wiring
  (executor/dispatcher/caller/ingress) is deployment context, handled via
  `Inferred, not confirmed` + `coverage_gaps`, not rejection. Implemented on
  `wp-a/adjudication-reachability` (threat-actors.md rule 6 + mirrors).
- **Privacy lens parked** (2026-10-05): LINDDUN-class privacy threat
  modelling stays out until a real review target is confirmed to process
  PII.

---

## WP-A — v1.x: finish the measurement debt

- [x] Run the four unrun corpora in order: `agentic-langgraph` (only corpus
      exercising the agentic stack — ATLAS, MAESTRO, LLM/Agentic OWASP) →
      `dotnet-solution` → `python-fastapi` → `mono-node-ts`. Score each with
      `tools/evaluate.py`; baseline only explainable numbers.
      - All four run (2026-10-05, child sessions; emulated subagent
        profiles): `agentic-langgraph` re-run PASS 3/3 post-adjudication-fix
        (prior run FAIL 1/3), `dotnet-solution` PASS 2/2 after the MNF
        line-anchor fix, `python-fastapi` PASS 4/4, `mono-node-ts` PASS 2/2.
        Results committed under `evaluation/results/` on `wp-a/corpus-runs`.
- [x] Measure `expect_id_stability` — second run per corpus against
      `--baseline`; recorded in `evaluation/baseline.json`'s `id_stability`
      section: **5/72 (~7%) overall** (dotnet 5/11, the others 0). Diagnosis:
      the `component | defect_class | anchor` hash drifts on component naming
      and anchor line ranges — direct evidence for WP-B's ID-anchor rebase
      (hash defect_class + file-only anchor). Two run-2 gates failed on
      `max_total_findings` budget (over-generation under inline emulation),
      not recall or FP.
- [x] Close the two unverified baseline defects with a regression test each
      under `tests/` (Q22 closure criteria):
      - `verify_threat_groups.py` row-count check must not count
        'Affected locations' subtables as register rows.
      - `finalize_report.py` Components-Assessed dedup must scan beyond the
        5000-char window after the Findings Register heading.
      - A passing reproduction closes the defect and guards the fix; note
        it in `decisions.md`.
      - Done on `wp-a/defect-regression-tests` (tests + decisions note),
        plus the newly-found defects closed the same way:
        `sec_review.py` flag-shape crash + framework dedupe, and
        `verify_manifest.py` mojibake repair (all regression-tested).

Dependency: the `expected_units`/`derived_units` harness field ships in
WP-B's schema 3.0 — the units gate activates once the field exists.

## WP-B — v1.x: contract consolidation

- [x] **`findings.json` `schema_version` "3.0"** — one bump, one migration
      note (Q11):
      - Finding-ID anchors rebased to `defect_class | evidence[0] anchor`
        (file-level — component dropped after ~7% measured stability, 5/72);
        deterministic salts on same-basis collisions. `PR #954111`.
      - `derived_units`/`blast_radius` top-level fields the evaluation
        harness already reads.
      - `risk_after_mitigation` — the model's expected rating-if-mitigated
        (residual risk; the human `accepted-risk` stays the triage term).
      - `cwe[]` — required-when-mapped per the `defect-classes.md` CWE
        column.
      - `verification` — per-finding "what proves the fix worked" hint.
      - `ISO-27001` admitted in `categories[].framework` for the crosswalk.
      - SARIF export plumbing deferred — the field set is a superset SARIF
        needs (id/rating/anchor/CWE); WP-D adds the exporter itself.
- [x] **Objectives-sync contract additions** (from
      `todo/objectives-sync-review.md`, all WP-B):
      - CWE column in `defect-classes.md` + pinned
        `references/frameworks/iso-27001-annex-a.md` carrying the
        defect-class→control crosswalk, cited via `categories`. `PR #954114`.
      - Exec Summary gains the deterministic residual-risk roll-up
        (current rating vs expected-if-all-mitigations-land) — OUT-10
        amendment; `residual_risk_rollup.py` computes it from findings.json.
        `PR #954112`.
      - "No CVSS" written into the requirements doc as a stated decision
        (OUT-7), so its absence reads as designed.
- [x] **Baseline migration tool** (Q23, `migrate_baseline.py` precedent):
      `--to v3` recomputes each stored triage decision's ID via a bridge
      findings.json; underivable IDs preserved verbatim, marked `legacy` —
      never dropped, per OUT-4. `PR #954111`.
- [x] **Vocabulary pinning** (Q9): canonical terms applied across
      requirements, `decisions.md`, `plugin/docs/`, `plugin/skills/` and
      `evaluation/README.md`; recorded as decisions.md entry 2. `PR #954114`.
- [x] **Local-surface OUT requirement** (Q17): OUT-21 in §3 Boundaries —
      supported surface = local Devin CLI/Desktop agents. `PR #954112`.
- [x] **Framework currency teeth** (Q25): `tools/validate-sec-review-plugin.py`
      warns on expired `review-by` dates (frameworks README currency table +
      in-file headers); refresh checklist in `docs/extending.md`. `PR #954112`.
- [ ] **Raise the Adaptive-orchestrator defect upstream** via `/bug`
      (Q13): field evidence points at plugin-cached skills losing `model:`
      or `--model` precedence — CLI-side; keep detect-and-warn as interim.

## WP-C — v1.x/v2.0 bridge: incremental review + triage loop

- [x] **`review --since <ref>`** (Q12/Q20): `review` flag extending
      OUT-18. Default diff basis = merge-base against `@{upstream}`,
      explicit ref override; local-only, fail-closed when unresolvable.
      `preflight.py` writes `.work/diff-scope.json`; component groups
      become the assessed set; findings outside the diff carry forward
      (never `Resolved` without re-assessment). Third discovery mode
      `diff` in OUT-16; `findings.json` gains no fields. `PR #954394`.
- [x] **`triage` skill** (Q14/Q21): separate skill, layered interface —
      bare `/security-architecture-review:triage` walks pending
      New/Persisting findings interactively;
      `--id SR-… --decision accepted-risk --reason … --owner …` scripts
      single decisions. Both append to the triage `baseline.json` through
      the same path (`scripts/record_decision.py`).

## WP-D — v2.0: platform surface

- [x] **SARIF export** (Q15): findings only — stable IDs as `fingerprints`,
      evidence anchors as `locations`. Attack paths have no clean SARIF
      representation; report-only. `scripts/export_sarif.py`; delta status
      rides `baselineState`, Accepted carries an external suppression.
- [x] **CI recipe + exit codes** (Q16): documented `devin -p` headless
      invocation. Non-zero on quality-gate failure or any *new* finding
      ≥ High; `Persisting`/`Resolved`/`Accepted`/`previous_missing` warn,
      never fail. `scripts/ci_gate.py` + `docs/ci.md`.
- [x] **Work-item export** (Q8): `scripts/export_workitems.py` emits
      POST-ready Azure Boards payloads (emit-only per OUT-14 — posting is
      the consumer's pipeline step; `SR-<id>` tag is the dedup key).
      `PR #955548`.
- [x] **Portfolio aggregation** (Q18): `scripts/portfolio_rollup.py` —
      deterministic cross-repo `findings.json` roll-up (explicit paths or
      `--dir` discovery). `PR #955548`.

## Explicitly not on the roadmap

- Dependency-advisory egress or any network path — OUT-14 absolute (Q6).
- Cloud-session support beyond the declared limitation (Q7).
- Auto-remediation, penetration testing, live-environment scanning —
  already out of scope in the requirements doc.
- Attack-chain candidate generation — cut with measured ~1% yield; organic
  QA-confirmed paths are the standing mechanism.
