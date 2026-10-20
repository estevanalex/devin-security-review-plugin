# Changelog

## v1.1.0

- **Diff-scoped review (`review --since [<ref>]`; WP-C, Q12/Q20).** A third
  discovery mode `diff` scopes new-finding derivation to the files changed
  since the diff basis — an explicit ref's merge-base with `HEAD`, or the
  upstream branch's merge-base when no ref is given (fail-closed when
  neither resolves; local refs only). `preflight.py` resolves the basis and
  writes `.work/diff-scope.json`; `group_components.py` excludes threat
  groups only on positive proof of non-intersection and discloses them in
  that artefact; `findings_state.py` withholds out-of-diff candidates from
  `New` and carries unassessed previous findings forward instead of
  resolving them. Structural discovery stays full. Contract: OUT-18 flag,
  OUT-16 disclosure (basis ref/SHA + excluded components in the report's
  `### Diff Scope`); `findings.json` gains no fields.

- **Contract consolidation (WP-B).** `security-architecture-review-plugin-
  requirements.md` gains a stated no-CVSS decision (OUT-7), a deterministic
  residual-risk roll-up requirement (OUT-10), and a new OUT-21 pinning the
  supported surface to local Devin CLI/Desktop agents. The roll-up is
  computed by `scripts/residual_risk_rollup.py` and inserted into the
  Executive Summary by `finalize_report.py`, treating an unset
  `risk_after_mitigation` as the current rating until schema 3.0 lands. The
  `tools/` validator now warns when a bundled framework file's `review-by`
  date has passed, with a refresh checklist in `docs/extending.md`.
- **Install documentation fix.** All install commands now use the `#plugin`
  subdirectory selector instead of the invalid `/plugin` URL suffix that made
  `devin plugins install` fail to resolve the repository; `docs/install.md`
  gains the signed-in Devin CLI prerequisite.
- **Driver robustness.** `sec_review.py` tolerates discovery manifests whose
  `ai_ml_components`/`agentic_components` fields carry the component list
  rather than the documented `yes`/`no` (`_yes`), and deduplicates the
  `--applicable-frameworks` list by basename when the manifest's
  `references/frameworks/` prefixed paths overlap the driver's appended
  defaults (`_add_frameworks`).
- **Evaluation progress.** The `agentic-langgraph` corpus ran for the first
  time under installed plugin profiles; the run, its gate result, and four
  newly observed pipeline defects are recorded in `evaluation/baseline.json`.
  `tests/test_pipeline_defects_baseline.py` regression-guards the two defects
  recorded unverified at baseline plus the two driver fixes above.
- **Findings schema 3.0.** `findings.json` moves to `schema_version` `3.0`:
  the stable finding-ID basis drops `component` (now `defect_class` +
  file anchor) after evaluation measured ~7% ID stability (5/72) under the
  v2 basis; findings sharing a basis get deterministic salts (sorted by
  normalised component, then title). Findings gain optional
  `risk_after_mitigation`, `cwe[]` and `verification`, and the register gains
  optional top-level `derived_units[]` and `blast_radius[]` — the fields the
  evaluation harness reads. `migrate_baseline.py` bridges older triage baselines to
  the v3 basis (`--to`, default `v3`), carrying underivable entries verbatim
  as `legacy`. `tests/test_schema_3_id_basis.py` covers the new basis, the
  salt ordering and the v2→v3 bridge.
- **CWE column and ISO 27001 crosswalk.** `references/defect-classes.md` gains
  a `CWE` column pinning the canonical CWE ID per class (`—` where no sensible
  mapping exists) — the basis for `cwe[]`, required-when-mapped from schema
  3.0 — and `references/frameworks/iso-27001-annex-a.md` joins the pinned
  corpus as the defect-class → ISO/IEC 27001:2022 Annex A control crosswalk
  for governance reporting. `tests/test_crosswalks.py` guards the completeness
  of both mappings.
- **Canonical vocabulary pinned** (roadmap Q9): "triage baseline" (the
  user-owned triage-decisions `baseline.json`) vs "evaluation baseline"
  (`evaluation/baseline.json` corpus scores), and "hard gate" (CI-failing
  checks) vs "quality gate" (OUT-17's fail-soft reporting gate), applied
  across the requirements doc, `decisions.md`, `plugin/docs/`,
  `plugin/skills/` and `evaluation/README.md`.
- **`triage` skill (WP-C, roadmap Q14/Q21).** A layered interface for
  recording triage decisions: bare `/security-architecture-review:triage`
  walks pending (`New`/`Persisting`) findings interactively, while
  `--id SR-… --decision <decision> --reason "…" --owner "…"` records a single
  decision non-interactively. Both append through the new
  `scripts/record_decision.py`, which completes untriaged stubs in place and
  refuses to overwrite a recorded decision. OUT-18's "not supported" list no
  longer names `--triage` — the surface is a skill, not a review flag.
- **SARIF export and CI hard gate (WP-D, roadmap Q15/Q16).**
  `scripts/export_sarif.py` converts `findings.json` to SARIF 2.1.0 —
  stable `SR-` ids as `partialFingerprints`, evidence anchors as
  `locations`/`relatedLocations`, risk ratings as SARIF `level`s
  (Critical/High → `error`, Medium → `warning`, Low → `note`), CWE ids as
  tags and CWE-taxonomy relationships, and delta status as
  `baselineState` (`Resolved` → `absent`; `Accepted` additionally carries
  an external `accepted` suppression). `attack_paths[]` is deliberately
  not exported — no honest SARIF representation exists.
  `scripts/ci_gate.py` is the deterministic pipeline gate: exit 1 on a
  report-QA `FAIL` verdict (read from `.work/report-qa-response.txt` or
  the report's Outstanding QA Defects block) or any `New` finding rated
  Critical/High; `Persisting`, `Resolved`, `Accepted` and
  `previous_missing` warn to stderr and never fail; exit 2 on unreadable
  inputs. `plugin/docs/ci.md` documents the headless `devin -p`
  invocation and a sample Azure Pipelines recipe. Contract: OUT-19 names
  both scripts as downstream consumers. `tests/test_export_sarif.py` and
  `tests/test_ci_gate.py` guard both.
- **Work-item export and portfolio roll-up (WP-D, roadmap Q8/Q18).**
  `scripts/export_workitems.py` renders `findings.json` into Azure DevOps
  work-item create payloads (`System.*` fields plus `sec-review.*` keys and
  an `SR-<id>` dedup tag; `Resolved`/`Accepted` excluded by default,
  `--status-filter`/`--min-risk` override). `scripts/portfolio_rollup.py`
  aggregates per-repo `findings.json` files — explicit paths or `--dir`
  discovery — into a deterministic cross-repo roll-up sorted for stable
  diffs. Per OUT-14 both emit files only: posting payloads or publishing the
  roll-up is the consumer pipeline's concern. New output schemas:
  `references/workitem-payloads-schema.json` and
  `references/portfolio-schema.json`.

## v1.0.0

Initial release. This section describes the active state of the plugin as a whole.

- **Driver state machine + thin orchestrator.** `scripts/sec_review.py` is the single entry point: `init`/`next`/`done`/`status`/`run`/`scripts` subcommands emit typed actions (`run_script`, `call_subagent`, `call_subagents`, `ask_user`, `write_files`, `remediate`, `abort`, `done`) that `skills/review/SKILL.md` executes as a thin loop. `call_subagents` is batched at 8 calls per action (`SUBAGENT_BATCH`) and re-emitted as calls complete. All pipeline state lives in `driver-state.json` plus artefact probes, so `next` is idempotent and interrupted runs resume for free. Driver-detected recovery covers missing subagent output, starved groups (one retry, then driver-appended `coverage_gaps`), missing `findings.json` (`qa_consolidate_findings.py` fallback), and exactly one re-assemble/re-validate pass after report edits.
- **Four-subagent roster.** `discovery-subagent` produces Architecture Discovery and the Data Flow Diagrams in one job (manifest carries `flows`, `graph_additions`, `dfd_summary_pointers`); `threat-model-subagent` runs per component group; `threat-model-qa-subagent` consolidates, deduplicates, correlates and confirms attack paths; `report-qa-subagent` audits the assembled report. A one-component group skips the aggregate → QA-consolidate tail via the single-group fast path.
- **Outcome-based requirements.** `security-architecture-review-plugin-requirements.md` specifies what the plugin must produce, what every finding must carry, and what a run must never do — each requirement naming its enforcing check (`OUT-1`…`OUT-20`). Pipeline topology, agent roster and script names are implementation detail recorded in `decisions.md`.
- **Deterministic artefact repairs.** Verifiers repair what they can prove instead of only flagging: `verify_threat_groups.py` backfills `reachable_by` from sidecar actors and rebuilds empty register tables, `verify_manifest.py --repair` fills missing keys, `link_tenancy_findings.py` matches summary rows to manifest entries by name, `qa_consolidate_findings.py` nulls dangling asset ids and fuses exact duplicates, `aggregate_threat_groups.py` emits `duplicate_clusters` for QA adjudication, `finalize_report.py` normalises table rows to header width, and every `git` invocation carries `-c safe.directory`.
- **Corpus evaluation gate.** `evaluation/corpora/` holds ground truth for synthetic repositories; `tools/evaluate.py` scores recall, false positives, budgets and ID stability against `evaluation/baseline.json` — a number is never baselined unexplained.
- **No-network, fail-closed boundaries.** No stage performs network access or executes target-repository code; writes are contained to the review roots by `hook_guard.py`, which exits non-zero on anything it cannot evaluate. `init` records `DEVIN_MODEL`/`orchestrator_model` and warns on weak orchestrator tiers.
