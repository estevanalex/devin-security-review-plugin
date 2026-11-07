# Changelog

## v0.1.0 — Initial release

First release of the `security-architecture-review` Devin CLI plugin: a
static, design-time security architecture review and threat-modelling pass
against a target repository.

- **Driver-orchestrated pipeline.** `scripts/sec_review.py` is the single
  entry point (`init`/`next`/`done`/`status`/`run`/`scripts`) emitting typed
  actions executed by a thin `review` skill loop; state lives in
  `driver-state.json` plus artefact probes, so interrupted runs resume, with
  driver-detected recovery for missing subagent output, starved groups and
  missing consolidated findings.
- **Four-subagent roster.** `discovery-subagent` (Architecture Discovery +
  Data Flow Diagrams in one job), per-group `threat-model-subagent`,
  `threat-model-qa-subagent` (consolidation, deduplication, attack-path
  confirmation, register production) and `report-qa-subagent` (assembled
  report audit).
- **Report and findings register.** Fixed-section Markdown report with
  Mermaid diagrams and `findings.json` (`schema_version` `3.0`): stable
  content-hash finding IDs (`defect_class` + file-level evidence anchor),
  delta statuses (`New`/`Persisting`/`Resolved`/`Accepted`) against the
  previous run and the user-owned triage `baseline.json`, CWE mappings and
  per-finding verification hints.
- **Review modes and flags.** `full` coverage by default, `sampled` above
  the documented scale threshold, `--since [<ref>]` diff-scoped reviews,
  `--interactive` checkpoints and `--out` redirection; optional
  `context.json` business context.
- **Triage skill.** `/security-architecture-review:triage` records
  accept-risk / false-positive / resolved decisions — interactively or
  scripted — append-only through `scripts/record_decision.py`, never
  overwriting a recorded decision.
- **Downstream consumers.** `export_sarif.py` (SARIF 2.1.0),
  `ci_gate.py` (CI hard gate), `export_workitems.py` (Azure Boards
  work-item payloads) and `portfolio_rollup.py` (cross-repo roll-up) —
  all file-emitting, no network access.
- **Guardrails.** `hook_guard.py` `PreToolUse` hook fails closed on writes
  outside the review roots; the plugin never executes target-repository
  code, never accesses a live environment and performs no network access.
- **Corpus evaluation.** `evaluation/corpora/` synthetic repositories with
  planted ground truth, scored by `tools/evaluate.py` against
  `evaluation/baseline.json`.
