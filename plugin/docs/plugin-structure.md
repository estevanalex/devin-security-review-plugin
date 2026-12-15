# Plugin structure

## How it works

A thin orchestrator skill (`skills/review/SKILL.md`) drives the pipeline by executing typed actions emitted by `scripts/sec_review.py` — a deterministic state machine that owns step sequencing, task-file rendering, and failure recovery (missing subagent outputs, groups that processed zero candidates, the QA consolidation fallback). The orchestrator chains three analysis subagents plus a read-only QA subagent — the discovery subagent owns both the Architecture Discovery and Data Flow Diagrams sections (one merged `discovery-manifest.json` carries both). Each analysis subagent writes its own section file and returns only a short manifest, so the orchestrator never holds full section text in context — this is what keeps large repositories tractable.

The driver emits `call_subagent` actions carrying the `run_subagent` profile.
At launch, the user selects `swe-2-high` (default), `swe-2-medium`, or `auto`;
the medium variants pin that tier, while the auto variants carry a user-set
`model:` (written by `init --subagent-model`, or directly via
`scripts/set_subagent_model.py`) or stay unpinned —
resolving to the session's default subagent model — and all variants load the
canonical role instructions from the matching base profile.
Each task points the subagent at its task file and directs it to read the
canonical role instructions from `agents/<role>-subagent.md`.

| Subagent | Model | Tools | Produces (in `<output-dir>/.work/`) |
|---|---|---|---|
| `discovery-subagent` | `swe-2-high` (default), `swe-2-medium`, or `auto` | `read`, `grep`, `glob`, `exec` (Python), scoped `write` | `discovery-summary.md`, `dfd-summary.md`, `discovery-manifest.json` (with `security_finding_candidates[]`, `summary_pointers`, `applicable_frameworks`, `flows[]`/`candidate_ids`, `dfd_summary_pointers`, `graph_additions`) |
| `threat-model-subagent` | `swe-2-high` (default), `swe-2-medium`, or `auto` | `read`, `grep`, `glob`, `exec` (Python), scoped `write` | per-group `threat-model-summary.md`, `threat-model-manifest.json`, `findings.json` under `threat-groups/<name>/`, with group-suffixed `SR-PENDING-*` IDs |
| `threat-model-qa-subagent` | `swe-2-high` (default), `swe-2-medium`, or `auto` | `read`, `grep`, `glob`, `exec` (Python), scoped `write` | consolidated `threat-model-summary.md`, `recommendations.md`, `threat-model-manifest.json`, `findings.json`, `qa-decisions.json` in `<output-dir>/.work/` |
| `report-qa-subagent` | `swe-2-high` (default), `swe-2-medium`, or `auto` | `read`, `grep`, `glob` (**no write**) | QA audit manifest persisted at `.work/report-qa-response.txt` (also returned inline) |

For multiple component groups, the threat-model step writes per-group files under `<output-dir>/.work/threat-groups/<name>/` with group-suffixed `SR-PENDING-*` IDs. `scripts/aggregate_threat_groups.py` mechanically collects the per-group `findings.json` files into `findings-aggregated.json` and `threat-qa-task.json` (which also carries `arch_graph_path`). The aggregation is non-destructive: no finding is dropped, merged or rewritten. There is no separate aggregated narrative document any more — each finding's `description` is its narrative, rendered directly into the Findings Register (retired `### Threat Narrative by Component`; see the decision in `decisions.md`). `scripts/anchor_findings.py` maps each finding's evidence to graph nodes/edges and produces `findings-anchored.json`. The `threat-model-qa-subagent` reads the aggregated findings, consolidates and correlates them against the actual code — including confirming any multi-hop attack paths it identifies organically during correlation — and writes a consolidated `findings.json` (with an `attack_paths[]` array for confirmed chains) and `threat-model-summary.md` with new `SR-PENDING-*` and `AP-PENDING-*` IDs. `scripts/repair_citations.py` fixes bare, doubled, and generated-file citations, then `scripts/findings_state.py` assigns stable IDs and delta for both finding and attack-path IDs — and `repair_citations.py` runs a second time over `findings-delta.json` (in place), because the delta merge carries prior findings' prose verbatim (carried-forward `findings[]` on diff runs, plus `resolved_findings[]`). `scripts/remap_pending_ids.py` rewrites both placeholder families in the Markdown and the threat-model manifest (re-applied inside `finalize_report.py` to catch records merged after this step and any placeholder surviving in the assembled report), and `scripts/sort_findings.py` sorts the final register. `scripts/list_assessed_without_findings.py` computes the "### Components Assessed — No Findings" subsection. `scripts/finalize_report.py` then builds `sections.json`, assembles the Markdown report, splices the confirmed attack paths' diagrams via `scripts/render_attack_paths.py`, and runs `validate_report.py` in one deterministic script. There is no deterministic fallback path for consolidation: the old `merge_threat_model` script was retired once mechanical narrative assembly made it redundant.

Pipeline:

```
preflight (guard + exec-telemetry install, self-test, matcher coverage, scale triage, sentinel)
  -> validate_user_inputs.py -> write-guard probe (hook receipts; aborts unarmed/inconclusive)
  -> scout_repo.py (repo-index, repo-facts, arch-graph) -> derive_units.py (deployable units)
  -> render_dfd.py (arch-graph diagram) -> scan_history.py (history-secrets, capped)
  -> scan_hygiene.py (hygiene-facts, fail-soft)
  -> Discovery + DFD (one subagent, selected preset)  ->  verify_manifest.py
  -> [interactive only] context_state.py + plan_review.py (context confirm, review-plan)
  -> [interactive only] DFD correction gate (Step 2b)
  -> merge_dfd_graph_edges.py -> identify_assets.py -> seed_controls_actors.py -> diff_graph.py (drift vs previous run)
  -> group_components.py -> scope_group_facts.py -> prepare_threat_tasks.py + scope_graph.py (per-group tasks/scoped graphs)
  -> Threat Model (per group, selected preset)
  -> verify_threat_groups.py -> check_adjudication_coverage.py (zero-candidate retry)
  -> merge_threat_graph_annotations.py -> aggregate_threat_groups.py -> anchor_findings.py
  -> Threat Model QA (consolidation, selected preset)
  -> repair_citations.py
  -> findings_state.py  ->  repair_citations.py (post-delta, in place)
  ->  remap_pending_ids.py  ->  sort_findings.py -> link_tenancy_findings.py
  -> findings delta vs triage baseline
  -> list_assessed_without_findings.py -> residual_risk_rollup.py
  -> finalize_report.py (sections.json, assemble, attack-path diagrams, validate, copy findings)
  -> quality gate (validator + report-qa-subagent + validate_citations.py)
  -> one remediation round  ->  final report -> cleanup_review.py
```

The review orchestrator and the `triage` skill are pinned to `swe-2-high`.
The four specialized review roles use the selected preset; the driver routes
them through pre-shipped role profiles, while the canonical base profiles hold
their shared instructions. `swe-2-medium` is an explicit lower-tier option;
`auto` resolves to the model pinned in its profiles, else the session's
default subagent model; the default remains `swe-2-high`.

## Evidence model

Discovery uses a stack-agnostic `references/discovery/security-control-taxonomy.md` to drive a `read`-first deep sweep. Each confirmed observation is recorded as a `security_finding_candidate` and handed to the same subagent's DFD pass and to Threat Model.

The DFD pass (Part 2 of the discovery subagent's job) uses `references/dfd/flow-extraction-patterns.md` to trace flows from entry point to destination, then produces a `flows[]` array in the merged `discovery-manifest.json`. Each flow records its source, destination, boundary classes, `verified` status, and any `candidate_ids` it carries. The manifest emits `summary_pointers` (for `discovery-summary.md`) and `dfd_summary_pointers` (for `dfd-summary.md`) — Markdown headings that the next step should `grep` and read, avoiding full-file `read`.

The per-group Threat Model step triages the candidates and flows before applying frameworks, scores each confirmed issue, and ties the **Likelihood** rationale to the candidate's `question_to_verify`. The `threat-model-qa-subagent` then consolidates all groups, deduplicates, correlates, and refines the final scoring rationale.

## Bundled scripts

Every orchestration step is a bundled Python script, reached through the single entry point `scripts/sec_review.py` (`init`/`next`/`done`/`status` for the driver loop, `run <script>` to dispatch to any bundled script). The orchestrator's only shell calls are `python <script>` and plain `git`, so behavior is identical on Windows, Linux and macOS.

| Script | Purpose |
|---|---|---|
| `scripts/preflight.py` | Repo validation, scale triage, `.gitignore` check + publication guard (warns on reports at tracked/docs-site paths), guard + exec-telemetry install, guard self-test, hook tests (write probes + exec-telemetry probe), sentinel, `exec-calls.log` arming — one call, JSON out |
| `scripts/derive_units.py` | Detect deployable units (Dockerfiles, Helm charts, serverless functions, etc.) and write `deployable-units.json` |
| `scripts/scout_repo.py` | Deterministic repository index (`repo-index.json`) and extracted security facts (`repo-facts.json`) for subagent coverage |
| `scripts/render_dfd.py` | Render the architecture graph to a high-level and a detailed Mermaid diagram |
| `scripts/scan_history.py` | Scan git history for secret candidates and write `history-secrets.json` (with default commit and time caps) |
| `scripts/scan_hygiene.py` | Deterministic deployment/config hygiene signals (CI/CD posture, package-manager controls, env defaults, framework hardening, bounded state) written to `hygiene-facts.json` — fail-soft seed evidence for discovery's deep sweep |
| `scripts/plan_review.py` | Exposure-ranked unit plan (`review-plan.json`), including `deferred_units[]` |
| `scripts/merge_dfd_graph_edges.py` | Merge the discovery subagent's `graph_additions` into `arch-graph.json` |
| `scripts/diff_graph.py` | Compare this run's `arch-graph.json` against the previous run's to detect architecture drift |
| `scripts/identify_assets.py` | Populate `arch-graph.json` `assets[]` from data-store/queue/external-service/secret nodes |
| `scripts/seed_controls_actors.py` | Pre-populate `arch-graph.json` `controls[]` and `actors[]` from DFD boundary analysis |
| `scripts/scope_graph.py` | Extract a deterministic, per-group 3-hop scoped graph from the full `arch-graph.json` |
| `scripts/prepare_threat_tasks.py` | Write one `threat-model-task.json` per group, pointing at its scoped graph |
| `scripts/group_components.py` | Split the discovery component inventory into per-group modeling sets and exclude test-only components |
| `scripts/verify_threat_groups.py` | Validate that every group produced required outputs; reconcile manifest counts against findings; with `--merged-section`, flag findings naming components absent from `component-groups.json` |
| `scripts/check_adjudication_coverage.py` | Detect groups that processed zero candidates (nonzero scoped candidates, zero processed) and retry once |
| `scripts/aggregate_threat_groups.py` | Non-destructively collect per-group `findings.json` and threat-model summaries |
| `scripts/anchor_findings.py` | Map finding evidence to graph nodes/edges and fill `rationale.graph_node` / `rationale.graph_edge` |
| `scripts/qa_consolidate_findings.py` | Apply `qa-decisions.json` to produce the final `findings.json` and summary |
| `scripts/repair_citations.py` | Resolve bare, doubled, and generated-file citations before stable IDs are assigned, then again over `findings-delta.json` so carried-forward prior prose is repaired too |
| `scripts/findings_state.py` | Stable IDs, triage-baseline decisions, delta status, attack-path ID stability |
| `scripts/remap_pending_ids.py` | Replace `SR-PENDING-*` and `AP-PENDING-*` placeholders with stable IDs in Markdown and JSON |
| `scripts/sort_findings.py` | Deterministic sort of Markdown register tables and `findings.json` by risk, component, and ID |
| `scripts/list_assessed_without_findings.py` | Compute the "### Components Assessed — No Findings" subsection |
| `scripts/render_prior_findings.py` | Render the `### Resolved Since Last Review` lifecycle buckets (retired / accepted-risk / false-positive / superseded / not-observed) mechanically from `findings-delta.json` |
| `scripts/finalize_report.py` | Sort, insert no-findings list, guarantee the CONFIDENTIAL classification marker in the report header, insert the exec-call telemetry disclosure into Coverage and Limitations, build `sections.json`, assemble the report, and run the quality gate |
| `scripts/validate_report.py` | Structural quality gate |
| `scripts/validate_user_inputs.py` | Validate `baseline.json`, `context.json`, and `dfd-corrections.md` before subagents run |
| `scripts/sec_review.py` | Pipeline driver and single entry point (`init`/`next`/`done`/`status`/`run`/`scripts`) emitting typed actions the review skill executes verbatim |
| `scripts/hook_guard.py` | Fail-closed `PreToolUse` write guard; writes probe receipts the guard-arming probe consumes |
| `scripts/exec_telemetry.py` | `PreToolUse` exec-call counter appending to `exec-calls.log` — counts, never gates |
| `scripts/context_state.py` | Six-state lifecycle manager for the user-owned `context.json` business context |
| `scripts/verify_manifest.py` | Verify (and `--repair`) a subagent's handoff manifest — required keys, cp1252 mojibake |
| `scripts/persist_subagent_output.py` | Persist subagent output returned inline when `write` was unavailable |
| `scripts/normalize_manifest_counts.py` | Coerce whole-number float counts in a manifest to integers |
| `scripts/scope_group_facts.py` | Partition `repo-facts.json`'s high-volume categories per component group |
| `scripts/merge_threat_graph_annotations.py` | Merge per-group `graph-annotations.json` sidecars into `arch-graph.json` |
| `scripts/link_tenancy_findings.py` | Cross-reference the Tenancy Model table with the finalized register |
| `scripts/residual_risk_rollup.py` | Executive Summary residual-risk roll-up from `findings.json` |
| `scripts/validate_citations.py` | Validate findings citations resolve to real repository locations |
| `scripts/plan_sections.py` | Build the section manifest `assemble_report.py` consumes |
| `scripts/assemble_report.py` | Concatenate section files into the final report |
| `scripts/report_integrity.py` | Shared report-integrity library — segment-scoped mojibake repair (`â€`-family) and Trust-boundary/flow count reconciliation imported by the persistence, assembly and validation seams |
| `scripts/cleanup_review.py` | Remove the sentinel, probe receipts and exec-call log at session end |
| `scripts/migrate_baseline.py` | Migrate a triage `baseline.json` onto a newer finding-ID basis |
| `scripts/verify_graph.py` | Verify `arch-graph.json` has the expected graph-population shape |
| `scripts/export_sarif.py` | `findings.json` → SARIF 2.1.0 for code-scanning consumers |
| `scripts/export_sbom.py` | `arch-graph.json` → CycloneDX 1.5 SBOM of third-party packages |
| `scripts/export_workitems.py` | `findings.json` → Azure Boards work-item payloads |
| `scripts/portfolio_rollup.py` | Per-repo `findings.json` files → cross-repo roll-up |
| `scripts/ci_gate.py` | CI hard gate over `findings.json` (exit 0/1/2 contract) |
| `scripts/record_decision.py` | Single write path for triage decisions into `baseline.json` |

The full script catalog (purpose, data flow and output schemas for every script in `plugin/scripts/`) lives in [`scripts.md`](scripts.md).

This is not stylistic. The shell versions failed in the field: PowerShell has no heredoc, `&&` is invalid on 5.1, composing the hook command as a shell string fails because it already contains both quote characters, and `Get-Content | Set-Content` on 5.1 rewrites encoding and line endings — which corrupts em dashes and can break a Mermaid fence, producing a QA defect with no obvious cause. One machine also had a home directory containing `$`, a PowerShell sigil. The repo validator now fails the build if a runnable example in `SKILL.md` reintroduces any of these.

**`git config --global` is never run.** Where the repository is owned by a different account — common when reviewing as an administrator — git's *dubious ownership* refusal is worked around with `git -c safe.directory=<repo>` per invocation, and the mismatch is surfaced as a warning with the command you can run yourself if you want it permanent. A review tool should not persist changes to your environment.
