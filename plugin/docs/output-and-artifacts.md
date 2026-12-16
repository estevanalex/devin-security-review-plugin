# Output and artifacts

## Generated files

| Artifact | Path | Notes |
|---|---|---|
| Report | `<output-dir>/security-review-<YYYYMMDD>-<session_id>.md` | Final Markdown report, named with this run's `session_id` so two runs on the same day never collide and a reader can quote the run back precisely |
| Findings register | `<output-dir>/findings.json` | Machine-readable register with stable, content-hash IDs. Fixed-path, reused across runs (see "Session identification" below); its `review` object carries `session_id`. Prior findings absent from a re-run land in `resolved_findings` with a `resolution_kind` (`superseded`/`retired`/`accepted-risk`/`false-positive`/`not-observed` — see `docs/findings-baseline-and-quality.md`), never auto-claimed as fixed. Secret-shaped spans are masked to `<redacted:kind>` on the way out — values only, never paths/keys/IDs |
| Work directory | `<output-dir>/.work/` | Section files, manifest JSONs, task files, `repo-index.json`, `repo-facts.json`, `history-secrets.json`, `hygiene-facts.json`, and deltas. Fixed-path, reused across runs |
| Triage baseline (user-owned) | `<repo>/.devin/sec-review/baseline.json` | Stays in the repo even with `--out`; not session-scoped — cross-session, per-repository state |
| DFD corrections (user-owned) | `<repo>/.devin/sec-review/dfd-corrections.md` | Stays in the repo even with `--out`; not session-scoped — cross-session, per-repository state |
| Acknowledged warnings (user-owned) | `<repo>/.devin/sec-review/acknowledged-warnings.json` | Report-warning waivers only — `baseline.json`'s finding triage is a separate, untouched channel. `validate_report.py` downgrades an acknowledged warning (matched by warning class + fingerprint, `*` acknowledging a whole class) to a note so a genuinely new warning stays visible; format in `references/acknowledged-warnings-schema.json` |
| Exec-call telemetry log | `~/.devin/sec-review/exec-calls.log` | Internal hook telemetry, not a report artifact: one JSON line (`{"ts": <iso8601>, "session": <sentinel session_id>, "program": <command basename>, "kind": <heuristic class>}`) per `exec` tool call observed while the sentinel is armed, truncated by `preflight.py` at each run's start and counted — with a kind/program breakdown — by `finalize_report.py` for the Coverage and Limitations disclosure. Command text is never recorded (it may carry secrets); the classifier is heuristic and errs toward under-flagging. Outside every write-guard root so subagents cannot forge it; line schema in `docs/guardrails.md` |
| Guard probe receipts | `~/.devin/sec-review/receipts/<session_id>.jsonl` | Internal hook telemetry, not a report artifact: one JSON line per enforced `hook_guard.py` decision while the sentinel is armed — the evidence `sec_review.py`'s guard probe uses to prove the platform dispatched the hook. Line schema in `docs/guardrails.md`; removed by `cleanup_review.py` at session end |

`<output-dir>` defaults to `<repo>/.devin/sec-review/`. Consider adding `.devin/sec-review/` to `.gitignore`; the plugin will remind you if it is not covered. The report header marks the report `**Classification:** CONFIDENTIAL` — it contains security-sensitive findings and should never be committed or published. `preflight.py` warns (it never blocks) when a prior `security-review-*.md` report is already tracked by git or sits under a docs-site root a site build would publish, or when `--out` itself points into such a root.

## Session identification

`.work/` and `findings.json` are deliberately fixed-path and reused across
runs, because cross-run delta tracking, the Candidates Not Fully Reviewed, and
`scout_repo.py`'s own `arch-graph-previous.json` diffing all depend on that
fixed path always holding the most recently completed run's state,
discoverable without already knowing which run to look for. A re-run
overwrites the previous run's intermediate evidence — the durable outputs
(report and `findings.json`) carry the session ID that identifies them.

`preflight.py` generates a fresh `session_id` (`secrets.token_hex(4)`, 8 hex
characters) on every invocation — not derived from `commit_sha`, since two
runs against the same commit is exactly the case that needs disambiguating.
It names the report from creation (`security-review-<YYYYMMDD>-<session_id>.md`)
and appears in the report's metadata header and in `findings.json`'s `review`
object, so either artifact is traceable back to the exact run that produced
it. `baseline.json` and `dfd-corrections.md` are deliberately **not**
session-scoped: they are per-repository, cross-session, user-owned state
keyed by stable finding IDs or DFD component names, and scoping them by
session would orphan every existing decision the moment a new session began.

## Orchestrator artifacts

Before any subagent runs, `scripts/scout_repo.py` writes `<output-dir>/.work/repo-index.json`
and `<output-dir>/.work/repo-facts.json`. The index is the first thing the analysis
subagents read, and the facts file gives them a starting set of security-relevant
candidates so they do not have to discover the repository shape from scratch.

| Artifact | Path | Purpose |
|---|---|---|
| Repository index | `<output-dir>/.work/repo-index.json` | Categorized, deterministic inventory of every tracked file |
| Repository facts | `<output-dir>/.work/repo-facts.json` | Extracted security-relevant facts (secrets, credentials, unpinned deps, IaC exposure keys, MFE/runtime settings, API contracts, high-risk code patterns, large/binary files, `symlinks_skipped` — tracked symlinks content scans never follow, each with its repo-declared target). Internal artifact: secret candidates keep raw context for liveness classification; the public copies are masked (below) |
| Architecture graph | `<output-dir>/.work/arch-graph.json` | Nodes, assets, edges, actors and controls. Structurally seeded by `scout_repo.py` (Step 0), then enriched in place by `scripts/merge_dfd_graph_edges.py` (Step 2c) with the DFD subagent's `graph_additions` — real runtime edges (`http`/`rpc`/`queue`, one per flow boundary) and `trust_zone`/`internet_facing` refinements `scout_repo.py`'s coarse structural seed cannot produce alone. The shared basis for blast radius and the QA subagent's organic attack-path identification |
| Architecture graph — previous run | `<output-dir>/.work/arch-graph-previous.json` | The prior run's fully-enriched `arch-graph.json`, preserved by `scout_repo.py` immediately before it is overwritten. Absent on a first run (nothing to preserve); present from the second run onward, since `work_dir` persists across runs |
| Architecture graph — drift report | `<output-dir>/.work/arch-graph-diff.json` (and `.md`) | Produced by `scripts/diff_graph.py` at Step 2c, from `arch-graph-previous.json` vs. this run's `arch-graph.json`, whenever the former exists: nodes/edges added or removed, and security controls removed or weakened. Run after the DFD graph merge, not immediately after `scout_repo.py`, so both sides of the comparison are enriched to the same degree — otherwise every DFD-contributed edge would read as a spurious "removed" regression on the previous run's already-enriched graph. Absent on a first run. `has_regressions: true` is surfaced in the report's Executive Summary, not buried in a raw node/edge count |
| Deployable units | `<output-dir>/.work/deployable-units.json` | Deployable-unit inventory produced by `derive_units.py` (dockerfiles, Helm charts, serverless functions, and nine other detectors); also written once by `preflight.py`'s scale-triage step, so Step 0c reuses it rather than re-running the detector |
| Review plan | `<output-dir>/.work/review-plan.json` | Exposure-ranked unit plan produced by `plan_review.py`, including `deferred_units[]` with reasons; replaces the old "max 5 units then chunk" heuristic. Produced only under `--interactive`, after Discovery — absent in headless runs |
| Diff scope | `<output-dir>/.work/diff-scope.json` | `--since` runs only: the resolved diff basis (explicit ref or upstream merge-base, resolved SHA, changed-file set) and per-group exclusions, written by `preflight.py` and consumed by grouping, task preparation, findings state and the evaluation harness |
| Business context | `<repo>/.devin/sec-review/context.json` (user-owned; stays in the repo even with `--out`) | Six-state business-context lifecycle (absent/fresh/stale-calendar/stale-drift/inferred/confirmed) produced and maintained by `context_state.py`. `fields.assets[]` entries may declare `criticality` (`crown-jewel`/`standard`/`low`), propagated by `identify_assets.py` onto `arch-graph.json` assets to inform Impact reasoning — prose only, never emitted into `findings.json` |
| Component groups | `<output-dir>/.work/component-groups.json` | Mapping from group name to component names produced by `group_components.py` |
| Per-group scoped facts | `<output-dir>/.work/threat-groups/<name>/repo-facts-scoped.json` | Each threat-model group's own slice of `repo-facts.json`'s signal-bearing categories — the full enumerable set (`secret_candidates`, `high_risk_code_patterns`, `defect_patterns`, `iac_keys`, `runtime_settings`, `api_contracts`, `dockerfiles_missing_user`, `proxy_header_signals`, `package_source_credentials`, `unpinned_dependency_manifests`, `large_or_binary_files`, `sensitive_material_files`, `gitignored_but_tracked`, `ai_agentic_signals`), produced by `scripts/scope_group_facts.py`; every other category is copied through unchanged, and items matching no modeled component are duplicated to every group rather than dropped. Optional — a cost optimization for the per-group fan-out, not a required artifact |
| History secrets | `<output-dir>/.work/history-secrets.json` | Secret candidates found in the repository's git history by `scan_history.py`. Includes `commits_total`, `commits_capped`, `max_commits_applied`, `time_capped`, `max_seconds_applied`, `elapsed_seconds`, `patterns_completed`, `patterns_not_started`, and `pattern_timeouts` so a capped or time-bound run is never confused with a clean one |
| Hygiene facts | `<output-dir>/.work/hygiene-facts.json` | Deployment/config hygiene signals from `scan_hygiene.py` — CI/CD supply-chain posture, package-manager controls, env-example defaults and dead config, TLS-verify-off literals, framework hardening signals and bounded-state heuristics. Every fact carries `polarity` (`risk`/`control`) and `confidence` (`observed`/`candidate`): signals for discovery's deep sweep to confirm against source, never findings themselves. Real `.env` files, key material and tfstate are never read; secret-looking values are masked. Optional — absent output is a stated coverage gap, not a clean scan |
| Aggregated findings (raw) | `<output-dir>/.work/findings-aggregated.json` | Non-destructive wrapper around all per-group `findings.json` files, produced by `aggregate_threat_groups.py`, with `source_group` metadata |
| Anchored findings | `<output-dir>/.work/findings-anchored.json` | `findings-aggregated.json` after `scripts/anchor_findings.py` has mapped each finding's evidence to graph nodes/edges and filled `rationale.graph_node` / `rationale.graph_edge` |
| Actor-consistency conflicts | `<output-dir>/.work/actor-consistency.json` | `check_actor_consistency.py`'s adjudication list — findings whose `reachable_by` contradicts the boundary they cross (external actor across an `enforced`/`partial` boundary; tenancy defect class missing `other_tenant`). Advisory input to threat-model QA, never a gate; schema in `references/actor-consistency-schema.json` |
| QA decisions | `<output-dir>/.work/qa-decisions.json` | Subagent-driven QA consolidation decisions consumed by `qa_consolidate_findings.py`, including `attack_paths_rejected[]` entries whose `constituent_defects[]` account for every defect a rejected chain relied on, and `lapsed_adjudications[]` rows dispositioning every `lapsed_findings.json` entry (`fixed`/`not-observed`/`still-present`) |
| Lapsed findings | `<output-dir>/.work/lapsed_findings.json` | Emitted by `scripts/aggregate_threat_groups.py` under `--previous`: baseline anchors this run did not reproduce, matched on the `defect_class|anchor` identity basis — each a mandatory QA adjudication gated by `scripts/check_lapsed_adjudication.py`. Absent when no previous register was supplied |
| Lapsed adjudications | `<output-dir>/.work/lapsed-adjudications.json` | Written by `scripts/qa_consolidate_findings.py` from the qa-decisions `lapsed_adjudications[]` rows; consumed by `scripts/findings_state.py --lapsed-adjudications` (`fixed` resolves the absent prior as `retired`) |
| Citation quotes | `<output-dir>/.work/citation-quotes.json` | Verbatim cited lines for every finding `evidence[].reference`, extracted by `extract_citation_quotes.py` so the report-QA audit quote-verifies every citation instead of a sample; schema in `references/citation-quotes-schema.json` |
| Section plan | `<output-dir>/.work/sections.json` | Canonical section files in report order, produced by `plan_sections.py` for `assemble_report.py` |
| Guard probe verdict | `<output-dir>/.work/guard-probe.json` | The driver's write-guard probe result (`armed`/`inconclusive`/`unarmed` plus evidence): sentinel state and receipt observation proving the platform dispatched `hook_guard.py` this session. Written on every resolved probe — including the terminal refusal that aborts an unarmed run |

## Subagent artifacts

Each subagent writes its section file and a short manifest to the work directory. These manifests carry the machine-readable evidence that drives the rest of the pipeline.

| Subagent | Section file | Manifest | Key manifest fields |
|---|---|---|---|
| Discovery (incl. DFD) | `<output-dir>/.work/discovery-summary.md` and `<output-dir>/.work/dfd-summary.md` | `<output-dir>/.work/discovery-manifest.json` — one merged manifest for both sections | `security_finding_candidates[]`, `summary_pointers`, `applicable_frameworks`, `flows[]` (with `candidate_ids` and `verified`), `dfd_summary_pointers`, `graph_additions` (nodes/edges/node_updates proposed for `arch-graph.json`, merged in place by `scripts/merge_dfd_graph_edges.py` at Step 2c) |
| Threat Model | `<output-dir>/.work/threat-groups/<name>/threat-model-summary.md` | `<output-dir>/.work/threat-groups/<name>/threat-model-manifest.json` | `candidates_processed`, `candidates_confirmed`, `candidates_rejected`, `candidates_unverified`, `flows_used`, `flow_checks[]` (per-flow property dispositions, `flow_id` verbatim from the task file's `canonical_flow_ids`), `sweep_disposition[]` (per-family sweep outcomes), `signal_disposition[]` (per-signal repo-facts dispositions keyed `{signal_class, signal_key}`); findings use group-suffixed `SR-PENDING-*` IDs. Each group may also write a `graph-annotations.json` sidecar — graph deltas it proposes — merged into `arch-graph.json` by `merge_threat_graph_annotations.py` |
| Threat Model QA | `<output-dir>/.work/threat-model-summary.md` and `<output-dir>/.work/recommendations.md` | `<output-dir>/.work/threat-model-manifest.json` — seeded by `qa_consolidate_findings.py --out-manifest` with the script-merged `flow_checks[]`/`sweep_disposition[]`/`signal_disposition[]` (union across groups, `flow_id`s canonicalized to `F<n>`), then completed by the subagent | Consolidated findings count, ratings, `citations_verified`, `citations_unsupported`, `inferred_findings`, `deduplicated_findings`, `correlated_findings`, merged `flow_checks[]`/`sweep_disposition[]`/`signal_disposition[]`, `attack_paths_rejected[]` with `constituent_defects[]`, `recommendations[]`/`recommendations_total`/`recommendation_gaps[]`; findings use new `SR-PENDING-*` IDs |
| Report QA | — | `<output-dir>/.work/report-qa-response.txt` (also returned inline) | `citations_verified`, `candidates_reconciled`, `flows_reconciled`, `summary_pointers_valid` |

Threat modeling is always run per component group, and `scripts/group_components.py`
excludes test-only components before forming groups. Even single-component repositories
produce one entry under `threat-groups/`. After all groups return,
`scripts/verify_threat_groups.py` checks that each group produced
`threat-model-summary.md`, `threat-model-manifest.json`, and `findings.json`.
`scripts/aggregate_threat_groups.py` mechanically and non-destructively collects the
per-group `findings.json` files into `findings-aggregated.json` and `threat-qa-task.json`
(which also carries `arch_graph_path`). It
does not deduplicate, merge or rewrite any finding. There
is no separate aggregated narrative document any more — each finding's `description` is its
narrative, rendered directly into the Findings Register's own `Narrative` column, so a
component's per-group findings already carry everything a `### Threat Narrative by
Component` heading used to reproduce separately (retired; see the decision in
`decisions.md`). By this point `arch-graph.json` already carries DFD's flow-derived
edges and trust-zone refinements — `scripts/merge_dfd_graph_edges.py` merged
`discovery-manifest.json`'s `graph_additions` into it at Step 2c, right after
the discovery subagent returned — so
the `threat-model-qa-subagent` reads the aggregated findings against a graph with
real runtime hops, correlates them, and confirms any multi-hop attack paths it
identifies organically against the actual code, writing a consolidated `findings.json`
(including an `attack_paths[]` array for confirmed chains), `threat-model-summary.md`
and `recommendations.md` (the `## So What? — Recommendations` synthesis section)
with fresh `SR-PENDING-*` and `AP-PENDING-*` IDs. `scripts/findings_state.py` assigns stable
IDs and delta for both finding and attack-path IDs, `scripts/remap_pending_ids.py` rewrites
both placeholder families in the Markdown and the threat-model manifest, and
`scripts/sort_findings.py` sorts the final
register before `scripts/list_assessed_without_findings.py` computes the
"### Components Assessed — No Findings" subsection (`component-groups.json` minus every
component named in a surviving finding's `components[]`/`component` — a mechanical
set-difference, not a per-component narrative), `scripts/residual_risk_rollup.py`
computes the Executive Summary's residual-risk roll-up from `findings.json`
(counts by current `risk_rating` vs expected `risk_after_mitigation`, with a
`Not assessed` column for findings missing the field),
and `assemble_report.py` concatenates everything into the report. There is no deterministic fallback path for consolidation:
scripts/merge_threat_model.py was retired once mechanical narrative assembly made it
redundant.

## Report sections

The Markdown report is produced in this fixed order:

1. Executive Summary — including the deterministic residual-risk roll-up
2. Scope and Context
3. Architecture Discovery
4. Data Flow Diagrams
5. Threat Model — including Controls Observed, Controls Not Fully Verified, Attack Paths, and Blast Radius
6. Findings Register — including Defect Class and Actor columns, and a Components Assessed — No Findings subsection
7. So What? — Recommendations — priority actions, systemic changes, and acceptance candidates, each citing the `SR-*` findings it retires
8. Appendix

## Manifest handoff

The subagents do not return section text; they write section files and return short manifests. Downstream steps start from verified evidence:

- `repo-index.json` and `repo-facts.json` are produced by `scout_repo.py` and read first by every analysis subagent. The index gives a deterministic, categorized inventory of the repository; the facts file provides seed evidence for secret candidates, package-source credentials, unpinned dependencies, IaC exposure keys, runtime security settings, API contracts, high-risk code patterns, MFE/shared runtime, and large/binary files. Use the facts as a starting set and widen the search to confirm and discover related patterns.
- `component-groups.json` maps each threat-model group to its components. One group is still run for single-component repositories; the orchestrator never skips the per-group path.
- `repo-facts-scoped.json` (per group, when `scope_group_facts.py` ran successfully) is what each `threat-model-subagent` invocation reads in place of the full `repo-facts.json` for the signal-bearing categories — the same evidence, partitioned by which modeled component's `root_path` contains each item, so N component groups are not each paying to read the whole repository's signal list.
- `discovery-manifest.json` carries `security_finding_candidates[]` — each with `control_family`, `confidence`, `evidence[]`, and `question_to_verify` — and `summary_pointers` (Markdown headings to `grep` in `discovery-summary.md`).
- `discovery-manifest.json` also carries the DFD fields — `flows[]` (source, destination, protocol, data class, boundary classes, `verified` flag, and `candidate_ids`) and `dfd_summary_pointers` for `dfd-summary.md`. There is no separate `dfd-manifest.json`.
- `threat-model-manifest.json` reports `candidates_processed`, `candidates_confirmed`, `candidates_rejected`, `candidates_unverified`, and `flows_used`.

## Register and graph authority during remediation

The remediation round fixes defects in work-dir files, then the driver
re-assembles and re-validates once (`report_edited: true`). Several files
carry overlapping register data, and patching a non-authoritative copy
leaves the defect in place through re-assembly — so the `remediate` action
carries an `authoritative_sources` table naming the one file the pipeline
actually reads per field:

| Field | Authoritative file | Why |
|---|---|---|
| Output findings register — stable `SR-*`/`AP-*` ids, `findings[]`, `attack_paths[]`, `resolved_findings[]` | `<output-dir>/.work/findings-delta.json` | `finalize_report.py` renders the report register and copies this file to `<output-dir>/findings.json`; `validate_report.py` reads it via `--findings-delta`. The output copy is generated — never edit it directly |
| Pre-delta register — per-finding fields the flow_checks-adjacent checks consult | `<output-dir>/.work/findings.json` | The consolidated register carrying `SR-PENDING-*`/`AP-PENDING-*` ids. `<output-dir>/.work/pending-to-stable-id.json` maps pending ids to the stable ids `findings-delta.json` uses — consult it before editing ids in either copy |
| Asset/edge data — asset ids (incl. `terminal_asset_id` targets), boundary edges, controls, actors | `<output-dir>/.work/arch-graph.json` | Asset existence (`asset_id`, `terminal_asset_id`) and edge fixes land here and in the register copies that reference them |

The remediation result's `notes_for_appendix[]` channel carries one entry
per defect note for the Appendix's Outstanding QA Defects subsection — the
subsection is generated from the structured entries, not hand-written
prose, and the driver folds them into the run's recorded notes.
- `scripts/verify_threat_groups.py` validates that every group produced the required files and section headings, that manifest counts match `findings.json`, and — once `aggregate_threat_groups.py` has run — that `findings-aggregated.json` contains every per-group finding without loss. With `--merged-section`, it also flags any finding whose `components[]` names a component absent from `component-groups.json`, since that would otherwise be silently invisible to the coverage computation below.
- `scripts/check_adjudication_coverage.py` runs after `verify_threat_groups.py` and closes a gap that check cannot see: it compares each group's `candidates_processed` against the real partitioned-signal count in that group's own `repo-facts-scoped.json`, flagging a **group that processed zero candidates** (nonzero scoped candidates, zero processed) — a manifest can be internally consistent (`processed == confirmed + rejected + unverified`) while having done no work at all, and this is the only check that catches that. Such a group is retried once with its unchanged task file; if it still processes nothing, the orchestrator records that fact in the group's `coverage_gaps`, which reaches Scope and Context's Candidates Not Fully Reviewed through the existing aggregation path.
- `scripts/aggregate_threat_groups.py` produces the input set for the `threat-model-qa-subagent`.
- `scripts/findings_state.py` assigns stable IDs and computes delta; `scripts/repair_citations.py` runs a second pass over `findings-delta.json` in place so prior findings' carried-forward prose (carried-forward `findings[]` on diff runs, plus `resolved_findings[]`) gets the same citation repair the pre-delta register already had; `scripts/remap_pending_ids.py` rewrites the Markdown; `scripts/sort_findings.py` sorts the final register; `scripts/list_assessed_without_findings.py` computes which assessed components carry no finding; and `scripts/render_prior_findings.py` renders the `Resolved Since Last Review` lifecycle buckets (retired / accepted-risk / false-positive / superseded / not-observed) at assembly, all before report assembly. If `--previous` names a file that does not exist, `findings_state.py` sets `delta_summary.previous_missing: true` and warns, rather than silently producing a delta indistinguishable from a genuine first run; `scripts/validate_report.py`'s `--findings-delta` check requires the report to disclose this. `--preflight`'s `session_id` is carried into `review.session_id`, the same way `commit_sha`/`plugin_version` already are.

## Worked example

See `examples/` in the repository root for a full, worked example report and `findings.json`.
