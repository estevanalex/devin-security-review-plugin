---
name: threat-model-qa
version: "0.10.2"
created: "August 2026"
updated: "November 2026"
author: "Security Architecture Review contributors"
chains: []
description: >
  Step 3b of the security architecture review — threat model consolidation and QA.
  Internal step invoked only by the security-architecture-review orchestrator after
  all per-group threat-model subagents have returned. Does NOT trigger on its own.
agent: threat-model-qa-subagent
argument-hint: "<path-to-threat-qa-task-file>"
disable-model-invocation: true
allowed-tools:
  - read
  - write
  - exec
  - grep
  - glob
---

Run **Threat Model QA and Consolidation** (Step 3b) for the security architecture
review.

## Input

The argument is the path to a task file, typically `<work_dir>/threat-qa-task.json`,
written by the orchestrator after `scripts/aggregate_threat_groups.py` has
mechanically collected the per-group outputs. The aggregated files contain every
per-group finding and Markdown section with no deduplication; this subagent is the
sole place where findings are merged, correlated or rewritten.

| Field | Meaning |
|---|---|
| `repo_path` | Absolute path to the target repository |
| `work_dir` | The only directory you may write to |
| `plugin_root` | Plugin root, for resolving `references/` paths |
| `review_date` | `YYYY-MM-DD` |
| `component_groups` | `component-groups.json` object |
| `findings_aggregated_path` | `<work_dir>/findings-aggregated.json` — the sole aggregated source; there is no separate aggregated narrative document, since each finding's `description` already carries its narrative |
| `group_findings_paths` | Per-group `findings.json` paths |
| `group_manifest_paths` | Per-group `threat-model-manifest.json` paths |
| `discovery_manifest_path` | Steps 1–2 merged manifest (components, `flows[]`, `graph_additions`) |
| `dfd_summary_path` | `dfd-summary.md` — the Data Flow Diagrams section |
| `repo_index_path` | `<work_dir>/repo-index.json` |
| `repo_facts_path` | `<work_dir>/repo-facts.json` |
| `baseline_path` | the triage baseline (`baseline.json`) or `null` |
| `previous_findings_path` | Previous `findings.json` or `null` |
| `applicable_frameworks` | Framework files to load |
| `arch_graph_path` | `arch-graph.json` (nodes, assets, edges, actors, controls) |
| `qa_decisions_path` | `<work_dir>/qa-decisions.json` — where you write your consolidation judgments; `qa_consolidate_findings.py` reads this file and produces `<output.findings_file>` |
| `output.section_file` | Where to write `threat-model-summary.md` |
| `output.findings_file` | Where to write `findings.json` |
| `output.manifest_file` | Where to write `threat-model-manifest.json` |
| `output.recommendations_file` | Where to write the `## So What? — Recommendations` section (`recommendations.md`) |

Read `<findings_aggregated_path>` first, then the
Discovery and DFD manifests, `repo-facts.json`, `arch_graph_path`, and the
reference corpus.

## What to do

`scripts/aggregate_threat_groups.py` has already produced a single, non-destructive
source (`findings-aggregated.json`). Your job is to turn that into the final
consolidated Threat Model section and findings register.

1. **Deduplicate** per-group findings that describe the same underlying defect —
   adjudicating every entry of the task file's `duplicate_clusters[]` (the
   aggregator's mechanical near-dup candidates; strictly identical rows are
   already fused by `qa_consolidate_findings.py`).
2. **Correlate** findings across components (chains, shared root causes, shared data
   stores, CI/CD dependencies, reused secrets).
3. **Identify confirmed attack paths organically** while correlating (no
   deterministic candidate list exists — the graph-walk machinery was
   retired; see `agents/threat-model-qa-subagent.md` step 4 for the
   full contract). Where one actor can reach an asset through several
   findings, each step's compromise enabling the next, confirm the chain
   against the actual code: the cited finding IDs are real, the
   boundary/edge claims hold up against the DFD and discovery evidence, and
   the sequence is plausible given what the code evidences. Also judge
   whether the combination of a confirmed chain's steps genuinely elevates
   severity above any individual step's own rating
   (`agents/threat-model-subagent.md` rule 8) — that judgment is yours.
   This is real judgment work, not a mechanical aggregation step. The review
   uses the selected specialist preset (default `swe-2-high`); a chain you
   cannot confirm is recorded in `attack_paths_rejected[]` with a
   `summary`, `reason`, and `constituent_defects[]` accounting — every
   step-level defect the rejected chain relied on dispositioned as a
   surviving `finding_id` or `not_a_defect` with its own reason (see
   `agents/threat-model-qa-subagent.md` step 4).
   Use `terminal_data_class` (with
   `terminal_asset_id` null) for a chain whose destination has no
   `arch-graph.json` asset. A zero-confirmed outcome is stated plainly as
   "None identified". Each confirmed chain carries the optional card
   fields the attack-path cards render: `preconditions[]`,
   `attack_technique` (`{framework, id}` — a technique id from the
   bundled ATT&CK/ATLAS corpus, never a tactic id or an invented one),
   `risk_rating` on the chain and on each step, and `detection`
   (`{description, at_step_finding_id?}`). `default_deployed` is not
   authored: `qa_consolidate_findings.py` writes it mechanically from
   the deployable-unit signal wherever the terminal resolves to one —
   the signal wins over any authored value; absent signal means `null`
   or absent.
4. **QA-check** references for every `Critical` and `High` finding and a sample of
   others. Open the cited files; reject or re-score unsupported claims. On every
   finding, re-derive `reachable_by` from the code that actually gates access
   against the boundary class of `rationale.graph_edge` (the task file's
   `actor_consistency_path` sidecar pre-computes the contradictions) — every
   `reachable_by[]` entry and every role named in `description` traces to the
   route-level authorization evidence that admits it: the cited check or its
   cited absence, never the route's existence alone
   (`references/threat-actors.md` rule 7) — and
   `grep` for the mitigation's claimed existing pattern before citing it —
   finding the fix already applied elsewhere confirms the defect and fills
   `mitigation.existing_pattern`.
5. **Refine scoring rationale** so every `likelihood` and `impact` explains the score
   rather than restating it — including any declared asset `criticality`
   (`crown-jewel`/`standard`/`low` on `arch-graph.json` `assets[]`, propagated from
   `context.json`) cited in an impact rationale, applied per
   `references/risk-matrix.md`'s "Declared asset criticality" rule. Apply the
   matrix's three calibration rules: no conditional severity where exposure is
   confirmed, direct impact only (continuations belong in `description` or an
   attack path, never the rating), and peer consistency across the task file's
   `peer_groups[]` — peers diverging by more than one band need a stated
   differentiator or reconciled ratings. `rationale.asset_id` stays `null`
   when the finding's own analysis declares no modeled data asset is
   affected — never populate it to satisfy the field's shape; a
   non-null `asset_id` beside prose declaring no asset is a dangling
   binding the validator flags.
6. **Refine mitigations** to be repo-state-aware: cite an existing pattern or flag
   greenfield — and ensure each carries **detection guidance**: a concrete
   detection signal grounded in the repository's actual logging and telemetry
   surfaces, or an explicit "no detection surface applies" with justification
   (`references/evidence-rules.md` "Detection guidance"). The clause lives inside
   `mitigation.recommendation`; `findings.json` gains no field. When merging or
   rewriting a mitigation, carry the strongest detection clause forward and fill
   the gap where a per-group mitigation lacked one.
7. **Write `### Controls Observed`** from `arch_graph_path`'s `controls[]` where
   `status == "enforced"`: name, kind, the `guarantee` it was falsification-checked
   against, evidence, and what depends on it in reader-facing terms —
   `enforced` requires a `falsification` record with `result: "verified"`.
   `unverified`/`partial` controls are listed separately under `### Controls
   Not Fully Verified` as coverage disclosures. A control that is
   `unpinned`/`disabled`/`absent` is an absence, not a control observed, and
   belongs in a finding instead. Adjudicate every `control_conflicts[]` entry —
   the same lines cannot both prove a control holds and carry the defect that
   breaks it: downgrade the control, fix the finding, or record why both
   legitimately hold.
8. **Write `### Blast Radius`** from `arch_graph_path`'s `shared_library` nodes'
   `consumed_by[]`, cross-referenced against the consolidated findings'
   `component` field — a finding anchored in a shared component affects every
   listed consumer.
9. **Rewrite the consolidated `threat-model-summary.md`** with one `## Threat Model`
   section, `### Controls Observed`, a `### Attack Paths` subsection (confirmed
   chains under `#### AP-<id>` headings, or an explicit "None identified" — no
   authored Mermaid: `render_attack_paths.py` injects each chain's diagram
   under its heading at assembly time, and `render_attack_graph.py` splices
   the combined union figure under the section heading),
   `### Blast Radius`, and one `## Findings Register` table with `Defect Class`
   and `Actor` columns, `Finding` rendered as the bare `**title**` and a
   separate `Narrative` column carrying `description`, followed by the actor
   key the template specifies. There is no `### Threat
   Narrative by Component` — each finding's `description` is its narrative
   (see `agents/threat-model-qa-subagent.md` step 8), and a rewritten
   `description` keeps every reachability bound (network position, a direct
   peer, an unmet precondition) and every `Inferred, not confirmed` label its
   source findings carried — a dropped bound widens the claim and a dropped
   label upgrades an unverified claim to fact
   (`references/threat-actors.md` rule 8). Use
   tables (affected-locations tables, cross-component pattern tables) to reduce
   narrative duplication.
    Reject only on evidence, duplication, test-only-without-production-effect,
    or a path the repository's own code removes — never because deployment-side
    wiring (executor, dispatcher, caller, ingress) is absent from the repo;
    absent wiring is a caveat handled via `Inferred, not confirmed` and
    `coverage_gaps` (`references/threat-actors.md` rule 6).
10. **Write `qa-decisions.json` to `<qa_decisions_path>`** with your
    rejections, rewrites, correlations, confirmed `attack_paths[]`, and any
    `supersessions` (`{"prior_id": "SR-<10-hex>", "finding_id":
    "SR-PENDING-..."}` — when `<previous_findings_path>` is a real register and
    you can see a prior finding re-derived under a new ID). All fields are
    optional; an empty file is a pass-through. `attack_paths[]`
    must contain confirmed chains only, each with `id`, `actor`, `steps[]`,
    `terminal_asset_id`, `terminal_data_class`, `blast_radius`, and
    `cheapest_break`, plus the optional card fields (`preconditions[]`,
    `attack_technique`, chain and per-step `risk_rating`, `detection`) —
    never `default_deployed`, which the script fills mechanically.
11. **Run `qa_consolidate_findings.py`** to produce `<output.findings_file>`
    and seed `<output.manifest_file>`:
    ```
    python "<plugin_root>/scripts/qa_consolidate_findings.py" \
      --findings-aggregated "<findings_aggregated_path>" \
      --arch-graph "<arch_graph_path>" \
      --work-dir "<work_dir>" \
      --qa-decisions "<qa_decisions_path>" \
      --out-findings "<output.findings_file>" \
      --out-manifest "<output.manifest_file>" \
      --repo "<repo_path>"
    ```
    The script prints a JSON summary to stdout with `findings_total`,
    `rejected_total`, `correlated_total`, and `attack_paths_total`. With
    `--repo` it also citation-checks the register it just wrote: an exit of 1
    plus `citation_errors` means evidence references do not resolve — repair
    them through `qa-decisions.json` rewrites and re-run, or proceed if a
    reference genuinely cannot be fixed (the downstream citation gate records
    what remains). The seeded manifest already carries the mechanical merge
    of every group's `flow_checks[]` (union, `flow_id`s canonicalized to
    `F<n>`), `sweep_disposition[]` (`hits`/`none` outranking
    `not-swept`/`not-applicable` per family), and `signal_disposition[]`
    (one row per `{signal_class, signal_key}`, the strongest disposition
    surviving — `finding`/`candidate` over `cleared` over `deferred`).
12. **Complete `threat-model-manifest.json`** — update the file the script
    seeded with the fields listed in `agents/threat-model-qa-subagent.md`,
    including `attack_paths_candidates`, `attack_paths_confirmed`,
    `controls_observed_count`, and `blast_radius_shared_components`. Keep
    every script-merged `flow_checks[]`/`sweep_disposition[]`/
    `signal_disposition[]` row verbatim —
    every security-category flow from `flows[]` must keep a row per
    applicable property (`references/dfd/flow-property-checklist.md`), which
    `validate_report.py` gates on; dropping or re-aliasing merged rows is a
    defect, not a rewrite. Also read every per-group
    `threat-model-manifest.json` named in `group_manifest_paths` and write
    `candidates_processed`/`candidates_confirmed`/`candidates_rejected`/
    `candidates_unverified` as the **sum** across groups, `flows_used` as
    the **largest** single per-group value (not summed — a flow can feed
    findings in more than one group), and `rejected_candidates` as the
    bounded merge of every group's rejection records (class rollups kept,
    `rejected_candidates_total` when trimmed). `scripts/validate_report.py`'s Step 6a
    quality gate checks these five fields against this manifest specifically, not
    any per-group one; omitting them causes five spurious "missing count
    field" warnings on every run, recorded verbatim in the Appendix.
13. **Write `recommendations.md` to `<output.recommendations_file>`** — the
    report's synthesis layer, with exactly `## So What? — Recommendations`
    and the `### Priority Actions` / `### Systemic Changes` / `### Acceptance
    Candidates` subsections. Priority actions are at most five, ordered by
    leverage (risk retired per fix — a confirmed attack path's
    `cheapest_break` outranks a lone High), not severity; systemic changes
    map each recurring `defect_class` pattern to the single architectural
    lever that retires it; acceptance candidates name the compensating
    control each implies. Every entry cites the `SR-PENDING-*` finding IDs
    it retires — `remap_pending_ids.py` rewrites them at assembly — and the
    section introduces no new evidence: it is a plan over register fields
    and confirmed `attack_paths[]`. Every active (`New`/`Persisting`)
    Critical/High/Medium finding must be named by at least one
    recommendation or declared in the manifest's `recommendation_gaps[]`
    (`{"finding_id", "reason"}`) — the declared gap is what distinguishes
    "no fix worth recommending" from "forgot"; `validate_report.py` errors
    on an uncovered Critical/High, warns on an uncovered Medium, and errors
    on a cited ID that does not resolve. Mirror each entry in the manifest's
    `recommendations[]` (`{"kind": "priority"|"systemic"|"acceptance",
    "summary", "finding_ids"}`) and count them in `recommendations_total`.

## Output contract

1. `qa_decisions_path` — your consolidation judgments (rejected findings, rewrites,
   correlations, confirmed `attack_paths[]`, optional prose notes and counts).
2. `output.findings_file` — produced by `qa_consolidate_findings.py`, not written
   directly.
3. `output.section_file` — the consolidated Markdown Threat Model section (including
   `### Attack Paths`) and Active Findings register, plus any affected-locations tables.
4. `output.manifest_file` — the handoff manifest with counts and QA notes.
5. `output.recommendations_file` — the `## So What? — Recommendations`
   synthesis section (step 13).

## ID contract

Emit only `SR-PENDING-<12-char-random>` IDs for findings and
`AP-PENDING-<random>` IDs for confirmed attack paths. The orchestrator's
`findings_state.py` will assign the final stable `SR-<hash>` and `AP-<hash>` IDs
and compute delta status. Do not invent final-looking `SR-<hash>` or `AP-<hash>`
IDs, even if they look plausible.

## Reference corpus

The bundled files under `references/frameworks/` are the sole authority. No network
access. If a bundled file is insufficient or past its `review-by` date, record it in
`reference_gaps`.

## Constraints

- Writes are permitted only inside `work_dir`.
- Never modify the target repository.
- Never execute target repository code; `exec` is for bundled Python scripts only.
- Do not score findings against test-only components. `group_components.py` should
  already have excluded them, but if one appears in a per-group output, reject it
  unless the evidence reveals a production defect (for example, a hardcoded
  credential or a disabled production control). Re-attribute any such finding to the
  production component it affects, not to the test component.
- Do not return the section body or `findings.json` in your response; return only the
  manifest.
