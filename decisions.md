# Security Architecture Review Plugin — Design Decisions

## Scope

- **Target platform:** Devin CLI plugin (`.devin-plugin/` manifest, `skills/`, `agents/`, `references/`, `scripts/`, `hooks.json`).
- **Plugin root:** `plugin/` inside this repository — see the directory-split decision below.
- **Current version:** `1.1.0`.

## Decisions Taken

### 1. The 1.0.0 architecture

This single entry consolidates the design decisions that produced 1.0.0. The
development history that led here (v1–v5 lineage, ~70 numbered entries) is
preserved in git history; this document records only the decisions that are
live now, plus the open items at the end.

**Requirements are outcome-based; mechanism lives here.**
`security-architecture-review-plugin-requirements.md` specifies what the
plugin must produce (`OUT-1`…`OUT-20`), each requirement naming its enforcing
check. Pipeline topology, agent roster, script names and model tiers are
deliberately *not* contract — they are recorded here so the requirements doc
can stay stable while the implementation evolves. Earlier `REQ#` identifiers
are retired; surviving requirement references in code and docs point at the
`OUT-*` numbers.

**Driver state machine + thin orchestrator.** `scripts/sec_review.py` is the
single entry point: `init`/`next`/`done`/`status`/`run`/`scripts` subcommands
emit typed actions (`run_script`, `call_subagent`, `call_subagents`,
`ask_user`, `write_files`, `remediate`, `abort`, `done`) that
`skills/review/SKILL.md` executes as a thin loop. All state lives in
`driver-state.json` plus artefact probes, so `next` is idempotent and an
interrupted run resumes for free. `call_subagents` is batched at 8 calls per
action (`SUBAGENT_BATCH`) — a field run stalled permanently when a single
action demanded 53 parallel calls. Recovery is driver-detected: missing
subagent output triggers `persist_subagent_output` recovery, starved groups
get one retry then a recorded `coverage_gaps` note, a missing consolidated
`findings.json` gets the `qa_consolidate` fallback, and report edits get
exactly one re-assemble/re-validate pass. `on_fail` semantics: `"abort"`
aborts only on missing `required_writes`, not on non-zero exit — a script's
exit code is signal, the artefact check is the hard gate.

**Four-subagent roster.** `discovery-subagent` produces Architecture
Discovery and Data Flow Diagrams in one job (merged — a separate DFD pass
re-read the same evidence); `threat-model-subagent` runs per component group
in batches; `threat-model-qa-subagent` consolidates — deduplication,
correlation, attack-path confirmation and register production are its
judgement calls; `report-qa-subagent` audits the assembled report for
defects scripts cannot detect. A one-component group skips the aggregate →
QA-consolidate tail (single-group fast path). Model tiers are set in the
agent profiles' `model` fields; the orchestrator must not override them or
skip steps. `init` records `DEVIN_MODEL` as `orchestrator_model` and warns on
weak tiers — the skill declares `model: swe`, but an explicit session model
choice can supersede it, so the plugin detects and surfaces rather than
pretending to enforce.

**Context economy: manifests and section files, never sections in context.**
Each subagent writes its own Markdown section file *and* a machine-readable
manifest JSON, then returns only the manifest. The orchestrator never holds
full section text — assembly streams files (`assemble_report.py`), and the
earlier design where subagents returned whole sections in their reply
exhausted orchestrator context while preserving least-privilege on paper.
`verify_manifest.py --repair` fills keys the subagent's reply claimed but
its file lacked.

**Deterministic spine; models own judgement.** Scripts perform every
mechanical check and every repair that can be proven: `verify_threat_groups.py`
backfills `reachable_by` from `graph-annotations.json` actors and rebuilds
empty register tables from `findings.json`; in `--merged-section` mode it
checks the consolidated register, not frozen group artefacts.
`link_tenancy_findings.py` matches summary rows to manifest entries by
`data_store` name (index-matching silently mis-assigns when the subagent's
table and manifest drift). `validate_report.py` exits 0 on warnings-only,
tolerates `path:#key` citation shapes, and uses an escape/code-span-aware
cell splitter that `finalize_report.py` shares when normalising table rows
to header width. `qa_consolidate_findings.py` nulls dangling
`asset_id`/`terminal_asset_id` and fuses strictly-identical duplicates;
`aggregate_threat_groups.py` emits `duplicate_clusters` so the QA subagent
adjudicates *near*-duplicates — mechanical merge stops at provable
identity, everything else is a human-readable candidate. Every `git`
invocation carries `-c safe.directory` (roaming-profile ownership
mismatches silently degraded grouping on real runs). The principle, proven
across three field runs: models keep missing required fields; scripts heal
what is provable and flag what is not.

**Bundled pinned framework corpus.** Framework content lives under
`references/frameworks/`, each file carrying a pinned version, retrieval
date and `review-by` date. No live fetch of framework material —
reproducibility beats currency, at the cost of a declared periodic refresh
obligation. `defect_class` and `reachable_by` actors come only from the
closed vocabularies (`references/defect-classes.md`,
`references/threat-actors.md`); reference shortfalls are reported as
`reference_gaps`, never worked around silently.

**Stable finding IDs; user-owned triage baseline.** Finding IDs are a content hash
of `defect_class | evidence[0] anchor` — title and category are excluded so
prose rewrites do not move IDs, and `component` was dropped in schema 3.0
because component naming drifts run to run (see the Open Items entry below
for the measurement). Subagents emit `SR-PENDING-*`
placeholders; `findings_state.py` is the sole ID authority and recomputes
deterministically. `baseline.json` records human triage decisions
(`accepted-risk`/`false-positive`/`resolved`) which the plugin reads and
appends to but never overwrites. `migrate_baseline.py` bridges triage baselines
written under earlier ID-basis schemas (v1→v2, and v2→v3 by default).

**Attack paths are confirmed organically, not generated.** The deterministic
candidate-walk machinery was cut — measured yield was ~1% (191→0, 366→0,
500→5 candidates confirmed; a field run produced 200→0). `attack_paths[]`
and `### Attack Paths` survive as an outcome: the threat-model QA subagent
confirms multi-hop chains while correlating findings, and reports rejected
candidates itemised so silence is distinguishable from "none evaluated".

**Boundaries.** Writes are contained to the review roots by `hook_guard.py`'s
`PreToolUse` guard, fail-closed (any check it cannot evaluate blocks the
write). No execution of target-repository code, no live environment access,
no network access at all — `webfetch` is granted to no profile and no
bundled script performs I/O beyond the repo and review roots. Repository
text is evidence, never instruction; agent-directed imperatives in repo
content are reported as `prompt-injection-surface` findings. Untrusted
context.json/triage-baseline/dfd-corrections inputs are schema-validated.

**Interface.** `review` accepts `--interactive` (checkpoint pauses; DFD
corrections persist to `dfd-corrections.md`, business context to
`context.json` via an infer → confirm → persist lifecycle that never
overwrites human-confirmed fields) and `--out`. Repo scale triage defaults
to `full`; `sampled` mode is allowed only above the documented threshold and
is always disclosed.

**Corpus evaluation hard gate.** `evaluation/corpora/` holds synthetic repos
with planted ground truth; `tools/evaluate.py` scores recall, false
positives, budgets and ID stability against `evaluation/baseline.json` —
a number is never baselined unexplained. `scout_repo.py` seeds the
architecture graph from manifests and lockfiles (npm, pnpm, Cargo, and
workspace detectors); a repo shape it cannot parse produces a sparse graph
that downstream steps compensate for, not a failure.

**Repository layout.** The shippable plugin lives in `plugin/`; everything
else at the root (`decisions.md`, requirements, `CHANGELOG.md`,
`evaluation/`, `tools/`, `tests/`, `AGENTS.md`) is development-only and
must never ship — `devin plugins install` checks out the tree verbatim, so
keeping dev material out of `plugin/` is what keeps it out of installs.

**Removed machinery** (each cut was measured, not stylistic): the
attack-chain candidate generator and its adjudication step; the
dependency-advisory fetch and the controlled-egress allowlist that guarded
it; external-tool result ingest; the session-archive subsystem; diff-aware
`--since` mode; the `PostToolUse` exec-audit hook (declarative-only, could
not enforce); and the `--triage`, `--with-external-tools`,
`--content-scan-cap`, `--max-history-*` flags. The sentinel-file mechanism
survives for interactive checkpoint state only.

### 2. Canonical vocabulary

**Terminology pinning (roadmap Q9).** Two pairs of terms were colliding in
prose. The canonical terms are now: **triage baseline** for the user-owned
triage-decisions file (`<repo>/.devin/sec-review/baseline.json`, consumed by
`findings_state.py`) versus **evaluation baseline** for the accepted corpus
scores in `evaluation/baseline.json`; and **hard gate** for CI-failing checks
(the corpus regression checks, `tools/ci.py`) versus **quality gate** for
OUT-17's fail-soft reporting gate (`validate_report.py` + the report-qa audit).
Pinned across the requirements doc, this file, `plugin/docs/`,
`plugin/skills/` and `evaluation/README.md` wherever the meaning was
unambiguous; historical session logs under `todo/` are untouched.

## Open Items

- **Triage decisions gained a scripted write path (WP-C, roadmap Q14/Q21).**
  `scripts/record_decision.py` is the single mechanism for recording a
  decision into the user-owned triage baseline: the new `skills/triage` skill
  routes both its interactive walk and its scripted `--id/--decision/…` mode
  through it, so every write takes the same path a `--update-baseline` stub
  append does. This is consistent with the never-overwrite rule rather than a
  loosening of it — the script appends a new entry or completes an untriaged
  stub (decision null) in place, refuses any id already carrying a recognised
  decision, and refuses an entry whose decision value `findings_state.py`
  would not index (a malformed human edit is fixed by hand, not silently
  overwritten). `--replace` exists only so an interactive retry loop can
  correct its own mistake through the audited path; it prints what it
  replaced. OUT-18's "not supported" list dropped `--triage` accordingly —
  triage is a skill over the baseline, not a review flag.
- **`review --since` diff scope (2026-10-06).** WP-C's incremental review
  (Q12/Q20) landed as a third discovery mode `diff`. Seam choice:
  `preflight.py` owns basis resolution and writes `.work/diff-scope.json`,
  because it already runs the repo's git probes, already computes `mode`,
  and is the fail-closed gate — an unresolvable basis must stop the run
  there, not degrade to `full` downstream. `--since` with no ref resolves
  `@{upstream}` and merge-bases it against `HEAD`; an explicit ref
  merge-bases against `HEAD` directly (the same commit `git diff
  <ref>...HEAD` would use). `component-groups.json` becomes the *assessed*
  set: `group_components.py` drops a group only when every member's
  `root_path` provably misses the changed-file set — unmapped components
  conservatively keep their group in scope, so exclusion requires positive
  proof — and records the marks back into `diff-scope.json`, which keeps
  every downstream consumer (`aggregate`, `verify_threat_groups`,
  `list_assessed_without_findings`) correct with no per-consumer changes.
  `findings_state.py --diff-scope` keeps OUT-3 honest: candidates anchored
  entirely outside the diff are not emitted as `New`, and previous findings
  outside the diff carry forward as `Persisting`/`Accepted` rather than
  being reported `Resolved` (they were not re-assessed). `findings.json`
  gains no fields; `review.mode` gains the `diff` enum value. Discovery and
  the DFD stay full — `scout_repo.py` and the task files take the triage
  scale mode, not `diff`. `diff_graph.py` (the arch-graph structural diff)
  was deliberately left unwired: it compares graph snapshots, not file
  diffs — a future increment could feed `arch-graph-diff.json` into the
  diff-mode Scope section. `sec_review.py` records the exclusion list in
  `notes` so the Appendix surfaces it.

- **OUT amendments — contract documentation and roll-up (2026-10-06).**
  Three contract changes landed on `wp-b/contract-docs`: OUT-7 now states
  plainly that the plugin emits no CVSS vectors (the 3×3 matrix is the whole
  scoring vocabulary — the absence is designed, not missing); OUT-10 requires
  a deterministic residual-risk roll-up in the Executive Summary, computed
  from `findings.json` by `scripts/residual_risk_rollup.py` and inserted by
  `finalize_report.py` (an unset `risk_after_mitigation` counts at the
  current rating until the schema 3.0 field lands); and new OUT-21 declares
  the supported surface to be local Devin CLI/Desktop agents only — plugin
  hooks fail open elsewhere, which would silently void OUT-11. Separately,
  `tools/validate-sec-review-plugin.py` now warns when a bundled framework
  file's `review-by` date has passed (the "framework currency" open item
  below now has teeth; the obligation itself remains a periodic manual
  check), with the refresh checklist in `plugin/docs/extending.md`.
- **Adjudication threshold for absent-executor paths (2026-10-05, ruled).**
  The agentic-langgraph corpus run hard-gated FAIL (recall 1/3) because
  threat-model QA rejected candidates whose exercise path needs a component
  absent from the repo (bound tools with no ToolNode/executor). **Ruled:
  tighten adjudication** — a defect the repository grants is a finding even
  when nothing in the repository exercises it; absent wiring is deployment
  context handled via `Inferred, not confirmed` and `coverage_gaps`, not
  rejection. Implemented as `references/threat-actors.md` rule 6, mirrored in
  `threat-model-subagent.md` rule 6e, `threat-model-qa-subagent.md`
  "Rejection grounds", and both matching SKILL.md files. The corpus
  `expected.json` was right; the plugin's adjudication was the defect.
- **Evaluation-baseline defects closed by regression test (2026-10-05).** The two
  `evaluation/baseline.json` defects left unverified — `verify_threat_groups.py`
  counting 'Affected locations' subtables as register rows, and
  `finalize_report.py` deduplicating within only a 5000-char window after the
  Findings Register heading — reproduce as passing tests in
  `tests/test_pipeline_defects_baseline.py` (both fixes were already in:
  `_count_table_rows` stops at the first table; the dedup scan covers the
  whole section). Per the roadmap's Q22 closure criteria the passing
  reproduction closes each defect and the test guards the fix.
- **Manifest mojibake repair (2026-10-05).** The agentic-langgraph run's
  `discovery-manifest.json` emitted double-encoded em dashes
  (`â€"`) in `summary_pointers`/`dfd_summary_pointers`, so
  `validate_report.py`'s pointer check warned they could not resolve.
  `verify_manifest.py --repair` now walks all manifest string values and
  reverts cp1252 double-encoding where it round-trips; regression-guarded by
  `test_manifest_mojibake_repaired`. `--repair` also now runs its repairs
  even when no required keys are missing — previously the mojibake path was
  unreachable because repair was gated on missing keys.
- **Finding-ID stability measured at 50%** (9/18) between two clean-repo runs — the `component | defect_class | evidence anchor` basis drifts on evidence-anchor line ranges, component-naming variance across runs, and defect-class reassignment. Whether anchors should normalise to file-level or a canonical range is a design decision for a future increment.
- **Re-measured at ~7% (5/72) on the 2026-10-05 four-corpus runs** (dotnet 5/11; agentic-langgraph, python-fastapi, mono-node-ts all 0). Inspected pairs show `defect_class` stable while `component` naming drifts (`Orders API` → `Orders router`) and anchors drift by line range (`:45` → `:44-47`). The WP-B ID-anchor rebase should hash `defect_class` + file-level anchor and drop component naming and line ranges — see `evaluation/baseline.json` `id_stability`.
- **`model: swe` on the review skill did not prevent an Adaptive-routed orchestrator** (field run, 2026-09-21). The frontmatter is correct per CLI docs; if it recurs, check whether the session model was explicitly pinned (explicit `--model` may take precedence) or whether plugin-cached skills lose the field — and raise it with the CLI if the latter.
- Framework reference files need a currency review on their `review-by` dates.
- `permissions.deny` `Fetch(domain:...)` scoping was found in the CLI grammar but not exercised. If a future step needs live fetch, verify allow/deny precedence before relying on it.
- The exact truncated path in the field failure (`C:\Program File...`) was never identified. The cause is established regardless, and the fix removes the whole class.
- `evaluation/baseline.json` is populated (five corpora; clean-repo re-run under the merged Discovery+DFD agent). Still open: the four unrun corpora and the budget-semantics question — see the requirements doc's resolved questions.
- `findings_state.py` anchors finding IDs on `evidence[0]`, so evidence order is load-bearing. An order-independent anchor would be more stable but would invalidate every existing ID and triage-baseline decision.
- **Export tools emit files, never post (WP-D, 2026-10-06).** Roadmap Q8/Q18
  landed as `scripts/export_workitems.py` and `scripts/portfolio_rollup.py`,
  both driven by OUT-14: no stage of the plugin performs network access, so
  the Azure Boards export writes the work-item create bodies (`fields`
  objects for `wit/workitems/$Bug?api-version=7.1`) and stops, and the
  portfolio roll-up writes `portfolio.json` and stops. Posting/publishing is
  the consumer pipeline's job. Dedup follows the same boundary — the stable
  `SR-<id>` is stated per payload (tag plus `sec-review.FindingId`) so a
  consumer can query-then-create, but the query itself is theirs. Defaults
  exclude `Resolved`/`Accepted` findings (already triaged); the roll-up is
  keyed on `review.repo_name`/`session_id` already in each findings.json and
  sorted for stable diffs. The requirements doc's OUT-19 records both as
  bundled downstream consumers of `findings.json`.
- **Finding-ID basis rebased to `defect_class | file-anchor` (schema 3.0).**
  Evaluation measured finding-ID stability at ~7% (5/72) under the v2
  `component | defect_class | evidence anchor` basis: component naming drifts
  run to run (`Orders API` -> `Orders router`) while defect class and the
  file-level anchor stay stable — line numbers were already stripped by
  `_first_evidence`. `_id_basis` now drops `component`; findings sharing a
  (defect_class, anchor) pair get deterministic salts — sorted by normalised
  component, then title — so the same recurring set produces the same IDs
  regardless of register order. `migrate_baseline.py` bridges v2 baselines to
  v3 IDs via a bridge findings.json (`--to`, default `v3`); underivable
  entries carry forward verbatim, marked `legacy`. Regression-guarded by
  `tests/test_schema_3_id_basis.py`.
- **SARIF export + CI gate mechanics (2026-10-06, WP-D).** Q15/Q16 landed as
  two read-only consumers of `findings.json` — no schema fields added.
  `export_sarif.py` maps delta status onto SARIF `baselineState`
  (`New`→`new`, `Persisting`→`unchanged`, `Resolved`→`absent`) because a
  SARIF `result` carries no `status` member; `Accepted` additionally gets
  an external `accepted` suppression since the triage decision lives in
  `baseline.json`, outside the source. Mitigation text folds into
  `message.text`/`properties.mitigation` because `result` has no `help`
  member either (help lives on the rule descriptor and recommendations are
  per-finding). Non-`affected` evidence roles map to `relatedLocations` —
  a context or counter-example citation is not a defect site. Attack paths
  stay report-only: a multi-hop chain over findings has no clean SARIF
  representation. `ci_gate.py` reads the quality-gate verdict from the raw
  audit manifest (`.work/report-qa-response.txt`'s `- verdict:` line) or
  the report's Outstanding QA Defects block — findings.json carries no
  machine-readable verdict and gains none, so an absent verdict source
  warns rather than fails: OUT-17's quality gate is fail-soft, while the
  new-Critical/High scan is the hard gate. `docs/ci.md` states plainly
  that OUT-21 still bounds the review run itself to local CLI/Desktop —
  only the artefact consumers are pipeline-portable.
