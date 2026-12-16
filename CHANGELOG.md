# Changelog

## v0.12.0 — recall-regression hardening: wider mechanical coverage, noticed defects cannot vanish

A cross-run review (v0.10.1 vs v0.11.1 on the same codebase) verified
13–15 findings the newer pipeline never produced — none generated-then-
rejected, all lost to mechanical gaps in what the deterministic spine
enumerated and what the ledger contracts forced agents to account for.
This release widens mechanical coverage wherever detection can be proven
and keeps model judgment for adjudication.

- `scout_repo.py`: new `defect_patterns` repo-facts signal — one class
  with a `pattern` discriminator covering the verified-miss defect shapes
  (unbounded-io, missing-timeout, ws-unbounded-frame, unbraked-route,
  unclamped-remote-knob, url-userinfo-unchecked, raw-url-check,
  host-header-derivation, arbitrary-secret-fallback, env-inheritance,
  dead-lint-script, job-no-timeout, published-binary). File-level
  patterns emit one row per file; test/fixture/mock paths are excluded;
  `unbraked-route` balances registration parens so a neighbouring braked
  route cannot suppress the row.
- `signal_disposition[]` now covers **every** enumerable signal class —
  `scope_group_facts.py` partitions the full signal-bearing set and
  `verify_threat_groups.py`, `validate_report.py` and
  `check_adjudication_coverage.py` gate the same set. A scoped file
  never looked at must show as `deferred`, not silence.
- `handoff_to` on ledger rows delegates adjudication to the owning
  group; `aggregate_threat_groups.py` reconciles each delegation and
  emits `dropped_handoffs[]` into the QA task when the delegate never
  covered it. Groups may also file `spillover_findings[]` (out-of-scope
  defects QA assigns) and `almost_filed[]` (near-misses QA confirms or
  permanently rejects) — silent discards become visible adjudications.
- Lapsed-findings hard gate: under `--previous`,
  `aggregate_threat_groups.py` emits `lapsed_findings.json` (baseline
  anchors not reproduced, matched on the `defect_class|anchor` identity
  basis); new `check_lapsed_adjudication.py` requires one
  `lapsed_adjudications[]` row per entry (`fixed`/`not-observed`/
  `still-present`); the driver re-drives QA once on failure, then
  records mechanical `not-observed` defaults disclosed as a noted
  defect. `qa_consolidate_findings.py` writes
  `lapsed-adjudications.json` and re-adds `still-present` findings;
  `findings_state.py` resolves `fixed` as `retired`.
- `findings_state.py`: same-basis ID collisions now salt from each
  finding's secondary evidence anchor (content-derived, reproducible);
  a baseline ID claimed by a divergent finding is flagged
  `id_reassigned`; `delta_summary` gains `rating_changed[]` and
  `id_reassigned` counts.
- `--challenge-sweep` init flag: opts each threat-model group into a
  second adversarial "what did this group miss?" pass recorded as
  `challenge_sweep[]` in its manifest — opt-in because it roughly
  doubles per-group cost.
- Threat-model agent contract: rule 6j's disposition table now lists
  all fourteen signal classes; new rule 6k adds a post-contract hunting
  pass (dead controls, missing resource bounds, secrets/PII crossing
  boundaries) with "ledgers are a floor, not a ceiling" and the
  almost-filed exit question.
- `tests/test_recall_regressions.py`: 34-test regression suite over the
  new machinery; schemas `lapsed-findings-schema.json` and
  `lapsed-adjudications-schema.json` added.

## v0.11.1 — write-guard coverage for `apply_patch` (codex tool set)

Sessions whose orchestrator uses the Codex tool set (`agent.codex_tools`,
e.g. `gpt-6-luna-high`) write files via `apply_patch`, not `write`/`edit`.
The PreToolUse matcher `^(write|edit|notebook_edit)$` never matched it, so
`hook_guard.py` was never invoked on those writes — the guard-probe saw an
armed sentinel with zero receipts and aborted `inconclusive`, making the
review unstartable on such sessions (fail-closed working, but the guard
unverifiable) and, worse, leaving `apply_patch` writes uncontained on any
session that got past the probe another way.

- `plugin/hooks.json`: PreToolUse matcher now covers `apply_patch`
  (`^(write|edit|apply_patch|notebook_edit)$`).
- `hook_guard.py`: `check_write` parses `*** Begin Patch` grammar and
  enforces every `Add File:`/`Update File:`/`Delete File:`/`Move to:` path
  against the allowed roots and the user-owned set independently — a patch
  touching N files is allowed only if all N paths pass; a patch with no
  parsable path blocks (fail-closed). Bare-string `tool_input` payloads
  are normalized for `apply_patch`. Receipts summarize multi-path calls.
- `preflight.py`: `WRITE_TOOL_NAMES` (static coverage pre-filter) now
  includes `apply_patch`.
- `plugin/docs/guardrails.md`, `plugin/docs/scripts.md`: write-tool
  enumerations updated.

## v0.11.0 — diagram and accuracy enhancements (spec #88)

Deterministic rendering for the architecture graph, attack-path cards and a
new combined attack graph, plus the gates and signals that keep the shipped
diagrams honest. The governing rule: `arch-graph.json` stays the single
model — every figure is a renderer's projection over it — with subagent-drawn
diagrams bound to the same enforced visual grammar. Detection stays organic;
rendering is deterministic.

- **Deployable units wired into `arch-graph.json`.** `derive_units.py`'s
  Compose/k8s/Helm/serverless units finally land in the graph as
  `kind: "deployable"` nodes (`scout_repo.py` reads the work-dir
  `deployable-units.json`, `--deployable-units` overrides), with compose
  `depends_on:`/`links:` and env-URI values projected onto them as
  `depends_on`/`http`/`rpc`/`queue`/`read`/`write` edges and out-of-model
  hosts as `external_service` egress nodes. Compose `replicas: 0` and
  `profiles:` are captured as `default_deployed` signals, and a new
  `references/deployable-units-schema.json` pins the units file's shape.
- **Edges carry findings.** `merge_threat_graph_annotations.py` merges
  sidecar `edges[]` — `finding_ids`/`evidence`/`data_classes` union,
  `boundary_class`/`protocol`/`crosses_boundary`/`control` refine — so the
  graph knows which finding a boundary edge is cited on; evidence-less or
  out-of-enum annotations are rejected, and `remap_pending_ids.py` resolves
  edge `SR-PENDING-*` placeholders like any other.
- **`attack_paths[]` card fields.** Chains gain `preconditions[]`,
  `attack_technique` (ATT&CK/ATLAS ids from the bundled corpus),
  per-step and chain `risk_rating`, `detection`, and `default_deployed` —
  populated mechanically from the deployable-unit signal wherever the
  terminal asset resolves to a deployable, with validator rejection of
  malformed values and signal contradictions.
- **One canonical visual grammar.** `render_dfd.py` and
  `render_attack_paths.py` share `mermaid_grammar`: every edge carries a
  control-class `[OK|PART|UNVER|ABSENT]` tag plus matching linkStyle,
  finding ids print on non-OK edges, trust zones are numbered `Z<n>`, a
  legend renders under each figure, and all labels are ASCII-only.
  `render_dfd` gains projection diagnostics (dangling/runtime-edge drops
  warn; the "181 edges → 0 drawn" signature cannot ship silently) and a
  `--report` splice that installs the rendered figure under the report's
  trust-boundary heading between `arch-graph-diagram` markers — no
  hand-drawn substitute. `mermaid-conventions.md` carries the same grammar
  for subagent-drawn flow diagrams, including `sequenceDiagram` +
  `autonumber` for 3+ ordered messages.
- **Attack-path cards and the combined attack graph.** Per-path cards
  render the new fields — `requires:` preconditions, never-truncated
  titles, per-step `rating:`, detection point, `technique:`/
  `chain rating:`/`default deployment:` lines, cheapest-break marking —
  under canonical edge tags. `render_attack_graph.py` adds the combined
  `attack-graph-diagram` figure: a union of all confirmed chains, nodes
  deduplicated by finding id, choke points labelled by path count.
- **Fact gates and linting.** `validate_report.py` gains rendered-edge
  consistency (every drawn edge in the marked figures replays against the
  graph/chain projection both directions), claim gates for
  runs-as-root/no-`USER` and proxy-header assertions backed by
  `scout_repo.py`'s new keyed repo-facts signals
  (`dockerfiles_missing_user`, `proxy_header_signals`), and a structural
  mermaid lint (bad blocks, out-of-range linkStyle indices, missing
  `autonumber`, non-ASCII counting — errors inside deterministic figures,
  warnings on authored ones). A dev-only `mermaid-cli` render test lives
  in `tests/`, skipping cleanly without npx.
- **Roll-up, publication and evaluation wrap.** The residual-risk roll-up
  shows a `not assessed` column instead of folding missing
  `risk_after_mitigation` into residual ratings; the report header carries
  a mechanical `CONFIDENTIAL` marker and preflight warns on git-tracked or
  docs-site report paths; `findings_state.py` populates the register's
  `derived_units[]` mechanically, `evaluate.py` scores `expected_units`
  against it for the first time, and the `compose-services` corpus proves
  the derive_units → arch-graph → render_dfd chain end to end.

## v0.10.2 — run-b768cb84 defect remediation and citation hardening

Two bodies of work ship together. The headline is a defect-remediation
spec (#87) closing the 18 mechanical defects a live 0.10.1 run on a
2,293-file repository left behind — the run shipped after one remediation
round, but the report recorded the defects the pipeline itself made. The
governing rule was *fix by construction, not by instruction*: merge,
derive, or render deterministically wherever the data already existed in
work-dir artifacts; reserve prompt contracts for what needs judgment;
and verify every agent-authored contract at the nearest retry-capable
gate. Alongside it, a citation-resolution hardening (#83) puts literal
structure ahead of name heuristics — a partial-path citation
(`routes/auth.ts`) had resolved to the wrong same-basename file and the
downstream citation gate failed closed on the misresolution.

- **Secrets masking hardened and moved upstream (D1/D18).**
  `secret_mask.py`'s `ado_password` value class no longer admits
  `` ` `` `|` `<` `>`, so a `` `KEY_PASSWORD=…` `` table cell keeps its
  closing backtick and the row's pipe count; `mask_text` skips matches
  overlapping an existing `<redacted:*>` span, making masking a fixed
  point (`Password=<redacted:…>` can never re-arm). The mask boundary
  moved upstream: `persist_subagent_output.py` masks prose `.md` blocks
  at write time, so `.work` prose never carries a raw secret span — JSON
  artifacts stay verbatim for citation-quote fidelity.
- **Consolidated manifest merge is mechanical (D2/D3/D10/D13).**
  `qa_consolidate_findings.py --out-manifest` unions every
  `threat-groups/*/threat-model-manifest.json`'s `flow_checks[]`,
  `sweep_disposition[]`, and the new `signal_disposition[]` rows into the
  consolidated manifest — `flow_id`s canonicalized to `F<n>` via
  `report_integrity.normalize_flow_id`, identical rows deduplicated, a
  checked family outcome outranking `not-swept`, and the strongest
  per-signal disposition surviving. `prepare_threat_tasks.py` pins the
  canonical ids prompt-side as `canonical_flow_ids`, and
  `finalize_report._assurance_fragments` counts canonicalized ids so the
  rendered N-flows statement agrees with the validator's normalized set.
- **Supersedes field hygiene (D4).** `findings_state.py`'s
  contradictory-hint guard now strips dropped hints (self-loops, 2-cycle
  halves, unknown ids) from the emitted `supersedes[]` field, not just
  from disposition — honored hints survive and still supersede the absent
  prior finding.
- **Validator gates aligned to the contracts (D5–D7, D11–D13, D15, D17).**
  `validate_report.py`: `terminal_asset_id: null` is legal when
  `terminal_data_class` carries the destination; contract-table checks
  enforce *and quote* the canonical columns; a non-null
  `rationale.asset_id` contradicting no-asset impact prose warns;
  recommendation coverage is checked by key with declared
  `recommendation_gaps[]` satisfying it; every repo-facts signal in the
  four dispositioned classes needs a `signal_disposition[]` row; authored
  inferred-findings/citation counts are cross-checked against the
  register and manifest. `verify_threat_groups.py`: a `violated`
  `flow_checks[]` row with no `finding_id`/`evidence` is now an error,
  not a warning. Residual warnings are acknowledgeable:
  `acknowledged-warnings.json` (`{class, fingerprint, reason}` entries)
  downgrades matched warnings to notes so new warnings stay visible —
  `baseline.json` is untouched.
- **Driver wiring (D11/D14/D16/D17).** `starved-retry` generalized to
  `group-retry:<name>` — a group whose manifest fails verify is re-driven
  once, re-verified once, then degrades to Outstanding QA Defects; a
  discovery `contract_failure` re-drives the discovery subagent once with
  the error list as feedback, degrading the same way. The `remediate`
  action carries an `authoritative_sources` table naming the one file
  the pipeline reads per register/graph field and accepts
  `notes_for_appendix[]`, which renders the Outstanding QA Defects
  subsection from structured entries rather than hand-written prose.
- **Discovery contracts canonicalized and gated early (spec #87, ticket
  #91).** The component-inventory and tenancy tables are pinned to
  `| Component | Surface | Type and Technology | Evidence |` and
  `| Data Store | Isolation Mechanism | Negative Test Result | Finding |`
  across the discovery profile, skill, references, and
  `link_tenancy_findings.py`. `verify_manifest.py` now validates section
  headings, contract table headers, and `security_finding_candidates`
  schema at the post-discovery gate (rejecting serialized `'None'`
  confidence and requiring `question_to_verify` on unpromoted candidates),
  mechanically repairs non-ASCII inside ```mermaid fences, and inserts a
  `### Micro-Frontend / Shared Runtime Flows` stub when repo-facts signals
  require the heading — a `contract_failure` result drives one discovery
  re-drive before degrading to Outstanding QA Defects.
  `identify_assets.py` covers public publishing surfaces: declared assets
  may anchor `stored_in` to component/deployable nodes, and a
  component/deployable that is the target of a `deploy`/`write` edge
  carrying public-class data gets a fallback public-content asset so an
  attack path ending there can bind `terminal_asset_id`.
- **`repair_citations.py` resolution order is structure-first.**
  Multi-candidate resolution is now: partial-path suffix match (the
  citation's own directory segments, case-insensitive compare, multiple
  hits narrow the candidate set), then deepest shared directory with
  resolved sibling evidence, then component-name scoring, then
  drop-with-note. `_resolve_simple` gains the same suffix match so
  partial-path sibling evidence contributes disambiguation context.
- **Every citation-bearing finding field is repaired.** Previously
  untouched fields now get the same repair: `verification`,
  `rationale.likelihood`, `rationale.impact`, `detection.signal`,
  `detection.justification` (prose repair), and
  `mitigation.existing_pattern` (path repair — left verbatim with a note
  when unresolvable, never nulled).

## v0.10.1 — finalize crash fix and run-anomaly hotfix

A live 0.10.0 run crashed at the `assemble` step and surfaced three
non-blocking anomalies. This patch fixes the crash, the two real anomaly
defects, and the coverage gap that let a runtime `NameError` ship green —
no contract or schema changes.

- **`finalize_report.py` no longer crashes in
  `_reconcile_register_cells`.** The spec-67 refactor converged every
  Markdown row-splitter onto `report_integrity.split_md_row` but left one
  orphaned call to the deleted private `_split_row`; the call site now
  delegates to the canonical splitter. `tests/test_finalize_register_reconcile.py`
  drives the reconcile end-to-end — fixture register row, drifted
  mechanical cell rewritten and re-bolded, untouched rows preserved.
- **`verify_threat_groups.py` backfills manifest keys it can derive.**
  `section_file`, `manifest_file` and `findings_file` are fixed by the
  `threat-groups/<name>/` layout, and `findings_total` derives from
  `findings.json`'s list length once the file parses — all four now
  backfill with a warning and a rewritten manifest, mirroring the
  existing `candidates_processed` reconcile, instead of exiting 1 on a
  field the verifier already knows. A required key still missing after
  the derivable fills fails closed; the subagent contract still requires
  every field.
- **Carried-forward prior findings get citation repair.** The delta
  merge carries prior findings' prose verbatim, so stale basename
  citations in fields like `mitigation.recommendation` previously
  bypassed `repair_citations.py` forever. `sec_review.py` now runs a
  second in-place repair pass over `findings-delta.json` after
  `findings_state.py` (and after its triage rerun); ambiguous basenames
  keep the existing drop-with-note semantics.
- **A deterministic unbound-name check guards every script.**
  `tools/unbound_names.py` — a stdlib `symtable`+AST check for
  module-scope names referenced but never bound — is wired into
  `tools/validate-sec-review-plugin.py` as a per-script failing check,
  closing the gap that let the `_split_row` `NameError` pass 61/61 tests
  and 141 validator checks. Verified against the pre-fix script, which
  it flags at the exact crash site.

## v0.10.0 — honest finding deltas and deterministic report integrity

A real-world re-run showed the analysis was sound but the deterministic
bookkeeping weakened trust in the artifact: every absent prior finding
claimed `Resolved`, canonical disclosures duplicated on re-assembly,
`SR-PENDING-*` placeholders leaked into the shipped report, mojibake
entered report prose, and generated counts disagreed with their own
tables. This release makes the lifecycle honest and the report
mechanically reconciled — the schema stays at `3.0` with purely additive
fields, so SARIF export, work-item export, and the CI gate keep working
unchanged.

- **Prior findings carry an honest `resolution_kind`, never assumed
  fixed.** `findings_state.py` dispositions each prior finding absent
  from the current register as `superseded` (re-derived under a new
  stable ID — explicit QA `supersessions[]` hints honored first, else a
  deterministic match requiring BOTH a shared evidence anchor/component
  AND a shared STRIDE letter or defect family), `retired` (a human
  baseline decision), or `not-observed` (an explicit uncertainty state
  carried forward with `not_observed_since`/`unobserved_runs`).
  `delta_summary` reports the buckets separately and counts only
  retired+superseded toward `resolved`.
- **The report renders the same buckets.** `render_prior_findings.py`
  generates the `### Resolved Since Last Review` subsection mechanically
  from `findings-delta.json` — retired, superseded, and not-observed
  tables plus an accounting line decomposing `Resolved` — and the
  Executive Summary delta bullet pins the same decomposition.
- **Assembly is idempotent and pending-ID-closed.** The
  detection-coverage disclosure anchor covers every variant so
  re-assembly refreshes rather than duplicates; `finalize_report.py`
  re-runs the pending→stable remap over the consolidated manifest and
  the assembled report so late-merged `flow_checks[]`/
  `sweep_disposition[]` records cannot leak `SR-PENDING-*`/
  `AP-PENDING-*`, and `validate_report.py` fails the whole report on any
  placeholder that survives.
- **Mojibake is repaired deterministically and gated at validation.**
  The shared `report_integrity.py` library repairs
  utf-8-misread-as-cp1252 corruption segment by segment at the
  persistence, manifest-repair, and assembly seams; residual `â€`-family
  mojibake, duplicated canonical disclosures, Trust-boundary
  header-vs-table count mismatches, and flow-count disagreements against
  the `F<n>` inventory and manifests are gate errors, not silent
  inconsistencies.
- **Scanner and telemetry correctness.** `scout_repo.py` honors
  workspace-root lockfiles for declared member manifests (pnpm/npm/yarn,
  uv/rye, Cargo, go.work) instead of demanding a sibling lockfile per
  package, and `exec_telemetry.py` names the first meaningfully invoked
  program — `cd repo && npm install` reports `npm`, not `cd`.
- **Actor-evidence contracts tightened.** Named actors and roles in
  `reachable_by[]` and finding prose must rest on route-level
  authorization evidence, and reachability bounds and `Inferred, not
  confirmed` labels stay attached wherever the claim is restated —
  enforced as `references/threat-actors.md` rules 7–8 across the
  threat-model, threat-model-QA, and report-QA profiles and skills.

## v0.9.0 — specialist model selection; first governed release; MIT license

The first governed release. Packaging is deterministic (`tools/build_release.py`
produces the installable zip plus a SHA-256 checksum), publishing is a manual,
gated workflow, and the plugin is now MIT licensed — root `LICENSE` and
`plugin/LICENSE` are byte-identical and the manifest license moved from
`UNLICENSED` to `MIT`.

- **Specialist model presets and per-role overrides.** `sec_review.py init`
  accepts `--model-preset swe-2-high|swe-2-medium|auto` for all four specialist
  subagents, or per-specialist flags `--model-discovery`, `--model-threat-model`,
  `--model-threat-model-qa`, and `--model-report-qa` taking a preset label or an
  explicit alias. `--orchestrator-model` selects the main-agent model (`auto`
  inherits the session default). `swe-2-high` remains the recommended default;
  `swe-2-medium` trades depth for speed and cost; `auto` resolves each
  specialist from the session's configured subagent model.
- **Pinned models are persisted, unroutable models fail fast.** A user-pinned
  `auto` choice is written into the `*-auto` agent profiles at init, and an
  unresolvable alias aborts the run at argument resolution rather than
  mid-pipeline.
- **Distribution lanes documented.** `docs/install.md` covers floating git,
  pinned git, and zip upload; `docs/release-operations.md` (development
  repository only) is the governed-release runbook.

## v0.8.0 — earned enforcement, accounted rejections, and mechanical coverage

An external quality assessment (`research/plugin-qa-improvement-2026-11-20.md`)
exercised the pipeline and found seven gap archetypes sharing one root:
mechanisms were credited as guarantees, and silent gaps read as clean
results. This release makes enforcement earned, rejections accounted, and
coverage mechanically rendered.

- **Controls gain `guarantee` and `falsification` records; `enforced`
  requires a verified bypass attempt.** `arch-graph.json` control statuses
  extend to `unverified` (mechanism exists, guarantee never exercised) and
  `partial` (bypassable on a documented path / overbroad). The
  `merge_threat_graph_annotations.py` merge caps at `unverified` without a
  verified falsification, `partial` when a falsification was `violated`;
  `validate_report.py` errors on an `enforced` claim lacking one (OUT-22).
  Boundary classes gain the same `unverified`/`partial` states.
- **Per-flow property checklists.** A canonical eight-property checklist
  (`references/dfd/flow-property-checklist.md`) is dispositioned per
  security-category flow in the threat-model manifest's `flow_checks[]`;
  `validate_report.py` errors on a security flow with undispositioned
  properties and on `not-checked`/`not-applicable` rows without reasons.
- **Rejected attack paths carry `constituent_defects[]`.** Every
  step-level defect a rejected chain relied on is dispositioned
  `finding` (surviving register id) or `not_a_defect` (stated reason);
  `qa_consolidate_findings.py` fails consolidation on unaccounted
  defects — a chain rejection can never silently delete a defect.
- **Targeted defect-shape sweeps.** `targeted-sast-checklists.md` gained
  canonicalization (IPv6 transition prefixes, hex/octal IP literals,
  IDNA), cast-only boundaries, check-then-act TOCTOU, default-permit
  lookups, deprecated-path bypass, unbounded accumulation, and
  secret-in-URL shapes; `sweep_disposition[]` records each family's
  outcome. `check_adjudication_coverage.py` now treats a scoped-candidates
  group with no sweep records as starved on that axis.
- **Mechanical cross-checks as adjudication signals.** New
  `check_actor_consistency.py` flags actor-vs-boundary contradictions
  into `actor-consistency.json` (threat-qa task field); aggregation emits
  `control_conflicts[]` (enforced-claim/finding evidence overlap — also a
  `validate_report.py` warning) and `peer_groups[]` (severity-calibration
  clusters) into `threat-qa-task.json`.
- **Mechanically rendered coverage evidence.** `finalize_report.py`
  inserts Flow Property Coverage and Defect-Shape Sweep Disposition
  tables into the Appendix and reconciles the register's mechanical
  cells (Status, L, I, Risk, Actor, Defect Class, Component) against
  `findings.json`. New `extract_citation_quotes.py` copies every cited
  line into `citation-quotes.json` so report QA quote-verifies all
  citations instead of a sample.
- **Full 3×3 risk-matrix recompute.** `validate_report.py` gated only
  `Critical == High × High`; every cell now gates — a Medium × Medium
  rated High is an error. `risk-matrix.md` adds three calibration rules:
  no conditional severity under confirmed exposure, direct impact only
  (continuations belong in the narrative or an attack path), and peer
  consistency.
- Presence-vs-strictness is now a first-class distinction end-to-end:
  a validation that runs but is overbroad is `partial`, never `enforced`.
- Contract: OUT-9/OUT-10/OUT-16 amended, OUT-22 added; see `decisions.md`
  §32 and `security-architecture-review-plugin-requirements.md`.

## v0.7.0 — generated attack-path diagrams; grammar-level Mermaid gate; `.work` run isolation

A format review of a real shipped report found an authored Mermaid block
that did not render at all, a `.work/` directory silently mixing two runs'
artifacts, and six confirmed attack paths a reader had to reconstruct from
prose. This release closes all three.

- `plugin/scripts/render_attack_paths.py` (new, run by `finalize_report.py`
  between assembly and masking) splices a marked `flowchart LR` under every
  confirmed path's `#### AP-<id>` subsection, generated from `attack_paths[]`
  alone — actor, ordered `SR-<id>` step nodes carrying the register's own
  titles, cylinder terminal (or an honest `no graph asset` terminal when
  `terminal_asset_id` is null), `:::cheapest` stroke on the cheapest-break
  step, and a `*Covers: AP-<id>*` caption. Idempotent on re-runs; every
  node/edge stays inside the register's evidence by construction.
- `validate_report.py`'s Mermaid check now gates grammar, not just fences:
  `;` outside quotes is an error (it splits Mermaid statements — the exact
  defect the shipped report carried), `end` balance counts every
  block-opening keyword (`loop`/`alt`/`opt`/`par`/`rect`/`critical`/`break`/
  `box`, fixing a false positive that read legal `loop..end` pairs as
  unbalanced), and non-ASCII diagram content warns. New
  `check_attack_path_diagrams` errors when a confirmed path lacks its
  subsection, diagram, or caption, and warns on authored Mermaid inside an
  AP subsection. The gate also warns when a checked input is newer than the
  report — the signature of a mixed-run artifact set.
- `sec_review.py init --force` now archives the entire previous `.work/` to
  `.work.archive-<utc>` instead of resetting only `driver-state` — a re-run
  can no longer blend its manifests into a shipped report's inputs.
- `references/dfd/mermaid-conventions.md` gained the `;` rule, the
  sequence-diagram block-keyword/`end` rules, and the attack-path diagram
  contract; `references/report-template.md` and the threat-model-QA
  skill/agent now state that AP diagrams are injected, never authored.

## v0.6.0 — `--full`: explicit-request uncapping of the internal cost bounds

The coverage caps were mandatory: above the scale thresholds a run was
forced into `sampled` mode with no way back to complete coverage, and the
internal caps (bounded git-history scan, hygiene fact cap, subagent
read/adjudication budgets) applied in every mode. `--full` is the explicit
opt-out — the mirror of `--sampled`, not a set of tunable cap flags.

- `sec_review.py init --full` (mutually exclusive with `--sampled`)
  forwards to `preflight.py --full`, which overrides the scale thresholds
  to `full`, records `triage.forced_full` provenance beside
  `forced_sampled`, and warns + scope-notes that every cap was lifted by
  explicit request — the disclosure flows into the report unchanged.
- The driver reads `forced_full` back and lifts the caps: `scan_history.py`
  runs unbounded (`--no-max-commits --no-max-seconds`), `scan_hygiene.py`
  runs with the new `--no-max-facts`, and `coverage: "exhaustive"` is
  written into `discovery-task.json` and every `threat-model-task.json`
  (new `--coverage` flag on `prepare_threat_tasks.py`).
- The discovery and threat-model subagent profiles + skills gate their
  read, deep-sweep and adjudication budgets on that field — `exhaustive`
  means every candidate is adjudicated and `coverage_gaps` only holds
  genuinely unresolvable items. Context-window bounds stay: group
  chunking, scoped-graph hops, subagent batch size, per-file read limits,
  the per-signal hygiene dedup bound, and the report-qa citation sample.
- `skills/review/SKILL.md` forbids the orchestrator from passing `--full`
  itself — scanning above the caps is an explicit user request and nothing
  else; a threshold-tripping run is supposed to stay sampled by default.
- `report-qa-subagent` moved `swe-2-flash-max` → `swe-2-max`, the same
  tier as threat modeling — the report audit is the last quality gate
  before shipping, and a missed defect costs more than the saved tokens.
  Only the interactive `triage` skill stays on flash (`decisions.md` §15).
- Contract: OUT-16 amended (`forced_full` disclosure) and OUT-18 amended
  (new flag bullet; the "not supported" line now notes caps are lifted as
  a set only by `--full`). Recorded in `decisions.md` §30.

## v0.5.1 — DFD diagrams enforced + So What? — Recommendations

Two report-contract changes, both gated by `validate_report.py`.

### `## So What? — Recommendations` — a new gated synthesis section

The report produced evidence but no plan: per-finding mitigations and the
residual-risk roll-up existed, yet nothing aggregated the register into
priorities, architectural levers, or rational acceptances.

- `threat-model-qa-subagent` writes `<work_dir>/recommendations.md` —
  `### Priority Actions` (≤5, ordered by leverage), `### Systemic Changes`
  (recurring defect classes mapped to one lever), `### Acceptance
  Candidates` — every entry citing the `SR-*` IDs it retires — plus
  `recommendations[]`/`recommendations_total` in its manifest.
- Pipeline: `aggregate_threat_groups.py` adds `output.recommendations_file`;
  `plan_sections.py` slots the file between `register-extra.md` and
  `appendix.md`; `remap_pending_ids.py` rewrites pending IDs in
  `recommendations.md` and `threat-model-manifest.json`.
- `validate_report.py` `check_recommendations` + `REQUIRED_SECTIONS`:
  dangling cited IDs error; every active Critical/High must be named by at
  least one recommendation (error), uncovered Mediums warn; the total
  reconciles.
- Contract: new OUT-10 bullet, template skeleton + requirements paragraph,
  report-qa checklist. Recorded in `decisions.md` §29.

### DFD diagrams enforced — every documented flow is drawn

The Data Flow Diagrams section could document flows as text annotations with
no Mermaid diagram — shipped reports showed most flow categories undrawn —
because no procedure step or DFD rule made drawing a requirement and the
manifest's `diagrams` count was unreconciled.

- `skills/discovery/SKILL.md` D3/D8 and `agents/discovery-subagent.md` DFD
  rule D8: every documented flow embeds a Mermaid diagram in its category
  subsection; "none found" categories state their search instead. Flow
  entries open with their manifest `flow_id` and each diagram carries a
  `*Covers: F<n>…*` caption naming the flows it draws — the visible link
  between the drawing and `flows[]`.
- `validate_report.py` `check_dfd_diagrams` gates it: each manifest-
  documented category must have a matching subsection with at least one
  `mermaid` block (error); every `flow_id` must be named by a `Covers:`
  caption in its category's subsection (error on an uncovered flow, warning
  on captions naming unknown ids); the `diagrams` manifest count must equal
  the actual block count.
- Contract: OUT-10's DFD bullet names the diagram requirement;
  `references/dfd/flow-categories.md`, `mermaid-conventions.md`,
  `report-template.md`, the discovery prompt and the report-qa checklist
  carry it in sync. Recorded in `decisions.md` §28.

## v0.5.0 — Evaluation-driven reliability: deterministic backstops, signal plumbing, schema detection field

Three workstreams from a full-plugin evaluation run (`componode`), each
fixing a class of defect the run exposed: deterministic signals computed
but never reaching the agents that needed them, prose contracts claiming
data that was never persisted, and a fragile heuristic where a schema
field belonged.

**Deterministic backstops:**

- `verify_manifest.py --repair` now assigns deterministic `DC-*`/`F*`
  IDs to discovery candidates and DFD flows that lack them (skipping
  numeric IDs already referenced by relationships), normalizes legacy
  field aliases, repairs mojibake, and stamps `model_used` from `--model`.
- `sec_review.py` passes each agent profile's declared `model:` so
  manifests no longer report `"unknown"`; `finalize_report.py` backfills
  the same from frontmatter as a second net.
- `finalize_report.py` re-checks Markdown table integrity immediately
  after secret masking and re-validates citations on the masked
  `findings.json` — both previously ran before the corruption window.
- `qa_consolidate_findings.py --repo` validates the consolidated register
  at write time; all three driver call sites pass the repo path.
- `cleanup_review.py --work-dir` sweeps DOS-device junk (`nul`, `con`,
  `com1`–`com9`, `lpt1`–`lpt9`); agent profiles redirect discarded output
  to `/dev/null`, never `nul`, under Git Bash.

**Signal plumbing:**

- New `scripts/test_scope.py` — the canonical test-only marker
  detection behind `references/test-scope.md`; `group_components.py`
  imports it.
- `scope_group_facts.py` flags test-scoped candidates
  (`"test_scoped": true`) and reports per-category counts in
  `scoping_coverage`; nothing is dropped — the no-loss reconciliation is
  unchanged. In the evaluated run ~84% of one group's secret candidates
  were test fixtures adjudicated one by one.
- `aggregate_threat_groups.py` writes `merge_stats` into
  `threat-qa-task.json` alongside `duplicate_clusters`, so the QA
  subagent adjudicates supplied clusters instead of re-deriving them.
- New optional `rejected_candidates[]` manifest contract (bounded ~50
  records; individual `candidate_ref`/`reason` entries or class-level
  `class`/`count`/`reason`/`refs` rollups). `coverage_gaps` returns to
  meaning "could not assess". The QA subagent merges group records
  (bounded, `rejected_candidates_total` when trimmed);
  `qa_consolidate_findings.py` inherits the field on the single-group
  fast path.
- The report's **Candidates Not Fully Reviewed** section now describes
  only persisted data: declared gaps plus a "Rejected at adjudication"
  summary — no invented type/location breakdown.
- Bulk-reject guidance for predictable classes (test fixtures, doc
  placeholders, generated output) in threat-model step 2a and subagent
  rule 9a, with the test-scope exception preserved.

**Schema detection field:**

- `findings-schema.json` gains an optional per-finding `detection`
  object: `status` (`names-signal` | `declares-none-applicable`) plus
  `signal` or `justification` — the structured form of the detection
  clause `mitigation.recommendation` already carries.
- `finalize_report.py`'s detection roll-up counts `detection.status`
  when present and falls back to prose classification only for findings
  lacking the field; counts split by provenance and the Coverage and
  Limitations paragraph renders schema-verified / mixed / heuristic
  labels honestly.

See `decisions.md` §25–27 for rationale.

## v0.4.0 — Language simplification: US English, plainer report contract, de-duplicated instructions

A repo-wide readability pass over the shipped skill/agent prose and the
report contract. No pipeline mechanism changed; `findings.json`,
`arch-graph.json`, attack-path IDs and all machine-readable contracts are
unchanged except where noted.

**Report contract (OUT-10/OUT-16/OUT-17 surfaces updated in
`security-architecture-review-plugin-requirements.md`):**

- Cryptic subsection headings renamed to plain English:
  Adjudication Tail → Candidates Not Fully Reviewed, Confirmation Age →
  Business Context Age, Deferred Units → Deferred Work, Secrets and
  Credential Material → Secrets and Credentials, and MFE / Shared
  Runtime Flows → Micro-Frontend / Shared Runtime Flows.
- Column headers clarified: the inventory's first column is `Component`
  (was `Surface`); the tenancy table's result column is
  `Tenant Isolation Result` (was `Negative Test Result`), and the test
  itself is now called the "tenant isolation test" in prose. The
  `tenancy_negative_test` manifest field is unchanged.
- The Findings Register is followed by an actor key — one plain-English
  line per canonical actor ID used, drawn from `threat-actors.md`.

**Prose and instruction cleanup:**

- All shipped prose is now US English ("artifacts", "authorization",
  "behavior", "modeling", ...); code identifiers and schema enums are
  unchanged. Agent profiles state the convention explicitly.
- `OUT-*` requirement markers removed from all shipped files — they were
  dangling pointers for installed-plugin readers; prose now says "the
  contract". Dev-side files keep their markers.
- De-duplication: "subject families" renamed to **control families**
  (the taxonomy's own term) with the duplicated ten-name list removed;
  the test-only marker rules now live once in
  `references/test-scope.md` (enforcement: `group_components.py`); the
  framework-by-component-type table is canonical in
  `references/frameworks/README.md`; the identical "Untrusted content"
  block in all four agent profiles is compressed; per-skill
  `changelog:` frontmatter removed (it duplicated CHANGELOG.md).
- Editorial fixes: "kill chain" → "attack path", "dep-vuln" →
  "dependency-vulnerability", "starved group" → "group that processed
  zero candidates" in prose (the `starved_groups` manifest field is
  unchanged), positional "table 4" reference named, duplicated
  requirement citations removed, worst long sentences split.

See `decisions.md` §23–24 for rationale.

## v0.3.1 — Preflight hook-probe fix

- **Preflight no longer fails every run.** `preflight.py`'s hook
  self-check still expected `ALLOW` for the `baseline` and
  `dfd_corrections` probe paths, but the write guard's user-owned-state
  protection (v0.2.0 hardening) correctly returns `BLOCK` for
  `baseline.json`, `context.json` and `dfd-corrections.md` under
  `ns_dir` — owning scripts mutate them via exec, never through the
  write tools. The probe table now expects `BLOCK` for all three
  user-owned files (a `context` probe was added for coverage) and is
  extracted to `_hook_probe_cases()` so
  `tests/test_hook_probe_expectations.py` can replay every case through
  `hook_guard.check_write` and catch future drift. Recorded in
  `decisions.md` §22.

## v0.3.0 — SBOM usage signal, hygiene-facts scan and targeted SAST checklists

- **Deterministic hygiene-facts scanner + targeted SAST checklists.**
  New `scan_hygiene.py` emits `<work_dir>/hygiene-facts.json` —
  mechanically-checkable deployment/config signals (CI/CD supply-chain
  posture, package-manager controls, env-example defaults and dead
  config, TLS-verify-off literals, framework hardening signals,
  bounded-state heuristics) with `polarity`/`confidence` labels so
  discovery can seed its deep sweep without the scanner ever asserting
  findings. Real `.env` files, key material and tfstate are never read;
  secret-looking values are masked. New
  `references/discovery/targeted-sast-checklists.md` gives discovery
  and threat-model per-bug-class checklists (auth flows incl. state
  abandonment, SSRF egress, secret handling, state bounds, deploy
  plane, CI/CD, framework registration options). Two new Family-7
  defect classes — `unbounded-state-growth`, `unbounded-payload-size`
  — cover the stateStore-no-expiry and unset-`maxPayload` classes the
  vocabulary previously lacked. Recorded in `decisions.md` §21.
- **SBOM usage/reachability signal.** `scout_repo.py` now runs a
  best-effort static usage scan after the lockfile detectors, recording
  a nested `usage` object on `package_coordinates` with two evidence
  tiers — `imports` (JS/TS `import`/`require`/dynamic-`import()`
  specifiers for `npm`, Rust `use`/`extern crate` for `crates.io`)
  and `refs` (post-import binding references: JS bindings followed by
  `.`, `(`, `[` or JSX `<Name`; Rust `crate_name::` qualified paths) —
  each split `prod`/`test` by path convention with bounded `path:line`
  citations. `export_sbom.py` emits import-site paths as standard
  CycloneDX `component.evidence.occurrences` (the field dep-scan reads
  for `direct_purls`), the full object as `sec-review:usage`, and marks
  the used-package dependency closure `sec-review:reachable` —
  positive signal only, never a "false" that an incomplete dep graph
  cannot prove. Downstream scanners combine this with advisory data
  and slicer reachability for vulnerable-and-referenced prioritization.
  Recorded in `decisions.md` §20.
- **SBOM reproducibility and dependency-classification accuracy.**
  `export_sbom.py` no longer emits `metadata.timestamp`, so two runs
  over unchanged input produce byte-identical CycloneDX 1.5 output;
  `package_coordinates` gains `dep_kind`
  (`prod`/`dev`/`optional`/`transitive`) and CycloneDX-shaped `hashes`,
  and `direct` now means "declared in a manifest" consistently across
  the npm/pnpm/Cargo lockfile detectors — dev dependencies are direct
  again, npm workspace-member manifests and nested installs are
  classified correctly, pnpm v5 dependency sections and
  `resolution.integrity` are handled, and Cargo dev/build/optional/
  target-table declarations resolve repo-wide. New `--exclude-dev`
  flag drops dev components while keeping transitives.
  `plugin/docs/ci.md` and `plugin/docs/usage.md` document OWASP
  dep-scan as the recommended downstream SCA/reachability consumer.
  Recorded in `decisions.md` §19.
- **Free-model profiles.** Every shipped `model:` declaration now uses a
  free SWE-2 family tier: `swe-2-max` for the review orchestrator,
  discovery, per-group threat modeling and threat-model QA; and
  `swe-2-flash-max` for report QA and the `triage` skill. The previous
  `gpt-5.6-luna-high` / `gpt-5.6-terra-medium` / `sonnet` mix is removed —
  no paid model is required to run the plugin. Recorded in `decisions.md`
  §15.
- **Agent `permissions:` frontmatter removed.** Devin CLI does not
  support the key (CFG005 warning, silently ignored), so the deny lists
  were never enforced. Tool restraint remains via `allowed-tools` and
  the profiles' prose rules; the repo validator now checks only the
  fetch-access prohibition the platform actually honors. Recorded in
  `decisions.md` §16.
- **Write-guard hardening batch.** `preflight.py` now verifies the
  review namespace resolves inside the repository before creating it —
  a committed symlink at `.devin/` or `.devin/sec-review` fails closed
  rather than relocating every permitted write — and `hook_guard.py`
  repeats the check per write when the sentinel carries `repo_path`.
  The guard also refuses `write`/`edit`/`notebook_edit` calls targeting
  the user-owned state files (`baseline.json`, `context.json`,
  `dfd-corrections.md`), which only their owning scripts mutate under
  `exec`. Preflight warns when `ns_dir` or an in-repo `--out` is not
  covered by `.gitignore` — the previously dead `output_dir_gitignored`
  check is now surfaced. `validate_citations.py` rejects citations that
  resolve outside the repository (`../` traversal, absolute paths,
  symlink escapes). `exec_telemetry.py` records a heuristic `program`/
  `kind` classification per exec call (command text is never stored)
  and `finalize_report.py` renders the breakdown into the Coverage and
  Limitations disclosure. Recorded in `decisions.md` §17; issues
  #17–#22, #24.
- **Boundary + coverage hardening batch.** The sentinel TTL is now an
  inactivity window: `last_activity` is refreshed (throttled ~60 s,
  atomic) by both hooks, so a long-running review no longer loses write
  containment mid-run (#22). `scout_repo.py` never follows tracked
  symlinks — every content reader guards on `is_symlink()`, and
  `repo-facts.json` `symlinks_skipped` discloses each link's declared
  target (#20 remainder). `preflight.py` fails on executable target
  agent-platform config (`.devin/hooks*.json`, `.devin/config*.json`,
  `.devin/mcp_config*.json`, `.claude/settings*.json`) unless
  `--allow-target-agent-config` is passed; instruction files become
  `scope_notes` instead (#23). New canonical `secret_mask.py` consolidates
  the duplicated secret patterns/masking; `finalize_report.py` masks
  report prose and output JSON, `export_sarif.py`/`export_sbom.py` mask
  before writing — `repo-facts.json` stays raw internal (#26).
  `preflight.json` gains `scope_notes` (submodules via
  `git submodule status`, target instruction files, config override)
  surfaced in Scope and Context; the report template states the
  git-tracked-files scope bound; `diff-scope.json` gains a
  `changed_components` union that widens `in_diff_scope` to component
  membership (#24). `finalize_report.py` adds a labeled-heuristic
  detection tri-state roll-up plus the cryptographic-properties
  not-assessed sentence to Coverage (#27). Recorded in `decisions.md`
  §18; issues #20, #22–#24, #26, #27.

## v0.2.0 — Findings quality, self-protection and evaluation rigor

Second release of the `security-architecture-review` Devin CLI plugin: the
approved 0.2.0 improvement batch — SBOM export, findings-quality
improvements, self-protection hardening and evaluation rigor.

- **SBOM export.** `export_sbom.py` is a fifth bundled consumer: a
  read-only transform of `.work/arch-graph.json` `package` nodes to a
  CycloneDX 1.5 SBOM covering third-party packages only — purl-identified
  `library` components, direct vs transitive distinguished, `resolved_via`/
  `depends_on` edges emitted as the `dependencies` graph. Emit-only; the
  profile is documented in `references/sbom-schema.json`.
- **Dependency-vulnerability disclosure.** Every report's Coverage and
  Limitations now states that the two deprecated dependency defect classes
  are out of scope (no advisory feed, OUT-14), that the package inventory
  lives in `arch-graph.json`, and that SBOM export plus a downstream
  scanner is the intended path — "no dependency findings" never reads as
  "no vulnerable dependencies". `validate_report.py` fails a report
  missing the disclosure.
- **Detection guidance.** Mitigation prose must now name the detection
  signal that would evidence exploitation or recurrence — grounded in the
  repository's actual logging and telemetry surfaces — or state
  explicitly that no detection surface applies. Prose-level only: the
  clause lives inside `mitigation.recommendation`, no schema field.
  Report-QA sweeps every register row for presence and samples quality.
- **Asset criticality.** `context.json` `assets[]` entries accept an
  optional `criticality` (`crown-jewel`/`standard`/`low` — deliberately
  distinct from risk-rating vocabulary). Human-declared only; it feeds
  Impact reasoning and report narrative, never `findings.json`.
- **Governance crosswalks.** New pinned references
  `nist-csf-2.0.md` and `soc2-cc.md` map defect classes to NIST CSF 2.0
  functions/categories and SOC 2 Trust Services Criteria;
  `categories[].framework` admits `NIST-CSF` and `SOC2-TSC` alongside
  `ISO-27001`, all currency-managed.
- **ASVS verification reference.** New pinned `owasp-asvs.md` (ASVS 5.0.0)
  lets each finding's `verification` hint cite a stable requirement ID
  (`ASVS v5.0.0-<chapter>.<section>.<requirement>`).
- **Write-guard arming probe.** Preflight statically verifies hook
  coverage and the driver verifies at runtime — sentinel present,
  session-matched, TTL-fresh, plus a hook receipt — before any subagent
  runs. Unsupported *and* inconclusive probes abort the run (OUT-21
  reworded: detected and refused, never run unverified).
- **Exec-call telemetry.** A second `PreToolUse` hook counts `exec` tool
  calls per run and the report's Coverage and Limitations discloses the
  count — or an explicit "unavailable on this surface" state — with the
  boundary note that target-code execution is instruction-bound, not
  mechanically enforced. Counted, never blocked.
- **`--sampled` flag and evaluation mode gates.** `--sampled` forces
  sampled review mode regardless of scale thresholds. The evaluation
  harness now scores `diff` and `sampled` corpus runs (`--since` with a
  synthetic diff basis via `tools/prepare_diff_basis.py`), asserting
  scoped disclosure, excluded-component lists and carry-forward
  semantics; `baseline.json` gains per-corpus `modes` entries and a
  `mode_gates` contract.
- **New corpora.** `terraform-iac` — a synthetic Terraform corpus with
  nine planted IaC defect shapes plus safe contrasts — and
  `prompt-injection-repo` extended with obfuscated injection shapes
  (minified-code imperatives, base64 config blobs, four-file citation
  chains) to measure citation discipline under evasion.
- **ID-stability re-measurement.** Post-schema-3.0 finding-ID stability
  re-measured on the corpus run pairs (`tools/measure_id_stability.py`):
  headline overlap rose ~6x (5/72 ~7% → 23/54 42.6%) with 100% stability
  on shared defect-class/anchor bases — residual divergence is finding-set
  variance, not ID instability. Recorded in `evaluation/baseline.json`.
- **Test runner and `--previous` docs.** `tools/run_tests.py` runs every
  `tests/test_*.py`, reports per-file pass/fail and exits non-zero on any
  failure. Documentation now states run-delta is automatic within the
  same `--out` directory; a user-facing `--previous` flag stays deferred.

## v0.1.0 — Initial release

First release of the `security-architecture-review` Devin CLI plugin: a
static, design-time security architecture review and threat-modeling pass
against a target repository.

- **Driver-orchestrated pipeline.** `scripts/sec_review.py` is the single
  entry point (`init`/`next`/`done`/`status`/`run`/`scripts`) emitting typed
  actions executed by a thin `review` skill loop; state lives in
  `driver-state.json` plus artifact probes, so interrupted runs resume, with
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
