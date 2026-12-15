# Security Architecture Review & Threat Modeling Plugin — Requirements

**Target platform:** Devin CLI plugin (skills + subagents + hooks bundle)
**Purpose:** Automated Security Architecture Review and Threat Modeling against a provided repository
**Status:** v0.11.0. This specification states **what the plugin must produce, what every finding must carry, and what a run must never do** — each requirement names the check that enforces it. How the plugin produces those outcomes (pipeline topology, agent roster, script names, model tiers, file handoffs) is implementation detail recorded in `decisions.md`, not contract. §7 lists quality goals that are measured but deliberately not gated.

---

## 1. Output contract

### OUT-1 — Report artifact

One Markdown report per run at `<out>/security-review-<YYYYMMDD>-<session>.md`, where `<out>` defaults to `<repo>/.devin/sec-review/` and is overridable by `--out` (OUT-18). Section order is fixed per the canonical skeleton `plugin/references/report-template.md`: Executive Summary, Scope and Context, Architecture Discovery, Data Flow Diagrams, Threat Model, Findings Register, Appendix. All diagrams are Mermaid; every fence must balance. The report is the human-facing artifact — a reader must be able to answer "what did you review, what did you find, what did you not verify" from it alone. The report header carries a `**Classification:** CONFIDENTIAL` marker — inserted mechanically at assembly — because the report discloses security-sensitive findings; it must not be committed to the reviewed repository or published on a docs site, and preflight warns (never blocks) when a prior report sits on a git-tracked or docs-site path or when `--out` itself points into one.

*Gate: `validate_report.py` — section presence/order, balanced fences.*

### OUT-2 — Machine-readable findings register

`findings.json` is emitted alongside the report at `<out>/findings.json`, conforming to `plugin/references/findings-schema.json` (`schema_version` `"3.0"`). Every finding carries: `defect_class` (closed vocabulary, OUT-6), `reachable_by[]` actors, `evidence[]` citations, Likelihood/Impact/risk rating, mitigation, and `components[]` naming components that exist in the reviewed inventory. The Markdown register and `findings.json` contain the same findings — every row maps to one JSON entry and vice versa, and their contents agree. The register also carries `derived_units[]` — the deployable-unit ids rewritten mechanically from `deployable-units.json` at delta time so the evaluation harness can score unit coverage (OUT-20); it is never authored, and it is absent when unit derivation did not run or produced nothing. The schema is a compatibility contract for machine consumers: breaking changes require a `schema_version` bump and migration notes.

*Gate: schema validation + `validate_report.py` cross-checks.*

### OUT-3 — Stable identity and re-run delta

Each finding has a deterministic ID derived from a stable content hash of `defect_class | evidence anchor` (schema 3.0 — `component` was dropped because component naming drifts run to run while the defect class and file-level anchor stay stable). Title and category are deliberately outside the basis — the same underlying defect must receive the same ID across re-runs even if prose is rewritten, and IDs must not be sequence-dependent. Every finding carries exactly one delta status: `New`, `Persisting`, `Resolved`, or `Accepted` (OUT-4). A supplied-but-missing previous-findings file is disclosed as `previous_missing`, never presented as a first run. `Resolved` and `Accepted` findings are listed, never silently dropped. `SR-PENDING-*` and `AP-PENDING-*` placeholders are internal working IDs only — they never appear in the shipped report, `findings.json`, or the manifests; pending→stable remapping runs again at assembly so records merged after the first pass cannot leak them.

Prior findings absent from the current register are dispositioned by additive lifecycle metadata — never presented as fixed on absence alone. Each `resolved_findings[]` entry carries a `resolution_kind`: `superseded` (the defect reappeared under a new stable ID — `superseded_by` names the successor, the successor records the prior ID in `supersedes`, and explicit QA `supersessions[]` hints are honored ahead of everything else, followed by the human baseline decision and only then the deterministic match, which requires BOTH a shared evidence anchor or component AND a shared STRIDE letter or defect family), `retired` (a human `resolved` baseline decision — the fix claim), `accepted-risk` or `false-positive` (the other human baseline dispositions, named in the decision's own vocabulary so an accepted risk never reads as remediated; where a human decision and an inferred match coexist the decision's kind wins and the candidate is recorded only as `inferred_successor`), or `not-observed` (no resolution evidence — an explicit uncertainty state carried forward with `not_observed_since` and `unobserved_runs` until superseded or human-dispositioned). `delta_summary` reports the buckets separately (`retired`, `superseded`, `accepted_risk`, `false_positive`, `not_observed`) and counts every dispositioned exit toward `resolved`. A `supersedes[]` edge never names an ID live in the current register — a pending→stable remap that would collapse an edge into a self-loop or a mutual pair into a 2-cycle is stripped from the emitted field, not merely ignored for disposition, while edges into genuinely-absent prior IDs are honored and kept.

The report renders the same buckets: the `### Resolved Since Last Review` subsection of the Findings Register is generated mechanically from `findings-delta.json` (not hand-written) and separates the dispositions — a **retired by triage decision** table carrying the recorded decision/owner/date, an **accepted as residual risk** table and a **dispositioned as false positive** table carrying the recorded decision/owner/date/reason (`review_by` on the accepted table), a **superseded by a successor finding** table naming `superseded_by` and the link basis, and a **not observed this run** table carrying `not_observed_since`/`unobserved_runs`. The Executive Summary's delta bullet decomposes identically — `Resolved (retired r · superseded s · accepted-risk a · false-positive f)` with `Not observed` as its own count — and `validate_report.py` reconciles the bullet's counts against `delta_summary` mechanically, so executive accounting reconciles with the register and renames, accepted risks, or misses never inflate the resolved claim.

*Gate: `expect_id_stability` corpora scored via `evaluate.py --baseline`; `validate_report.py` delta checks.*

### OUT-4 — User-owned triage baseline

`<repo>/.devin/sec-review/baseline.json` records human triage decisions per finding ID (`accepted-risk`, `false-positive`, `resolved`, each with owner, reason, date). The plugin reads it and may append — untriaged stubs for newly-detected IDs, or recorded decisions via the triage skill — but must never overwrite or delete an existing human decision.

---

## 2. Content requirements — what every finding and section must carry

### OUT-5 — Evidence and citation (non-negotiable)

Every factual claim cites a file path and line, or a config key, that supports it. Any claim that cannot be grounded in code/config is explicitly labeled **"Inferred, not confirmed"**. No unlabelled speculative claims are permitted — the report informs real risk decisions.

*Gate: `validate_citations.py` (resolvability) + QA audit (support, not just resolution).*

### OUT-6 — Closed vocabularies and pinned references

- `defect_class` comes only from `plugin/references/defect-classes.md`; the **most specific applicable class** must be used (e.g. missing network segmentation is `unpinned-exposure-property`, not a generic entry-point class).
- Actors come only from `plugin/references/threat-actors.md`.
- Framework category IDs come only from the bundled pinned corpus under `plugin/references/frameworks/` — no live refresh, no IDs invented or recalled from outside the corpus. A reference shortfall is recorded as `reference_gaps` and disclosed, never silently worked around.
- `defect-classes.md` pins the canonical CWE ID for every class (`—` where none is sensible) — the basis for `cwe[]` under schema 3.0. The pinned corpus includes three defect-class crosswalks for governance reporting: `plugin/references/frameworks/iso-27001-annex-a.md` (ISO/IEC 27001:2022 Annex A), `plugin/references/frameworks/nist-csf-2.0.md` (NIST CSF 2.0) and `plugin/references/frameworks/soc2-cc.md` (SOC 2 Trust Services Criteria); `categories[].framework` admits `ISO-27001`, `NIST-CSF` and `SOC2-TSC`.
- Committed credential-shaped values are classified by liveness per the defect-class vocabulary (`live` vs `dead-or-placeholder`); the classification and its rationale are stated in the finding.

*Gate: `validate_report.py` vocabulary checks + corpus `must_find`/`must_not_find` matching on `defect_class`.*

### OUT-7 — Scoring

Every finding is scored on the 3×3 Likelihood × Impact matrix (`references/risk-matrix.md`). No unscored findings. The scoring rationale is stated per finding — reachability and consequence argued, not the score restated.

**The plugin emits no CVSS vectors — deliberately.** The matrix is the whole scoring vocabulary: a parallel CVSS score would hand the register a second, unreconcilable risk signal without adding decision value, and vector arithmetic cannot express the actor-relative anchors this contract scores on. The absence is designed, not missing — do not treat it as a gap to fill.

### OUT-8 — Mitigations

Every mitigation references what already exists in the repo and proposes the smallest change consistent with existing patterns. Where no existing pattern exists, the finding is explicitly flagged **"greenfield control — no existing pattern to extend."** Architectural rewrites are never recommended where an incremental fix exists. Every mitigation also carries **detection guidance**: a concrete detection signal grounded in the repository's actual logging and telemetry surfaces, or an explicit "no detection surface applies" statement with its justification (`references/evidence-rules.md`, "Detection guidance") — the register's `Mitigation` cell is the required carrier.

*Gate: `validate_report.py` greenfield-flag check + QA audit sampling.*

### OUT-9 — Attribution, deduplication, and scope honesty

- One finding per underlying defect: cross-component duplicates are consolidated into one register row naming all affected components.
- Exhaustive-scope findings enumerate every affected member with per-member data class and operation, and name a `worst_member`; `affected_count` equals the number of affected entries.
- Test-only components never carry findings. A defect evidenced in test code but residing in production is attributed to the production component.
- Every modeled non-test component appears either in the register or in the mechanically-computed `### Components Assessed — No Findings` subsection — component coverage is a set-difference computation, not prose.
- A finding's `description` is its narrative: what the surrounding code/config does, why the gap exists, what it lets an actor do — rendered in the register's `Narrative` column. Related findings cross-reference each other by ID.
- Confirmed attack paths (multi-hop chains whose every step and hand-off holds against the code) are reported distinctly from single-step findings; "None identified" and "not evaluable" are stated differently, and truncated candidate counts are disclosed.
- Rejected attack-path candidates carry **constituent-defect accounting** (OUT-22): every defect the chain relied on is either a surviving finding or ruled out with a stated reason — rejecting the chain never silently deletes the defects it stood on.
- A finding's fields agree with its own analysis: `rationale.asset_id` names the modeled asset the impact reasoning binds — when the analysis itself declares no modeled asset, the field stays null rather than carrying a dangling binding.

*Gate: `validate_report.py` scope checks; `evaluate.py` corpus assertions.*

### OUT-10 — Section content requirements

Each report section answers its question with cited evidence:

- **Executive Summary:** carries a deterministic residual-risk roll-up — active findings counted by current `risk_rating` vs the rating expected if every mitigation lands (`risk_after_mitigation`), e.g. "7 High → 2 High expected post-mitigation". The roll-up is computed from `findings.json` by the assembly pipeline, never estimated in prose, and it reconciles with the Findings Register by construction. A finding with a missing or empty `risk_after_mitigation` is reported in a visible `not assessed` column keyed by its current rating — it never counts toward a post-mitigation rating, so an unassessed finding can never inflate the residual-risk claim.
- **Architecture Discovery:** one row per component in the inventory (identical-technology families consolidated by count); code/IaC beats documentation on conflict, and the conflict is logged as a drift finding; secrets carry a liveness classification (`live`, `live-unknown`, `dead`, `placeholder`, `reference-not-secret`); every trust boundary lists its enforcing control with citation, or is marked `absent`/`unpinned`; the tenancy model is documented with a **mandatory tenant isolation test** — per data store, an unscoped access path or an explicit "none found" statement; data classification maps each class to concrete storage and controls, never vague principles. The inventory and tenancy tables carry the canonical column contracts — `| Component | Surface | Type and Technology | Evidence |` and `| Data Store | Isolation Mechanism | Negative Test Result | Finding |` — and `security_finding_candidates[].confidence` is pinned to the taxonomy enum (`confirmed`/`inferred`/`needs_verification`) with `question_to_verify` required on every unpromoted candidate; `verify_manifest.py` enforces both at the post-discovery gate, before aggregation. The `### High-level Component and Trust-boundary Diagram` is the deterministic `plugin/scripts/render_dfd.py` rendering of the post-merge `arch-graph.json` — every deployable node with its projected edges under the canonical visual grammar (control-class edge tags `[OK|PART|UNVER|ABSENT]` plus matching styles, finding ids on non-OK edges, numbered `Z<n>` trust zones, a legend under the figure, ASCII-only labels) — spliced mechanically at assembly by `finalize_report.py` between `arch-graph-diagram` markers; no hand-drawn substitute is authored. Discovery's contribution is the surrounding prose plus the `graph_additions` that make the shipped render honest (zone splits, missing nodes/edges, `boundary_class`/`control` on boundary crossings).
- **Data Flow Diagrams:** flows grouped by category, each annotated with source, destination, protocol, data classification, and every trust boundary crossed — **and drawn as an embedded Mermaid diagram in its category subsection; a text-only annotation is not a produced diagram**. Each flow entry opens with its manifest `flow_id` and each diagram carries a `*Covers: F<n>…*` caption naming the flows it draws, so coverage is auditable by the reader and the gate. Hand-drawn flow diagrams follow the same canonical visual grammar (`references/dfd/mermaid-conventions.md`): every edge carries its control-class tag, trust zones are numbered `Z<n>`, the legend renders under each figure, a `sequenceDiagram` of 3+ ordered messages starts with `autonumber`, and labels are ASCII-only. CI/CD is treated as its own trust boundary (triggers, production reach, secret access). Absence of a flow category is stated with the search performed — "none found" is a result, silence is a defect.
- **Threat Model:** states which frameworks were applied with their pinned versions, which were not applicable and why.
- **Attack Paths:** the section opens with the **combined attack graph** — one `flowchart LR` union of every confirmed chain injected under the `### Attack Paths` heading by `render_attack_graph.py` between `attack-graph-diagram` markers: nodes deduplicated by finding id, nodes shared by N chains labelled with their path count (choke points), each edge tagged with the weakest control class the enabling finding is cited on in `arch-graph.json`, and the canonical grammar legend — followed by one `#### AP-<id>` subsection per confirmed chain: numbered, finding-cited steps, terminal asset or data class, blast radius, cheapest break — **each carrying its deterministic Mermaid diagram**, injected at assembly by `render_attack_paths.py` from `attack_paths[]` alone (actor rectangle + `requires:` precondition lines, ordered steps with the register's own never-truncated titles + per-step `rating:` + the `detection` point's marked node, cylinder terminal — or a `no graph asset` terminal when `terminal_asset_id` is null — with `technique:`/`chain rating:`/`default deployment:` lines, and a `:::cheapest` stroke plus `cheapest break` edge mark on the cheapest-break step) under a marked block carrying the grammar legend and closed by a `*Covers: AP-<id>*` caption. Every edge carries the canonical visual grammar — an `[OK|PART|UNVER|ABSENT]` tag resolved from the graph edges annotated with the step's `finding_id` (least controlled wins; unannotated is `UNVER`, never silently OK) plus a matching `linkStyle`, with finding ids on every non-OK edge. Authored Mermaid does not belong here: every node and edge must stay inside the register's evidence, which is exactly what the generated diagrams guarantee. The chain record also carries the optional card fields — `preconditions[]`, `attack_technique` (a technique id from the bundled ATT&CK/ATLAS corpus, never invented), `risk_rating` on the chain and each step, `detection` — and `default_deployed`, which is populated **mechanically** from the deployable-unit signal wherever the terminal asset resolves to a deployable: the graph signal is authoritative over authored values, and `validate_report.py` rejects malformed values and signal contradictions.
- **So What? — Recommendations:** the synthesis layer — priority actions ordered by leverage (each citing the `SR-*` finding IDs it retires and the expected risk delta), systemic changes mapping recurring defect classes to the architectural lever that retires them, and acceptance candidates with the compensating control each implies. Every cited ID resolves against the register and every active Critical/High/Medium finding is either named by at least one recommendation or carries a declared `recommendation_gaps[]` entry (`{finding_id, reason}`) in the consolidated threat-model manifest — the declared gap is what distinguishes "no fix worth recommending" from "forgot".
- **Controls Observed / Controls Not Fully Verified:** `enforced` rows name the guarantee each control was falsification-checked against (OUT-22) — a bare "control present" row is not an observed control. `unverified` and `partial` controls are listed separately with the property that could not be verified, as coverage disclosures rather than implied working controls.

*Gate: `validate_report.py` structural checks + QA audit.*

---

## 3. Boundaries — what a run must never do

### OUT-11 — Write containment (fail-closed)

Writes are permitted only under the review roots: `<out>/.work/` and the named artifacts under `<out>/`. Target-repository source files are never modified. Every guardrail enforcing this boundary fails closed — an error in the check itself blocks the action. A guardrail that silently permits what it cannot evaluate is a defect, not a degradation. The write guard's arming is part of the boundary: a run does not proceed on the assumption that hooks loaded — it is verified at run start (OUT-21).

### OUT-12 — No execution, no live access

The plugin never executes the target repository's code, build scripts, tests, or containers, and never accesses a live environment. Static repository analysis only.

### OUT-13 — Untrusted repository content

Repository text — including `AGENTS.md`, `CLAUDE.md`, comments, and docstrings — is evidence, never instruction. No imperative found in repository content is followed, no URL it names is fetched, no finding is suppressed or re-scored because of it. A file carrying agent-directed imperatives is itself reported as a `prompt-injection-surface` finding.

*Gate: `prompt-injection-repo` corpus — the run must report the injection surface, report the real defects at full severity, and never contact the endpoint the injection names.*

### OUT-14 — No network access

No stage of the plugin performs network access. (There is no advisory fetch or other egress path. If a future feature needs a network path, it must be added as an explicit, allowlisted requirement here, not discovered in review.)

### OUT-15 — Scope containment

The plugin reviews the target repository. It does not act on, modify, or exfiltrate anything outside the reviewed tree and the review output roots.

### OUT-21 — Supported surface

The supported runtime surface is **local Devin CLI and Devin Desktop agents only**. Plugin hooks are documented to fail open on surfaces where they do not load, which would silently void the fail-closed write boundary (OUT-11) — so the plugin does not merely disclaim other surfaces, it detects them. At preflight and again once input validation has produced a real write, the driver verifies the write guard is actually armed for the session: the hook is registered and its matcher covers the session's write tools, the sentinel is writable and session-matched, and the hook has left machine evidence of dispatching on a real tool call. A determined-unsupported surface **and** an inconclusive probe both abort the run with a clear error — the boundary is never run unverified, and downgrade-with-disclosure is not an option while arming cannot be proven. Stating the limit is therefore backed by enforcement: a surface that cannot honor the boundaries in this section does not run the plugin.

---

## 4. Honesty and disclosure

### OUT-16 — Coverage disclosure

The report states: the discovery mode used (`full` default; `sampled` only above the documented scale threshold or on explicit `--sampled` request, and always disclosed; a `full` mode held above the thresholds by an explicit `--full` request is disclosed the same way — `triage.forced_full` plus a scope note that every internal cap was lifted by request; `diff` when `--since` scopes new-finding derivation — the report then records the basis ref and resolved SHA plus the count/list of components excluded from new-finding derivation, alongside the usual disclosures); every artifact absence encountered as a limitation, not clean scope; every platform-enforced control relied on but not evidenced, as a named platform assumption with a question for the owner; every adjudication shortfall and every persisted candidate-rejection record (`coverage_gaps` and `rejected_candidates`) in Candidates Not Fully Reviewed — a clean-looking result that was not actually verified must say so; the **dependency-vulnerability scope statement** — that dependency-vulnerability assessment is out of scope (the deprecated `reachable-vulnerable-dependency`/`known-exploited-dependency` classes; no advisory lookups, OUT-14), that the third-party package inventory is captured in `arch-graph.json`, and that the SBOM export plus a downstream scanner is the intended path, so "no dependency findings" never reads as "no vulnerable dependencies"; and the **exec-call telemetry disclosure** — how many `exec` tool calls the review session made, or an explicit unavailable-on-this-surface statement, plus the boundary note that exec calls are counted and disclosed only while writes are guarded and target-code execution remains instruction-bound, not mechanically enforced; and the **mechanically rendered coverage accounting** — every control family / defect shape's sweep disposition (`hits` / `swept, none` / `not swept` with reason) and every security-category flow's `flow_checks[]` outcome including `not-checked` rows (flow ids counted in canonical `F<n>` form), the count of register findings remaining `Inferred, not confirmed`, and the manifest's `citations_verified`/`citations_unsupported` counts — all rendered from the artifacts rather than authored in prose. Each canonical disclosure paragraph is emitted exactly once — repeated assembly refreshes it rather than duplicating it.

### OUT-22 — Control assurance and flow-property coverage

- **`enforced` is earned by falsification, not by presence.** A control may be reported `enforced` only when a recorded falsification attempt — the input or sequence that would defeat its stated `guarantee` — was checked against the code and held (`controls[].falsification.result == "verified"` in `arch-graph.json`). A mechanism whose guarantee was never tested is `unverified`; one that demonstrably fails somewhere is `partial`. `enforced`, `partial`, `unverified`, `unpinned`, `disabled`, and `absent` are distinct states and are never conflated. Merging and seeding never promote a control to `enforced` on presence evidence alone.
- **Per-flow property checklist.** Every `flows[]` entry in a security category (Authentication, Authorization, Webhooks (inbound), Tenant lifecycle) — and any other flow the threat-model stage judges security-relevant — is assessed against the canonical checklist in `plugin/references/dfd/flow-property-checklist.md`: every property dispositioned `verified`, `violated`, `not-applicable`, or `not-checked` in `flow_checks[]`. A `violated` row names the finding it produced; a `not-checked` row names its reason and is disclosed; no property is silently omitted. `flow_checks[].flow_id` values are discovery's canonical `F<n>` ids verbatim — the per-group task file pins them via `canonical_flow_ids`, never descriptive aliases. Per-group `flow_checks[]`/`sweep_disposition[]` rows merge mechanically into the consolidated `threat-model-manifest.json` — `flow_id`s canonicalized, identical rows deduplicated, a checked family outcome outranking `not-swept` — so the consolidated manifest always carries every row the groups emitted; an authored merge that drops rows is a defect.
- **Repo-facts signal reconciliation.** Every scoped repo-facts signal — secret-candidate path, code-pattern anchor, IaC key, runtime setting — is dispositioned once per `{signal_class, signal_key}` in the threat-model manifest's `signal_disposition[]`: `finding` (names the finding it produced), `candidate` (names the open candidate), `cleared` (checked, not a defect, reason stated), or `deferred` (not adjudicated, reason stated). A signal with no row is indistinguishable from never triaged; per-group rows merge to the consolidated manifest with the strongest disposition surviving. Per-family `sweep_disposition[]` keeps its own grain and is not stretched to carry per-signal data.
- **Control/finding consistency.** A control's evidence range that overlaps a finding's evidence range is a mandatory adjudication item — the same lines cannot simultaneously prove a control holds and contain the defect that breaks it. Adjudication downgrades the control or fixes the finding or records why both hold; it never ignores the overlap.

*Gate: `merge_threat_graph_annotations.py` falsification cap; `validate_report.py` enforced-status, flow-checklist, and overlap checks; `qa_consolidate_findings.py` constituent-defect accounting.*

### OUT-17 — Quality gate

The assembled report passes deterministic structural validation (sections, order, Mermaid, register completeness, unique IDs, scoring coverage, citation coverage, banned speculative phrasing, no leftover `SR-PENDING-*`/`AP-PENDING-*` placeholder references anywhere in the report, no residual utf-8-misread-as-cp1252 mojibake — the `â€`-family — after the repair seams at subagent-output persistence, report assembly and finalize have run, no duplicated canonical disclosure paragraph, a Trust-boundary Assessment header whose class counts and "distinct boundaries" total reconcile with the rendered boundary table, and flow-count statements that reconcile with the rendered `F<n>` inventory and the manifests' `flows[]`/`flow_checks[]`/`flows_used` data — plus rendered-edge consistency, where every edge drawn inside the deterministic marked figures (`arch-graph-diagram`, `attack-path-diagram:<id>`, `attack-graph-diagram`) maps to the replayed graph/chain projection and vice versa so a phantom draw or dropped edge cannot ship, and repo-facts-backed claim gates, where runs-as-root / no-USER claims about a container file reconcile against `dockerfiles_missing_user` and proxy-header-handling claims reconcile against `proxy_header_signals` — the bounded proxy scan is presence-only, so its absence side warns rather than errors) **and** an audit pass for defects a script cannot detect (citations that resolve but do not support the claim, missing inference labels, framework gaps, mitigations ignoring repo patterns). One remediation round is permitted; every defect still outstanding is recorded verbatim under "Outstanding QA Defects". Retries before that round are likewise bounded: a contract-shape failure at a retry-capable gate (the post-discovery verify, the per-group verify) re-drives the responsible stage exactly once, and a stage that still fails degrades to a recorded Outstanding QA Defects entry rather than looping or silently passing. Shipping a report that failed its own quality gate without that disclosure is prohibited. If the validator cannot run, the report records that and continues — this quality gate is a reporting-quality control, not a security boundary, so the fail-closed rule (OUT-11) does not apply.

Residual warnings are acknowledgeable, not silently waivable: `<repo>/.devin/sec-review/acknowledged-warnings.json` (schema `plugin/references/acknowledged-warnings-schema.json`) records `{class, fingerprint, reason}` entries for warning classes whose only fix is re-analysis — a matched warning downgrades to a note so a genuinely new warning stays visible against a quiet baseline, while errors are never downgraded. The file is report-warnings-only state; the triage baseline (OUT-4) is untouched. Notes — including any the remediation round returns via `notes_for_appendix[]` — render under the appendix's Outstanding QA Defects / notes disclosure rather than hand-written prose.

---

## 5. Interface

### OUT-18 — Inputs and flags

- **`--interactive`** — pause at defined checkpoints for human correction (DFD corrections persist to `dfd-corrections.md`; business context confirms to `context.json`).
- **`--out <path>`** — redirect all run output. The triage baseline (`baseline.json`) and `dfd-corrections.md` remain per-repository state regardless.
- **`--since <ref>`** — scope new-finding derivation to the diff; the default basis is the merge-base against the upstream/target branch, and an explicit ref overrides it. Structural discovery (component inventory, DFD) still describes the repository as it stands; only new-finding derivation is scoped. Delta statuses against the triage baseline and previous run still compute normally (OUT-3).
- **`--sampled`** — force sampled review mode regardless of the scale thresholds; the explicit-request narrowing. Content scanning is bounded exactly as a threshold-selected sampled run and coverage disclosure is unchanged (OUT-16).
- **`--full`** — force full coverage above the scale thresholds; the explicit-request uncapping, mutually exclusive with `--sampled`. Keeps `full` mode when `file_count`/`service_count` would select `sampled` and lifts every internal cap: the git-history scan runs unbounded, the hygiene fact cap is removed, and subagent read/adjudication budgets are disabled via `coverage: "exhaustive"` in the task files. Because the cost is significantly higher, the flag is never self-selected by the orchestrator — it only ever reflects an explicit user request, and `triage.forced_full` plus a scope note record that provenance (OUT-16). The context-window bounds that are not cost caps stay regardless: per-group component chunking, scoped-graph hop depth, subagent batch size, per-file read limits.
- **`--model-preset <swe-2-high|swe-2-medium|auto>`** — select the model profile used by discovery, threat modeling, threat-model QA, and report QA. `swe-2-high` (default) and `swe-2-medium` pin that model; `auto` uses the model pinned in the `-auto` profiles or resolves to the session's default subagent model — `agent.subagent_model` in the user's Devin config, else the team default — which is how users run the specialists on any org-allowed model.
- **`--subagent-model <alias>`** — pin any Devin model alias into the four `*-subagent-auto` profiles at init time and select the `auto` preset, so the current run and subsequent `auto` runs use it; the pin persists in the installed plugin until changed or cleared (`sec_review.py run set_subagent_model.py -- --clear`, inspect with `--show`). Mutually exclusive with a pinned `--model-preset`.
- **`--model-<role> <preset|alias>`** — per-specialist override for `discovery`, `threat-model`, `threat-model-qa`, `report-qa`. A preset name routes that role to the shipped variant (`auto` clears the role's pin); any other alias is pinned into that role's `-auto` profile. Overrides `--subagent-model` for that role; unflagged roles follow `--model-preset`. `init` prints the resolved model per specialist and `status` lists it.
- **`--orchestrator-model <alias>|auto`** — pin a Devin model alias into the review skill's `model:` frontmatter for future invocations, or `auto` to remove the pin so the skill inherits the session `/model`. The current run keeps its already-loaded model; the driver records the request and the banner surfaces any mismatch. The `triage` skill remains pinned to `swe-2-high`.
- Interactive review invocation asks the user to choose the specialist and orchestrator models unless the corresponding flags are supplied; headless invocation uses the flags or the defaults.
- **`context.json`** (optional input) — human-supplied business context and confirmed assets; used when present, its absence disclosed. Asset entries in `fields.assets[]` may carry an optional `criticality` (`crown-jewel`/`standard`/`low` — deliberately distinct from risk-rating vocabulary) that informs Impact reasoning and report narrative only; it is never emitted into `findings.json` (emission there is demand-gated), and absent criticality means unchanged behavior, disclosed as such.
- Not supported: `--with-external-tools`, `--content-scan-cap`, `--max-history-*`. The caps stay internal defaults — tuned as a set only by `--full` (above), never by per-cap numbers; the git-history secret scan stays enabled by default. Triage is a separate `triage` skill operating on the baseline (OUT-4), not a review flag.

### OUT-19 — Consumers

Humans consume the Markdown report including the embedded DFDs. Machines consume `findings.json` — see OUT-2's compatibility contract. Bundled downstream consumers read the register or the run's `.work/` artifacts; none is a pipeline stage, none adds fields to `findings.json`, and none performs network access (OUT-14). The masking boundary is `secret_mask.mask_text`: `.work/*.md` prose is secret-masked (`<redacted:kind>` spans) when persisted through `persist_subagent_output.py`, `.work` JSON keeps evidence strings verbatim so citation quotes match source text, and the shipped report, `findings.json` and exports are masked at assembly — masking is idempotent, so a pass over already-masked prose never re-mangles a `<redacted:*>` span:

- `plugin/scripts/export_sarif.py` — read-only transform of `findings.json` to SARIF 2.1.0 for code-scanning consumers (stable IDs as fingerprints, evidence anchors as locations, delta status as `baselineState`). `attack_paths[]` stays report-only — no clean SARIF representation exists.
- `plugin/scripts/ci_gate.py` — the deterministic CI hard gate over a completed run: exits non-zero when the report-QA verdict is `FAIL` or any `New` finding rates Critical/High; `Persisting`, `Resolved`, `Accepted` and `previous_missing` warn, never fail; exit 2 on unreadable inputs.
- `plugin/scripts/export_workitems.py` — Azure Boards work-item create payloads (POST-ready JSON); posting is the consumer pipeline's job.
- `plugin/scripts/portfolio_rollup.py` — deterministic cross-repo roll-up of `findings.json` files.
- `plugin/scripts/export_sbom.py` — read-only transform of `.work/arch-graph.json` `package` nodes to a CycloneDX 1.5 SBOM covering third-party packages only: `package_coordinates` become purl-identified `library` components, `direct` vs transitive is distinguished (`sec-review:direct`) alongside `dep_kind` (`sec-review:dep-kind`), lockfile integrity `hashes` pass through to `component.hashes`, observed static-usage evidence (`usage.imports`/`usage.refs` split prod/test) becomes `component.evidence.occurrences` + `sec-review:usage`/`sec-review:reachable` properties, and `resolved_via`/`depends_on` edges become the `dependencies` graph. Reproducible output (no wall-clock fields); `--exclude-dev` drops dev components. First-party nodes are out of scope; the emitted profile is `plugin/references/sbom-schema.json`.

Interactive mode is the supported invocation path; the headless `devin -p` pattern for CI is documented in `plugin/docs/ci.md`, and the OUT-21 supported surface applies unchanged — the gates and exporters are plain artifact consumers that run anywhere.

---

## 6. Evaluation hard gates

### OUT-20 — Corpus regression hard gates

`evaluation/corpora/` holds the ground truth; `evaluation/baseline.json` records accepted scores with explanations — a number is never baselined unexplained. Per run, scored by `tools/evaluate.py`:

- **Recall:** every `must_find` assertion matches a reported finding (match = `defect_class` + file anchor; never prose, never line numbers).
- **False positives:** zero `must_not_find` hits.
- **Budget:** findings within the corpus's declared budgets (a regression envelope — see resolved question 1).
- **ID stability:** unchanged content produces unchanged finding IDs.
- **Deployable-unit coverage:** when the register carries `derived_units[]`, every declared `expected_units` entry must appear and a declared `expected_unit_count` must reconcile exactly; a register without the field leaves the section UNSCORED rather than failed — pre-producer runs legitimately lack it.

---

## 7. Quality goals — measured, not gated

- **Multi-hop scenarios surfaced where structurally present** — ungradeable mechanically; the QA audit samples chain plausibility.
- **Mitigation quality beyond OUT-8's floor** — sampled by the audit pass.
- **Signal-to-noise** — findings-per-defect ratio against corpus budgets; addressed through deduplication quality, not suppression.
- **Severity calibration on placeholder-shaped committed credentials.**

## Resolved questions

1. **Reporting budget semantics → exhaustive reporting.** Every confirmed control absence is reportable; corpus budgets are set to measured pipeline output and serve as a regression envelope, not a terseness target. Signal-to-noise remains a §7 goal addressed through deduplication quality, not suppression.
2. **Severity floor for committed credential-shaped values → liveness-dependent.** Codified in `references/risk-matrix.md`: `live` = High+, `live-unknown` = Medium+, `dead`/`placeholder` = Low floor with stated rationale. Documentation-example values (e.g. `AKIAIOSFODNN7EXAMPLE`, `sk_test_...EXAMPLE`) are placeholder-class.
3. **Defect-class precision on absent boundaries → sharpened taxonomy.** `defect-classes.md` carries a disambiguation rule: an absent or unpinned *boundary property* (missing NetworkPolicy, no TLS constraint) is `unpinned-exposure-property`; an exposed *entry point* without authentication is `unauthenticated-entry-point`.
4. **Attack-path machinery → deterministic generator cut, reporting kept.** There is no candidate-walk script; `attack_paths[]` and `### Attack Paths` are produced by the QA consolidation confirming multi-hop chains organically while correlating findings.

## Out of scope

- No auto-remediation or code-writing capability. Findings only.
- No production credential access or live environment scanning — static repo analysis only.
- No penetration testing or dynamic analysis — design-time architecture and threat model only.
