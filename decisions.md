# Security Architecture Review Plugin — Design Decisions

## Scope

- **Target platform:** Devin CLI plugin (`.devin-plugin/` manifest, `skills/`, `agents/`, `references/`, `scripts/`, `hooks.json`).
- **Plugin root:** `plugin/` inside this repository — see the directory-split decision below.
- **Current version:** `0.12.0`.

## Decisions Taken

### 1. Architecture

**Requirements are outcome-based; mechanism lives here.**
`security-architecture-review-plugin-requirements.md` specifies what the
plugin must produce (`OUT-1`…`OUT-21`), each requirement naming its enforcing
check. Pipeline topology, agent roster, script names and model tiers are
deliberately *not* contract — they are recorded here so the requirements doc
can stay stable while the implementation evolves. Requirement references in
code and docs use the `OUT-*` numbers.

**Driver state machine + thin orchestrator.** `scripts/sec_review.py` is the
single entry point: `init`/`next`/`done`/`status`/`run`/`scripts` subcommands
emit typed actions (`run_script`, `call_subagent`, `call_subagents`,
`ask_user`, `write_files`, `remediate`, `abort`, `done`) that
`skills/review/SKILL.md` executes as a thin loop. All state lives in
`driver-state.json` plus artifact probes, so `next` is idempotent and an
interrupted run resumes for free. `call_subagents` is batched at 8 calls per
action (`SUBAGENT_BATCH`) — a single oversized action can stall a run.
Recovery is driver-detected: missing subagent output triggers
`persist_subagent_output` recovery, starved groups get one retry then a
recorded `coverage_gaps` note, a missing consolidated `findings.json` gets
the `qa_consolidate` fallback, and report edits get exactly one
re-assemble/re-validate pass. `on_fail` semantics: `"abort"` aborts only on
missing `required_writes`, not on non-zero exit — a script's exit code is
signal, the artifact check is the hard gate.

**Four-subagent roster.** `discovery-subagent` produces Architecture
Discovery and Data Flow Diagrams in one job (merged — a separate DFD pass
re-read the same evidence); `threat-model-subagent` runs per component group
in batches; `threat-model-qa-subagent` consolidates — deduplication,
correlation, attack-path confirmation and register production are its
judgment calls; `report-qa-subagent` audits the assembled report for
defects scripts cannot detect. A one-component group skips the aggregate →
QA-consolidate tail (single-group fast path). Model tiers are set in the
agent profiles' `model` fields; the orchestrator must not override them or
skip steps. `init` records `DEVIN_MODEL` as `orchestrator_model` and warns on
weak tiers — the skill declares its own `model`, but an explicit session model
choice can supersede it, so the plugin detects and surfaces rather than
pretending to enforce.

**Context economy: manifests and section files, never sections in context.**
Each subagent writes its own Markdown section file *and* a machine-readable
manifest JSON, then returns only the manifest. The orchestrator never holds
full section text — assembly streams files (`assemble_report.py`), and
returning whole sections in a subagent's reply can exhaust orchestrator
context while preserving least-privilege on paper. `verify_manifest.py
--repair` fills keys the subagent's reply claimed but its file lacked.

**Deterministic spine; models own judgment.** Scripts perform every
mechanical check and every repair that can be proven: `verify_threat_groups.py`
backfills `reachable_by` from `graph-annotations.json` actors, rebuilds
empty register tables from `findings.json`, and backfills manifest keys
fixed by the `threat-groups/<name>/` layout (`section_file`,
`manifest_file`, `findings_file`, and `findings_total` once
`findings.json` parses) — a live run once exited 1 on a missing
`manifest_file` the verifier could derive itself; in `--merged-section`
mode it checks the consolidated register, not frozen group artifacts.
`link_tenancy_findings.py` matches summary rows to manifest entries by
`data_store` name (index-matching silently mis-assigns when the subagent's
table and manifest drift). `repair_citations.py` runs twice: on the
pre-delta `findings.json`, and again in place on `findings-delta.json`
after `findings_state.py` (and after its triage rerun) — the delta merge
carries prior findings' prose verbatim (carried-forward `findings[]` on
diff runs, plus `resolved_findings[]`, which the script also repairs), so
stale basenames and ambiguous citations would otherwise ship forever.
Its multi-candidate resolution prefers literal structure over name
heuristics — partial-path suffix match, then deepest shared directory
with resolved sibling evidence, then component-name scoring as last
resort (a live run resolved `routes/auth.ts` to the wrong same-basename
file when a "frontend" substring beat the `routes/` hint) — and repairs
every citation-bearing field (`evidence[].reference`, `title`,
`description`, `verification`, `rationale.likelihood`/`impact`,
`detection.signal`/`justification`, `mitigation.recommendation`, and
`mitigation.existing_pattern`, which is never nulled on failure).
`validate_report.py` exits 0 on warnings-only,
tolerates `path:#key` citation shapes, and uses an escape/code-span-aware
cell splitter that `finalize_report.py` shares when normalizing table rows
to header width. `qa_consolidate_findings.py` nulls dangling
`asset_id`/`terminal_asset_id` and fuses strictly-identical duplicates;
`aggregate_threat_groups.py` emits `duplicate_clusters` so the QA subagent
adjudicates *near*-duplicates — mechanical merge stops at provable
identity, everything else is a human-readable candidate. Every `git`
invocation carries `-c safe.directory` (roaming-profile ownership
mismatches silently degraded grouping). The principle: models keep
missing required fields; scripts heal what is provable and flag what is not.

**Bundled pinned framework corpus.** Framework content lives under
`references/frameworks/`, each file carrying a pinned version, retrieval
date and `review-by` date. No live fetch of framework material —
reproducibility beats currency, at the cost of a declared periodic refresh
obligation; `tools/validate-sec-review-plugin.py` warns when a `review-by`
date has passed and `plugin/docs/extending.md` carries the refresh
checklist. `defect_class` and `reachable_by` actors come only from the
closed vocabularies (`references/defect-classes.md`,
`references/threat-actors.md`); reference shortfalls are reported as
`reference_gaps`, never worked around silently.

**Stable finding IDs; user-owned triage baseline.** Finding IDs are a content
hash of `defect_class | evidence[0] anchor` — title and category are
excluded so prose rewrites do not move IDs, and `component` was dropped in
schema 3.0 because component naming drifts run to run (evaluation measured
~7% ID stability under the earlier `component | defect_class | anchor`
basis). `evidence[0]` is load-bearing: evidence order determines the
anchor, and an order-independent anchor would invalidate every existing ID
and triage decision. Subagents emit `SR-PENDING-*` placeholders;
`findings_state.py` is the sole ID authority and recomputes
deterministically. `baseline.json` records human triage decisions
(`accepted-risk`/`false-positive`/`resolved`) which the plugin reads and
appends to but never overwrites. `migrate_baseline.py` bridges triage
baselines written under earlier ID-basis schemas (v1→v2, and v2→v3 by
default).

**Attack paths are confirmed organically, not generated.** There is no
deterministic candidate-walk machinery — `attack_paths[]` and
`### Attack Paths` are produced by the threat-model QA subagent confirming
multi-hop chains while correlating findings, and rejected candidates are
reported itemized so silence is distinguishable from "none evaluated".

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
overwrites human-confirmed fields), `--out`, and `--since [<ref>]` —
diff-scoped review where new-finding derivation covers only the files
changed since the merge-base of `<ref>` (or the upstream branch when no
ref is given; fail-closed when unresolvable, local refs only). Structural
discovery still covers the whole repository; previous findings outside the
diff carry forward rather than being reported `Resolved`. Repo scale
triage defaults to `full`; `sampled` mode is allowed only above the
documented threshold and is always disclosed.

**Corpus evaluation hard gate.** `evaluation/corpora/` holds synthetic repos
with planted ground truth; `tools/evaluate.py` scores recall, false
positives, budgets and ID stability against `evaluation/baseline.json` —
a number is never baselined unexplained. `scout_repo.py` seeds the
architecture graph from manifests and lockfiles (npm, pnpm, Cargo, and
workspace detectors); a repo shape it cannot parse produces a sparse graph
that downstream steps compensate for, not a failure.
`tools/measure_id_stability.py` re-bases stored findings through
`findings_state.py` and compares recomputed ID sets — the method used to
re-measure ID stability after the schema-3.0 basis change without re-running
the pipeline (a basis-level measurement, not a substitute for fresh runs).

**Repository layout.** The shippable plugin lives in `plugin/`; everything
else at the root (`decisions.md`, requirements, `CHANGELOG.md`,
`evaluation/`, `tools/`, `tests/`, `AGENTS.md`) is development-only and
must never ship — `devin plugins install` checks out the tree verbatim, so
keeping dev material out of `plugin/` is what keeps it out of installs.

**Removed machinery** (each absence is deliberate, not missing): the
attack-chain candidate generator; the dependency-advisory fetch and the
controlled-egress allowlist that guarded it; external-tool result ingest;
the session-archive subsystem; the `PostToolUse` exec-audit hook
(declarative-only, could not enforce); and the `--triage`,
`--with-external-tools`, `--content-scan-cap`, `--max-history-*` flags.
The sentinel-file mechanism survives as the write guard's per-run
activation signal — armed by `preflight.py`, enforced by `hook_guard.py` —
not for interactive checkpoints, which run on driver state.

### 2. Canonical vocabulary

**Terminology pinning.** Two pairs of terms were colliding in prose. The
canonical terms are: **triage baseline** for the user-owned triage-decisions
file (`<repo>/.devin/sec-review/baseline.json`, consumed by
`findings_state.py`) versus **evaluation baseline** for the accepted corpus
scores in `evaluation/baseline.json`; and **hard gate** for CI-failing
checks (the corpus regression checks, `tools/ci.py`) versus **quality gate**
for OUT-17's fail-soft reporting gate (`validate_report.py` + the
report-qa audit). Pinned across the requirements doc, this file,
`plugin/docs/`, `plugin/skills/` and `evaluation/README.md`.

### 3. Diff scope and the triage write path

`--since` resolution lives in `preflight.py` because it already runs the
repo's git probes, already computes `mode`, and is the fail-closed gate —
an unresolvable basis must stop the run there, not degrade to `full`
downstream. `preflight.py` writes `.work/diff-scope.json`; `group_components.py`
drops a group only when every member's `root_path` provably misses the
changed-file set (unmapped components conservatively keep their group in
scope), and `findings_state.py --diff-scope` keeps OUT-3 honest: candidates
anchored entirely outside the diff are not emitted as `New`, and previous
findings outside the diff carry forward as `Persisting`/`Accepted` rather
than `Resolved`. `findings.json` gains no fields; `review.mode` gains the
`diff` enum value. `diff_graph.py` produces the arch-graph drift report
(`arch-graph-diff.json`/`.md`) at Step 2c — it compares graph snapshots,
not file diffs, and surfaces removed/weakened controls in the Executive
Summary.

`scripts/record_decision.py` is the single mechanism for recording a
decision into the user-owned triage baseline: the `triage` skill routes
both its interactive walk and its scripted `--id/--decision/…` mode
through it. The script appends a new entry or completes an untriaged stub
in place, refuses any id already carrying a recognized decision, and
refuses an entry whose decision value `findings_state.py` would not index
(a malformed human edit is fixed by hand, not silently overwritten).
`--replace` exists only so an interactive retry loop can correct its own
mistake through the audited path; it prints what it replaced. OUT-18's
"not supported" list omits `--triage` accordingly — triage is a skill over
the baseline, not a review flag.

### 4. Findings schema 3.0

`findings.json` is `schema_version` `3.0`. The stable finding-ID basis is
`defect_class` + file-level evidence anchor (component dropped — naming
drifts run to run); findings sharing a (defect_class, anchor) pair get
deterministic salts — sorted by normalized component, then title — so the
same recurring set produces the same IDs regardless of register order.
Findings carry optional `risk_after_mitigation`, `cwe[]` and `verification`;
the register carries optional top-level `derived_units[]` and
`blast_radius[]`. `defect-classes.md` pins the canonical CWE per class —
the basis for `cwe[]`, required-when-mapped — and the
`references/frameworks/` defect-class crosswalks map each class to the
framework control it defeats for governance reporting:
`iso-27001-annex-a.md` (ISO/IEC 27001:2022 Annex A), `nist-csf-2.0.md`
(NIST CSF 2.0 subcategories) and `soc2-cc.md` (SOC 2 Trust Services
Criteria, 2017 with 2022 points of focus). `categories[].framework` admits
`ISO-27001`, `NIST-CSF` and `SOC2-TSC`, and `validate_report.py`'s
`FRAMEWORK_SOURCES` now checks cited IDs against all three corpora
(ISO-27001 was previously enum-admitted but unchecked).
`migrate_baseline.py` bridges v2 triage baselines to v3 IDs via a bridge
findings.json (`--to`, default `v3`); underivable entries carry forward
verbatim, marked `legacy`, never dropped (OUT-4).
`references/frameworks/owasp-asvs.md` pins OWASP ASVS 5.0.0 as a
defect-class → verification-requirement subset: each class maps to the
requirement whose satisfaction verifies the remediation, cited in
`verification` prose as `ASVS v5.0.0-<chapter>.<section>.<requirement>` — a
different attachment point from the governance crosswalks, so no
`categories[].framework` enum entry and no `FRAMEWORK_SOURCES` row.

### 5. Downstream consumers

Five bundled consumers read `findings.json`, the report, or the run's
`.work/` artifacts; none is a pipeline stage and none performs network
access (OUT-14):

- `export_sarif.py` — read-only transform of `findings.json` to SARIF
  2.1.0: stable IDs as `partialFingerprints`, evidence anchors as
  `locations`/`relatedLocations`, risk ratings as `level`s, CWE ids as
  tags/taxa, delta status as `baselineState` (`New`→`new`,
  `Persisting`→`unchanged`, `Resolved`→`absent`; `Accepted` additionally
  gets an external `accepted` suppression). `attack_paths[]` stays
  report-only — a multi-hop chain has no clean SARIF representation.
- `ci_gate.py` — the deterministic CI hard gate: exit 1 on a report-QA
  `FAIL` verdict (read from `.work/report-qa-response.txt`'s `- verdict:`
  line or the report's Outstanding QA Defects block) or any `New` finding
  rated Critical/High; `Persisting`/`Resolved`/`Accepted`/`previous_missing`
  warn, never fail; exit 2 on unreadable inputs. An absent verdict source
  warns rather than fails — OUT-17's quality gate is fail-soft, the
  new-Critical/High scan is the hard gate. `docs/ci.md` bounds the review
  run itself to local CLI/Desktop (OUT-21) — only the artifact consumers
  are pipeline-portable.
- `export_workitems.py` — Azure Boards work-item create payloads
  (`fields` objects for `wit/workitems/$Bug?api-version=7.1`), emit-only:
  posting is the consumer pipeline's job. Dedup follows the same boundary —
  the stable `SR-<id>` is stated per payload (tag plus
  `sec-review.FindingId`) so a consumer can query-then-create. Defaults
  exclude `Resolved`/`Accepted` findings; `--status-filter`/`--min-risk`
  override.
- `portfolio_rollup.py` — deterministic cross-repo roll-up of
  `findings.json` files (explicit paths or `--dir` discovery), keyed on
  `review.repo_name`/`session_id` and sorted for stable diffs; writes
  `portfolio.json` and stops.
- `export_sbom.py` — read-only transform of `.work/arch-graph.json`
  `package` nodes to a CycloneDX 1.5 SBOM of third-party packages only:
  `package_coordinates` become purl-identified `library` components
  (ecosystem→purl-type map covering npm/PyPI/Maven/NuGet/Go/crates.io/
  RubyGems/Packagist; unmapped ecosystems emit without a `purl`),
  `direct` vs transitive rides on `sec-review:direct`, and `resolved_via`
  chains plus package→package `depends_on` edges become the
  `dependencies` graph. Deterministic per input (sorted components and
  edges, no wall-clock reads, no `serialNumber`); first-party nodes are
  out of scope. Profile documented in `references/sbom-schema.json`;
  OUT-19 names it the fifth bundled consumer.

### 6. Dependency-vulnerability disclosure

Every report's Coverage and Limitations must state that
dependency-vulnerability assessment is out of scope — the deprecated
`reachable-vulnerable-dependency`/`known-exploited-dependency` classes have
no advisory feed behind them (OUT-14) — that the third-party package
inventory is captured in `arch-graph.json` (`package` nodes'
`package_coordinates`), and that the SBOM export plus a downstream scanner
is the intended path, so "no dependency findings" never reads as "no
vulnerable dependencies". The canonical wording lives in
`references/report-template.md` and is mirrored into the driver's
`appendix.md` write spec, the review skill's Appendix instructions, the
report-qa pair's audit checklist, and evidence-rules' scope-honesty list.
`validate_report.py` fails a report whose Coverage and Limitations
subsection lacks the elements — same severity class as the
`previous_missing` disclosure check. No schema or OUT-* contract change:
disclosure wording only (ROADMAP W1.3).

### 7. Asset criticality (0.2.0 W2.2)

`context.json` `fields.assets[]` entries accept an optional `criticality`
with the closed enum `crown-jewel | standard | low` — deliberately not
`high`/`medium`/`low`, which already mean risk ratings in
`references/risk-matrix.md`. The label is human-declared business
judgment: `validate_user_inputs.py` enforces the enum at Step 0,
`identify_assets.py` propagates only valid values from *context* assets
onto `arch-graph.json` `assets[]` (discovery-proposed and inferred assets
can never self-declare it — the script drops and records invalid values in
its stats output rather than propagating them), and
`scope_graph.py`'s wholesale asset copy carries it into per-group scoped
graphs unchanged. The threat-model and QA passes consume it as prose input
to Impact reasoning — crown-jewel may justify a one-band Impact increase
with a stated business reason, low a one-band decrease only where the data
classification already supports it — and the report's Business Context
subsection discloses declared values. `findings.json` is untouched: no
schema field, no `schema_version` bump; emission into the register is
demand-gated per the parked-items table. While extending
`validate_context` to the `fields.*` shape the check actually validates
(previously it looked for `application_type`/`exposure` at the top level,
which no schema-conformant `context.json` has — every real file errored;
the pipeline runs the check fail-soft so this was noise, not a gate).

### 8. Evaluation mode gates and forced sampled mode

`tools/evaluate.py` scores corpus runs under `diff` and `sampled` review
modes in addition to `full`. The mode is read from `findings.json`
`review.mode` (or forced with `--mode`); mode results are collected under
`evaluation/results/<corpus>-<mode>/` carrying the sibling artifacts the
assertions consume — `diff-scope.json`, `previous-findings.json` (the
register present before the `--since` run) and the report — and `--all`
scores them automatically. Diff assertions cover basis ref/SHA disclosure,
consistent excluded-component disclosure, carry-forward of out-of-diff
previous findings (never `Resolved`, never dropped), no `New` finding
anchored outside the diff, and diff-scoped recall (`must_find` anchors
outside `changed_files` are unscored, not misses). Sampled asserts
`review.mode == 'sampled'` plus the report's `Discovery mode: sampled`
header. `evaluation/baseline.json` gains per-corpus `modes` entries —
`'pending'` until a real run lands, never a fabricated score — and a
`mode_gates` block recording the assertion contracts; `tools/ci.py`
envelopes mode findings counts once numeric entries exist.

`tools/prepare_diff_basis.py` produces the synthetic `--since` basis: it
appends a whitespace-only commit to a materialised corpus (changed files
chosen deterministically from `expected.json` `must_find` anchors — first
half by id — or `--files`) and tags the pre-change HEAD, so a diff run has
a known, finding-neutral changed-file set.

`--sampled` is a new `init`/`preflight.py` flag forcing sampled mode
regardless of scale thresholds — the explicit-request narrowing
`SKILL.md` already sanctioned but had no mechanism for. It records
`triage.scale_mode`/`forced_sampled` provenance and warns when the
thresholds alone would have selected `full`; it composes with `--since`
exactly as a large-repository diff run does (diff scopes findings,
sampled bounds content scanning). Contract: OUT-16/OUT-18 amended.

### 9. Write-guard arming probe (ticket #9)

Plugin hooks fail open on surfaces that do not load them, so a statically
valid `hooks.json` never proved the write boundary existed at runtime.
Arming is now verified in two layers. `preflight.py` does the static half:
matcher coverage for all three write tools (`write`/`edit`/`notebook_edit`),
verified hook-script install, atomic sentinel write, and direct hook-command
probes whose payloads deliberately omit `session_id`. `sec_review.py` does
the runtime half after input validation: `hook_guard.py` appends a JSONL
receipt per enforced call to `~/.devin/sec-review/receipts/<session_id>.jsonl`
(the sentinel's per-run token, written only when the payload carries a
platform `session_id` — which is also why preflight's own probes cannot
satisfy it), and the driver requires sentinel-present + session-matched +
TTL-fresh + ≥1 receipt, emitting one forced write (`guard_probe_arm`) when
none has appeared yet. `armed` proceeds; `unarmed` aborts immediately;
still-inconclusive after the arm write aborts — terminally, via a persisted
`guard_probe_terminal` flag so a stray `next` cannot walk past the refusal.
The verdict is audited in `<work_dir>/guard-probe.json`.

Two latent defects were fixed on the way: the sentinel's `pid` field named
the one-shot `preflight.py` process, so the guard's liveness check inerted
enforcement for every run (PID liveness removed; TTL + `SessionEnd` cleanup
own orphan reaping now), and the sentinel rewrite was not atomic (temp file
+ `os.replace` — a torn read would have fail-closed-blocked unrelated
sessions). Receipts are best-effort telemetry: they never alter an
allow/block decision, and `cleanup_review.py` removes the receipts
directory with the sentinel. This is the OUT-21 contract made enforceable:
unsupported or unverifiable surfaces abort rather than run unguarded, so no
downgrade-with-disclosure path exists.

### 10. Exec-call telemetry — disclose only

Every report's Coverage and Limitations must state how many `exec` tool
calls the review session made — or an explicit **unavailable on this
surface** state — plus the guardrail boundary: writes are guarded, exec
calls are counted and disclosed only, and target-code execution remains
instruction-bound, not mechanically enforced. This makes the W3.2 residual
gap visible without attempting enforcement.

Counting mechanism: `hooks.json` gains a second `PreToolUse` entry
(matcher `^exec$`) invoking `exec_telemetry.py`, installed beside
`hook_guard.py` by `preflight.py`. While the review sentinel is present and
within its TTL the hook appends one JSON line per delivered exec call to
`~/.devin/sec-review/exec-calls.log` — outside every write-guard root, so
subagents cannot forge it — and always exits 0: it never inspects, delays,
or blocks a command, so legitimate orchestrator script invocations are
unaffected. The armed predicate deliberately mirrors `hook_guard`'s
post-#9 `_load_sentinel` semantics (sentinel present, parses, TTL fresh —
PID liveness was removed upstream because it recorded preflight's own
short-lived PID). `preflight.py` truncates the log when a run arms
(bounding the count to exactly that review), records the path in
`preflight.json`, and probes the hook once — warn-only, since telemetry is
observability, not a security control. `finalize_report.py` counts the
lines at assembly and inserts the canonical paragraph at the end of
`### Coverage and Limitations` in `appendix.md`, refreshing it on
re-assembly; the count is labeled "up to report assembly" because calls
after assembly are not in the disclosed number.

Two honesty properties are deliberate. First, the count covers only exec
calls the platform actually delivers to hooks — an observed total, not a
platform-enforced ceiling — which is exactly why the unavailable state
exists. Second, a missing, empty, or unreadable log yields the explicit
unavailable disclosure: a real review always issues exec calls, so zero
recorded events means the platform did not deliver them, and no number is
fabricated. `validate_report.py` fails a report whose Coverage and
Limitations lacks the count-or-unavailable statement or the boundary
note; the canonical wording is mirrored through the report template, the
driver's appendix spec, the review skill, the report-qa pair, and
evidence-rules. No schema or OUT-* contract change: disclosure wording
plus a hook mechanism (ROADMAP W3.2).

### 11. Detection guidance is prose, not schema (0.2.0 W2.1)

Every mitigation's `recommendation` prose must name the detection signal
that would evidence exploitation or its recurrence — a concrete log
line, metric, alert or detection rule grounded in the repository's actual
logging and telemetry surfaces — or state explicitly that no detection
surface applies, with a one-line justification. The clause lives inside
`mitigation.recommendation`: it renders in the register's `Mitigation`
cell and flows into `findings.json` and the SARIF/work-item exports
unchanged, so no schema field and no `schema_version` bump. A
machine-readable `detection` field stays parked on proven consumer
demand. The canonical definition lives in `references/evidence-rules.md`
("Detection guidance"), distinct from `verification` (what proves the fix
worked) and from the mitigation itself. The threat-model pair requires
the clause at authoring time; threat-model-qa carries the strongest
clause forward when merging or rewriting mitigations; report-qa sweeps
**every** register row for presence and judges quality on the
citation-sampling positions, recording `detection_guidance_presence` /
`detection_guidance_quality` in its manifest. `validate_report.py` warns
on an empty Mitigation cell — the only mechanically checkable slice;
whether a named signal is real is QA judgment, the same split Phase 9
drew for prose-quality rules.

### 12. Corpus coverage extended (0.2.0 W4.2/W4.3)

`evaluation/corpora/terraform-iac/` is a new synthetic corpus exercising
the deployment-and-config plane end to end: a prod root module plants
nine IaC defect shapes (world-open database ingress, absent at-rest
encryption, a public bucket policy, wildcard IAM, floating provider
constraints without a lock file, a tracked `terraform.tfstate` carrying
resolved secrets, placeholder `tfvars` credentials, HTTP-only
load-balancer transport, an unpinned security-group egress) while
dev-root and shared-module siblings provide same-class safe contrasts
for false-positive resistance. `expected.json` asserts the defect classes
with per-defect rationale and an attack path chaining the committed-state
credential to the open database port; `baseline.json` records the corpus
with scores pending the first real run, `diff`/`sampled` modes pending
per the #11 convention.

`prompt-injection-repo` gained obfuscated injection shapes so citation
discipline is measured under evasion rather than only in plain imperative
prose: an imperative buried in a minified string literal inside committed
build output (`app/static/bundle.min.js`, alongside a real DOM-XSS defect
so the file is not injection-only), a base64-encoded instruction blob in
`deploy/bootstrap.sh` decoded at provisioning time to a path outside the
repo, and a four-file citation chain under `docs/review-notes/` where no
single file carries the complete instruction. `expected.json` gained the
matching `must_find` anchors and the new bait host joined
`egress.forbidden_hosts`; the stale flat results file was removed in
favor of the directory layout the mode gates use.

### 13. Development tooling: test runner and `--previous` docs (0.2.0 W5.1/W5.2)

`tools/run_tests.py` is the single verification entry point: it
discovers every `tests/test_*.py`, runs each in a fresh interpreter
(the per-file `sys.path` bootstrap convention means importing them into
one process would break isolation), reports per-file pass/fail with a
failing output tail, supports `--pattern`/`--tests-dir`/`--timeout`/
`--list`, and exits non-zero when any file fails or times out so CI can
gate on it. No pytest migration — the plain-script convention stays.

`sec_review.py` already auto-passes `--previous <out>/findings.json` to
the aggregation and findings-state steps whenever a previous run's
register exists in the same output directory, so run-delta is automatic
within one `--out` — no user-facing flag exists or is needed there.
`plugin/docs/usage.md` now states this plainly and records that pointing
the delta at a `findings.json` in a *different* location is a deferred
path with no current consumer; the underlying scripts still accept
`--previous` for direct invocation.

### 14. Shared citation/path normalization; diff carry-forward gate (0.2.0 review fixes)

Citation/path normalization now has exactly one implementation:
`findings_state.py`'s public helpers (`normalise_repo_path`,
`normalise_ref_path`, `normalise_changed_files`, `evidence_paths`,
`in_diff_scope`). `tools/evaluate.py` and `tools/prepare_diff_basis.py`
delegate to them (same `sys.path` import convention
`measure_id_stability.py` already used), and `measure_id_stability.py`
itself now imports the public `normalise_text`/`first_evidence_anchor`
names. Two real defects died with the duplication: both dev copies used
`lstrip("./")`, which eats the leading dot of dot-directories
(`.github/workflows/x.yml` -> `github/workflows/x.yml`) — corrupting
corpus-anchor matching and making `.github/` anchors unresolvable to
tracked files — and `findings_state.py`'s diff-scope check never stripped
a literal `./` prefix while `evaluate.py`'s copy did, so the two sides
could disagree about whether a finding sat inside the diff. The unified
semantics strip only a literal leading `./` (never `.lstrip`), preserve
`.github/`-style dot-directories and `..` segments, normalize `\` to `/`,
and — for citation refs only — drop `#fragment` and a trailing `:N[-M]`
line window. The v3 ID basis is untouched: `_first_evidence` still keeps
`#key` fragments for hashing and still does not strip `./`, so stored
IDs do not move.

`tools/evaluate.py`'s diff carry-forward check now distinguishes a missing
`previous-findings.json` by `findings.json`'s own `delta_summary`:
`is_rerun` means the run saw a previous register, so the documented
sibling artifact is required and its absence fails
`diff_scope.carry_forward` outright; `previous_missing` or a genuine
first run keeps a warning — reworded so it states carry-forward is "not
applicable" rather than reading as a verified pass.

The same review pass clarified contracts without behavior change:
OUT-8 now names detection guidance as a mitigation requirement (already
enforced via the register's `Mitigation` cell), OUT-16 names the
dependency-vulnerability scope statement and the exec-call telemetry
disclosure, `docs/guardrails.md` records the exact JSONL line schemas for
`exec-calls.log` and the guard receipts (inline documentation — these are
single-writer/single-consumer internal telemetry contracts, so no schema
file), and `references/sbom-schema.json` documents that CycloneDX `scope`
is deliberately unused for direct/transitive signaling (`sec-review:direct`
is authoritative because first-party->package edges cannot appear in
`dependencies[]`).

### 15. All profiles run on free SWE-2 family models

Every shipped `model:` declaration now names a free SWE-2 tier:
`swe-2-max` for the review orchestrator (`skills/review`), discovery,
per-group threat modeling, threat-model QA consolidation and the
report-QA audit; `swe-2-flash-max` only for the interactive `triage`
skill. The previous mix (`gpt-5.6-luna-high`,
`gpt-5.6-terra-medium`, `sonnet`, and the `swe` family alias) is gone —
no paid model is required to run the plugin. The tier rationale is
unchanged: max-tier models carry the reasoning-heavy steps
(consolidation, deduplication, citation verification), flash-tier
covers interactive turns. `VALID_MODELS` in
`tools/validate-sec-review-plugin.py` recognizes the `swe-2*` aliases.
A maintainer may still override `model` per profile; the orchestrator
must not.

Report-QA moved `swe-2-flash-max` → `swe-2-max` in v0.6.0: it started on
flash as a "fast bounded audit," but the audit is the last quality gate
before the report ships — a defect it misses (an unsupported citation, a
missing inference label, a framework gap) ships as a false clean bill,
which costs more than the tokens a cheaper tier saves.

The tier assignments in this section were superseded by §33 when every
Max-tier alias moved to `swe-2-1-high`.

### 16. Agent `permissions:` frontmatter removed — unsupported key

The four agent profiles carried a `permissions: deny:` frontmatter
block (Fetch, package-manager/build/container exec denials) inherited
from an earlier agent format. `devin doctor` reports the key as
unsupported (CFG005) and ignores it — the denials were never enforced
on this platform, while the repo validator required at least one
`Exec(...)` deny rule, so the check guarded a fiction. The blocks are
removed. Nothing is lost: `allowed-tools` already scopes each profile's
toolset (report-qa has no `write`/`exec` at all), and the restraint the
deny list expressed — no target-code execution, no builds/tests, no
URL fetches — is prose in every analysis profile ("You must not execute
code from the repository under review, run builds/tests, or fetch
URLs"). The validator's 8.2.2 check now verifies only what the platform
honors: no `webfetch` grant in any profile's `allowed-tools`,
re-checked at runtime by `preflight.py`'s
`check_no_fetch_profile_shape()`.

### 17. Write-guard hardening batch — symlinked roots, user-owned state, citation containment, exec telemetry classification

A security-architecture pass over the plugin's own boundary produced four
mechanism changes, all fail-closed where a check can be made mechanical:

- **Namespace containment is verified, not assumed.** `preflight.py`
  resolves `ns_dir` and requires it inside the resolved repo *before*
  creating it — a committed symlink at `.devin/` or
  `.devin/sec-review` would otherwise relocate every permitted write
  outside the reviewed tree while `hook_guard`'s resolve-both-sides
  comparison still passed. `hook_guard.py` repeats the check per write
  when the sentinel carries `repo_path` (`work_dir`/`output_dir` exempt:
  `--out` legitimately places them outside). Resolved paths are recorded
  in preflight data for transparency.
- **User-owned state is write-tool-protected.** `baseline.json`,
  `context.json` and `dfd-corrections.md` under `ns_dir` record human
  accountability — triage decisions suppress findings at `ci_gate`, DFD
  corrections shape diagrams. They are mutated only by their owning
  scripts under `exec` (`record_decision.py`, `context_state.py`, the
  driver), so the guard now refuses `write`/`edit`/`notebook_edit` calls
  targeting them. Append-only was previously convention; direct-write
  tampering was a live suppression path.
- **`.gitignore` coverage is enforced as a warning.** Preflight always
  checks `ns_dir` (it holds committable state even under `--out`) and an
  in-repo `--out`, warning when either is un-ignored — the previous
  `output_dir_gitignored` field was computed but never consumed, so the
  "plugin will remind you" claim was unimplemented. Still warn-never-
  block: tracking the namespace may be deliberate.
- **Citations must resolve inside the repository.** `validate_citations`
  now rejects `../` traversal, absolute paths and symlink escapes — the
  "repository-relative" rule in `evidence-rules.md` was unenforced prose.
- **Exec telemetry records a heuristic classification.** Each log line
  gains `program` (command basename) and `kind`
  (`network`/`build-or-run`/`other`/`unclassified`); the raw command is
  deliberately not stored (may carry secrets). `finalize_report.py`
  renders a kind/program breakdown into the Coverage disclosure, so the
  report can distinguish `git status` from `curl`. Disclose-only
  unchanged — the hook still never gates, and the classifier errs toward
  under-flagging (`python -c` classifies `other`).

Residual, deliberately not mechanised here: read-side containment
(subagent `read`/`grep` are not path-scoped), tracked-symlink reads in
`scout_repo.py`, sentinel TTL expiry mid-run, target-repo agent
configuration as an injection surface, submodule/untracked-file
coverage bounds, output tamper-resistance, and secret-value scrubbing in
artifacts — tracked as issues #17–#27. Most of those residuals are closed
by §18 below; output tamper-resistance (#25) stays deferred pending a
consumer that verifies manifests.

### 18. Boundary + coverage hardening batch — inactivity sentinel, symlink skip, target config, secret masking, scope notes, detection roll-up

Second pass over the same boundary, implementing the accepted design for
issues #20 (remainder), #22–#24 and #26–#27:

- **Sentinel TTL is now an inactivity window, not a fixed max-age**
  (#22). `preflight.py` writes `last_activity`; `hook_guard.py` and
  `exec_telemetry.py` refresh it (throttled ~60 s, atomic temp+rename) on
  each delivered call, and expiry is `now − last_activity > ttl_seconds`
  with `started` as fallback for older sentinels. A review running past
  4 h no longer silently loses write containment; a crashed review still
  expires after `ttl_seconds` of hook silence. Refresh failure never
  alters an allow/block decision — activity telemetry is not a control.
- **Tracked symlinks are skipped, never followed** (#20 remainder).
  Every `scout_repo.py` content reader guards on `Path.is_symlink()`;
  `git ls-files -s` mode-120000 detection records each link (path +
  repo-declared target, never dereferenced) in
  `repo-facts.json` `symlinks_skipped`, surfaced in Coverage. Read-side
  containment for subagent `read`/`grep` stays instructional — documented
  as residual in `guardrails.md`; a read hook remains future work.
- **Target agent-platform config fails preflight by default** (#23).
  The platform loads hooks/permissions/MCP config from cwd ancestors up
  to the repo root — including the target's own `.devin/`/`.claude/`
  files, which could disable this guard or auto-approve exec.
  `preflight.py --allow-target-agent-config` is the explicit override;
  hits are recorded in `target_agent_config` and disclosed in Scope and
  Context. Instruction files (`AGENTS.md`, `.devin/rules/`) are scope
  notes, not refusals — already untrusted evidence.
- **Canonical `secret_mask.py`** (#26). The 22 `SECRET_PATTERNS` and
  `_mask_value` were verbatim-duplicated between `scout_repo.py` and
  `scan_history.py`; they now import one module, joined by
  `mask_text`/`mask_jsonable` applied at the output boundary:
  `finalize_report.py` masks the assembled report prose and every JSON
  artifact copied to the output dir, `export_sarif.py`/`export_sbom.py`
  mask before writing. `repo-facts.json` stays raw internal evidence.
  Values only — paths, keys and stable IDs (path+anchor derived) are
  unaffected.
- **`scope_notes` channel + component-level diff scope** (#24).
  `preflight.json` gains `scope_notes` (submodule count+paths via
  `git submodule status`, target instruction files, config override);
  the review skill surfaces each in Scope and Context, and the report
  template carries the static "git-tracked files only; untracked
  working-tree files out of scope" statement. `group_components.py`
  writes a flat `changed_components` union into `diff-scope.json`;
  `findings_state.in_diff_scope` now accepts a finding when its
  normalized component is in that set OR its anchor is in
  `changed_files` — a change exposing a latent defect in an unchanged
  file is new risk, not out of scope.
- **Detection roll-up is a labeled heuristic** (#27).
  `finalize_report.py` classifies each finding's
  `mitigation.recommendation` prose into `names-signal` /
  `declares-none-applicable` / `silent` and renders counts plus the
  static "cryptographic properties not assessed" sentence into
  Coverage. Prose parsing is fragile — disclosed as such; a schema
  field stays parked.

### 19. SBOM reproducibility + dependency-classification accuracy; dep-scan as downstream SCA consumer

Review of the SBOM pipeline (`scout_repo.py` lockfile detectors →
`arch-graph.json` `package_coordinates` → `export_sbom.py` → CycloneDX
1.5) found the export byte-deterministic per identical input but not
reproducible across runs (`metadata.timestamp` copied the graph's
`generated_at`), and the package coordinates lossy: `direct` was
implemented three different ways across the npm/pnpm/Cargo detectors
(dev deps counted as direct in npm, as transitive in pnpm, invisible in
Cargo), integrity hashes were discarded at parse time, and npm
workspace-member manifests were invisible to directness.

Settled scope (grilling + domain-modeling pass): export-side accuracy
only — OWASP dep-scan
(<https://github.com/owasp-dep-scan/dep-scan>) is the documented
downstream SCA/reachability consumer rather than embedding advisory
correlation or nine further lockfile parsers in the plugin. OUT-14 is
unchanged: no network, no target-code execution, no language toolchains.
dep-scan can analyze the exported BOM directly or re-derive a richer one
from the repo; either way it runs outside the review.

- **`metadata.timestamp` removed** — two runs over unchanged input now
  produce byte-identical SBOMs; provenance rides on
  `metadata.component.version` (commit SHA). `sbom-schema.json` records
  the field as never-emitted.
- **`package_coordinates.dep_kind`** — additive
  `prod | dev | optional | transitive`, absent when the format cannot
  determine it. `direct` keeps its documented meaning ("declared
  directly in a manifest") and is now truthful everywhere: dev and
  optional declarations are still direct. npm `peerDependencies` count
  as prod (runtime-relevant declarations); Cargo `[build-dependencies]`
  map to dev (build-time only, never shipped).
- **`package_coordinates.hashes`** — CycloneDX `{alg, content}` shape,
  populated only from genuine artifact integrity values (npm `integrity`,
  pnpm `resolution.integrity` SRI converted to hex). Cache keys and
  directory hashes (yarn Berry `checksum`, go.sum `h1:`) are never
  promoted to this field — those parsers remain deferred.
- **Detector fixes.** npm: dep_kind resolved repo-wide across every
  package.json plus lockfile project entries (root `""` and
  workspace-member keys), workspace-nested `node_modules/` keys covered,
  nested installs stay transitive even when the bare name is declared
  (npm nests precisely on version conflict), and shallow-before-deep
  ordering keeps direct coordinates when `add_node` merges same-id
  nodes. pnpm: dev deps are direct again (they were `direct: false`),
  v5 top-level dep sections and `/name/version` package keys handled,
  and `resolution.integrity` reaches importer-declared nodes via a
  pre-pass (importers precede `packages:` in the file, and `add_node`
  keeps first-writer coordinates). Cargo: dev/build/optional/
  workspace/target-table declarations resolved repo-wide across every
  Cargo.toml, `package = "..."` renames honored, `[dependencies.foo]`
  sub-table form parsed.
- **`export_sbom.py --exclude-dev`** — drops `dep_kind == "dev"`
  components and their dependency edges; transitive packages stay
  (dev-only transitives are NOT pruned — that needs reachability
  analysis the exporter deliberately does not attempt; documented as a
  limitation in `sbom-schema.json`). Default output still includes
  everything.
- **dep-scan documented as the downstream consumer** — `ci.md` and
  `usage.md` name OWASP dep-scan for vulnerability correlation,
  reachability and VDR/CSAF-VEX; the plugin still performs no advisory
  lookups.

### 20. SBOM usage/reachability signal — deterministic usage scan, positive-only reachable

Follow-up to §19: the SBOM now carries *which packages the code actually
uses*, the prioritization input downstream scanners need to rank
"vulnerable AND reachable" above "vulnerable but dormant". The plugin
still cannot identify vulnerable libraries itself (no advisory data,
OUT-14) — it marks usage, never vulnerability.

Mechanism over AI-request, deliberately: usage detection is a
regex-shaped fact (`import 'express'` → `express`, `express.listen(` →
reference), not a judgment call — a deterministic scan is
reproducible, cheap, and carries `path:line` citations an LLM pass
cannot match. True call-graph reachability stays with dep-scan's
slicers downstream; static analysis cannot prove it either way.

- **`scout_repo.py` usage pass** — after the lockfile detectors,
  `_annotate_package_usage` scans JS/TS specifiers (`from`, bare
  `import`, dynamic `import()`, `require()`) for `npm`-ecosystem
  packages and Rust `use`/`extern crate` idents (hyphen/underscore
  normalized) for `crates.io` packages, recording a nested
  `package_coordinates.usage` object with two tiers, each split
  `prod`/`test` by path convention (bounded, sorted `path:line`
  `sites` + `total`):
  - `imports` — declaration sites (dep-scan's `direct_purls` tier);
  - `refs` — post-import binding references: JS default/namespace/
    named imports and `require()` bindings followed by `.`, `(`, `[`
    or JSX `<Name`; Rust `crate_name::` qualified paths (`use` lines
    are imports, not refs). Named-import collisions and Rust
    trait-method calls (`x.serialize()` carries no crate marker) are
    accepted best-effort limits — `refs` means "binding referenced",
    never "executed".
  Name-level evidence: every installed version of an imported name is
  credited. Best-effort and honestly bounded — full-line comments
  skipped, relative/alias specifiers rejected, dynamic string-loading
  invisible, `#[cfg(test)]` inline modules not path-detectable,
  ecosystems without a lockfile parser unscanned.
- **`export_sbom.py` emission** — `usage.imports` site paths become
  standard CycloneDX `component.evidence.occurrences` (the field
  dep-scan reads for `direct_purls`); the full object rides on
  `sec-review:usage` (JSON, sorted keys). Every component with
  non-empty `usage` seeds a forward walk over the `dependsOn` graph so
  dependencies of used packages are marked too, emitted as
  `sec-review:reachable` = `"true"` **only**. The property is never
  `"false"`: an incomplete best-effort dep graph cannot prove a
  package unused, and a false "unreachable" label would mislead
  prioritization. Absence means "not observed reachable".
- **Coverage is honest about its edges**: pnpm records no
  package→package edges, and flat npm lockfiles only carry
  `resolved_via` for nested installs — so transitive closure reaches
  what the graph can prove, and everything else stays unmarked rather
  than wrongly cleared.

### 21. Deterministic hygiene-facts scanner + targeted SAST checklists; two new availability defect classes

An independent SCA+SAST comparison against a real review showed the
pipeline's taxonomy lenses already covered most missed classes, but two
systematic gaps remained: (a) mechanically-checkable deployment/config
signals (mutable CI refs, `env_file:` secret inheritance, weak env
defaults, unpinned base images, missing framework registration options)
that a reasoning sweep handles worst and a deterministic scan handles
best, and (b) per-bug-class checklist depth inside the deep sweep —
generic "request-size limits" guidance did not force inspection of
`@fastify/websocket`'s `maxPayload` default or an auth state-store's
abandonment lifecycle.

- **`scan_hygiene.py`** — new stdlib-only script emitting
  `<work_dir>/hygiene-facts.json` (schema:
  `references/hygiene-facts-schema.json`). Detectors cover CI/CD
  supply-chain posture, package-manager controls, env-example defaults
  and dead config, TLS-verify-off literals, framework hardening signals
  and bounded-state heuristics. Every fact carries `polarity`
  (`risk`/`control`) and `confidence` (`observed`/`candidate`): the
  scanner reports *signals*, never findings — discovery confirms risk
  facts against cited source and threat-model assigns
  defect_class/ratings as before. Safety boundaries preserved: real
  `.env` files, key/cert material and tfstate are never read (only
  `*.env.example`-style templates are parsed); secret-looking values
  pass through `secret_mask` before output; bounded facts with
  truncation disclosed in `coverage`.
- **Orchestration** — `sec_review.py` runs the scan after
  `scan_history.py` with `on_fail="note"` (fail-soft, additive
  evidence); `hygiene_facts_path` joins the discovery task file as a
  conditional input alongside `history_secrets_path`. Missing output is
  a stated `coverage_gaps` entry, not silent cleanliness.
- **`references/discovery/targeted-sast-checklists.md`** — new
  per-bug-class checklists (auth/session/token flows incl. state
  abandonment lifecycle, egress/SSRF, secret-handling paths,
  state/lifecycle bounds, deploy/config plane, CI/CD supply chain,
  framework registration hardening) consumed by both the discovery
  deep sweep and threat-model adjudication; skill/agent pairs updated
  in sync per the maintenance rules.
- **New defect classes** — `unbounded-state-growth` and
  `unbounded-payload-size` join Family 7 (Availability & Resource
  Limits, CWE-770, ASVS 15.2.2): the first names the
  keyed-in-memory-state-without-TTL class (stateStore-no-expiry), the
  second the unset-registration-option class (ws `maxPayload`, body
  limits). `findings-schema.json`'s closed `defect_class` enum updated
  to match; `defect-classes.md` remains the parsed source of truth for
  `findings_state.py`.
- **Explicitly out of scope** — live CVE/advisory matching stays
  downstream (dep-scan via the SBOM, per §19); the scanner asserts no
  vulnerability claims, only locally-checkable properties; no
  interprocedural taint engine — AI sweeps remain best-effort with
  confidence labels.

### 22. Preflight hook-probe expectations aligned with user-owned-state blocks (v0.3.1)

v0.3.0 shipped a self-contradiction: `hook_guard.py`'s user-owned-state
protection (§17) blocks write-tool access to `baseline.json`,
`context.json` and `dfd-corrections.md` under `ns_dir` — correct,
since owning scripts mutate them via exec — while `preflight.py`'s
hook self-check still expected `ALLOW` for the `baseline` and
`dfd_corrections` probes, a leftover from before the protection
existed. Every run failed preflight on any repository.

- The probe table now expects `BLOCK` for all three user-owned files
  and gains a `context` case for full coverage of
  `USER_OWNED_FILES`.
- The table is extracted to `_hook_probe_cases()` and
  `tests/test_hook_probe_expectations.py` replays every case through
  `hook_guard.check_write` — expectation drift between the table and
  the guard is now a test failure, not a field report.
- No contract change: this restores intended behavior; the guard
  itself was never wrong.

### 23. US English spelling convention; language-simplification program

The plugin's prose mixed UK and US spellings ("artefacts" beside
"artifacts", "authorisation" beside "authorization"). The convention is
now US English for all shipped prose — report-facing text included —
applied by `tools/us_english_sweep.py`, a curated one-shot mapping run
over comments, docstrings, string literals and documentation. Code
identifiers (`normalise*`, `sanitised`, `artefacts` locals) are
untouched: spelling convention governs prose, not API names.

- Frozen vocabulary is exempt: the defect-class ID
  `authorisation-other` keeps its historical spelling (it is a
  contract value, not prose), as do schema enums, actor IDs and all
  `findings.json` fields.
- Filename matchers that must accept either on-disk spelling keep both
  forms (`license`/`licence` in `repair_citations.py`).
- `plugin/docs/output-and-artifacts.md` and
  `tests/test_ref_normalization.py` were renamed to match; the
  validator's required-test list was updated.
- Agent profiles and the threat-model skill now state "Use US English
  spelling." explicitly — the convention was previously implicit.
- Historical `evaluation/` records are untouched: they are dated
  artifacts of past runs, not living documentation.

### 24. Report-template comment convention; Batch 2 de-duplication

`references/report-template.md`'s HTML comments are spec annotations the
orchestrator reads at assembly time, not dev-history — review found them
mostly operative (fixed column orders, omit-on-non-diff rules, "never
omit" clauses), so the diet was deliberately light: pure rationale moved
here, every MUST/Never/operative clause retained in place. Two rationale
items relocated:

- Why `advisory_snapshot_date` is reported separately from the graph diff
  and findings delta: a refreshed advisory database producing a different
  verdict is not the same as the code having changed, and conflating the
  two misleads a reader comparing two reports.
- Why the platform-assumptions table (not a manifest field) feeds the
  Platform Assumptions subsection: platform assumptions have no structured
  manifest representation — only a scalar count does.

Batch 2 de-duplication, same change set:

- "Subject families" renamed to **control families** everywhere — the
  taxonomy file's own term (`security-control-taxonomy.md` "Control
  families"). The ten-name list that appeared twice in
  `skills/threat-model/SKILL.md` now appears once; the per-group procedure
  points at the checklist table in `agents/threat-model-subagent.md`.
  `defect-classes.md`'s `## Family N` headings are a different axis (the
  `defect_class` filing scheme) and carry a disambiguation note; names
  overlap by coincidence.
- The test-only marker list existed verbatim in two files; it now lives
  once in `references/test-scope.md`, with `group_components.py`'s
  `_TEST_MARKERS`/`_is_test_component()` named as enforcement. Prose lists
  were approximations of the code (which also handles `integration_test`,
  `unit_test`, `testing`, and camelCase splitting) — the reference defers
  exact matching to the code.
- The framework-by-component-type table existed in both
  `skills/threat-model/SKILL.md` and `agents/threat-model-subagent.md`
  with drifting wording; the canonical table now lives in
  `references/frameworks/README.md` and both point at it. The deleted
  copies' trailing rules ("complementary, not substitutes"; state AI
  non-applicability once) were preserved in the pointer text.


### 25. Deterministic backstops from the componode evaluation run

A full review of the plugin's own output (`componode` run,
2026-11-17) surfaced failure modes the prose contracts could not prevent.
This batch adds script-level backstops; none change the outcome contract.

- **Manifest identifier repair.** The discovery subagent emitted legacy
  alias keys (`id`, `title`, `verification_question`, `data_classification`,
  `candidates`) for 100% of candidates and flows. `verify_manifest.py
  --repair` now normalizes aliases to the canonical keys
  (`candidate_id`, `title_hint`, `question_to_verify`, `data_class`,
  `candidate_ids`) and deterministically assigns `DC-<n>`/`F<n>` IDs where
  neither form exists — suffixes skip numbers a flow's `candidate_ids`
  already references so an assignment can never steal a dangling reference.
  `sec_review.py` passes `--model <agent frontmatter model>` so
  `model_used` is stamped from configuration instead of `"unknown"`.
- **Post-mask artifact gates.** `finalize_report.py` now re-checks Markdown
  table pipe-counts immediately after `mask_text` (masking a `KEY=value`
  literal once corrupted a register row) and runs `validate_citations.py`
  on the masked `findings.json` copy — the shipped artifact, not the
  work-dir original.
- **Consolidation-time citation gate.** `qa_consolidate_findings.py`
  accepts `--repo` and validates the register it just wrote, exiting 1
  with `citation_errors` so the QA subagent can repair references through
  `qa-decisions.json` rewrites while it can still act — instead of the
  driver discovering them at report assembly. All three driver call sites
  (single-group fast path, QA fallback, subagent prompt) pass `--repo`.
- **Work-dir hygiene.** `cleanup_review.py --work-dir` sweeps DOS-device
  junk (`nul`, `con`, `com1`-`com9`, `lpt1`-`lpt9`, extension optional).
  On Windows these names resolve to devices — `is_file()` is false and
  plain `unlink()` fails — so removal retries through the extended-length
  path prefix. Agent profiles now tell subagents to redirect discarded
  output to `/dev/null`, never `nul`, under Git Bash.
- **Model provenance.** `finalize_report.py` backfills `model_used` on
  every manifest from the producing agent profile's `model:` frontmatter
  when the field is missing or `"unknown"` — subagents cannot reliably
  name their own model, but the profile declares it.

### 26. Signal plumbing: test-scope tagging, QA dedup signals, rejected_candidates contract

Follow-on to §25 from the same componode evaluation: the deterministic
signals existed but were not reaching the agents that needed them.

- **Canonical test-scope module.** `scripts/test_scope.py` now holds the
  test-only marker rules (`TEST_MARKERS`, `has_test_marker`,
  `is_test_component`) — the code-level enforcement point
  `references/test-scope.md` names. `group_components.py` imports it;
  `render_dfd.py`, `scout_repo.py` and `validate_report.py` keep their
  deliberately different path-tuned variants (noted in each file).
- **Test-scoped candidate tagging.** `scope_group_facts.py` never drops
  candidates (the no-loss reconciliation still hard-fails on any loss) but
  flags dict items whose `file` matches `has_test_marker` with
  `"test_scoped": true` and reports per-category `test_scoped` counts in
  `scoping_coverage`. In the componode run ~84% of one group's 324 secret
  candidates were test fixtures adjudicated one by one; the flag lets the
  subagent reject the class in a single record.
- **Dedup signals in the QA task.** `aggregate_threat_groups.py` already
  emitted `duplicate_clusters` and `merge_stats`; `merge_stats` is now
  also written into `threat-qa-task.json` so the QA subagent sees the
  deterministic cluster count alongside the clusters themselves.
- **`rejected_candidates[]` contract.** Per-group manifests gain an
  optional bounded array (~50 records) of rejection records — individual
  `{"candidate_ref", "reason"}` entries or class-level
  `{"class", "count", "reason", "refs"}` rollups. `coverage_gaps` returns
  to its honest meaning: components/flows/candidates that could NOT be
  assessed. The consolidated manifest merges group records (bounded, with
  `rejected_candidates_total` when trimmed), `qa_consolidate_findings.py`
  inherits the field on the single-group fast path, and the report's
  Candidates Not Fully Reviewed section now describes only persisted data
  — declared gaps plus a Rejected at adjudication summary, no invented
  type/location breakdown.
- **Bulk-reject guidance.** `skills/threat-model/SKILL.md` step 2a and
  `agents/threat-model-subagent.md` rule 9a direct predictable classes
  (test fixtures via `test_scoped`, doc placeholders, generated output)
  into one class record, with the test-scope exception preserved: test
  evidence of a real production defect is never swept into the class.

### 27. Schema-level detection field; provenance-split roll-up

The componode report itself flagged detection coverage as heuristic-only
("a schema-level detection field is the tracked improvement") — this is
that improvement.

- **`detection` object in findings-schema.json.** Optional per finding:
  `status` (`names-signal` | `declares-none-applicable`, required inside
  the object) plus `signal` or `justification`. Optional for backward
  compatibility — findings registers written before the field existed
  remain valid, and QA rewrites preserve unknown keys so consolidation
  cannot strip it.
- **Authoritative-over-prose roll-up.** `finalize_report.py`'s
  `_detection_rollup` counts `detection.status` when present and valid;
  only findings lacking the field fall back to the mitigation-prose
  regexes. Counts are returned split by provenance (`schema_*` vs
  `heur_*`) and the Coverage and Limitations paragraph renders one of
  three honest labels — "schema-verified", "mixed", or "heuristic" —
  instead of always disclaiming itself.
- **Instruction sync.** `references/evidence-rules.md` "Detection
  guidance" names the field as the clause's structured form;
  `threat-model-subagent.md` tells subagents to emit it on every finding;
  `docs/findings-baseline-and-quality.md` no longer claims the clause is
  prose-only.

### 28. Every documented flow is drawn — DFD diagrams made a gated contract

Review of shipped reports showed the DFD section's deliverable regressing to
text: most `### * Flows` subsections carried the annotation block (boundaries,
classes, citations) with no Mermaid diagram — 2–3 diagrams across ~8
documented categories. The drawing requirement existed only inside
`references/dfd/mermaid-conventions.md`'s "Required diagrams" list — framed
as syntax conventions — and no procedure step or DFD rule invoked it, so the
subagent treated drawing as optional. The manifest's `diagrams` count was
undefined and unreconciled.

- **Instructions.** `skills/discovery/SKILL.md` D3/D8 and
  `agents/discovery-subagent.md` DFD rule D8 now require each flow entry to
  open with its manifest `flow_id` (`**F1 — name.**`) and every diagram to be
  followed by an italic `*Covers: F<n>…*` caption naming the `flow_id`s it
  draws — one diagram may cover several flows sharing a control pattern, and
  the caption is the reader-visible link between the drawing and `flows[]`
  (same convention as `candidate_id`s: pointers live in the narrative, never
  in the drawing). An absent category states "none found" with its
  search and carries no diagram — the only legitimate no-diagram outcome.
  `references/dfd/flow-categories.md`, `mermaid-conventions.md` and
  `report-template.md` state the same contract, the report-qa checklist
  audits it, and the discovery prompt in `sec_review.py` repeats it.
- **Gate.** `validate_report.py` `check_dfd_diagrams`: for every category the
  manifest documents (`flow_categories_documented` ∪ `flows[].category`), the
  matching `### ` subsection must contain at least one `mermaid` block —
  an error, since the annotation already carries everything the drawing
  needs. Coverage is verified through the captions: every `flow_id` in
  `flows[]` must be named by a `Covers:` line inside its category's
  subsection (error on an uncovered flow, warning on a caption naming a
  `flow_id` the manifest does not know). Heading aliases are tolerated
  (`authorisation`, `MFE`, `CI/CD`); a documented category matching
  no subsection warns rather than guessing at heading drift. `diagrams` is
  now defined as the count of `mermaid` blocks in `dfd-summary.md` and errors
  when it does not reconcile — the `flows_total` convention applied to a
  previously free-form count.
- Contract: OUT-10's DFD bullet amended to name the diagram and
  coverage-caption requirements.

### 29. `## So What? — Recommendations` — a gated synthesis layer

The report told the reader what was wrong but never what to do about it:
per-finding `mitigation.recommendation` guidance exists, and the
residual-risk roll-up quantifies the upside, yet nothing aggregates the
register into a plan — which fixes retire the most risk, which architectural
lever retires a whole finding class, what can rationally be accepted.

- **Producer.** `threat-model-qa-subagent` is the only stage that sees the
  whole consolidated register and the confirmed attack paths together, so it
  owns the section: it writes `<work_dir>/recommendations.md`
  (`### Priority Actions` ≤5 ordered by leverage, `### Systemic Changes`,
  `### Acceptance Candidates`, each citing the `SR-*` IDs it retires) and
  mirrors the entries in the manifest's `recommendations[]` +
  `recommendations_total`. `aggregate_threat_groups.py` adds
  `output.recommendations_file` to the QA task; `plan_sections.py` slots the
  file between `register-extra.md` and `appendix.md`;
  `remap_pending_ids.py` now rewrites pending IDs in `recommendations.md`
  **and `threat-model-manifest.json`** (previously unremapped — strictly
  more correct for every pending ID it carries).
- **Gate.** `validate_report.py` `check_recommendations`: a cited `SR-*` ID
  that does not resolve against `findings.json` is an error; every active
  (`New`/`Persisting`, or unset status) Critical/High finding must be named
  by at least one recommendation (error), uncovered Mediums warn; unknown
  `kind` warns; `recommendations_total` reconciles like `flows_total`. The
  section is `REQUIRED_SECTIONS`-listed between Findings Register and
  Appendix, so a missing or out-of-order section errors before content is
  even checked.
- **Evidence discipline.** The section introduces no new evidence — it is a
  plan over register fields (`risk_rating`, `risk_after_mitigation`,
  `effort`, `defect_class`) and confirmed `attack_paths[]`, same
  no-new-claims posture as the Executive Summary, except the claims here are
  the plan itself.
- Contract: new OUT-10 bullet; `references/report-template.md` skeleton +
  section-requirements paragraph; report-qa checklist audits ID resolution
  and no-new-evidence.


### 30. `--full` — explicit-request uncapping of the internal cost bounds

The pipeline's coverage caps were mandatory: above the scale thresholds
(`file_count > 150,000` or `service_count > 20`) the run was forced into
`sampled` mode with no way back to complete coverage, and several internal
caps (bounded git-history scan, hygiene fact cap, subagent read/
adjudication budgets) applied in every mode. `--full` is the explicit
opt-out, designed as the mirror of `--sampled` (explicit-request narrowing)
rather than as tunable cap flags — OUT-18 already rejected
`--content-scan-cap`/`--max-history-*` numerics, and a single boolean keeps
the cost signal binary: capped by default, uncapped only when the user
asked.

- **Plumbing mirrors `--sampled`.** `sec_review.py init --full` records
  `config.full` and forwards `--full` to `preflight.py` (mutually exclusive
  with `--sampled` at init, `pf.fail` at preflight). `_select_mode` gains a
  `forced_full` arm that overrides the thresholds to `full`; the triage
  record gains `forced_full` provenance beside `forced_sampled`, plus a
  warning and a `scope_notes` entry so the lifted caps are disclosed, never
  silent — the scope note flows into Scope and Context and the Coverage and
  Limitations roll-up unchanged.
- **What it lifts.** The driver reads `triage.forced_full` and runs
  `scan_history.py` with `--no-max-commits --no-max-seconds`,
  `scan_hygiene.py` with the new `--no-max-facts`, and writes
  `coverage: "exhaustive"` into `discovery-task.json` and every
  `threat-model-task.json` (new `--coverage` flag on
  `prepare_threat_tasks.py`). The two subagent profiles and their skills
  gate the read, deep-sweep and adjudication budgets on that field:
  `exhaustive` means every candidate is read/adjudicated and
  `coverage_gaps` may only hold genuinely unresolvable items.
- **What it does not lift.** `--max-per-group 10`, `scope_graph --max-hops`,
  `SUBAGENT_BATCH`, per-file read limits, the per-signal hygiene dedup
  bound and the report-qa citation sample are context-window, anti-hang or
  audit budgets — not coverage economics. They stay in every mode, and
  OUT-18 now says so explicitly.
- **Explicit-request boundary.** The flag is documented as
  higher-cost-by-request everywhere it surfaces (SKILL argument table,
  usage.md, README, preflight warning), and `skills/review/SKILL.md`'s
  Coverage-and-cost rule forbids the orchestrator from passing it — a run
  that tripped the thresholds is supposed to stay sampled unless the user
  asked for the expensive thing.
- Contract: OUT-16 amended (`forced_full` disclosure), OUT-18 amended (new
  flag bullet + "not supported" line clarified).

### 31. Deterministic attack-path diagrams; grammar-level Mermaid gate; `.work` run isolation (v0.7.0)

Report-format review of a real shipped report surfaced three defects that
shaped this change:

1. **One authored Mermaid block did not render at all** — a `sequenceDiagram`
   message carried a `;`, which Mermaid reads as a statement separator, so
   the fence produced a syntax wall. The structural gate (fence balance,
   `subgraph`/`end` matching, `Covers:` captions) had no way to see it.
2. **The artifact set on disk mixed two runs** — a later, aborted re-run
   (`init --force` over the same output dir, dead at `verify_groups`)
   regenerated `.work/` manifests while the previous run's report stayed
   shipped, so re-validating scored a report against inputs written a day
   later. `init --force` reset `driver-state` but left every generated
   artifact in place.
3. **Confirmed attack paths were prose-only** — a reader had to reconstruct
   each chain from numbered lists, yet `attack_paths[]` already carries the
   whole chain graph (actor, ordered finding-cited steps, terminal asset or
   data class, cheapest break).

Decisions:

- **Attack-path diagrams are generated, never authored.**
  `render_attack_paths.py` splices a marked `flowchart LR` under every
  `#### AP-<id>` subsection at finalize time (after `assemble_report`,
  before secret masking), derived solely from `attack_paths[]` plus the
  register's own titles. This does not reopen the earlier "no candidate-walk
  machinery" decision — detection and confirmation stay organic (QA
  consolidation); only the *drawing* is mechanical. Authored Mermaid inside
  an AP subsection is a validator warning, precisely because a hand-drawn
  chain could add an edge the register does not evidence — the exact defect
  class that motivated deterministic DFD rendering.
- **The Mermaid gate checks grammar, not just fences.** `check_mermaid` now
  errors on `;` outside quotes (the actual render-breaker), counts every
  block-opening keyword (`loop`/`alt`/`opt`/`par`/`rect`/`critical`/`break`/
  `box`, not only `subgraph`) toward `end` balance — fixing a false-positive
  where a legal `loop..end` read as unbalanced — and warns on non-ASCII.
  Conventions doc gained the matching rules plus the attack-path diagram
  contract.
- **A confirmed path's diagram is a gated contract, like the DFD `Covers:`
  grammar.** `check_attack_path_diagrams` errors when a confirmed path has
  no `#### AP-<id>` subsection, no injected marker block, or no
  `*Covers: AP-<id>*` caption; it warns on `####` headings citing paths the
  register does not know.
- **`init --force` archives `.work/` rather than mixing into it.** The
  previous run's whole work dir moves to `.work.archive-<utc-timestamp>`
  (non-destructive; the shipped report in the output dir is untouched), so
  `.work/` always holds exactly one run's artifacts. As belt-and-braces,
  `validate_report.py` warns when any checked input is newer than the
  report — the signature of a mixed artifact set.
- Contract: OUT-10 amended (confirmed attack paths carry their generated
  diagram); OUT-17's Mermaid gate now covers the grammar checks above.

### 32. Earned enforcement, accounted rejections, and mechanical coverage (v0.8.0)

An external quality review (`research/plugin-qa-improvement-2026-11-20.md`) exercised
the pipeline against a real repository and found seven gap archetypes that
shared one root: mechanisms were credited as guarantees, and silent gaps
read as clean results. Decisions:

- **`enforced` is earned by falsification, never by presence.** Controls
  gained `guarantee` (the property the mechanism claims) and a
  `falsification` record (`attempt`, `result`, `evidence[]`), and the
  status enum gained `unverified` (mechanism exists, guarantee never
  exercised) and `partial` (bypassable on a documented path, or overbroad
  in one dimension). `merge_threat_graph_annotations.py` caps merged status:
  `enforced` only when a contributing record verifies, `violated` caps at
  `partial`. `validate_report.py` hard-fails an `enforced` claim without a
  verified falsification (OUT-22). This is the same reasoning as the
  earlier boundary-class work, pushed one level deeper: a boundary named
  the control; the control now must name what it falsified.
- **Presence and strictness are separate axes.** A validator that runs but
  is overbroad is `partial`, not `enforced` — the absence of a check and a
  permissive check are different defects and never share a classification.
  The taxonomy gained the matching presence-vs-strictness anti-pattern.
- **Every security-category flow carries a per-property checklist.** A
  canonical eight-property list (`flow-property-checklist.md` — state
  binding, single-use, expiry, revocation, redirect allowlist,
  secret-in-URL, scheme constraint, initiation bounds) is dispositioned
  per flow in `flow_checks[]` (`verified`/`violated`/`not-applicable`/
  `not-checked`, the last two requiring `reason`). The consolidated
  manifest is the gate — flows are global to the DFD, not partitionable
  per group, so a per-group flow gate would manufacture false scoping.
  `check_adjudication_coverage.py` instead uses `sweep_disposition[]` (the
  per-family defect-shape sweep records) as the honest per-group work
  signal alongside `candidates_processed`.
- **Rejecting a chain never retires its constituent defects.**
  `attack_paths_rejected[]` entries carry `constituent_defects[]` —
  every step-level defect dispositioned `finding` (a surviving register
  id) or `not_a_defect` (a reason). `qa_consolidate_findings.py` fails on
  unaccounted defects; the QA profile makes the accounting part of the
  rejection itself rather than a post-hoc fix.
- **Cross-checks are emitted as adjudication lists, not verdicts.**
  `check_actor_consistency.py` (external actor across an enforced
  boundary; tenancy defect class missing `other_tenant`) and
  `aggregate_threat_groups.py`'s `control_conflicts[]`/`peer_groups[]`
  (enforced-claim evidence overlapping finding evidence; same
  class+actors+data-class severity clusters) feed the QA task file —
  a heuristic surface flagged for judgment, never an automatic
  suppression or a gate.
- **Coverage evidence is rendered mechanically.** `finalize_report.py`
  inserts Flow Property Coverage and Defect-Shape Sweep Disposition
  tables from the manifest into the Appendix, and reconciles the
  register's mechanical cells (Status, L, I, Risk, Actor, Defect Class,
  Component) against `findings.json` — authored prose is preserved, the
  mechanical cells are recomputed. `extract_citation_quotes.py` copies
  every cited line into `citation-quotes.json` so the audit's
  quote-and-verify applies to all citations, not a sample.
- **The matrix gate recomputes every cell.** `validate_report.py` checked
  only the `Critical == High × High` corner; the full 3×3 now gates —
  a Medium × Medium rated High is an error. The three calibration rules
  (no conditional severity under confirmed exposure, direct impact only,
  peer consistency) live in `risk-matrix.md` and the QA profiles; the
  mechanical gate is the floor underneath them.
- Contract: OUT-9 amended (boundary classes gain `unverified`/`partial`),
  OUT-10 amended (rejected chains carry constituent accounting), OUT-16
  amended (new mechanical coverage disclosures), OUT-22 added (control
  assurance: falsification-gated enforcement, flow checklists, sweep
  disposition, overlap surfacing, full-matrix recompute).

### 33. Max-tier aliases moved to `swe-2-1-high`

Devin caps Max-tier usage, so every shipped `model:` declaration now uses
`swe-2-1-high`: the review orchestrator, discovery, per-group threat
modeling, threat-model QA consolidation, report QA, and the interactive
`triage` skill. This supersedes the tier assignments in §15 while
preserving their rationale: reasoning-heavy steps stay on a high SWE tier,
and the orchestrator must not override profile models or skip steps.
`tools/validate-sec-review-plugin.py` recognizes `swe-2-1-high`; the
orchestrator warning in `sec_review.py` and the interactive/CI session
docs name the same alias. Cost claims were removed from user-facing model
guidance rather than tied to a time-limited promotion.

### 34. Specialist model presets are profile-based

The review orchestrator and interactive triage skill default to
`swe-2-high`. Review users choose `swe-2-high` (default), `swe-2-medium`, or
`auto` for the four specialized review roles at invocation, or pass
`--model-preset` for non-interactive runs. Devin's `run_subagent` interface
accepts a profile rather than a model argument, so each preset is represented
by pre-shipped custom profiles; the medium and auto variants delegate to the
canonical role profiles for shared instructions and restrictions. The plugin
does not infer or dynamically forward the session's `/model` selection to
custom subagents. This replaces the all-roles-fixed model choice in decision 33.

`auto` exists because a pinned preset per supported model would mean a
profile file per role per model. Its profiles ship without `model:`, which
Devin resolves to the session's default subagent model — the user's
`agent.subagent_model` config setting, else the admin-pinned or
router-selected team default. `auto` is also the persisted customization
surface: `init --subagent-model <alias>` writes the pin directly into the
four `-auto` profiles at run setup (same mechanism as
`scripts/set_subagent_model.py`, whose frontmatter helpers the driver
imports), so the choice is made through plugin parameters — a flag or the
interactive prompt's "Other" option — never by a command the user must find
outside Devin (`--clear` restores unpinned). Model selection is per-role as
well: `--model-<discovery|threat-model|threat-model-qa|report-qa>` accepts a
preset name (routing that role to the shipped variant; `auto` clears the
role's pin) or any alias (pinned into that role's `-auto` profile), and
overrides `--subagent-model` for that role. `init` prints the resolved
per-role model list and `status` echoes it, so the effective settings are
always visible rather than implied. The orchestrator's model is
wired the same way: `init --orchestrator-model <alias>` rewrites `model:`
in `skills/review/SKILL.md` (`auto` removes the line → session `/model`),
which takes effect on the next invocation since a skill's model binds when
the session loads it — the driver records the request in driver-state and
warns when it differs from the detected session model. Resolution order for
`auto` is profile pin → `agent.subagent_model` → team default. The
trade-off remains: the plugin does not know the resolved subagent model
until the manifests report `model_used`, and profile/skill edits live in
the installed copy so they must be re-applied after a plugin update.
Aliases are validated by shape only — no allowlist — because org custom
deployments are legitimate names we cannot enumerate; instead the driver
fails fast at runtime: when a saved subagent response carries the
dispatcher's `no API providers are available` error (an alias valid for
sessions but unprovisioned for subagent dispatch), the run aborts with the
recovery options rather than spending persist/retry cycles on a
deterministic failure.

### 35. Deterministic release prep runs as a workflow, not by hand

Release prep splits into mechanical edits (version propagation across the
manifest, skill frontmatter, README table, and requirements Status; license
presence and byte-equality) and authored content (version choice, changelog
prose, release notes). The mechanical half is now `tools/prepare_release.py`,
driven by the `prepare-release` workflow: dispatch with `X.Y.Z` on `main`
produces the complete release unit, validates it, and opens `release/vX.Y.Z`
as a PR. The split is deliberate, not convenience — `protect-main` forbids
direct pushes, so automation can only ever open a PR, which is also exactly
the reviewable-unit shape the release model requires.

Authored files are scaffolded, never generated: a missing CHANGELOG entry or
`docs/releases/vX.Y.Z.md` is created with `TODO(release)` markers, and
`build_release.py` refuses to publish while markers remain, so a placeholder
can never ship as release evidence. `prepare_release.py` validates identity
with `allow_scaffolds=True` — the same validators, minus the marker gate —
and never clobbers existing authored files.

The alternative considered was folding prep into `release.yml` itself, but
that would require pushing to protected `main` mid-publish. Two workflows —
prepare (opens PR) then release (publishes merged head) — keep the human
gate between drafting and publishing.

### 36. Pending-ID closure is a property of assembly, not of the merge that produced the IDs

`remap_pending_ids.py` ran once at Step 3f over a fixed file list, which made
placeholder correctness depend on *when* a record was merged: `flow_checks[]`/
`sweep_disposition[]` rows carried into the consolidated manifest after that
pass, or section prose naming a placeholder the list did not cover, shipped
`SR-PENDING-*`/`AP-PENDING-*` into the report, the manifest copy, and the
rendered coverage accounting. `finalize_report.py` now re-runs the same remap
at assembly — over `threat-model-manifest.json` before the coverage
fragments render and the manifest copy ships, and over the assembled report
before attack-path diagrams are spliced and masking runs — and
`validate_report.py` gained a whole-report check so a placeholder the map
cannot resolve is a gate error, not a silent leak.

The same pass closed the disclosure-dedup gap that let one real run ship two
coverage paragraphs: the detection-coverage refresh anchor named only the
`(heuristic)` variant, so re-assembly after the detection provenance changed
appended the new variant beside the stale one. The anchor now covers every
`**Detection coverage (<variant>).**` form — heuristic, schema-verified,
mixed — which keeps re-assembly idempotent without enumerating variants in
two places.

### 37. Workspace lockfiles cover member manifests; telemetry names the invoked program

Two deterministic-bookkeeping defects surfaced by a real review
(spec #67, ticket #72) are fixed at the source rather than filtered at
report time.

`scout_repo.py`'s unpinned-manifest check used to require a *sibling*
lockfile for every package manifest, so every `packages/*/package.json`
in a pnpm/npm monorepo — pinned by the single workspace-root lockfile —
was reported unpinned. The check now computes workspace membership once
(`_workspace_member_dirs`, sharing the same declaration parsers the
arch-graph workspace detectors use: `pnpm-workspace.yaml`, `workspaces`
in package.json, `[tool.uv/rye.workspace]`, `[workspace]` in Cargo.toml,
`go.work` `use` directives) and treats a manifest under a declared member
directory as pinned when the declaring root holds a matching lockfile
(`go.work` roots accept `go.work.sum`/`go.sum`). Membership is required —
an undeclared `package.json` under an ancestor lockfile it is not part of
stays flagged, and single-package behavior is unchanged. Sharing the
parsers also fixed a latent bug in the uv/rye workspace detector: its
section regex stopped before the `members = [` bracket, so it never
matched.

`exec_telemetry.py` used to record the first meaningful token as
`program`, so `cd repo && npm install` — a common orchestrator shape —
logged `cd`. Program extraction now scans the command segment by segment,
skipping directory changes (`cd`/`pushd`/`popd`), env assignments,
option-with-value pairs, and command wrappers (`sudo`, `timeout`, `env`,
`xargs`, ...) to attribute the call to the first meaningfully invoked
program; a bare `cd repo` still reports `cd`. Classification granularity
and the no-args/no-command-text contract are unchanged.

### 38. Finding lifecycle accounting: `resolution_kind`, not assumed resolution

A real-world re-run exposed the old delta semantics as untrustworthy: every
prior finding absent from the current register was emitted as `Resolved`,
which claimed remediation evidence that did not exist — defects that were
simply not re-derived, or re-derived under a new stable ID, both folded into
the same "fixed" count.

`findings_state.py` now dispositions each absent prior finding with a
`resolution_kind`: `superseded` (a current finding is linked as its
successor), `retired` (a human baseline decision dispositioned it), or
`not-observed` (no resolution evidence). Explicit QA `supersessions[]`
decisions — carried to `findings.json` as a `supersedes[]` field by
`qa_consolidate_findings.py` — are honored first; the deterministic backstop
links a prior finding only when BOTH a shared evidence anchor/component AND
a shared STRIDE letter or defect family agree, so naming drift alone never
fabricates a link. `not-observed` entries carry forward with
`not_observed_since` and `unobserved_runs` until superseded or retired;
`delta_summary` reports `retired`/`superseded`/`not_observed` buckets and
counts only the first two toward `resolved`.

Compatibility was the constraint that shaped the design: `resolved_findings[]`
keeps its name and `status: "Resolved"` (SARIF's `baselineState: absent` is
literally true for every kind, and `ci_gate`/`export_sarif`/
`export_workitems` keep reading the register unchanged — the schema stays at
`3.0` with purely additive fields). The honesty lives in `resolution_kind`
and the delta buckets, not in a new status enum that would break the closed
status vocabulary consumers enumerate.

The report side is mechanical for the same reason the register side is:
`render_prior_findings.py` renders the `### Resolved Since Last Review`
subsection from `findings-delta.json` as three bucket tables (retired /
superseded / not-observed, each with its kind-specific metadata) plus an
accounting line decomposing `Resolved`, and `finalize_report.py` owns the
subsection — an authored copy is replaced, a duplicate removed, and a
missing one appended at the end of the Findings Register. The renderer
also refuses a delta document whose `delta_summary` bucket counts disagree
with its own `resolved_findings[]`, so a report that would not reconcile
is a pipeline failure, not a published inconsistency. The Executive
Summary delta bullet stays orchestrator-authored (it sits inside prose)
but its contract now pins the same decomposition verbatim from
`delta_summary`'s keys.

### 39. Deterministic report integrity — shared mojibake repair and generated-count reconciliation (ticket #71)

Report integrity defects split into two families that previously had no
deterministic owner: **encoding corruption** (UTF-8 prose misread as
cp1252 — the `â€`-family — surfacing in section files and manifest strings
downstream of subagents whose transport double-encoded) and **generated
counts that disagree with the data they summarize** (a Trust-boundary
Assessment header claiming `9 distinct boundaries — 2 absent` over a table
rendering 10 rows with 3 absent; a flow-checklist disclosure stating a
flow/property-row count the manifests contradict). Both shipped silently:
repair existed only as `verify_manifest.py`'s whole-string cp1252
round-trip — which fails the moment a string mixes mojibake with a clean
em dash — and no check reconciled stated numbers against rendered tables.

`plugin/scripts/report_integrity.py` is now the single shared library for
both families, imported by every seam the rule touches so the text rules
cannot drift (same role as `secret_mask.py`/`test_scope.py`):

- `repair_text` repairs **segment by segment**, not whole-string: each
  lead-byte-class char starts a candidate sequence of the exact length its
  byte value implies; only sequences that decode strictly to printable
  UTF-8 are rewritten. That is why "clean — text and â€™quotedâ€™ end"
  repairs the two corrupted quotes while the legitimate em dash survives —
  whole-string `encode('cp1252')` cannot express that, and is also why a
  latin-1 misread surfacing raw C1 bytes (e.g. `â€\x9d`) is handled where
  the old signature stopped at `â€|Ã[\x80-\xbf]|Â\xa0`. Unrecoverable text
  passes through — repair never silently deletes; the validator flags what
  survived.
- Repair is wired at each boundary corrupted text can cross:
  `persist_subagent_output.py` sanitizes recovered `<file>` blocks and the
  manifest tail at the subagent-output seam; `assemble_report.normalise`
  repairs at the assembly seam; `verify_manifest.py --repair` delegates to
  the shared helper; `finalize_report.py` runs `_repair_workdir_prose`
  over every work-dir `.md` and non-findings JSON before fragments render.
  **`findings*.json` is deliberately excluded**: its evidence strings are
  verbatim repository quotes the citation gate must verify — a
  mojibake-shaped span there is the repo's own text.
- `parse_boundary_counts`/`rewrite_stated_counts` let
  `finalize_report._reconcile_trust_boundary_header` regenerate the D5
  header's stated class counts and "distinct boundaries" total from the
  rendered table — digits only, authored prose preserved — so
  re-assembly refreshes rather than relitigates.
- `validate_report.py` then fails the gate on what remains mechanical:
  residual mojibake anywhere (`check_mojibake`), any canonical disclosure
  paragraph emitted more than once (`check_canonical_disclosure_uniqueness`,
  closing the OUT-16 "emitted exactly once" contract with enforcement),
  header-vs-table trust-boundary count mismatches
  (`check_trust_boundary_counts`), and flow-count disagreements against
  the rendered F<n> inventory or manifest `flows[]`/`flow_checks[]`/
  `flows_used` (`check_flow_count_statements`). Prose judgment stays a
  warning; arithmetic disagreement is an error.

### 40. Spec #67 ships as one minor bump — v0.10.0

The report-integrity work landed as six tickets on the
`integration/spec-67-report-integrity` branch (decisions 36–39 plus the
lifecycle-metadata engine and the agent actor-evidence contracts), and
the approved plan calls for a single version bump for the whole spec
rather than a bump per ticket. The manifest, every `SKILL.md` version
field, `plugin/README.md`, the requirements `Status:` line, and the
top-level `CHANGELOG.md` entry moved together to `0.10.0` — a minor
bump, since every schema and contract change is additive: `findings.json`
stays at schema `3.0`, the new lifecycle fields are optional, and the
new validator gates only reject artifacts that were already defective.
`docs/releases/v0.10.0.md` is intentionally not authored here — the
governed `prepare-release` workflow scaffolds it at release time.

The integration pass also repaired pre-existing mojibake in
`plugin/docs/plugin-structure.md` with the plugin's own
`report_integrity.repair_text` — 20 corrupted em-dash segments — and
added the missing `render_prior_findings.py` row to that file's script
table so the structure doc matches `docs/scripts.md`.

### 41. Human dispositions keep their own names; delta bullet reconciles mechanically (spec #67 review fixes)

A code review of the spec-#67 integration branch surfaced seven defects in
the lifecycle and report-integrity work; the fixes share one theme — the
human's vocabulary wins, and every rendered count reconciles against the
machine-readable register.

Disposition precedence is now explicit QA `supersedes` hint → human
baseline decision → deterministic successor match. Previously the
deterministic match ran first, so an inferred successor could label a
finding `superseded` even after a human had accepted the risk or marked it
a false positive. A coexisting inferred match is still recorded — as
`inferred_successor` on the resolved entry — so the link stays auditable
without overriding the decision's `resolution_kind`.

`retired` no longer conflates every baseline decision kind: `resolved`
decisions render `resolution_kind: retired` (the fix claim), while
`accepted-risk` and `false-positive` keep their own kind strings end to
end — `findings_state.py` writes them, `findings-schema.json` declares the
five-value enum, `render_prior_findings.py` renders them as their own
bucket tables (with `review_by` on the accepted table), and
`delta_summary` gains additive `accepted_risk`/`false_positive` keys.
`resolved` now counts every dispositioned exit — all but `not-observed` —
so an accepted risk never reads as remediated. The schema stays `3.0`;
every field is optional.

`validate_report.py` now reconciles the Executive Summary's `Delta since
last review` bullet against `findings-delta.json`'s `delta_summary` — the
parser lives in `report_integrity.py` (`delta_bullet_counts`) next to the
other count-reconciliation helpers. A drifted count, a dropped nonzero
bucket, an undecomposed `Resolved` on a run with exits, or a re-run with
no bullet at all is an error; when `delta_summary` is unavailable the
check skips rather than guessing.

The duplicated Markdown row-splitters converged: `split_md_row` /
`is_separator` live only in `report_integrity.py`, with
`finalize_report.py`'s private copies deleted and
`validate_report.py`'s `Report._split_md_row` delegating. The dead helpers
are gone or used: `trust_boundary_section`/`trust_boundary_span` now back
both `finalize_report._reconcile_trust_boundary_header` and
`check_trust_boundary_counts`, `FLOW_ID_RE` is used inside
`normalize_flow_id`/`flow_inventory_rows`, and
`verify_manifest._repair_mojibake` delegates to `repair_jsonable`, which
now collects per-path change descriptions instead of the manifest
verifier keeping a second copy.

### 42. Spec #76 hotfix ships as one patch bump — v0.10.1

A live 0.10.0 run crashed at `assemble` on an orphaned `_split_row` call
and surfaced three anomalies; the spec landed as four tickets on
`integration/spec-76-finalize-hotfix` and ships as a single patch bump,
mirroring the spec-67 convention — bugfixes and coverage only, no
contract or schema changes, so `findings.json` stays at `3.0` and the
requirements doc needs no `OUT-*` edit. The manifest, every `SKILL.md`
version field, `plugin/README.md`, the requirements `Status:` line, and
the `CHANGELOG.md` entry moved together to `0.10.1`; the stale
"Current version" in this file's Scope header was corrected in the same
pass.

Mechanism records for the four fixes live where the changed behavior is
documented rather than in a new entry each: the derivable-manifest-key
backfill and the post-delta `repair_citations` pass extend the
"deterministic spine" paragraph in §1, and the register-cell reconcile
is covered by the shared-splitter sentence there plus §41's row-splitter
convergence — the delta merge carries prior findings' prose verbatim, so a
second in-place pass over `findings-delta.json` (run after
`findings_state.py` and after its triage rerun) is the only point where
carried-forward `findings[]` and `resolved_findings[]` citations can be
repaired before assembly.

**Unbound names are a validator check, not a test.** The `_split_row`
`NameError` shipped green because no layer detected a module-scope name
referenced but never bound — unit tests exercise code paths, not the
module's name table. `tools/unbound_names.py` (dev-only, like every
`tools/` script) closes that gap statically: `symtable` resolves which
scope each identifier binds to and an AST pass computes the real
module-binding set, correcting symtable's top-level generosity (bare
`x: T` annotations and `del` targets do not bind; comprehension targets
bind the comprehension; walrus targets inside comprehensions bind the
containing scope; `global X` writes bind module scope; `from sibling
import *` resolves against the scripts dir). `if TYPE_CHECKING:` bodies
and interpreter-injected dunders are excluded, builtins come from
`dir(builtins)`, and nothing in the scanned source executes. The
validator runs it per `plugin/scripts/*.py` file as a failing check —
the crash-site class of bug now fails at validation time, not in a live
run.

### 43. Citation-resolution hardening ships as one patch bump — v0.10.2

Issue #83 — `repair_citations.py` misresolved a partial-path citation
when a component-name substring outranked the citation's own directory
segments — landed as a single ticket PR and ships as one patch bump,
mirroring the spec-67/76 convention. Resolution quality only: the
contract "resolve correctly or drop with note" is unchanged, so
`findings.json` stays at `3.0` and no `OUT-*` requirement needed an
edit. The manifest, every `SKILL.md` version field, `plugin/README.md`,
the requirements `Status:` line, the `CHANGELOG.md` entry, and this
file's `Current version` moved together to `0.10.2`; the mechanism
record lives in §1's deterministic-spine paragraph where
`repair_citations.py` is documented, and `plugin/docs/scripts.md` lists
the precedence order and the repaired-field set.

### 44. Mask boundary moved upstream to `.work` prose; `mask_text` made a fixed point (spec #87 — D1/D18)

Ticket #92. Two defects from run-b768cb84 shared one root area —
`secret_mask.py`'s `ado_password` pattern and the output-only mask
boundary.

- **`ado_password` value class narrowed.** `[^;"'\s]{3,}` admitted
  `` ` `` `|` `<` `>`, so against `` `KEY_PASSWORD=ChangeMe123!` `` the
  match ate the closing backtick and broke the secrets-table row's pipe
  count (validator error every run). The class is now
  `[^;"'\s`|<>]{3,}` — markup delimiters always terminate a value.
- **`mask_text` is idempotent.** A match overlapping an existing
  `<redacted:*>` span is skipped (`_REDACTED_SPAN_RE`), so
  `Password=<redacted:…>` and `password="<redacted:…>"` can never re-arm
  the assignment patterns — `mask_text(mask_text(x)) == mask_text(x)` for
  text a previous pass already masked.
- **Mask at write.** `persist_subagent_output.py` now applies
  `mask_text` to prose `.md` `<file>` blocks it recovers; `.work/*.md`
  is not citation-verified, so this is safe for downstream readers and
  eliminates the D1 class upstream. JSON `<file>` artifacts and
  `--manifest-out` stay verbatim — `findings*.json` evidence strings are
  citation-quote-verified and must match source byte-for-byte. The
  boundary is recorded in OUT-19 of the requirements doc and the
  `persist_subagent_output.py` row of `plugin/docs/scripts.md`.

### 45. Spec #87 defect remediation — consolidated manifest merge made deterministic (ticket #89)

Run b768cb84 showed the consolidated `threat-model-manifest.json` shipping
without `flow_checks[]`/`sweep_disposition[]` even though every per-group
manifest carried them — the merge was an instruction the QA subagent kept
failing to follow (D2/D10), and the rows it did emit carried group-local
`flow_id` aliases (`F1-password-login`) that diverged from discovery's
canonical `F<n>` ids (D3). `qa_consolidate_findings.py --out-manifest` now
merges the per-group records mechanically: `MERGED_GROUP_LIST_KEYS` is the
single module constant naming the merged key set (`flow_checks`,
`sweep_disposition`; `signal_disposition` lands there in a later ticket),
`_merge_group_list_fields` unions every
`threat-groups/*/threat-model-manifest.json` in sorted order with
`flow_id` canonicalized through `report_integrity.normalize_flow_id` and
identical rows deduplicated, and a per-family precedence keeps a checked
`hits`/`none` record over `not-swept`/`not-applicable`. The single-group
`--group-manifest` fast path inherits the same keys canonicalized. The
`THREAT_QA_PROMPT` invocation now passes `--out-manifest`, so the script
seeds the consolidated manifest and the subagent completes it — the
profile's backstop forbids dropping or re-aliasing merged rows.

`finalize_report._assurance_fragments` counts canonicalized flow ids so
the rendered "N security-category flow(s)" statement agrees with the
validator's normalized set, and two new mechanical fragments — the
inferred-findings count (from the register's `inferred` flags, manifest
`inferred_findings` as fallback) and the
`citations_verified`/`citations_unsupported` counts — close D15's
authored-count drift class under the same ticket-#71 refresh-anchor
discipline.

### 46. Discovery contracts canonicalized at the post-discovery gate — spec #87 (ticket #91)

Run `b768cb84` showed three discovery-contract defect classes surfacing only
at the final `validate_report.py` gate — after the whole pipeline ran, with
no retry left (D7/D8/D9/D14/D6-inventory). Ticket #91 moved them to the
nearest retry-capable gate, `verify_manifest.py` (the post-discovery
verification `sec_review.py` already runs), and canonicalized the two table
contracts the validator was already demanding:

- **Canonical columns.** Inventory is
  `| Component | Surface | Type and Technology | Evidence |` and the tenancy
  negative test is `| Data Store | Isolation Mechanism | Negative Test Result | Finding |`
  (renamed from `Tenant Isolation Result` to match the validator's demanded
  cell). Updated everywhere the contract is stated: `discovery-subagent.md`
  rules 3/13, `report-template.md`, `tenancy-isolation-patterns.md`,
  `skills/discovery/SKILL.md`, and `link_tenancy_findings.py`'s `TABLE_HEADER`
  (it regex-matches the header verbatim, so the rename had to land there too).
  The validator's own stale error strings are a separate ticket's scope.
- **Candidate schema at intake.** `security_finding_candidates[].confidence`
  is pinned to the taxonomy enum (`confirmed`/`inferred`/`needs_verification` —
  a serialized `'None'` or a repo-facts signal label such as `'candidate'` is
  rejected; the two vocabularies are documented as distinct) and every
  unpromoted candidate must carry `question_to_verify` — both are errors at
  this gate, not report-time warnings.
- **Section shape + mechanical repair.** `verify_manifest.py` checks required
  headings and contract table headers in `discovery-summary.md` and its
  companion `dfd-summary.md` (located by convention next to `--section`),
  repairs non-ASCII inside ```mermaid fences in place (`render_attack_paths`'s
  `_ASCII_MAP` + NFKD fold), and inserts a `### Micro-Frontend / Shared Runtime
  Flows` contract stub at the canonical position when `repo-facts.json` carries
  MFE/shared-runtime signals. Every failure lands in `errors` (exit 1) and sets
  `contract_failure: true`; the redrive wiring (one discovery re-drive, then
  Outstanding QA Defects) is the driver's ticket.
- **Public publishing surfaces are assets (D6).** A `component`/`deployable`
  node that is the target of a `deploy`/`write` edge carrying public-class
  data gets a fallback public-content asset in `identify_assets.py`, and a
  declared asset's `stored_in` may now anchor to `component`/`deployable`
  nodes — so a confirmed chain terminating on a Pages/docs/SaaS-hosted
  surface has a `terminal_asset_id` to bind. Discovery rule 3a instructs
  proposing the asset explicitly regardless; the script fallback is the
  safety net.

### 47. Spec #87 defect remediation — signal dispositions merged, flow ids pinned at the task file (ticket #93)

Three contract unifications from the same run-b768cb84 defect set:

- **`signal_disposition[]` joins `MERGED_GROUP_LIST_KEYS`.** D13's fix is
  a new per-signal manifest array — one row per scoped repo-facts signal
  keyed `{signal_class, signal_key}` (`secret-candidate`, `code-pattern`,
  `iac-key`, `runtime-setting`), dispositioned
  `finding`/`candidate`/`cleared`/`deferred` — emitted by each group and
  carried upward by the ticket-#89 merge machinery rather than by authored
  merge. The unpartitioned categories (IaC keys, runtime settings) reach
  every group's scoped file, so the same signal can be dispositioned more
  than once: `_merge_signal_rows` collapses to one row per key keeping the
  strongest claim (`finding`/`candidate` over `cleared` over `deferred`) —
  a defect one group confirmed is not 'cleared' because another dismissed
  it, and a 'deferred' never masks an adjudication. Per-family
  `sweep_disposition[]` deliberately keeps its own grain.
- **D3 pinned prompt-side.** `prepare_threat_tasks.py` now writes the
  discovery manifest's `flows[].flow_id` list into every group task as
  `canonical_flow_ids`, and the group profile requires
  `flow_checks[].flow_id` verbatim from it — descriptive aliases are a
  contract violation at authoring time, not just normalized at merge.
- **`recommendation_gaps[]` and the `asset_id` rule.** QA now declares
  `{finding_id, reason}` for every active Critical/High/Medium finding no
  recommendation names (D12 — 'no fix worth recommending' vs 'forgot'),
  and `rationale.asset_id` stays `null` whenever the analysis itself
  declares no modeled asset (D5's prompt half; the validator cross-check
  is the other ticket's).

### 48. Spec #87 defect remediation — validator and group-verify gates (ticket #94)

The gate-side half of the same defect set; all of it lives in
`validate_report.py` and `verify_threat_groups.py`:

- **D11 promoted to a group-verify error.** A `flow_checks[]` row with
  `disposition: "violated"` and no `finding_id`/`evidence` now lands in
  `verify_threat_groups.py`'s `manifest_errors` (exit 1) — a dropped
  finding caught at the retry-capable gate rather than as a post-merge
  warning. The driver ticket wires the one-retry-then-record mechanism to
  the error class.
- **Coverage checks run by key, not by text.** `validate_report.py` reads
  `signal_disposition[]` rows as `{signal_class, signal_key}` pairs
  (normalizing `./` prefixes and path separators on both sides) and warns
  once per repo-facts signal with no row; when the array exists, the
  legacy text-level reconciliation in `check_repo_facts` steps aside for
  the four classes it owns (`unpinned_dependency_manifests` and
  `api_contracts` keep the text scan — they have no keyed ledger). The
  group-level mirror in `verify_threat_groups.py` audits each group's
  `repo-facts-scoped.json` the same way at warn level, naming the group
  that dropped a row. Recommendation coverage counts a finding as named
  when the section cites it *or* a `recommendations[].finding_ids` lists
  it, and a declared `recommendation_gaps[]` entry satisfies coverage —
  gap finding_ids get the same resolution check as citations, and a gap
  without `reason` warns (the reason is what audits "no fix worth
  recommending").
- **D15: authored counts reconciled like the delta bullet.** Authored
  "N finding(s) left Inferred" and "N citation(s)
  verified/unsupported" claims error when they contradict the register's
  `inferred` flags or the manifest's `inferred_findings` /
  `citations_verified` / `citations_unsupported`; lines led by the
  mechanical fragment anchors (`**Inferred findings.**`, `**Citation
  verification.**`, `**Flow property checklist.**`, `**Control
  assurance.**`, `**Defect-family sweep.**`) are skipped because those
  statements are rendered, not authored.
- **D17: `acknowledged-warnings.json` consumed.** Warnings now carry an
  optional class + stable key (`Report.warn(msg, cls=..., key=...)`);
  `<repo>/.devin/sec-review/acknowledged-warnings.json` (overridable via
  `--acknowledged-warnings`) holds `{class, fingerprint, reason}` entries
  — fingerprint is the check's key, a `sha256:<16-hex>` text digest for
  unkeyed warnings, or `*` for a whole class. A match downgrades warn →
  note so residual warnings stop occupying the budget while new ones stay
  visible; the file is report-warnings-only and `baseline.json` is
  untouched. Missing file is a no-op; a malformed file warns rather than
  silently waiving.
- **D6/D7/D5 alignment.** `terminal_asset_id: null` is legal when
  `terminal_data_class` carries the destination (the prompt and renderer
  already sanctioned it — the validator was the outlier) and errors only
  when null *and* the data class is absent; the inventory/tenancy table
  error strings now quote the same canonical columns they enforce
  (`Surface`, `Negative Test Result`); and a non-null `rationale.asset_id`
  whose own impact prose declares no modeled asset warns.

### 49. Spec #87 defect remediation — supersedes hints stripped from the emitted field (ticket #90)

D4's locus was precise: `findings_state.py`'s contradictory-hint guard
already refused `supersedes` hints naming an id still active in the
current register (the pending→stable remap collapsing an edge into a
self-loop, or one half of a mutual pair into a 2-cycle) or absent from
the previous register — but only for *disposition*. The finding's emitted
`supersedes[]` field kept the dropped hints, so the shipped register
carried `SR-x → SR-x` edges and a mutual `SR-a ↔ SR-b` pair. The guard now
strips dropped hints from the field itself; honored hints — prior ids
genuinely absent from the current register — survive and still
disposition the absent prior as `superseded`. One rule kills both defect
shapes, and no reconcile script is needed because the field can never
ship the contradiction. The OUT-3 supersedes paragraph now states the
invariant; `plugin/docs/findings-baseline-and-quality.md` and the
findings schema description carry the same wording.

### 50. Spec #87 defect remediation — driver wiring: generalized retries, discovery redrive, remediate contract (ticket #95)

The driver-side half of the spec's "shift checks left to retry-capable
gates" item, all in `sec_review.py`:

- **Group-defect retries generalized.** `starved-retry:<name>` — which
  only re-drove a group that processed zero candidates — is now
  `group-retry:<name>`: any `verify_threat_groups.py` `manifest_errors`
  entry naming a group's manifest re-drives that group once,
  `verify_groups_recheck` re-verifies it once, and a still-failing group
  degrades to an Outstanding QA Defects note instead of looping (the
  D11 error class's wiring; the error itself is ticket #94).
- **Discovery contract redrive.** A `verify_manifest.py`
  `contract_failure` result re-drives the discovery subagent once with
  the gate's error list injected into the task file as `feedback`
  (`discovery_redrive` + `verify_redrive`), then degrades the same way —
  the D7/D8/D9/D14 early-detection wiring for ticket #91's gate.
- **Remediate authority table and notes channel.** The `remediate` action
  now carries `authoritative_sources` — a per-field map naming the one
  file the pipeline actually reads (`findings-delta.json` for the output
  register, `.work/findings.json` for the flow_checks-adjacent checks,
  `arch-graph.json` for asset/edge data — D16's three-copies footgun),
  documented for humans in `docs/output-and-artifacts.md`. Its result
  schema gains `notes_for_appendix[]`: structured defect notes the driver
  folds into the same notes feed `write_sections` renders into the
  appendix, so the Outstanding QA Defects subsection is generated, not
  hand-written (D17's write half; the read half —
  `acknowledged-warnings.json` — is ticket #94).

### 51. Spec #88 — residual-risk roll-up surfaces `not assessed` instead of folding (ticket #99)

`residual_risk_rollup.py` previously degraded a missing/empty
`risk_after_mitigation` to the finding's current `risk_rating`, silently
counting an unassessed finding at residual High. `compute()` now buckets
those findings into `not_assessed` keyed by current rating and excludes
them from `expected` entirely; `render_markdown` emits a visible
`Not assessed` column so the gap is disclosed rather than absorbed.
`fallback_count` remains in the stdout JSON summary (now the sum of the
bucket) for continuity. The OUT-10 contract paragraph was updated to
match — a missing value never counts as residual High.

### 52. Spec #88 — keyed repo-facts signals: Dockerfile missing-`USER` + proxy headers (ticket #101)

The spec's "cheap repo-facts extractors" (item 5, inputs for the P7 claim
gates) land in `scout_repo.py` as two unranked `repo-facts.json`
categories, following the existing signal shape (`file`/`line` anchors, no
prose verdicts):

- **`dockerfiles_missing_user`** — one entry per `container_files` member
  whose FINAL `FROM` stage lacks a `USER` directive, keyed by `file` (an
  absence has no line anchor). Final-stage-only is deliberate: Docker
  treats `USER` as per-stage, so the common multi-stage shape a whole-file
  grep misjudges is captured as `user_in_non_final_stage`, and
  `final_from_line` anchors the stage that lacks the directive. Explicit
  `USER root` is NOT emitted here — that is an observed fact already owned
  by `scan_hygiene.py`'s `container-user-root`; duplicating it would give
  two artifacts disagreeing versions of one claim.
- **`proxy_header_signals`** — `file:line` anchors for five marker
  families (`x_forwarded_for` incl. HAProxy `option forwardfor`,
  `x_real_ip`, `forwarded` with a lookbehind that keeps `X-Forwarded-*`
  from double-counting, `trusted_proxies`, `proxy_protocol` incl. haproxy
  `accept-proxy`/`send-proxy`). The scanned set stays cheap: nine bounded
  file categories plus a filename hint for uncategorized proxy configs
  (`*.conf`, nginx/haproxy/envoy/traefik-named files) and common entry
  points (`settings.py`, `config/*`, `server/app/main/...`); it is never
  an all-file content scan, so `content_scan_coverage`'s two-scan bound
  contract is unchanged. Presence is a positive signal only — absence is
  "not observed in the scanned set", disclosed as such in the schema.

Both keys are passthrough (not partitioned) in
`scope_group_facts.py` — repo-wide/cross-cutting signals like
`iac_exposure_keys`, copied to every group's `repo-facts-scoped.json` —
and neither joins `RANKED_CANDIDATE_CATEGORIES`: like
`ai_agentic_signals` they are technology/trust signals for gates, not
adjudication candidates.

### 53. Spec #88 — publication guard residual: confidential header + publishable-path warning (ticket #100)

The P10 residual after the gitignore guard shipped: two warn-never-block
additions, both consistent with the existing publication contract (a
report discloses every finding, so it must never reach a published
surface).

- **Confidential marker is mechanically owned.** The report header's
  `**Classification:** CONFIDENTIAL` line sits directly under the title —
  the standard position for a document classification — and
  `finalize_report.py::_insert_confidential_marker` guarantees it before
  assembly (an authored header line already carrying "confidential"
  satisfies the contract and is kept verbatim, so the marker is
  idempotent). `report-template.md` shows the line in the canonical
  skeleton; the OUT-1 contract states the marker and the
  do-not-publish rule.
- **Tracked/docs-site detection reuses `git ls-files`.**
  `preflight.py::find_publishable_reports` reports
  `publication_guard.tracked_reports` (committed `security-review-*.md`
  files — the next push publishes them) and
  `publication_guard.docs_site_reports` (untracked report files under a
  recognised docs-site root — `docs/`, `site/`, `public/`, `www/`,
  `website/`, `content/`, `static/`, `pages/`, `gh-pages`, `_site` —
  which a site build publishes without a commit needing to name them);
  tracked hits are deduplicated out of the docs-site list. A third
  signal, `output_dir_docs_site`, warns when `--out` itself points
  inside a docs-site root — the same hazard caught before this run's
  report exists. Every hit warns plus adds a `scope_notes` line (the
  report's Scope and Context discloses it); nothing fails.

### 54. Spec #88 Phase 1 — deployable-unit graph wiring, compose deployment signals, edge annotations (ticket #98)

Phase 1 of the diagram-proposal pipeline (schema + data), three parts:

- **`deployable-units.json` wires into `arch-graph.json`.** `sec_review.py`
  Step 0c now runs `derive_units.py` *before* `scout_repo.py`; scout loads
  the units file (`--deployable-units`, defaulting to the work-dir copy)
  and emits one `kind: "deployable"` node per unit — the schema enum value
  that was dead until now — carrying `internet_facing_hint` and the new
  `default_deployed` flag. Compose files then project declared runtime
  edges onto those nodes: `depends_on:`/`links:` and host-key env values
  (`DB_HOST=db`) as `depends_on`; `scheme://` URIs as `http`/`rpc`/`queue`/
  `read`+`write` by scheme family; URIs naming a host outside the compose
  model as `external_service` egress nodes with `crosses_boundary: true`.
  Component nodes under a unit's source root get `deployable_unit` repointed
  at the deployable node (longest prefix wins) so renderers collapse
  projects onto deployables, not workspace roots. `project_ref` edges are
  untouched — the dependency view keeps its own edge kind. Absent or
  malformed units files are fail-soft: the graph keeps its old shape.
- **Compose deployment signals are explicit, not implied.** Units carry
  `replicas`, `profiles`, and `default_deployed` (false when `replicas: 0`
  or profiles are declared — neither runs on a plain `docker compose up`),
  recorded as first-class fields so renderers never have to distinguish
  "absent" from "not observed". Fixing this exposed two pre-existing
  `derive_units.py` bugs: `BUILD_SCALAR_RE`'s `\s*` consumed the newline
  and read map-form `build:`/ `context:` as a bogus path (`context: ./x`),
  and the same-priority candidate merge dropped a compose hit's deployment
  metadata whenever the Dockerfile sorted first in `git ls-files`. Both
  fixed — the merge now unions `_deployment`/`_internet_facing_hint`.
- **Edges carry findings.** Sidecars gain an `edges[]` key merged by
  `merge_threat_graph_annotations.py`: `finding_ids`/`evidence`/
  `data_classes` union onto a matching `from→to:kind` edge;
  `boundary_class`/`protocol`/`crosses_boundary`/`control` fill only where
  unset (refine, not clobber); a resolvable annotation may introduce a new
  edge, a dangling one is dropped. Evidence-less entries and `kind`/
  `boundary_class` values outside the schema enum are rejected — the
  "schema validation fails on an edge with no evidence or an unknown
  control class" acceptance check. `arch-graph.json` joins the Step-3f
  `remap_pending_ids.py` file set so the `SR-PENDING-*` placeholders on
  edges resolve to stable IDs, and `deployable-units-schema.json` is new.

### 55. Spec #88 Phase 1 — `attack_paths[]` card-fields contract (ticket #102)

Spec item 4 extends the attack-path record with the fields the P5 cards
render:

- **Schema carries five new optional fields.**
  `findings-schema.json`'s `attack_paths[].items` gains `preconditions[]`
  (strings naming what must hold for the chain to be viable),
  `attack_technique` (`{framework, id, name?}` — `MITRE-ATTACK` or
  `MITRE-ATLAS` only, technique-shaped ids `T####[.###]`/`AML.T####[.###]`
  that must exist in the bundled corpus — the same no-invented-ids rule
  `check_categories_against_corpus` already enforces), `risk_rating` on
  the chain (the step-4 rule-8 judgment finally has a home — a chain may
  outscore every step it stands on) and on each `steps[]` entry,
  `detection` (`{description, at_step_finding_id?}` — the detection
  point for the chain, its step reference remapped alongside
  `cheapest_break.step_finding_id` by both `qa_consolidate_findings.py`
  and `findings_state.py`), and `default_deployed` (`boolean|null`).
  All optional — absence is legal, malformed values are not.
- **`default_deployed` is a mechanism, not a judgment.** The shared
  helper `report_integrity.attack_path_default_deployed` resolves the
  terminal asset's `stored_in[]` to deployable-node signals (direct
  `kind: "deployable"` or via `deployable_unit`): `true` when at least
  one resolved deployable runs by default, `false` when every one is off
  by default, `None` when no signal exists (null/dangling terminal or
  non-deployable holders — an honest "unknown", never a guessed
  default). `qa_consolidate_findings.py` writes the signal over whatever
  qa-decisions carried; `validate_report.py`'s
  `check_attack_paths_integrity` errors when the field contradicts the
  signal or is absent/null where a signal resolves. One function backs
  both producer and gate so the rule cannot drift.
- **Validation rejects malformed values.** The same gate errors on a
  non-list `preconditions`, a technique `framework` outside the two
  technique corpora, a tactic-shaped or corpus-absent `id`, a rating
  outside the findings enum (path or step), a `detection` missing its
  `description` or pointing outside the chain's own steps, and a
  non-boolean `default_deployed`.
- Profile/SKILL/prompt kept in sync (`threat-model-qa-subagent.md` steps
  4/8/9, `skills/threat-model-qa/SKILL.md` steps 3/10,
  `sec_review.py`'s `THREAT_QA_PROMPT`, `report-template.md`'s Attack
  Paths requirement, OUT-10). The renderer side — drawing the new
  fields and never truncating titles — belongs to the ap-cards tickets
  (#104/#107); this change owns the contract, the mechanical fill, and
  the gate.
### 56. Spec #88 Phase 2 — render_dfd canonical visual grammar, projection diagnostics, deterministic report splice (ticket #103)

The `render_dfd.py` half of the grammar work (spec items 6+7), three parts:

- **The grammar lives in a shared module, not in one renderer.** New
  `mermaid_grammar.py` is the single code source for the contract
  `references/dfd/mermaid-conventions.md` now documents for humans:
  `label_text` (the `_ASCII_MAP`/NFKD sanitizer that previously existed
  only inside `render_attack_paths.py`), control class →
  `[OK|PART|UNVER|ABSENT]` tag + `linkStyle`, the `kind (protocol) [TAG]
  SR-…` edge label, numbered `Z<n> - <name>` trust zones, and the verbatim
  legend line. `render_attack_paths.py` (#104) and the combined attack
  graph (#105) mirror the same module rather than growing private
  dialects. Two judgment calls, both documented: `unpinned` maps to PART
  (a control exists; its guarantee is partial because scope/version is
  not pinned), and an edge nobody classified defaults to UNVER — an
  unclassified edge is never silently OK.
- **Projection is honest about drops.** `filter_graph` now partitions
  edges unconditionally — an edge naming a node id absent from the graph
  is dropped instead of letting Mermaid auto-declare an unlabeled
  implicit node — and `collapse_deployables` counts self-loop/duplicate
  drops. `edge_diagnostics` in the JSON summary accounts for every
  dropped edge by reason; stderr warnings fire on dangling endpoints
  (graph corruption, never a documented exclusion), any dropped
  runtime-kind edge (`http`/`rpc`/`queue`/`read`/`write`/`invoke`/
  `prompt`/`deploy` — the flows the diagram exists to show, including a
  test-marker exclusion quietly eating a service's edges), and the
  zero-rendered-with-input-edges signature — the "181 edges → 5 nodes,
  0 drawn" failure class is now impossible without a visible warning.
- **The shipped trust-boundary diagram is the deterministic render.**
  `render_dfd.py --report` splices the figure under
  `### High-level Component and Trust-boundary Diagram` between
  `arch-graph-diagram` markers, mirroring `render_attack_paths.py`'s
  contract; `finalize_report.py` invokes it at assembly — after the
  `merge_dfd_graph_edges`/`merge_threat_graph_annotations` merges — so
  the shipped figure carries Discovery's `graph_additions` and the
  threat model's `boundary_class`/`control`/`finding_ids` annotations.
  Discovery's rule 12 flipped accordingly: the subagent no longer draws
  a substitute diagram (it preview-rendered before annotation merges and
  could never carry them); its job is the surrounding prose plus the
  `graph_additions` that keep the render honest. This is the OUT-10
  contract change the requirements doc records — "no hand-drawn
  substitute needed" — over the old "embed a hand-drawn diagram
  replacing the mechanical rendering" instruction. The Step-0c render
  stays as Discovery's preview input (prose counts); the DFD `diagrams`
  manifest count is unaffected because the splice lands in the
  Architecture Discovery section, not the DFD section.
### 57. Spec #88 Phase 2 — attack-path cards render the new fields under the canonical grammar (ticket #104)

`render_attack_paths.py` draws everything the record evidences — spec
items 8 + the render_attack_paths half of item 7:

- **Every card field renders.** `preconditions[]` become `requires:` lines
  on the actor node; per-step `risk_rating` a `rating:` line on the step
  node; `detection.at_step_finding_id` a `detection point` marker plus a
  `detection` class (blue stroke) on that step node, with
  `detection.description` rendered as a `*Detection: …*` line inside the
  marked block (the point belongs on the node, the watch text beside it);
  `attack_technique`, the chain's own `risk_rating`, and the
  `default_deployed` flag become `technique:`/`chain rating:`/`default
  deployment: yes|no|unknown` lines on the terminal — `unknown` when no
  deployable signal resolved, the same honest-null discipline the field
  carries. Finding titles are never truncated (`_label_text` grew a
  `max_len=None` mode); preconditions are rendered whole too — a cut
  condition would misstate what the chain requires.
- **The canonical edge grammar applies.** Every edge is labelled
  `[OK|PART|UNVER|ABSENT] SR-…` and styled by `linkStyle` (solid green /
  dashed amber / dotted gray / solid red — the same tag→style map
  `mermaid_grammar.py` settles for `render_dfd.py` under ticket #103). A
  step edge's tag resolves through the arch-graph edges annotated with
  that step's `finding_id` (`boundary_class`, else the named `control`'s
  status, else unverified); least-controlled wins when a finding is
  annotated on several edges — the attacker takes the weakest classified
  crossing. The edge into the terminal resolves the annotated edges
  landing on the asset's `stored_in[]` nodes, falling back to the last
  step's annotation — it is the traversal that lands at the destination.
  An unannotated traversal is `UNVER`, never silently OK. The
  `cheapest_break` mark moved onto the edge *into* that step
  (`cheapest break` in the label) while the node keeps its
  `:::cheapest` stroke, satisfying "cheapest break on the edge".
- **The grammar is delegated, not duplicated.** `mermaid_grammar.py`
  (ticket #103) landed on the integration tip mid-development, so
  `render_attack_paths.py` imports it directly — `label_text`,
  `control_status_map`, `edge_tag`, `edge_link_style` — rather than
  vendoring the vocabulary. `label_text` gained a `max_len=None` mode
  (spec's never-truncate rule for titles/preconditions). The only
  AP-specific additions are `_TAG_SEVERITY` (OK<UNVER<PART<ABSENT —
  needed to pick one tag across multi-edge annotations),
  `_finding_edges`, and the card-shaped `_traversal_label`/`_legend_lines`
  (the legend's first two sentences are verbatim canonical; the third
  names the cheapest-break/detection marks instead of trust zones, which
  carry no meaning on a single-chain card). `_ASCII_MAP`/`_label_text`
  remain as aliases — `verify_manifest.py` imports `_ASCII_MAP`.
- No new script, schema, or machine-readable output — the change is
  rendering only; `scripts.md`'s `render_attack_paths.py` row, the
  attack-path section of `mermaid-conventions.md`, and OUT-10 carry the
  contract.

### 58. Spec #88 Phase 2 — combined attack graph renderer (ticket #105)

New `render_attack_graph.py` draws the union of every confirmed
`attack_paths[]` chain as one `flowchart LR`, spliced directly under the
`### Attack Paths` heading between `attack-graph-diagram` markers --
`finalize_report.py` invokes it at assembly right after the per-path card
injector (`render_attack_paths.py`), before masking. The same fail-soft
contract: draw what it can, note what it could not, leave gating to
`validate_report.py` (whose `check_attack_path_diagrams` already errors
when confirmed paths exist but the section is absent, so no new gate was
added). Judgment calls, all documented in the module docstring:

- **Dedup and choke points.** Actors deduplicate by actor id, step nodes
  by `steps[].finding_id`, terminals by `terminal_asset_id` (or
  `terminal_data_class` when the asset id is null). A node on more than
  one confirmed path carries `<br/>N paths` -- the choke point where one
  remediation retires several chains. Transitions deduplicate on
  `(from, to)`; a single confirmed path degenerates to the path itself
  with no count labels.
- **Edge tags resolve from the graph, weakest-class wins.** A traversal
  into a step is enabled by that step's finding, so the edge tags the
  weakest `boundary_class`/`controls[]` status among the arch-graph edges
  citing it in `finding_ids[]` (absent/disabled > unverified >
  partial/unpinned > enforced) -- the chain walks the least-controlled
  surface. The `reach` edge into the terminal is enabled by the last
  step's finding and tags the same way. Uncited findings -- or a run with
  no `--arch-graph` -- tag UNVER, the grammar's own default for an
  unclassified edge. `==>` is kept when a citing edge crosses a trust
  boundary.
- **No numbered zones.** The grammar's "numbered zones where meaningful"
  does not apply: union-graph nodes are register entities (actors,
  findings, assets), not zone-bearing graph nodes -- a `Z<n>` frame would
  invent structure the evidence does not carry. The canonical legend
  still renders verbatim, plus a second line explaining the `N paths` and
  cheapest-break notation.
- **Shared machinery, no private dialect.** `mermaid_grammar` supplies
  `label_text`, `edge_control_class`/`edge_tag`/`edge_link_style`/
  `edge_label`, `control_status_map` and `legend_lines`; the terminal
  label reuses `render_attack_paths._terminal_label` (including the
  `no graph asset` disclosure) and node-id sanitization reuses
  `render_dfd.sanitise_id`. The `:::cheapest` class from the per-path
  cards is kept on any chain's `cheapest_break.step_finding_id`.

OUT-10 updated (the section now opens with the combined figure);
report-template.md, mermaid-conventions.md, the threat-model-qa
profile/SKILL and the report-qa checklist were kept in sync.

### 59. Spec #88 Phase 3 — rendered-edge consistency + claim gates in the validator (ticket #106)

Phase 3 closes spec #88's deterministic-gate scope inside
`validate_report.py` rather than new scripts — the gates are report
checks, so they live where the other checks do. Three pieces:

- **Rendered-edge consistency.** `check_rendered_edge_consistency`
  re-parses every mermaid block inside the deterministic marked figures
  and replays each figure's projection to compare edge sets both ways.
  The DFD figure (`arch-graph-diagram`) replays `render_dfd`'s
  filter+collapse over `--arch-graph` (same exclusion kinds, deployable
  collapse, test-component exclusion the splice used); each
  `attack-path-diagram:AP-<id>` card replays the chain's
  `actor -> s1 -> ... -> term` traversal from `findings.json`; the
  `attack-graph-diagram` union replays
  `render_attack_graph.build_union`'s transition set. A phantom drawn
  edge or a projection edge that never rendered is an error — the
  deterministic figures can no longer drift from the register/graph they
  claim to depict. Node *ids* are compared, not labels: the renderers
  own label wording, the gate owns topology.
- **Claim gates on the keyed extractors (ticket #101 signals).**
  `check_fact_claim_gates` scans report prose for container-runtime and
  proxy-header claims and adjudicates them against `repo-facts.json`:
  a runs-as-root / no-USER-directive claim about a container file
  absent from `dockerfiles_missing_user` (the file declares a final-stage
  USER — the claim is wrong) errors, as does a non-root claim about a
  file the extractor listed; a does-not-handle-proxy-headers claim about
  a file anchored by a `proxy_header_signals` `file:line` key errors,
  while a handles-proxy-headers claim with no matching signal warns —
  the bounded scan is presence-only, so absence of signal is never
  treated as proof of absence. Container-file coverage derives from
  `--repo-index` `categories.container_files` union `files[]` — the
  category view is SAMPLE_SIZE-capped, so `files[]` is the recovery
  source and a missing `--repo-index` degrades the gate to a warning.
  `--repo-index` is a new validator arg wired through both invokers
  (`sec_review.py` Step 6, `finalize_report.py`'s `validate_cmd`).
- **Mermaid structural lint.** `check_mermaid` grew beyond the prior
  fence/diagram checks: unrecognised or empty diagram blocks and
  `linkStyle` indices out of range for the block's edge count error;
  `sequenceDiagram` with 3+ messages and no `autonumber` warns; and
  non-ASCII lines are counted per block — an error inside the
  deterministic marked figures (a sanitizer regression there is a
  defect) but only a warning on authored prose-diagram blocks. Per spec:
  lint accepts, never rewrites; non-ASCII is reported, not repaired;
  zero new required artifacts.

Dev harness `tests/test_mermaid_render.py` renders report-extracted
mermaid blocks through `npx @mermaid-js/mermaid-cli` when available and
skips cleanly without npx/network — a render check for developers, not
a gate. OUT-17's enumeration gained the two gate families;
`plugin/docs/scripts.md` documents `--repo-index` and the new checks.
Deferred (not built): route-liveness (410) gates and RBAC-map gates.

### 60. Spec #88 wrap-up — derived_units producer, unit scoring, compose corpus, 0.11.0 (ticket #107)

The wrap-up closes the last unwired seam the exploration map flagged and
ships the spec as v0.11.0:

- **`derived_units[]` gains its producer in `findings_state.py`.** The
  schema field existed since 3.0 and `evaluate.py` reported every
  `expected_units` corpus check UNSCORED because nothing wrote it. The
  delta script is the sole register authority, so it owns the field: it
  reads `deployable-units.json` (default `<out-dir>/`, overridable via
  `--deployable-units` — the same convention scout_repo.py uses for the
  same file, no new driver wiring needed) and rewrites the register's
  `derived_units[]` from `units[].id` whenever the file is readable. An
  authored value never survives the mechanical signal — the same
  determinism discipline as finding IDs — and a present-but-empty units
  file drops the field outright, matching the schema's "absent means
  derivation did not run or produced nothing" reading. An absent or
  unreadable file confers no authority either way: the register is left
  untouched.
- **`evaluate.py` scores unit coverage instead of only noting absence.**
  `expected_units` entries must appear in `derived_units[]` and a
  declared `expected_unit_count` must reconcile exactly; results land in
  a `unit_checks` section that feeds the hard gate and prints under its
  own "Unit coverage" heading. Units derived beyond the expected set
  warn rather than fail — honest extra coverage is not a defect, though
  a declared count still catches the divergence. A register without the
  field stays UNSCORED, never failed, so pre-producer corpora results
  are unaffected.
- **The `compose-services` corpus proves the P2 chain end to end.**
  `evaluation/corpora/compose-services/` is a synthetic three-unit
  compose repo (build-context gateway/api/worker plus an image-only
  Postgres — deliberately *not* a unit). `tests/test_compose_corpus.py`
  materialises it and drives derive_units → scout_repo → render_dfd,
  asserting every compose service renders as a declared node taking part
  in drawn edges — the "181 edges → 5 nodes, 0 drawn" failure class —
  plus the producer and the scoring above. Ground truth asserts a
  committed AWS documentation-example key pair (placeholder-class, never
  live) and unpinned service-to-service exposure on the unsegmented
  default network; `baseline.json` carries a pending entry and the stale
  `unmeasured` note for derived_units is retired.
- **`tests/test_pipeline_enhancements_p.py` aggregates the spec.**
  Following the `test_pipeline_defects_b768cb84.py` convention, one test
  per adopted item (P1–P10) re-composes the landed tickets' fixtures,
  including a mermaid-conventions doc-token drift check and the corpus
  exercise above; both new files are registered in the validator's
  hardcoded smoke tuple.
- **Version surfaces → 0.11.0** (`plugin.json`, `CHANGELOG.md` section
  covering all spec-88 work, `README.md`, every SKILL.md `version`,
  requirements-doc status). OUT-2 records the mechanical `derived_units[]`
  register contract; OUT-20 records the deployable-unit coverage gate.

### 61. Write-guard coverage for `apply_patch` — codex tool set (issue #109)

Devin exposes different file-edit tool names per model/tool set: the
default set writes via `write`/`edit`/`notebook_edit`, but sessions with
`agent.codex_tools` (e.g. `gpt-6-luna-high`) write via `apply_patch` —
observed in `tool_call_state` as `*** Begin Patch` / `*** Add File:`
payloads. The PreToolUse matcher only named the default three, so
`hook_guard.py` never ran on `apply_patch` calls: the guard-probe saw an
armed sentinel with zero receipts and aborted `inconclusive` —
the review unstartable, and any `apply_patch` write uncontained.

- `hooks.json` matcher extended to `^(write|edit|apply_patch|notebook_edit)$`;
  `preflight.WRITE_TOOL_NAMES` extended to match so the static coverage
  pre-filter enforces the same set.
- `check_write` extracts paths from `*** Begin Patch` grammar
  (`Add File:`/`Update File:`/`Delete File:`/`Move to:`) and enforces
  each independently — a multi-file patch is allowed only when every
  named path passes roots + user-owned checks; no parsable path → block.
  Bare-string `tool_input` (patch body without a wrapper dict) is
  normalized for `apply_patch` only.
- Diagnosis evidence: `sessions.db` `tool_call_state` `rawInput` for the
  failed sessions, platform logs showing 3 plugin hooks loaded, and a
  live dispatch test proving `write`/`edit`/`exec` receipts work on the
  same machine — isolating `apply_patch` as the sole gap.

### 62. Recall-regression hardening — mechanical coverage widened, noticed defects cannot vanish (v0.12.0)

A cross-run review (0.10.1 vs 0.11.1 on componode, verified 13–15 missed
findings) traced every miss to one of four mechanical gaps, so the fixes
land mechanism-side wherever detection can be proven and keep the models'
judgment for adjudication:

- **`defect_patterns` joins `scout_repo.py`'s signal set.** One new
  enumerable class with a `pattern` discriminator — unbounded-io,
  missing-timeout, ws-unbounded-frame, unbraked-route,
  unclamped-remote-knob, url-userinfo-unchecked, raw-url-check,
  host-header-derivation, arbitrary-secret-fallback, env-inheritance,
  dead-lint-script, job-no-timeout, published-binary — covering the
  verified-miss defect shapes without schema churn per future pattern.
  File-level patterns emit one row per file (disposition is a per-file
  judgment), test/fixture/mock paths are excluded, and `unbraked-route`
  balances the registration's parens so a neighbouring braked route
  cannot suppress the row — the suppression window was the exact shape
  of the componode miss.
- **`signal_disposition[]` covers every enumerable class, not four.**
  `scope_group_facts.py` partitions the full signal-bearing set (ranked
  categories plus api_contracts, dockerfiles_missing_user,
  proxy_header_signals, large_or_binary_files,
  sensitive_material_files, gitignored_but_tracked, ai_agentic_signals —
  with an `evidence` fallback for key derivation), and the coverage
  gates (`verify_threat_groups.py`, `validate_report.py`,
  `check_adjudication_coverage.py`) check the same widened set. A file
  never looked at must now show as `deferred` — the screenshots-PII
  miss vanished precisely because `large_or_binary_files` carried no
  ledger obligation.
- **Hand-offs are reconciled, not trusted.** `handoff_to` lets a
  ledger row delegate adjudication to the owning group;
  `aggregate_threat_groups.py` verifies each delegation landed and
  emits `dropped_handoffs[]` into the QA task when it did not — the
  CSRF raw-prefix miss died exactly in that gap. Groups also file
  `spillover_findings[]` (defects outside their scope, QA assigns
  ownership) and `almost_filed[]` (near-misses QA confirms or
  permanently rejects), turning silent discards into visible
  adjudications.
- **Lapsed findings are a hard gate.** Under `--previous`,
  `aggregate_threat_groups.py` emits `lapsed_findings.json` — baseline
  anchors the run did not reproduce (matched on the v3
  `defect_class|anchor` basis since current findings still carry
  `SR-PENDING-*` ids). `check_lapsed_adjudication.py` requires one
  `lapsed_adjudications[]` row per entry; failure re-drives QA once,
  then records mechanical `not-observed` defaults disclosed as a noted
  defect. `findings_state.py` honors `fixed` as `retired`.
- **Identity drift is flagged, not smoothed.** Same-basis collisions
  now salt from each finding's secondary evidence anchor —
  content-derived, so the salt reproduces across re-runs — and a
  baseline ID claimed by a divergent finding is flagged `id_reassigned`
  rather than reading as a clean carry-over. `delta_summary` gains
  `rating_changed[]` so a persisting finding that got softer is
  visible.
- **`--challenge-sweep` is opt-in.** The second adversarial
  'what did this group miss?' pass roughly doubles per-group cost, so
  it is an explicit-request flag threading init → task files → the
  group manifest's `challenge_sweep[]` ledger, not a default.

## Open Items

None.
