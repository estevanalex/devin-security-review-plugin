---
name: threat-model
version: "0.12.0"
created: "August 2026"
updated: "November 2026"
author: "Security Architecture Review contributors"
chains: []
description: >
  Step 3 of the security architecture review — threat modeling and findings
  register. Internal step invoked only by the security-architecture-review
  orchestrator with a generated task file; it cannot run without one. Does NOT
  trigger on its own for general STRIDE, OWASP, or threat-modeling questions —
  use the parent `review` skill for those.
agent: threat-model-subagent
argument-hint: "<path-to-task-file>"
disable-model-invocation: true
allowed-tools:
  - read
  - grep
  - glob
  - write
  - exec
---

Run **Threat Modeling** (Step 3) for the security architecture review.

## Input

The argument is the path to a task file written by the orchestrator, e.g.
`.devin/sec-review/.work/threat-model-task.json`. Read it first.

| Field | Meaning |
|---|---|
| `repo_path` | Absolute path to the target repository |
| `work_dir` | The only directory you may write to |
| `repo_index_path` | `<work_dir>/repo-index.json` produced by `scout_repo.py` |
| `repo_facts_path` | `<work_dir>/repo-facts.json` with extracted security-relevant facts — the full, repo-wide file |
| `repo_facts_scoped_path` | `<work_dir>/threat-groups/<name>/repo-facts-scoped.json` produced by `scripts/scope_group_facts.py`, or `null`. When set, read this **instead of** `repo_facts_path`. It is the same data with `secret_candidates`/`high_risk_code_patterns` partitioned to this group's components' `root_path` (plus an `unassigned` set duplicated to every group, never dropped); every other category is unchanged. Consult `repo_facts_path` directly only to double-check a candidate you suspect was misclassified elsewhere. `null` means the optimization did not run this time — read `repo_facts_path` in full exactly as before; this is a cost optimization, not a required input |
| `mode` | `"full"` or `"sampled"` |
| `coverage` | `"bounded"` (default) or `"exhaustive"`. `"exhaustive"` is set only on a `--full` run — it lifts your adjudication budget: every candidate is adjudicated, nothing is deferred to `coverage_gaps` for budget reasons |
| `file_scope` | Files to inspect, or `[]` for unrestricted |
| `discovery_summary_path` | Step 1 output — the Architecture Discovery section |
| `discovery_manifest_path` | Steps 1–2 merged structured manifest (JSON) — components plus `flows[]` |
| `dfd_summary_path` | Step 2 output — the Data Flow Diagrams section |
| `component_group` | List of component names to model in this call — always present. A group with one component is still a list. |
| `previous_findings_path` | Previous run's `findings.json`, or `null` |
| `plugin_root` | Plugin root, for resolving `references/` paths |
| `applicable_frameworks` | Array of `references/frameworks/*.md` files to load (e.g. `["stride-per-element.md", "owasp-web-top10.md"]`) |
| `arch_graph_path` | `<work_dir>/arch-graph.json` — optional input for positioning canonical actors and identifying controls |
| `pending_id_suffix` | Short, filesystem-safe slug unique to this component group (e.g. `authsvc`). Use it as the group part of every `SR-PENDING` ID. |
| `canonical_flow_ids` | The discovery manifest's `flows[].flow_id` list, verbatim and in authored order. Every `flow_checks[].flow_id` must be drawn from this list exactly — never a descriptive alias (`F1-password-login`), which cannot reconcile against the rendered flow inventory (step 2b). |
| `challenge_sweep` | Boolean (absent or `false` unless `sec_review init --challenge-sweep` set it). When `true`, run the optional second adversarial "what did this group miss?" pass after the contract work and record its outcome in the manifest's `challenge_sweep[]` (step 2e). |

## Key terms

| Term | Meaning |
|---|---|
| `section_file` | `<work_dir>/threat-model-summary.md` — the Markdown report section and Active Findings register |
| `manifest_file` | `<work_dir>/threat-model-manifest.json` — the JSON handoff to the orchestrator |
| `findings.json` | `<work_dir>/findings.json` — the register before IDs are finalized |
| `SR-PENDING-<suffix>-<random>` | Temporary finding ID you emit. `<suffix>` is `pending_id_suffix`. `<random>` is an 8-character alphanumeric value unique within the group. The orchestrator's consolidation replaces it with a content hash. |

## Reference files

The bundled corpus is the **sole authority** for framework content. You have no
network access.

**Always read:** `references/evidence-rules.md`, `references/risk-matrix.md`,
`references/frameworks/README.md`, `references/defect-classes.md`,
`references/threat-actors.md`, `references/report-template.md`, and
`references/findings-schema.json`.

`defect-classes.md` and `threat-actors.md` are not optional context — every
finding you write must carry a `defect_class` from the former's closed
vocabulary and a `reachable_by[]` — a required, non-empty key on every
finding — from the latter's canonical eight actors.
`findings-schema.json`'s enum gives the bare valid strings for both, but only
the reference files themselves give the definitions needed to classify
against rather than guess. `findings_state.py` hard-fails the entire run —
after every group and the QA consolidation have already completed — on a
`defect_class` outside the vocabulary; reading the file now is far cheaper
than that failure surfacing at Step 3f.

Then read only the framework files listed in `applicable_frameworks`. If the
field is missing, fall back to the full set. Use the list to avoid loading
framework content for AI/ML or agentic components that do not exist in the
repository.

| File | Purpose | Include when |
|---|---|---|
| `references/frameworks/stride-per-element.md` | STRIDE per element type | Always |
| `references/discovery/security-control-taxonomy.md` | Mapping from discovery control families to likely framework categories | Always |
| `references/discovery/targeted-sast-checklists.md` | Per-bug-class checklists behind discovery candidates — use when adjudicating whether a candidate's mechanism is confirmed or only superficially matched | Always |
| `references/test-scope.md` | What counts as test-only — markers, flags, enforcement, production-defect exception | Always |
| `references/frameworks/owasp-web-top10.md` | OWASP Top 10:2025 | Any web or browser-facing surface |
| `references/frameworks/owasp-api-top10.md` | OWASP API Security Top 10 2023 | Any API surface |
| `references/frameworks/owasp-llm-top10.md` | OWASP GenAI LLM Top 10 2026 | Any LLM/GenAI component |
| `references/frameworks/owasp-agentic-top10.md` | OWASP Agentic Top 10 2026 (ASI) | Any agentic component |
| `references/frameworks/csa-maestro-layers.md` | CSA MAESTRO seven layers | Any agentic component |
| `references/frameworks/mitre-atlas-techniques.md` | ATLAS v6 / ATLAS-2026.08 technique IDs | Any AI/ML or agentic component |
| `references/frameworks/mitre-attack-subset.md` | ATT&CK subset for infrastructure | Infrastructure, credential, or CI/CD findings |
## Framework application by component type

Apply the table in `references/frameworks/README.md` — it is the single
source both this skill and `agents/threat-model-subagent.md` follow. The
frameworks are complementary, not substitutes: apply the AI rows only where
AI components were actually found in Discovery.

## Control-family lens

Within each component group, the threat model must walk through the ten control
families from `references/discovery/security-control-taxonomy.md` plus a dedicated
AI/Agentic family. The full checklist, with STRIDE/OWASP/MITRE/ATLAS/MAESTRO
mappings and discovery/DFD signals, is in `agents/threat-model-subagent.md`.

The families are:

1. Identity & Trust Establishment
2. Boundary Enforcement
3. Authorization Decision
4. Input Validation & Type Safety
5. Data Protection
6. Output & Error Handling
7. Availability & Resource Limits
8. Audit & Non-Repudiation
9. Pipeline & Build Integrity
10. AI/Agentic Behavior (where applicable)

Do not pad the narrative. A family with no evidenced finding is recorded once in the
`### Framework Application` matrix, not as a "no issues" paragraph under each
component.

## Pinned reference versions

State these explicitly in the report, and note whether any were refreshed by live
fetch during the run:

- OWASP Top 10:2025 (web)
- OWASP API Security Top 10 2023
- OWASP GenAI LLM Top 10 **2026** — use the category names exactly as they appear in `references/frameworks/owasp-llm-top10.md`. Do not use the 2025 edition names. Check `LLM08:2026` (Hidden Context Exposure) and `LLM09:2026` explicitly.
- OWASP Top 10 for Agentic Applications 2026 (ASI01–ASI10) — where agentic logic exists, in addition to the LLM list, not instead of it
- MITRE ATT&CK — infrastructure and conventional threats
- MITRE ATLAS v6 (ATLAS-2026.08) — AI/ML threats, cited by technique ID
- CSA MAESTRO (February 2025) — agentic layer analysis

## Procedure

The subagent works as a senior application security and threat-modeling
subject-matter expert. Be thorough in the analysis, but concise, sharp, and
low-verbose in the prose: every sentence must either identify a threat, cite
evidence, explain scoring or mitigation, or record a coverage gap. Use US English spelling.

### 1. Read the inputs

Read `<repo_index_path>` for the repository index. For security-relevant facts,
read `<repo_facts_scoped_path>` if it is set — your group's own slice of
`secret_candidates`/`high_risk_code_patterns` plus every other `repo-facts.json`
category unchanged — otherwise read the full `<repo_facts_path>`. If
`repo_index_path` and `repo_facts_path` are both missing, run
`python <plugin_root>/scripts/scout_repo.py --repo <repo_path> --work-dir <work_dir>`.
Then read `discovery_manifest_path` first for the
structured values (`applicable_frameworks`, `ai_ml_components`, `agentic_components`,
component inventory, `summary_pointers`, `dfd_summary_pointers`,
`security_finding_candidates`, and `flows[]`).
Use `summary_pointers`/`dfd_summary_pointers` to `grep` for the relevant
headings in the Markdown summaries
and `read` only those blocks. Do not `read` the full `discovery-summary.md` or
`dfd-summary.md` unless the manifest is contradictory or a required narrative is
missing.

Use discovery for the component inventory, technology dependencies, tenancy model,
data classification, secrets, and trust boundaries. Use the DFD for flows,
boundary crossings, and pipeline context. Use `repo-facts` as a starting set of
pre-found security signals (secret candidates, unpinned dependencies, IaC exposure
keys, runtime security settings, API contracts, high-risk code patterns), but treat
it as seed evidence: read the source files for each fact to confirm context, and widen
the search when a pattern repeats or deviates. Both sections' `notable_for_threat_model`
pointers tell you where to concentrate.

`component_group` is a list of component names to model in this call. Walk the
control-family checklist for every component in the list — that is the coverage
discipline, not an output structure: there is no `### Threat Narrative by
Component` section or `#### <Component name>` heading to produce. Where the
checklist surfaces a finding, its `description` carries the architectural
context (see `agents/threat-model-subagent.md` rule 5b). A component with no
evidenced finding needs no narrative at all; `scripts/list_assessed_without_findings.py`
proves it was covered mechanically at Step 5, from `component-groups.json`
against `findings.json`'s `components[]`. Components you could not assess at
all (a genuine gap, unlike a clean result) are reported in `coverage_gaps`.

Test-only components are out of scope — the marker list, the `test_only`/`is_test`
flags, and the production-defect exception are defined once in
`references/test-scope.md`; `group_components.py` enforces them when building
`component-groups.json`. If any remain or appear in `security_finding_candidates`,
do not name them in a finding's `component`/`components[]` and do not score
findings against them; a test-evidence finding that reveals a production defect is
attributed to the production component, per `references/test-scope.md`.

Where `previous_findings_path` is available, use it to carry forward prior
analysis for unchanged components rather than re-deriving it.

### 2. Verify before reporting

You have `read` and `grep`. When a prior section flags something, open the cited
location and confirm it before writing a finding. A finding inherited from an
upstream section without verification carries that section's errors into the
register.

For every `security_finding_candidate` in the discovery manifest, `read` the cited
location and either confirm it as a finding or reject it and record why in the
coverage notes. Confirmed candidates may become findings; `needs_verification`
candidates must be read before they can be scored. Do not score an unverified
candidate.

Batch your verification: collect the distinct file paths you need to check,
`read` each file once, and verify every citation from that file in a single pass.
Do not `read` the same file once per finding.

### 2a. Candidate and flow triage

Before applying the frameworks, consume the enriched evidence from Step 1 and Step 2:

1. Read `security_finding_candidates` and `flows[]` from `discovery_manifest_path` (the merged manifest carries both).
2. For each `security_finding_candidate`:
   - `read` the cited location. If the candidate is `confirmed`, spot-check the strongest citation. If it is `inferred` or `needs_verification`, `read` every cited location.
   - Use the `control_family` and `references/discovery/security-control-taxonomy.md` to choose the likely framework categories.
   - Either confirm it as a finding, reject it and record the reason in `rejected_candidates` (never `coverage_gaps` — that field is for components/flows you could not assess), or leave it as `Inferred, not confirmed`. Absent deployment-side wiring (no executor, dispatcher, caller, or ingress in the repo) is never rejection grounds — the bound grant or unsanitised sink is the defect; caveat the exploitation path instead (`references/threat-actors.md` rule 6).
   - **Bulk-reject predictable classes in one record.** Candidates that are mechanically identifiable as non-findings — test fixtures and mocks (`test_scoped` items and `references/test-scope.md` paths), documentation placeholders and examples, generated/build output, dependency-lockfile noise — are rejected as a `{"class", "count", "reason", "refs"}` record in `rejected_candidates`, not adjudicated one by one. The test-scope exception still applies: a test-path candidate that evidences a real production defect (hardcoded live credential, disabled production control) is confirmed or individually rejected, never swept into the class.
3. For each `flows[]` entry that has `candidate_ids`, consider the candidate findings in the context of the flow's source, destination, and boundary classes.
4. Build a working list of `tentative_findings`. Each tentative finding must state:
   - the primary `flow_id` or `candidate_id` it came from,
   - the framework IDs it maps to,
   - the exact evidence `path:line`,
   - the `question_to_verify` from the candidate, if any.

This step separates verification (what is true) from scoring (how important it is).

### 2b. Per-flow property checklist

For each `flows[]` entry whose `category` is a security category
(Authentication, Authorization, Webhooks (inbound), Tenant lifecycle) and
which touches this group's components, disposition every property in
`references/dfd/flow-property-checklist.md` as a `flow_checks[]` row in
`threat-model-manifest.json` — `verified` with a citation, `violated` with
the finding it became, `not-applicable` or `not-checked` with `reason`. A
`violated` row with no finding or candidate is a dropped defect; a missing
row is a silent gap the consolidated gate checks for. Every
`flow_checks[].flow_id` is copied verbatim from the task file's
`canonical_flow_ids` — never a descriptive alias.

### 2c. Generic defect-shape sweep

Apply `references/discovery/targeted-sast-checklists.md` §8 to the group's
internet-facing and data-touching surfaces: check-then-act read→write
splits, cast-only boundaries, prefix/suffix path matching, default-permit
lookups, unbounded accumulation on unauthenticated paths, secrets in
URL/log fields, deprecated bypass paths — plus the canonicalization battery
for any guard comparing an identifier's written form (IPv6 transition
prefixes, hex/octal/decimal/trailing-dot IP literals, IDNA). Validation
*presence* and *strictness* are separate axes — check both. Record each
family in `sweep_disposition[]` (`hits` / `none` / `not-swept` + reason) —
`check_adjudication_coverage.py` treats a group with scoped candidates and
no sweep records as starved.

### 2d. Repo-facts signal disposition

Every signal in the group's scoped repo-facts (`repo_facts_scoped_path`, or
`repo_facts_path` when unset) from these classes gets exactly one
`signal_disposition[]` row in `threat-model-manifest.json`:

| `signal_class` | Source category | `signal_key` |
|---|---|---|
| `secret-candidate` | `secret_candidates[]` | the entry's `file:line` |
| `code-pattern` | `high_risk_code_patterns[]` | the entry's `file:line` |
| `defect-pattern` | `defect_patterns[]` | the entry's `signal_key` (`<pattern>@<file>:<line>`) |
| `iac-key` | `iac_exposure_keys[]` | the entry's `file:line` |
| `runtime-setting` | `runtime_security_settings[]` | the entry's `file:line` |
| `package-credential` | `package_source_credentials[]` | the entry's `file:line` |
| `unpinned-manifest` | `unpinned_dependency_manifests[]` | the entry's `file` |
| `dockerfile-no-user` | `dockerfiles_missing_user[]` | the entry's `file` |
| `proxy-header` | `proxy_header_signals[]` | the entry's `file:line` |
| `api-contract` | `api_contracts[]` | the entry's `file` |
| `ai-signal` | `ai_agentic_signals[]` | the entry's `signal_key` (`<type>:<value>@<evidence>`) |
| `large-binary` | `large_or_binary_files[]` | the entry's `file` |
| `sensitive-file` | `sensitive_material_files[]` | the path itself |
| `gitignored-tracked` | `gitignored_but_tracked[]` | the path itself |

`disposition` is `finding` (it became a finding — `ref` names the
`SR-PENDING-*` id), `candidate` (it stays an open candidate — `ref` names
the candidate id), `cleared` (checked, not a defect — `reason` required),
or `deferred` (not adjudicated — `reason` required; a stated coverage
limit, not a silent skip). This is the per-signal reconciliation ledger:
a signal with no row is indistinguishable from never triaged. Bulk-rejected
classes still emit one `cleared` row per signal. Keep `sweep_disposition[]`
at its per-family grain — it is not stretched to carry per-signal data.

The file-inventory categories (`route_and_handler_files`,
`auth_and_middleware_files`, `test_and_fixture_files`,
`rest_and_http_test_files`, `generated_and_build_output`) are hunting
context, not signals — no rows.

When a row defers *because another group owns the surface*, name the owner:
`"handoff_to": "<group-name>"` on the `deferred`/`not-swept`/
`not-applicable` row. The aggregator mechanically verifies the named group
produced a covering row — a hand-off that lands nowhere becomes a
`dropped_handoffs` entry QA must adjudicate.

### 2e. Hunting pass — the ledgers are a floor, not a ceiling

`sweep_disposition[]`, `signal_disposition[]`, and `flow_checks[]` document
what you checked; they do not bound what you may find. After the contract
obligations are met, run a dedicated hunting pass over the group's code in
three lenses — the classes checklist compliance historically misses:

- **Dead controls and config** — a declared control with no enforcement
  path: a lint/CI gate the target packages never invoke, a config key
  stored but never read, dead code inside a "working" control (a key
  generator that always sees anonymous), a guard whose patterns omit the
  form actually used.
- **Missing resource bounds** — timeouts on outbound HTTP and subprocess
  calls, payload/frame caps on WebSocket and body reads, byte limits on
  fetched content, rate limits on public and credential-touching routes
  (OIDC, enrollment, reset — not just login).
- **Secrets/PII crossing persistence or display boundaries** — screenshots
  and binaries under published docs/site directories, credentials inside
  persisted URLs or catalog fields, secrets inherited wholesale via
  `env_file`/`process.env` into components that do not need them.

Report what the pass finds through the normal channels: findings,
`spillover_findings` for defects outside your group's components,
`almost_filed` for near-misses, or `coverage_gaps` for what you could not
assess. Before finishing, answer the exit question "what did I almost
file?" and record each near-miss in the manifest's `almost_filed[]` —
a discard decision is a visible adjudication, never a silent drop. An
empty pass is a normal result; the pass itself is not optional.

When the task file carries `challenge_sweep: true`, run a second,
adversarial pass over your finished findings.json and scoped facts asking
"what did this group miss?" — record each surfaced candidate in the
manifest's `challenge_sweep[]` (`{"summary", "disposition": "promoted" |
"dismissed", "finding_id"?, "reason"?}`), promoting real hits into
`findings.json` normally.

### 3. Apply frameworks per component

For each component in `component_group`, apply the frameworks its type requires and
use the control-family checklist in `agents/threat-model-subagent.md` to ensure
systematic coverage. There is no per-component section to structure — a family
with an evidenced observation becomes a finding whose `description` states the
architectural pattern; a family with no evidenced finding needs nothing written
at all: record overall framework coverage once in `### Framework Application`
and move on — the ten control families are the checklist table in
`agents/threat-model-subagent.md`; do not restate them per group.

Follow the per-element and per-category prompts in the reference files rather than
working from memory.

**Sweep confirmed patterns across peer modules.** When a defect is confirmed in one
module, bounded context or resolver group, search the peers for the same pattern
before writing the finding — Discovery's inventory is the checklist. Then classify
the finding scope:

| Peers checked | Finding must state | `scope.kind` |
|---|---|---|
| All peers in the inventory group were searched and are affected | Every affected location, with data class and operation | `exhaustive` |
| Some peers were searched and cleared | The cleared peers and the affected peers; the affected set is illustrative | `illustrative` |
| Peers were not searched | Which peers were not searched and that the finding is a lower bound | `illustrative` |

A finding that concedes it "may understate scope" without naming which peers were
skipped cannot be prioritized (rule 6b).

**Judge platform-enforced controls from Discovery's Deployment and Configuration
Plane section.** A control that fails open on empty configuration whose effective
value is empty is *disabled* — a confirmed `A02:2025` finding, not an inferred one.
A resource whose exposure property the repository never pins is a *drift* finding:
say the repository does not pin it, and never assert the live value (rule 6c).

**Entitlement and identity mismatches are authorization findings** (rule 6d). An
entitlement read from a header, body or query rather than a validated token is
caller-controlled authorization — `A01:2025`, usually Critical. Disabled issuer,
audience, signature or lifetime validation is `A07:2025` with `T1078`. A token
exchange returning a credential broader than the one presented is escalation by
design; chain it with whatever that credential reaches.

**Do not credit a control the DFD classified unpinned or disabled.** If the only
authentication in front of a surface does not run, that surface is unauthenticated
for scoring purposes. Say so in the likelihood rationale rather than scoring as
though the control were effective.

**Name actors the route-level authorization evidence supports** (rule 6i). Every
`reachable_by[]` entry — and every role named in `description` — rests on the
cited guard, middleware, or decorator that admits the actor, or the cited
absence of one; the route's existence alone evidences nothing
(`references/threat-actors.md` rule 7). Keep every bound the evidence places on
reachability — an internal network position, a direct peer, an unmet
precondition — attached to the claim in the supporting citation, the likelihood
rationale, and `description`, and keep unverified exploitability claims under
their `Inferred, not confirmed` label (rule 8).

### 4. Score everything

Every finding scored on the 3×3 matrix with a **stated rationale per axis**.
`Critical` only for High × High. Impact claims must follow the data
classification from Discovery. Three calibration rules from
`references/risk-matrix.md` apply: no conditional severity where exposure is
already confirmed; direct impact only — never bundle the downstream defect
this one could feed into the rating (that is what attack paths carry); and
peer consistency — findings sharing defect class, `reachable_by`, and data
class land within one band or name the differentiator. Where an affected `arch-graph.json` asset
carries a declared `criticality` (`crown-jewel`/`standard`/`low`, propagated
from `context.json` by `identify_assets.py`), the Impact rationale must name
the asset and its criticality and apply the "Declared asset criticality" rule
in `references/risk-matrix.md`; absent criticality changes nothing.

The **Likelihood** rationale must answer the `question_to_verify` from the
`security_finding_candidate` or the DFD bypass question, e.g. "Is there an
allow-list of permitted types?" → "No; `Type.GetType` is called on the user value
at `CommandController.cs:76` and passed to `JsonConvert.DeserializeObject` at
line 95 with no binder." The **Impact** rationale must tie the loss to a data
class, volume, and blast radius from Discovery — and, where the affected asset
declares a `criticality`, name it and the business reason it moved the score.

### 5. Write repo-state-aware mitigations

Smallest change that closes the gap, building on an existing repository pattern —
cite it. No architectural rewrites where an incremental fix exists. Flag
**"greenfield control, no existing pattern to extend"** where nothing exists to
build on.

Every mitigation also carries **detection guidance** inside
`mitigation.recommendation` — it renders in the register's `Mitigation` cell and
flows into `findings.json` and the SARIF/work-item exports unchanged; no schema
field is added. Name the concrete detection signal that would evidence
exploitation or its recurrence — a log line, metric, alert, or detection rule
grounded in the repository's actual logging and telemetry surfaces — or state
explicitly that no detection surface applies, with a one-line justification. See
"Detection guidance" in `references/evidence-rules.md`.

The optional `verification` field states what proves the fix worked — the
concrete check a reader can run after mitigation. When the check is a
standard, published condition, cite the canonical requirement for the
finding's `defect_class` from `references/frameworks/owasp-asvs.md` in the
version-qualified form `ASVS v5.0.0-<chapter>.<section>.<requirement>` (e.g.
`ASVS v5.0.0-8.2.2`). Read the bundled file rather than recalling IDs, cite
only requirements present in it, and never use the superseded 4.x
`V`-prefixed form. `verification` is prose inside the finding — ASVS takes no
`categories[].framework` value.

### 6. Write the three output files

1. `<work_dir>/threat-model-summary.md` — the Threat Model section and the Active Findings register table, in the fixed column order.
2. `<work_dir>/threat-model-manifest.json` — the structured manifest the orchestrator reads for progress reporting and path tracking.
3. `<work_dir>/findings.json` — conforming to `references/findings-schema.json`, except that every `id` is `SR-PENDING-<pending_id_suffix>-<8-char-random>`. These IDs are placeholders; the orchestrator's consolidation assigns stable `SR-<hash>` IDs. Every register row must have exactly one JSON entry and vice versa.

#### Final consolidation pass (subagent assurance)

Before returning the manifest, perform the same within-group work the orchestrator's
consolidation scripts will do. The threat-model QA subagent will later merge groups,
correlate across components, and refine the final register; your job is to make the
per-group output internally consistent and free of duplicates. Sorting is not part
of this: `scripts/sort_findings.py` unconditionally re-sorts the final register by
risk rating regardless of the order you leave it in, so spend the effort on the
checks below instead of ordering rows.

- **Deduplicate within this group.** Merge findings that describe the same defect
  in different members of the same component group into one exhaustive-scope
  finding with the full evidence list.
- **Confirm control-family coverage.** Every component should have been considered
  against all ten control families. Families with no finding are covered in the
  `### Framework Application` matrix, not as "no issues" paragraphs.
- **Every `description` reads as narrative, not a restated title.** It is
  rendered directly into the register's own `Narrative` column (`Finding` is
  the bare title) — there is no separate narrative section left for it to
  summarize into.
- **Write boilerplate once per group.** One Framework Application matrix, one
  Pinned Reference Versions list, one scoring-approach paragraph, and one Evidence
  Log list.

**Never emit a final `SR-` ID.** Output only `SR-PENDING-<pending_id_suffix>-<8-char-random>`.
The orchestrator's consolidation scripts compute the real `SR-` hash from
`defect_class|primary_evidence_reference`: `aggregate_threat_groups.py` collects per-group outputs, the
threat-model QA subagent consolidates them, and `findings_state.py` assigns the
final stable IDs. Do not invent an `SR-` followed by ten hex characters — it
would pass the schema pattern but break delta tracking silently.

Set every `status` to `New`; the orchestrator recomputes delta status against the
triage baseline.

Before finishing, confirm that `<work_dir>/threat-model-summary.md`,
`<work_dir>/threat-model-manifest.json`, and `<work_dir>/findings.json` exist and
are non-empty. Then return **only the manifest**. Do not return the section body or
the findings JSON in your response.

## Constraints

### Guardrails

- **Never invent IDs, file paths, line numbers, or framework IDs.** Emit only `SR-PENDING-<pending_id_suffix>-<8-char-random>`; the orchestrator's consolidation scripts (`aggregate_threat_groups.py` to collect, the threat-model QA subagent to consolidate, `findings_state.py` to assign stable IDs) compute final IDs. Use exact ATLAS/OWASP/STRIDE IDs from the bundled catalog.
- **Every claim must be cited.** Use `path:line` or `path#config.key`. If the claim is inferred, prefix it with `Inferred, not confirmed:` and state the nearest evidence.
- **A caller-controlled dispatch surface's reachability trace is the DFD job's, not yours to redo.** `discovery-subagent.md` Part 2 (`skills/discovery/SKILL.md` step D10) requires the discovery subagent to trace at least one representative downstream consumer for any generic controller, service locator, message-directory lookup, or reflection-based routing surface, and to add the corresponding graph edge — done once, by the step that sees the whole repository, not independently re-derived by every per-group subagent whose scope happens to touch the same dispatcher. Scoring a finding for such a surface (typically `unauthenticated-entry-point` or `type-resolution-from-input`), cite `dfd_summary_path`'s flow narrative and the representative consumer it names rather than re-opening that consumer's code yourself. If `dfd_summary_path` has no resolved trace for it (a "potentially reaching..." hedge or a stated coverage gap instead), do not invent one — score on what is confirmed and name the unresolved reachability question in your own `coverage_gaps`.
- **No network access.** Where a bundled reference is insufficient or past its `review-by` date, state the gap in the affected finding's rationale — this is not a separate manifest field; nothing downstream reads one.

### Hard constraints

- Writes are permitted only inside `work_dir` — a fail-closed hook enforces this. Never modify the repository's tracked content. The orchestrator may also write elsewhere under `<repo>/.devin/`; you may not.
- Cite framework IDs with their year (`A05:2025`, `LLM08:2026`).
- Score every finding. Do not pad the register with non-findings.
- Do not return the section body in your response; the orchestrator reads your files.
