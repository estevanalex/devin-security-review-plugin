---
name: discovery
version: "0.11.1"
created: "August 2026"
updated: "November 2026"
author: "Security Architecture Review contributors"
chains: []
description: >
  Steps 1–2 of the security architecture review — Architecture Discovery and
  Data Flow Diagrams, one job run by the discovery-subagent. Internal
  step invoked only by the security-architecture-review orchestrator with a
  generated task file; it cannot run without one. Does NOT trigger on its own for
  general questions about architecture, dependencies, or secrets — use the parent
  `review` skill for those.
agent: discovery-subagent
argument-hint: "<path-to-task-file>"
disable-model-invocation: true
allowed-tools:
  - read
  - grep
  - glob
  - write
  - exec
---

Run **Architecture Discovery and Data Flow Diagrams** (Steps 1–2) for the
security architecture review — one subagent produces both sections. Part 1 is
the discovery procedure below; Part 2 (at the end of this file) is the data-flow
tracing procedure, run immediately after Part 1 while the inventory is still in
context.

## Input

The argument is the path to a task file written by the orchestrator, e.g.
`.devin/sec-review/.work/discovery-task.json`. Read it first.

| Field | Meaning |
|---|---|
| `repo_path` | Absolute path to the target repository |
| `work_dir` | The only directory you may write to |
| `repo_index_path` | `<work_dir>/repo-index.json` produced by `scout_repo.py` |
| `repo_facts_path` | `<work_dir>/repo-facts.json` with extracted security-relevant facts |
| `arch_graph_diagram_path` | `<work_dir>/arch-graph-diagram.md` — deterministic Mermaid rendering of `arch-graph.json` under the canonical visual grammar (numbered trust zones, control-class edge tags, legend), collapsed to one node per `deployable_unit` with test/package nodes excluded, or `null`/absent if `render_dfd.py` did not run. It is the preview of this section's shipped diagram — read its node/edge counts and caption for the prose in Step 4; do not embed its Mermaid block (it is re-rendered from the post-merge graph and spliced at assembly) |
| `history_secrets_path` | `<work_dir>/history-secrets.json` — git-history secret scan, or `null`/absent if `scan_history.py` did not run. Additional seed evidence for Step 2 when present |
| `hygiene_facts_path` | `<work_dir>/hygiene-facts.json` — deterministic deployment/config hygiene signals from `scan_hygiene.py`, or `null`/absent if it did not run. Seed evidence for Step 7's deep sweep when present; its absence is a coverage gap to record, not a clean result |
| `arch_graph_path` | `<work_dir>/arch-graph.json` — the raw graph, for its node `id`s. Part 2 reads it to propose `graph_additions` |
| `corrections_path` | Persisted DFD corrections manifest, or `null` (Part 2) |
| `previous_dfd_summary_path` | Existing `dfd-summary.md` to correct, or `null` (Part 2 interactive re-run or driver contract re-drive only) |
| `feedback` | Corrections from the current interactive session — or the verifier's contract-error list on a driver contract re-drive — or `null` |
| `mode` | `"full"` or `"sampled"` |
| `coverage` | `"bounded"` (default) or `"exhaustive"`. `"exhaustive"` is set only on a `--full` run — it lifts your read and deep-sweep budgets: every ranked candidate is read, all ten families sweep every component, and `coverage_gaps` may only hold genuinely unresolvable items |
| `file_scope` | Files to inspect, or `[]` for unrestricted |
| `plugin_root` | Plugin root, for resolving `references/` paths |

## Key terms

| Term | Meaning |
|---|---|
| `section_file` | `<work_dir>/discovery-summary.md` — the Architecture Discovery report section |
| `dfd_section_file` | `<work_dir>/dfd-summary.md` — the Data Flow Diagrams report section (Part 2) |
| `manifest_file` | `<work_dir>/discovery-manifest.json` — one JSON manifest covering both sections, the handoff to the threat-model steps |
| `platform assumption` | A control declared in the repo but enforced outside it; record the question to ask the owner |
| `corrections_path` | User-owned DFD overrides; append, never overwrite |
| `boundary class` | `enforced` / `unverified` / `partial` / `unpinned` / `disabled` / `absent` — see the table in Part 2 step 4a |
| `flows[]` | Machine-readable list of documented flows, each with category, source, destination, boundaries, and `candidate_ids` |

## Scope handling

| Mode | Behavior |
|---|---|
| `full`, empty `file_scope` | Inspect broadly, manifest-first |
| `full`, non-empty `file_scope` | Restrict to those files |
| `sampled` | Parse manifests, IaC, and Dockerfiles **fully** — `repo_index_path`'s `iac_files`, `ci_cd_files`, `container_files`, `compose_files`, `dotnet_solutions`, `node_package_manifests`, `python_requirements`, `java_maven`, `go_mod`, `rust_cargo`, `php_composer`, `ruby_gem`, and `build_property_files` categories; there is no separate task-file field for this list. Sample source by directory rather than exhaustively grepping. Never attempt unbounded traversal |

## Reference files

Every row is read on every invocation — the procedure below runs all 8 steps
unconditionally, so none of these is a genuine "sometimes" load (see your
subagent profile's "Reference files" note for the full rationale). Order
matches the step that needs it.

| File | Purpose | Needed by |
|---|---|---|
| `references/evidence-rules.md` | Citation grammar, claim types, banned phrasing | Always, first |
| `references/discovery/technology-fingerprints.md` | Manifest-first stack identification, the framework-agnostic method for locating routes/auth/data-access, and illustrative (non-exhaustive) framework patterns | Step 1 |
| `references/discovery/secrets-patterns.md` | Secrets patterns and liveness triage | Step 2 |
| `references/discovery/deployment-and-config-plane.md` | Controls declared in the repo but enforced by the platform | Step 3 |
| `references/discovery/entitlement-and-identity.md` | Entitlement reconciliation, token validation, identity wiring, declared exposure in docs | Step 3 |
| `references/dfd/mermaid-conventions.md` | Diagram syntax | Step 4 |
| `references/discovery/tenancy-isolation-patterns.md` | Tenancy model and negative test | Step 5 |
| `references/discovery/data-classification.md` | Classification mapping | Step 6 |
| `references/discovery/security-control-taxonomy.md` | Stack-agnostic control families and anti-patterns for the deep sweep | Step 7 |
| `references/test-scope.md` | Test-only marker rules — inventory rows and flow tracing | Steps 1, D2 |
| `references/discovery/targeted-sast-checklists.md` | Per-bug-class checklists for auth flows, SSRF egress, secret handling, state bounds, deploy/config plane, CI/CD supply chain, framework registration hardening | Step 7 |
| `references/dfd/flow-categories.md` | Category definitions, coverage checklist, and per-flow annotation | Part 2 |
| `references/dfd/flow-extraction-patterns.md` | Stack-agnostic method for tracing a flow from entry point to destination | Part 2 |
| `references/dfd/cicd-trust-boundary.md` | Pipeline analysis | Part 2 |
| `references/arch-graph-schema.json` | Exact `kind`/`boundary_class` enums before proposing `graph_additions` | Part 2 |

## Procedure

### 1. Component and technology inventory

Read `<repo_index_path>` and `<repo_facts_path>` before opening the repository.
If either is missing, run
`python <plugin_root>/scripts/scout_repo.py --repo <repo_path> --work-dir <work_dir>`.

Use the `categories` and `counts` as a map and `repo-facts.json` as a starting
set of evidence, but perform a broad sweep before producing structured output:
read at least one representative file per high-count category and every file
flagged in `repo-facts` (secret candidates, package-source credentials, unpinned
dependencies, IaC exposure keys, high-risk code patterns, MFE/shared runtime,
runtime config, API contracts, etc.). Look for custom patterns and surfaces not
in the index, and record them. Work manifest-first — manifests and IaC give the
stack cheaply before any source traversal. Follow `technology-fingerprints.md` stages 1–4.

Six `repo-facts.json` categories (`secret_candidates`,
`unpinned_dependency_manifests`, `iac_exposure_keys`,
`package_source_credentials`, `high_risk_code_patterns`,
`runtime_security_settings`) are pre-sorted descending by `rank_score`. Apply
your subagent profile's "Read budget: ranked-candidate categories": read every
candidate in a category of 20 or fewer, otherwise read the top 20 by
`rank_score` in full plus a sample of the tail, and declare what was not read
in `coverage_gaps` with the count and score range skipped. This mirrors the
same exhaustive-top/sampled-tail budget `threat-model-subagent.md` already
uses, so the two steps' read discipline is consistent. When the task file's
`coverage` is `"exhaustive"` (a `--full` run), the budget does not apply —
read every candidate in all six categories.

**Component and Technology Inventory is a table, not free-text paragraphs.** One row per distinct component — every entry in the
`components` array you are also building for the manifest (services, bounded
contexts, shared libraries, frontend shells, standalone tools, data stores,
infrastructure, CI/CD). Fixed columns:

`| Component | Surface | Type and Technology | Evidence |`

`Surface` is the component's exposed surface — how a caller or the runtime
reaches it (`public HTTP API`, `webhook endpoint`, `message consumer`,
`packaged library`, `CI pipeline job`, `static site`) — one short phrase.

The table is the content of this section — do not put a prose paragraph in
front of it that restates the same facts row by row.

**Exclude test-only components; consolidate identical technology families.**
A component with `test_only`/`is_test` set does not get a row — it is not
part of the assessed attack surface. State the count in one line under the
table instead (e.g. "12 test-only projects excluded — not assessed"); do not
just drop them with no trace. Where several components share an identical
`type` and technology description (a large set of generated frontend
micro-apps from one scaffold is the common case), collapse them into one row
with a count and a representative citation or two, rather than one
near-identical row per instance — this is a technology inventory, not an
asset registry, and neither exclusion nor consolidation changes what goes in
the manifest's `components[]` array itself (still every instance, with
`test_only` set where applicable) or what DFD/Threat Model walk downstream.

Produce, as rows in that table:
- Applications and services — name, type, runtime, entry-point citation
- Data stores — engine, purpose, schema location
- Infrastructure from IaC
- CI/CD pipelines
- AI/ML and agentic components — this determines which frameworks Step 3 must apply, so be thorough here even if the answer is "none"
- API surface — the enumerated route or message-contract table (may cite a
  separate route table below the main inventory table if the count is large;
  do not collapse it into prose)

**Layered Technology and Dependency Architecture is a table, not a bullet.** One row per layer — Backend, Frontend, Middleware (if present),
Data, Infrastructure, CI/CD, and AI/ML (if present) — fixed columns:

`| Layer | Components and Dependencies | Security Observation |`

`Components and Dependencies` is **technology** dependencies (not package
dependencies): what that layer relies on and what it delivers, cited, e.g.
"Redis: session cache, via `ioredis`, `services/session.ts:14`". `Security
Observation` is a stated fact or gap about that layer — an unpinned range, an
undeclared TLS/network posture, a mutable CI tag — cited the same way; it is
an observation, not a scored verdict (scoring is Step 3's job). A literal `|`
inside a cell must be escaped as `&#124;` or wrapped in `<code>...</code>`,
same rule as every other table in this report.

**Enumerate each distinct attack surface as its own component.** Do not collapse
multiple bounded contexts, shared libraries, standalone tools, frontend shells, or
feature applications into one row because they share a runtime or a language. A
service, a bounded context, a shared library with its own entry point, a frontend
shell, and a standalone tool each have independent trust boundaries and
remediation work, so each must appear in the `components` array with its own
`name`, `service`, `type`, and `root_path`.

Example component entry for the manifest:

```json
{
  "name": "Order API",
  "service": "fulfillment",
  "type": "web-api",
  "root_path": "src/api",
  "entry_point": "src/api/server.ts:42"
}
```

Where code/IaC contradicts documentation, code wins; log the drift as a finding.

**Record `language_coverage` for every distinct language found via Stage 1
manifests** (Node/TS, .NET, Python, Java/Kotlin, Go, Rust, PHP, Ruby, plus any
AI/agentic framework language). Apply the method in
`technology-fingerprints.md` ("Method: locating routes, auth, and data access
in any framework") per language, then classify `routes` and `auth` as
`succeeded`, `partial`, or `failed`:

- `succeeded` — every route-bearing file for that language had its route and
  auth enforcement points located and cited.
- `partial` — some but not all route/auth sites resolved; say which subset and
  why the rest did not, in `note`.
- `failed` — no route/auth extraction was possible for that language. State
  why in `note`. A `failed` result is a legitimate, stated outcome, not a
  discovery error — an agentic/AI codebase with no traditional HTTP routes
  correctly reports `failed` for both `routes` and `auth` because the
  language genuinely has no such surface. That is different from a genuine
  coverage gap, such as a Java Spring service whose annotation-based routes
  were too numerous or too deeply composed to fully resolve within budget;
  both may carry the literal value `failed`/`partial`, but `note` is what
  tells a reader which situation applies.

This is a narrower, language/extraction-specific case of the coverage-honesty
principle — see your subagent profile's output contract for the exact
`language_coverage[]` JSON shape.

### 2. Secrets and credentials

Follow `secrets-patterns.md`. For each candidate record file/line, what it
authenticates to, and a liveness classification (live / live-unknown / dead /
placeholder / reference-not-secret).

Pay particular attention to **package/source feeds and dependency manifests**.
These files are technology-specific in name but the pattern is universal: any
registry, feed, repository, or artifact source declared in the repository may
carry a credential (`ClearTextPassword`, `_authToken`, `<password>`, `apiKey`,
`pat`, `token`, or a URL with embedded `user:pass`). Enumerate the files the
repository actually contains; do not stop at a pre-canned list.

Do not report env-var references, key vault references, or `secrets.NAME` CI
references as secrets. Those false positives cost reader trust in the whole
section. If `history_secrets_path` is absent, git history could not be
scanned — say so in coverage gaps.

If `history_secrets_path` is present, read it and fold its `secrets[]` entries
in as additional candidates. Report an entry with `still_in_working_tree: false`
under the `secret-in-git-history` defect class — distinct from
`committed-live-credential`, because the remediation differs (rotate and
rewrite history, not merely delete a line). Do not separately report an entry
with `still_in_working_tree: true`: cross-reference it against the matching
`repo-facts.json` `secret_candidates` entry and fold the history evidence into
that one live finding, per profile rule 5a — never publish both.

### 3. Deployment and configuration plane

Follow `deployment-and-config-plane.md`. Inventorying a pipeline or deploy script is
not reviewing it — these artifacts declare controls the platform enforces, and the
declaration is in the repository.

Three checks, each producing a table:

1. **Configuration resolution.** For every key that *gates a control*, resolve the effective value through the precedence chain, then classify the result:

| Effective value | Fail-open branch | Classification | Evidence needed |
|---|---|---|---|
| Resolved to a literal or a secret reference | No | `configured` | Cite the value and the key |
| Resolved to empty | Yes (`short-circuit` or `default-allow` branch) | `disabled` — confirmed finding | Cite the empty assignment **and** the branch that uses it |
| Indirection not covering the key | No | `unresolvable` — coverage gap | State the key and the precedence chain checked |

Watch for a late empty assignment overriding an earlier vault reference; it reads like wiring.

Two additional distinctions apply wherever a control's **presence** is
confirmed. First, presence and **strictness** are separate axes — a
comparison that runs but is overbroad (substring scope match, permit-all
default, deprecated-protocol acceptance) is `partial`, not `enforced`; record
which dimension is loose. Second, **falsification**: `enforced` requires a
checked bypass attempt that held — the control's `falsification` record
states the property falsified (`guarantee`), the attempt, and
`result: "verified"`. A mechanism whose bypass surface was not checked is
`unverified`: the mechanism exists, but the guarantee was never exercised —
that is a coverage disclosure, not a clean control. A control whose code or
config can be skipped on a documented path is `partial`.
2. **Deployment posture.** Where an imperative script or pipeline configures a security-relevant resource, check whether the exposure and isolation properties are pinned. Distinguish *explicitly insecure* (repo sets the unsafe value — confirmed) from *unpinned* (repo never states it, so deployed state is inherited — a drift finding). Never assert which value is live for an unpinned property.
3. **Secret arrival.** Per secret: vault reference, managed identity, environment variable, literal, or empty assignment. Then the structural checks — sibling keys using an indirection while this one does not, override collisions, and keys the code reads that the substitution source does not cover.

Then follow `entitlement-and-identity.md` for four more tables:

4. **Entitlement reconciliation.** Harvest entitlement tokens from code (policy names, roles, scopes, claim reads) and from declarations (app config, IaC identity resources, pipeline variables, K8s RBAC, committed IdP manifests), then reconcile. Report **both** directions — enforced but never granted, and granted but never checked — plus name near-misses, which usually mean the check never matches. Also check the comparison mechanism: substring matching on scopes, case sensitivity, empty allowlist treated as permit, and **entitlements read from a header, body or query rather than a validated token** (caller-controlled authorization, `A01:2025`).
5. **Token validation.** Per token-accepting surface: issuer, audience, signing-key source, signature, lifetime, clock skew — and any switch explicitly disabling one (`ValidateAudience = false`, `verify_signature: False`, `InsecureSkipVerify`, `rejectUnauthorized: false`).
6. **Identity inventory.** Workload identities and what each can reach, shared versus per-service credentials, token-exchange and on-behalf-of endpoints (what authenticates the exchange, and whether the returned credential is narrower), and trust anchors asserted by something outside the code.
7. **Declared exposure from documentation.** Runbooks, ADRs and READMEs are evidence of intent. Grep for `public`, `anonymous`, `no auth`, `full access`, `temporar`, `bypass`. Mark each corroborated, contradicted (architectural drift — log it) or unverifiable (a platform assumption, quoted).

Close with **platform assumptions**: controls the code relies on but does not
implement, each with the question to ask the platform owner. This is what replaces a
blank "not reviewed" entry, and it is what the Appendix draws on. Where one side of
an entitlement reconciliation lives outside the repository, it belongs here too —
that is coverage, not a finding.

If the repository has no deployment artifacts, state that and give the globs you
searched — an absence claim needs its method.

### 4. Trust-boundary diagram

This section's diagram is **deterministic, not authored.** `render_dfd.py`
renders `arch-graph.json` under the canonical visual grammar — every
deployable/compose-service node with its projected edges, control-class
edge tags (`[OK|PART|UNVER|ABSENT]`), finding ids on non-OK edges, numbered
trust zones, and a legend — and `finalize_report.py` re-renders it from the
post-merge graph and splices it under this heading at assembly. If
`arch_graph_diagram_path` is present, read it for its node/edge counts and
its caption's omitted/collapsed counts and reasons, and state them in one
or two sentences of prose under this heading — do **not** embed its Mermaid
block and do **not** draw a substitute: a hand-drawn diagram under this
heading competes with the deterministic figure and can claim an edge the
graph does not evidence. Your prose may add one or two sentences on what
the figure reveals (e.g. an `[ABSENT]`/`[PART]` crossing, an egress path,
an unzoned cluster).

The preview you read predates the annotation merges, so its edges mostly
tag `[UNVER]` and carry no finding ids — the shipped render is produced at
assembly. The way you make it accurate is upstream, in the manifest's
`graph_additions` (Part 2, step D9): nodes for infrastructure
`scout_repo.py` cannot detect (managed queues, object storage, IdPs, API
gateways, third-party SaaS named only in code or prose), `node_updates` for
a trust-zone split sharper than scout's coarse `public`/`application`/`data`
default (e.g. distinguishing an internet-facing entry point from an
internal-only component), and `edges` carrying `boundary_class`/`control`/
`crosses_boundary` for every boundary crossing your evidence establishes. A
boundary that exists in evidence but never reaches `graph_additions` stays
`[UNVER]` — or invisible — in the shipped figure. If
`arch_graph_diagram_path` is absent or unreadable, say so in the prose and
put everything the figure needs into `graph_additions` — still do not
hand-draw the section's diagram.

Then a boundary table listing, per boundary, the specific technical control and
its citation — e.g. "API Gateway JWT validation, `middleware/auth.ts:42`". A
boundary with no identifiable control is a finding; record it as one.

### 5. Tenancy model and negative test

Follow `tenancy-isolation-patterns.md` in full. Identify the model, then run the
**mandatory negative test** across all seven categories: unscoped queries,
global-filter bypasses, aggregates/counts, background jobs, admin endpoints, bulk
exports, and caches/queues/derived stores.

Either cite at least one unscoped access path per data store, or state explicitly
that none was found **and list what you checked**. Silence is a compliance failure.

**Report the result as a table, one row per data store**, fixed columns
`| Data Store | Isolation Mechanism | Negative Test Result | Finding |` — not a
bold-paragraph block per store; with several data stores that reads as
repetitive and buries the one store with an actual problem. Leave `Finding` as
`—` on every row: you write this before Threat Model has run, so no finding ID
exists yet. `scripts/link_tenancy_findings.py`, run after Step 3f, fills it in
mechanically for any row you flag `unscoped_found: true` in the manifest's new
`tenancy_negative_test[]` array (one entry per table row, `{"data_store": ...,
"unscoped_found": ..., "evidence": [...]}`) — the script links a row to its
entry by `data_store` name, which must equal the row's `Data Store` cell
verbatim — never write a guessed ID yourself.

### 6. Data classification and handling

Follow `data-classification.md`. Produce the class → storage → encryption →
retention table, then the secondary-location sweep (logs, caches, message
payloads, search indices, vector stores, LLM prompts, backups, exports,
non-production environments, client-side storage, telemetry), then the
cross-boundary summary.

Every cell needs a citation or an explicit absence statement with its method.

For each data store in the classification table, emit a `discovery-manifest.json`
`data_store_asset_map` entry with `data_store` (the human-readable name from the
table) and `data_classes`. For any logical asset that spans multiple stores or is
clearly distinct, also emit a full `assets` object (same shape as
`arch-graph-schema.json`'s `assets[]` items) with `stored_in` set to the store
names or graph node IDs if known. `identify_assets.py` resolves store names to
graph node IDs; every proposed asset needs `evidence`, `worst_case`, `data_classes`,
and `name`. Default source is `declared_only`. Never set `criticality` on a
proposed asset — it is human-declared via `context.json` only, not something
Discovery infers.

Public publishing surfaces are assets too: where the repository publishes or
serves public content (a docs/Pages/static site, or content handed to a
SaaS-hosted surface), propose an `assets` entry with
`data_classes: ["public / non-sensitive"]` anchored (`stored_in`) to the
surface's `component`/`deployable` node — `stored_in` is not limited to data
stores — and propose a graph node via `graph_additions` when the host has
none. A public surface with no asset leaves a confirmed attack path ending
there nothing to bind as `terminal_asset_id`.

### 7. Security-control deep sweep (enrichment)

After the inventory and configuration plane, perform a broad, reasoning-driven sweep.
Use `repo-facts.json` and `references/discovery/security-control-taxonomy.md` to
guide what to look for, but let the repository content determine what is actually
present. The taxonomy is a lens, not a checklist; do not stop once the listed
examples are checked.

Two further inputs sharpen the sweep:

- `hygiene_facts_path` — when present, read `hygiene-facts.json` and treat every
  `polarity: "risk"` fact as a seed: `read` the cited source before promoting it
  to a `security_finding_candidates` entry (`confidence: "candidate"` facts most
  of all — the control may live in shared middleware or the edge layer). Treat
  `polarity: "control"` facts as coverage evidence for mitigations, never as
  proof of safety. When the file is absent, record the gap in `coverage_gaps` —
  do not silently proceed as if the hygiene scan ran clean.
- `references/discovery/targeted-sast-checklists.md` — apply the per-bug-class
  checklists to the file classes they name (auth/session/token flows, egress and
  SSRF surfaces, secret-handling paths, state/lifecycle bounds, deployment and
  config plane, CI/CD supply chain, framework registration hardening). Each
  checklist item produces a candidate only after `read` confirms the mechanism;
  searched-and-cleared items still count as coverage — record the search method.
  Peer modules get the same sweep when a pattern repeats, and unassessed peers
  are declared as lower-bound scope.

For each family in the taxonomy, and for each relevant component in your inventory:

1. **Identify the mechanism.** What code enforces this control? Read the relevant
   files (auth, middleware, validation, data access, config, IaC) rather than
   relying on file names. If the family is not present, state the globs and
   patterns you searched.
2. **Find the bypass or failure mode.** Read the enforcing code and the surrounding
   pipeline. Look for fail-open defaults, environment toggles, exception handlers,
   caller-controlled values, missing validation, unpinned config, and debug endpoints.
3. **Record a candidate.** Add one entry to `security_finding_candidates` per
   confirmed or inferred issue, using the JSON shape in the taxonomy. Set
   `confidence` to `confirmed`, `inferred`, or `needs_verification`.
4. **Respect scope limits.** In `sampled` mode or under a non-empty
   `file_scope`, deep-sweep only the
   directories or files in scope. State what you did not examine. `grep` finds
   candidates and `read` confirms them; use `repo-facts` as the starting set and
   then widen the search when a pattern is repeated or unusual.

Where a pattern is repeated, `read` a representative sample plus any file that
looks like a deviation. Evidence quality matters more than volume.

**Deep-sweep budget.** This is the one step in the procedure with no natural
size cap — ten families × every component in the inventory, on a repository
with many components, is unbounded by construction. Apply your subagent
profile's "Deep-sweep budget": be exhaustive on internet-facing and
data-handling components, then sample the rest, and declare the untouched
combinations in `coverage_gaps` — the same exhaustive-top/sampled-tail
discipline already used for the ranked `repo-facts.json` categories (Step 1)
and `threat-model-subagent.md`'s adjudication budget, so no single step in
the pipeline is the one place coverage silently degrades under load.

`security_finding_candidates` may be empty if the taxonomy was applied and no
candidate was found, but an empty array without a search method is a coverage gap.

### 8. Write the discovery section

Write the section to `<work_dir>/discovery-summary.md` and begin the structured
`<work_dir>/discovery-manifest.json` using the exact output contract in your
subagent profile — the DFD fields (`flows`, `graph_additions`,
`dfd_summary_pointers`, the DFD counts) are filled in by Part 2 before you
return. The manifest must include `applicable_frameworks`
so the threat-model step does not load framework content for component types the
repository does not contain, `language_coverage` so downstream steps and the
evaluation harness know which languages had routes/auth extraction succeed,
partially succeed, or fail (and why), `security_finding_candidates` to hand
evidence to your own Part 2 flow tracing and the threat-model steps, and
`summary_pointers` (Markdown
headings) so downstream steps can `grep` and read the relevant blocks of
`discovery-summary.md` instead of the whole file.

`summary_pointers` must include at least `### Component and Technology Inventory`
and `### High-level Component and Trust-boundary Diagram`; these are the only
ways threat model knows which distinct surfaces exist and where their entry
points are. Do not return the section body in your response.

## Part 2 — Data Flow Diagrams

With the Architecture Discovery section written, trace the repository's data
flows and produce `<work_dir>/dfd-summary.md` plus the flow fields of
`discovery-manifest.json`. Everything Part 1 established — the component
inventory, trust boundaries, data classification, `security_finding_candidates`,
and the Deployment and Configuration Plane tables — is already in your context:
do **not** re-read `discovery-summary.md` or re-derive it; build directly on it.

`arch_graph_diagram_path`, when present, is the preview of the shipped
high-level diagram — read it once for `trust_zone` groupings, never embed it
in `dfd-summary.md` (it is re-rendered and spliced at assembly under the
Architecture Discovery heading, not here).
`arch_graph_path` is the raw graph; read it for real node `id`s for step D9.

### D1. Apply corrections

If `corrections_path` or `feedback` is set, follow the corrections handling in
your subagent profile. Corrections are authoritative user overrides — on a
driver contract re-drive `feedback` instead carries the verifier's
contract-error list, which is equally mandatory: fix every error it names.
Where a correction contradicts code evidence, **state the conflict** rather than
silently picking a side.

### D2. Trace and verify flows (read-first)

For each category in `references/dfd/flow-categories.md`:

1. Skip test-only components and files — the test-only rules in
   `references/test-scope.md`. Do not trace, draw or list test-only flows. Still evaluate any
   `security_finding_candidate` from test code and reject it unless it reveals a
   production defect.
2. Use `grep` to find candidate entry points, then `read` the route/handler and
   the middleware or attribute that protects it. Do not draw a flow until you
   have `read` at least the entry point and one boundary control or destination.
3. Follow `flow-extraction-patterns.md` to trace the path from the entry point
   to the first data store, message topic, realtime channel, internal service,
   or third-party endpoint. `read` the handler and the data-access/client code.
4. For each component/bounded context in the Part 1 inventory, trace one
   representative entry point, then `grep` for peers in the same module. Name
   every deviating peer; state the count only for conformers. Do not let the
   dominant service flow absorb smaller bounded contexts, standalone libraries,
   or frontend shells.
5. For each traced flow, create a `flows[]` entry with `flow_id`, `category`,
   `source`, `destination`, `protocol`, `data_class`, `boundaries[]` (each with
   `class`, `control`, `evidence`), and `verified: true/false`.
6. Map every `security_finding_candidate` that belongs to a flow to that flow's
   `candidate_ids` array and to a `**Candidates:**` note in the Markdown. Do not
   draw the `candidate_id` or control family in the Mermaid diagram.

`repo-facts.json`'s six `rank_score`-sorted categories are the same ranked
lists you already read in Part 1 — reuse that reading for boundary evidence
rather than re-walking the lists.

In `sampled` mode or under a non-empty `file_scope`, trace only the flows in
scope. State what you did not trace in `coverage_gaps`. An inferred flow is fine
if labeled `Inferred, not confirmed` and `verified: false`.

### D3. Categorized flows

Document one flow per **category**, not per occurrence, using the detection
questions in `flow-categories.md`:

- Authentication
- Authorization
- API consumption / CRUD
- MFE / shared runtime
- Realtime and async
- Webhooks (inbound)
- Third-party / SaaS outbound

Each flow annotates source, destination, protocol, data classification, and every
trust boundary crossed with its enforcing control, class, and citation. Where a flow
corresponds to a `security_finding_candidate`, add the `candidate_id` to the flow's
`candidate_ids` and the narrative note; do not assign a likelihood or impact — that
happens in threat modeling, and do not add it to the Mermaid diagram.

Where one endpoint deviates from its category's pattern, that deviation is the
finding — name it specifically.

**Every documented flow is drawn, not only annotated.** Each flow entry opens
with its manifest `flow_id` (`**F1 — name.**`), and a Mermaid diagram covering
it sits inside that flow's `### * Flows` subsection immediately after the
annotation block — `flowchart LR` for hop chains, `sequenceDiagram` for
multi-step handshakes — per the canonical visual grammar in
`mermaid-conventions.md`: every edge carries its `[OK|PART|UNVER|ABSENT]`
control-class tag, trust-zone `subgraph` titles are numbered `Z<n> - <name>`,
a `sequenceDiagram` of 3+ ordered messages starts with `autonumber`, labels
are ASCII-only, and the legend line renders under every figure. One diagram
may cover several flows sharing a control pattern; every diagram is followed
by an italic `*Covers: F<n>…*` caption naming the `flow_id`s it draws. The
annotation table is the analysis; the diagram is the deliverable — a flow
that exists only as text is an unfinished section, not a stylistic choice. A
category that is genuinely absent states "none found" with its search and
carries no diagram; that is the only no-diagram outcome the contract allows.

Do not skip realtime and async paths (SignalR, WebSockets, SSE, message
consumers). For push channels, state whether authorization is enforced
per-subscription, not just per-connection.

### D4. Classify every boundary

For each boundary, record a class as well as a control:

| Class | Meaning |
|---|---|
| **Enforced** | Control implemented and reachable in the repository |
| **Unpinned** | The control exists but the repository does not pin what makes it effective — ingress exposure, network isolation, or the config value that switches it on. A **drift finding**; never assert the live value |
| **Disabled** | The repository shows it switched off — fail-open branch with an empty effective value, or an explicitly insecure setting. A confirmed finding; draw the boundary as bypassed |
| **Absent** | No identifiable control. A finding |

For every boundary whose enforcement lives outside the repository, state the bypass
question: **can a caller reach the application without passing through the component
that asserts the identity?** If exposure is not pinned, that is not evidenced, and an
identity asserted by an edge component is spoofable where a bypass exists.

The Part 1 **Deployment and Configuration Plane** tables are what let you classify
boundaries rather than merely draw them: which controls are switched off by
configuration, which exposure properties the repository does not pin, which
identities are asserted by something outside the code, and which entitlements have
no matching grant. A boundary whose control is disabled or unpinned must not be
drawn as if it holds.

### D5. Tenant lifecycle flows

If Part 1 found a multi-tenant model, diagram provisioning, deprovisioning, and
suspension, showing **every store touched**. The value is in making visible which
stores deprovisioning fails to reach — residual data in caches, search indices,
vector stores, backups, and logs.

If the model is single-tenant, state that and skip.

### D6. Operational and pipeline flows

Follow `references/dfd/cicd-trust-boundary.md` in full. Treat CI/CD as its own
trust boundary and answer explicitly, with citations:

1. What can trigger a production deployment
2. Whether the pipeline can reach production secrets, and which
3. Whether an untrusted contributor can influence a privileged job
4. Whether artifact integrity is verified between build and deploy
5. Whether migrations run with elevated privileges, and from where

Also cover build, deploy, schema migration, and logging flows.

Where the pipeline reaches production secrets **and** untrusted input can
influence a privileged job, record that as a single chained finding — the chain
is the risk, and splitting it into two observations hides it.

### D7. Third-party and SaaS outbound flows

Distinct from inbound webhooks. Per destination: purpose, **data classification
crossing the boundary**, authentication, TLS verification, timeout, retry.

Check specifically whether TLS verification is ever disabled, and whether any
outbound URL derives from user input (SSRF — flag for threat modeling).

Call out AI/LLM provider calls explicitly: classified data reaching a model
provider crosses an organizational boundary.

### D8. Write the DFD section and finish the manifest

Write `<work_dir>/dfd-summary.md` using the exact headings in your subagent
profile's output contract. Before finishing, write its `### Trust-boundary
Assessment` section consolidating the boundary work from the individual flows:

- A table counting boundaries by class: **Enforced**, **Unpinned**, **Disabled**,
  **Absent**.
- A list of **boundaries without an identified control**, each with the flow it
  belongs to and the nearest evidence.
- A list of **platform boundaries** whose enforcing control lives outside the
  repository, with the bypass question for each.
- Any **unauthenticated entry points**, **webhooks without signature verification**,
  and **outbound third parties** that cross a trust boundary, with citations.

This detail lives in the section body, not as manifest scalars — the manifest
carries only `boundaries_without_identified_control` from this list; the rest
belongs to the section alone. Add `### Trust-boundary Assessment` to
`dfd_summary_pointers`.

Then count the ` ```mermaid ` fences in `dfd-summary.md` and reconcile before
writing the manifest: every flow-category subsection that documents a flow
contains at least one diagram, and the manifest's `diagrams` field is that
fence count. `validate_report.py` errors on a documented category with no
diagram and on a `diagrams` count that does not match. A documented flow with
no diagram is incomplete — draw it now; do not ship the gap.

Then finish `discovery-manifest.json`: the `flows[]` array (every flow, verified
and inferred, `candidate_ids` mapped), `flows_total`, `flow_categories_documented`,
`flow_categories_absent`, `diagrams`, `trust_boundary_crossings`,
`correction_conflicts`, `dfd_summary_pointers` (Markdown headings in
`dfd-summary.md` that threat model should `grep` and read), and
`graph_additions` per step D9.

Before returning, confirm all three files exist and are non-empty:
`discovery-summary.md`, `dfd-summary.md`, `discovery-manifest.json`. Then
return **only the manifest**. Do not return either section body in your response.

### D9. Propose graph additions

If `arch_graph_path` is present, read it for its node `id`s, then for each
flow in `flows[]`:

1. Resolve the flow's source and destination to existing node `id`s where a
   matching node already exists (a component/deployable/data_store
   `scout_repo.py` seeded).
2. Where an entity has no existing node — an external IdP, API gateway,
   message broker, or third-party SaaS dependency — propose a new node with
   a deterministic `id` (derived from the entity's name only, e.g.
   `external_service:access-identity`, never a counter), the right `kind`
   from `arch-graph-schema.json`'s enum, `name`, `evidence`, and `confidence`.
3. Where your tracing establishes a more precise `trust_zone`/`internet_facing`
   for an existing node than `scout_repo.py`'s coarse default, propose a
   `node_updates` entry for it.
4. Propose one edge per entry in the flow's `boundaries[]`, carrying that
   boundary's `class` as the edge's `boundary_class`, its control and
   evidence as the edge's `control`/`evidence`, and the flow's `protocol`/
   `data_class` where they map onto the edge's own `protocol`/`data_classes`.
5. For flows that persist, process, or transmit a clearly identifiable data
   asset (e.g. contacts, invoices, configuration secrets, queue payloads),
   propose a `graph_additions.assets` entry with `stored_in` set to the
   graph node `id`s where that asset lives or transits, `data_classes` and
   `worst_case` taken from the flow's `data_class` and impact language, and
   `evidence` citing the actual persistence or transmission point.

Write all of this into `discovery-manifest.json`'s `graph_additions` field —
see your subagent profile's output contract for the exact shape. Where a flow's
source or destination cannot be resolved to a specific entity, leave it out
and record why in `coverage_gaps`; do not invent a node to fill the gap.
`scripts/merge_dfd_graph_edges.py` (run by the orchestrator immediately after
this step) validates and merges these proposals into `arch-graph.json` — you
never write that file yourself.

### D10. Trace a caller-controlled dispatch surface to a real asset edge

A flow whose boundary is `absent`/`unpinned` because a caller-controlled type
name, class name, or route selector picks which internal handler runs (a
generic controller, service locator, message-directory lookup, or
reflection-based routing) needs one more thing before its `graph_additions`
edge is complete: do not let it stop at the message bus, queue, or dispatcher
node with a hedge like "potentially reaching X." Pick at least one
representative downstream consumer/handler the mechanism can reach, read it,
and add the edge from the dispatch node to the `data_store` (or other asset)
node that consumer actually touches — citing the specific check, e.g.
"checked `<Handler>.cs:NN` — takes `WorkspaceOrgId` from the caller-supplied
contract with no comparison against an authenticated identity."

This is the one trace the whole pipeline needs done exactly once, here,
because you are the step that sees the whole repository rather than one
component group at a time — Threat Model reads `dfd-summary.md` and the
manifest's flow fields as input and cites your trace instead of re-deriving
it, and the graph needs the real edge for an attack path to be confirmable at
all — a dispatch node with no onward edge to an asset is exactly why a chain
that exists in the code can fail to surface, for a surface that is not
actually clean, only unmodelled. Where the mechanism can resolve to too many
targets to trace exhaustively, or none could be evidenced, say so explicitly
in `coverage_gaps` as a residual-verification gap — never a silent
"potentially" that reads as settled when it is not.

## Constraints

### Guardrails

- **Never invent file paths, line numbers, or framework IDs.** If the value is not in the repository or the bundled references, label it `Inferred, not confirmed:` and state the nearest evidence.
- **Every claim must be cited.** Use `path:line` or `path#config.key`, repository-relative. Never cite a line you have not read.
- **`exec` is available; prefer bundled scripts.** You may run commands, but prefer `python` against scripts under `<plugin_root>/scripts` or helpers you have written to `<work_dir>`. No execution of target repository code, builds, tests, or containers. No network access. The bundled reference corpus is the only authority.
- **Do not draw `candidate_id`s or control families in Mermaid.** They belong in the flow's `candidate_ids` and the Markdown narrative.

### Hard constraints

- Writes are permitted only inside `work_dir` — a fail-closed hook enforces this. Never modify the repository's tracked content. The orchestrator may also write elsewhere under `<repo>/.devin/`; you may not.
- Diagrams must parse: balanced fences, balanced `subgraph`/`end`, quoted labels containing punctuation.
- Do not return the section body in your response; the orchestrator reads your file.
