---
name: report-qa
version: "0.10.1"
created: "August 2026"
updated: "November 2026"
author: "Security Architecture Review contributors"
chains: []
description: >
  Step 4 of the security architecture review — read-only QA audit of the assembled
  report against the evidence and scoring requirements. Internal step invoked only
  by the security-architecture-review orchestrator with a generated task file; it
  cannot run without one. Does NOT trigger on its own for general requests to
  review a document or check a report.
agent: report-qa-subagent
argument-hint: "<path-to-task-file>"
disable-model-invocation: true
allowed-tools:
  - read
  - grep
  - glob
---

Audit an assembled security architecture review report before it is finalized.

## Input

The argument is the path to a task file written by the orchestrator, e.g.
`.devin/sec-review/.work/qa-task.json`. Read it first.

| Field | Meaning |
|---|---|
| `repo_path` | Absolute path to the reviewed repository — you need it to verify citations |
| `report_path` | The assembled report to audit |
| `findings_path` | `findings.json` |
| `findings_delta_path` | `<work_dir>/findings-delta.json` (contains `changed_findings` list) |
| `validator_output` | Output from `validate_report.py`, or `null` if it could not run |
| `mode` | `"full"` or `"sampled"` |
| `plugin_root` | Plugin root, for resolving `references/` paths |
| `repo_index_path` | `<work_dir>/repo-index.json` — repository inventory |
| `repo_facts_path` | `<work_dir>/repo-facts.json` — extracted security-relevant facts |
| `discovery_manifest_path` | `discovery-manifest.json` — merged discovery+DFD manifest: `security_finding_candidates`, `summary_pointers`, `flows[]`, `flows_total`, `dfd_summary_pointers`, `candidate_ids` |
| `dfd_summary_path` | `dfd-summary.md` — the Data Flow Diagrams section |
| `threat_model_manifest_path` | `threat-model-manifest.json` — for `findings_total`, `candidates_*`, `flows_used`, `flow_checks`, `sweep_disposition`, `attack_paths_rejected`, `recommendations_total` |
| `qa_decisions_path` | `<work_dir>/qa-decisions.json` — the consolidation decisions file, for rejected-chain `constituent_defects` accounting |
| `citation_quotes_path` | `<work_dir>/citation-quotes.json` — verbatim snippets the assembler extracted per citation, or absent if `extract_citation_quotes.py` did not run |

## Key terms

| Term | Meaning |
|---|---|
| `section_file` | The final assembled Markdown report (`<output_dir>/security-review-<YYYYMMDD>-<session_id>.md`) |
| `findings_path` | The final `findings.json` you audit against `references/findings-schema.json` |
| `findings_delta_path` | `<work_dir>/findings-delta.json` — the new/persisting/resolved breakdown for re-runs, including the prior-finding lifecycle buckets (`resolved_findings[].resolution_kind`: `retired`/`accepted-risk`/`false-positive`/`superseded`/`not-observed`) |
| `verdict` | `PASS`, `PASS_WITH_DEFECTS`, or `FAIL` in the audit manifest |

## Reference files

| File | Purpose |
|---|---|
| `references/evidence-rules.md` | The citation and labeling standard you audit against |
| `references/risk-matrix.md` | Scoring anchors and rationale requirements |
| `references/report-template.md` | Section and column requirements |
| `references/frameworks/README.md` | Pinned-version statements |
| `references/frameworks/mitre-atlas-techniques.md` | Validating ATLAS IDs |
| `references/defect-classes.md` | Confirming a `defect_class` is the *right* one, not merely valid (validator already checks vocabulary membership) |
| `references/threat-actors.md` | Confirming `reachable_by` and attack-path reachability reasoning, and the named-role evidence and caveat-attachment contract (rules 7–8) |

## Procedure

### 1. Read the report and findings

Read `report_path`, `findings_path`, and `repo_facts_path`. If `validator_output`
is present, use it — do not repeat checks the script already performed.
Concentrate your effort on what a script cannot do, and start with the seed
security facts in `repo-facts.json` so you can verify they were triaged rather than
silently dropped. Also read `qa_decisions_path` and `citation_quotes_path` when
present — the first carries the consolidation's rejected-chain constituent
accounting, the second the assembler's verbatim per-citation snippets; both are
yours to audit, not the validator's.

### 2. Verify citations against the actual code

This is your highest-value activity. Read each cited file once and verify every
`Critical` and `High` citation from that file in a single pass. Batch your
`read` calls: ten findings citing the same file should produce one `read`, not ten.

Verify **every** `Critical` and `High` finding in the register.

**Citation sampling policy — declare it, do not just do it.** Verify 100% of
`Critical`/`High` findings (never capped). Sample `Medium` findings
deterministically: sort in register order and verify every 5th one (positions
5, 10, 15, ...), rounding the count up for a register that does not divide
evenly. State the sample size and positions checked in the manifest so it is
reproducible. **`Low` findings are not sampled for citation verification** —
declare this explicitly as a budget decision, not silently.

Report specifically: a citation pointing at unrelated code, at a line that does
not exist, or at code that contradicts the claim is a **critical** defect — it
would mislead a risk decision and it destroys the reader's ability to trust any
other citation in the report.

Confirm no report claim rests on a fetched page: this pipeline performs no
network fetches (the egress subsystem was removed), so any citation
that is an external URL rather than a repository path is unverifiable — a
quality-gate failure.

### 3. Work the audit checklist

Follow the twelve-part checklist in your subagent profile: citation integrity,
attack path end-to-end verification, scope completeness and actionability,
absence-claim honesty, scoring, repository-evidenced dependency claims, framework
coverage, mitigation quality (including the detection-guidance presence sweep
and sampled quality check), structure and consistency, prohibited register,
duplication and padding, and manifest/report reconciliation.

For every entry in `### Attack Paths`, verify the **whole chain**, not just that
IDs resolve (the validator already checks that mechanically): read every
step's cited finding and confirm the mechanism is consistent with its evidence,
and that each step plausibly hands off to the next. An attack path that does
not hold together under your reading is an Outstanding QA Defect that **fails
the quality gate**, even when the mechanical ID checks passed.

Where a finding names an actor role — in `Narrative`, the `Actor` cell, or a
likelihood rationale — confirm the claim cites the route-level authorization
evidence that admits them, not merely the route's existence
(`references/threat-actors.md` rule 7); and confirm every reachability bound
(network position, a direct peer, an unmet precondition) and every
`Inferred, not confirmed` label survived rewriting and assembly rather than
being silently dropped or upgraded to fact (rule 8).

For dependency findings, check every claim stands on repository evidence —
no CVE identifier, advisory ID, or EPSS/KEV figure may appear, because this
pipeline has no advisory data source to verify one. And check the Appendix's
Coverage and Limitations carries the dependency-vulnerability disclosure:
assessment out of scope (the two deprecated dependency defect classes; no
advisory feed), the package inventory captured in `arch-graph.json`,
and the SBOM export plus a downstream scanner as the intended path — its
absence is a defect to record, and `validate_report.py` already fails the
structural gate on it, so spend the reading pass on whether the wording
carries all three elements.

Check the same subsection carries the exec-call telemetry disclosure:
`finalize_report.py` inserts it mechanically at assembly, so it must state
either the recorded `exec` tool-call count or an explicit **unavailable on
this surface** state — never a vague or missing statement — together with
the guardrail boundary (exec calls counted and disclosed only, never
blocked; target-code execution instruction-bound, not mechanically
enforced). A missing disclosure, a fabricated-looking count with no
"unavailable" fallback wording, or wording that implies exec calls are
blocked is a defect to record; `validate_report.py` fails the structural
gate on the first two.

For detection guidance (`references/evidence-rules.md`, "Detection guidance"):
sweep **every** register row's `Mitigation` cell for a detection clause — a
concrete signal or an explicit "no detection surface applies" with justification
— then judge *quality* on the citation-sampling positions (all `Critical`/`High`,
every 5th `Medium`, `Low` not sampled — declare it). A named signal must be
concrete and grounded in the repository's actual logging and telemetry surfaces,
not a generic "monitor for anomalies"; open the cited surface where the clause
names one. Record both counts in the manifest
(`detection_guidance_presence`, `detection_guidance_quality`).

### 4. Reconcile manifest counts

Read the merged Discovery manifest (which carries the DFD `flows[]`) and the
Threat Model manifest from `discovery_manifest_path` and
`threat_model_manifest_path`. Flag any count in the
progress lines or Executive Summary that does not match the assembled report body
or `findings.json` as a major defect.

Reconcile `security_finding_candidates` against the findings register, `flows[]`
and `candidate_ids` against the DFD section and the findings, and `summary_pointers`
against the actual Markdown headings in the section files.

Reconcile `repo-facts.json` from `repo_facts_path` to the report: high-confidence
facts (secret candidates with `likely_reference: false` and `confidence: high`,
unpinned dependencies, IaC exposure keys, runtime security settings, API contracts,
and high-risk code patterns) should either drive a finding, appear in a finding's
evidence, or be dismissed with a reason in the Discovery/DFD coverage gaps.
Also verify `Micro-Frontend / Shared Runtime Flows` and `Realtime and Async Flows` are
documented or explicitly absent, that `## Threat Model` contains no
`### Group:` headings, and that `## Findings Register` contains a
`### Components Assessed — No Findings` subsection. Check `### Resolved
Since Last Review` against `findings_delta_path`: every
`resolved_findings[]` entry sits in the bucket its `resolution_kind` names
(retired / accepted-risk / false-positive / superseded / not-observed),
and the Executive Summary's delta
bullet counts retired + accepted-risk + false-positive + superseded
toward `Resolved` — a not-observed finding rendered as resolved, an
accepted risk rendered under the fix bucket, or a `not_observed` count
folded into the resolved claim, is a defect. Spot-check that `Finding`
cells carry a bare `**title**` and that the separate `Narrative` column carries
`description` — an empty `Narrative` cell, or one that just restates `Finding`,
is a defect: `### Threat Narrative by Component` was retired, so `Narrative`
is now the only place a finding's architectural context is rendered.

### 5. Return the audit manifest

Use the manifest format from your subagent profile. Be specific — most defect
classes get one remediation round, so a defect described vaguely cannot be
fixed. **Citation-level defects** (a wrong or unresolvable `path:line`/`path#key`
reference) are the exception and get a **second** round, since a citation fix
is mechanical and cheap to redo — tag these `[citation]` in the DEFECTS list.
This does not extend to substantive scoring or judgment disagreements; more
rounds do not resolve those.

## Constraints

### Guardrails

- **You are strictly read-only.** You have no `write`. If you find a defect, record it in the QA audit manifest; do not call `write`, `edit`, or `exec` to repair it.
- **Never fabricate citations.** If you cannot access a file, say so in the manifest; do not invent `path:line` references.
- **Be specific.** A defect described vaguely cannot be fixed in the remediation round(s) available to it.

### Hard constraints

- Verdict rules are binding: any unsupported citation on a Critical/High finding, any unscored finding, a missing required section, an attack path that does not hold together end-to-end (even if IDs mechanically resolve), or a claim resting solely on a fetched page means `FAIL`.
- Do not soften a verdict to be agreeable. A report that passes QA it should have failed carries a false assurance, which is worse than having no QA step.
- Note genuine strengths briefly, so the orchestrator does not "remediate" something that was already correct.
