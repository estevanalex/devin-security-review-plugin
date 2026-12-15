# Findings, triage baseline and quality gate

## Findings scope and actionability

A finding that says "seven controllers lack an ownership check" and names three is not actionable — the reader has to redo the analysis to find the other four. The plugin distinguishes two citation modes:

| Mode | When | Requirement |
|---|---|---|
| **Illustrative** | The locations share a working control; further occurrences add nothing | Cite three, state the count |
| **Exhaustive** | Each location needs its own fix — the list *is* the deliverable | Name every one |

The test: *would a reader have to redo the analysis to act on this?*

Exhaustive findings declare `scope.kind: "exhaustive"` with `affected_count` in `findings.json`, list every affected location, and give each one its data classification and operation. Because a group risk rating is derived from its worst member, `scope.worst_member` names the location that drives it — otherwise an understated finding is indistinguishable from an overstated one.

The register table cell keeps two or three citations plus "and N further, listed in Z4"; the complete list lives in `findings.json` and the narrative's affected-locations table, neither of which has a width budget.

`validate_report.py` fails a report whose declared `affected_count` exceeds its named locations, and warns where prose states a count higher than its citations. `report-qa-subagent` fails the quality gate outright when a Critical or High finding is under-enumerated.

> **Evidence order is load-bearing.** `evidence[0]` is the hash anchor for the stable finding ID. Append to an existing finding's evidence — never insert at position 0, or the ID changes and any triage-baseline decision against it is orphaned.

### Detection guidance

Every finding's mitigation prose carries a **detection clause** — the signal that would evidence exploitation or its recurrence. The clause lives inside `mitigation.recommendation`, renders as the register's `Mitigation` cell, and flows unchanged into `findings.json` and the SARIF/work-item exports. Its structured twin is the optional `detection` object in `findings-schema.json` (`status: names-signal` + `signal`, or `status: declares-none-applicable` + `justification`); `finalize_report.py`'s coverage roll-up counts field-declared findings as verified and falls back to classifying the prose only for findings that lack it.

Two acceptable forms (`references/evidence-rules.md`, "Detection guidance"):

- **A concrete detection signal** grounded in the repository's actual logging and telemetry surfaces — the log line, metric, alert, or detection rule a blue-team consumer could wire up. A generic "monitor for anomalies" is not actionable and does not satisfy the rule.
- **An explicit "no detection surface applies"** with its justification — a bare statement is an unevidenced absence claim.

`validate_report.py` warns on a register row whose `Mitigation` cell is empty (presence only — it cannot judge whether a named signal is real). `report-qa-subagent` sweeps every row for the clause's presence and samples its quality on the citation-sampling positions: the signal must be concrete and grounded in what the repository actually runs.

## Findings and re-runs

Findings carry a **stable content-hash ID** (`SR-` plus 10 hex characters) derived from the defect class and the primary evidence anchor (schema 3.0 — component naming drifts run to run, so it was dropped from the basis; two findings sharing a defect class and anchor are disambiguated by a deterministic salt). The same issue keeps its ID across runs, so re-runs report status rather than resurfacing everything:

| Status | Meaning |
|---|---|
| `New` | Not seen in the previous run or the triage baseline |
| `Persisting` | Present previously and still detected |
| `Resolved` | Present previously, no longer in the active register (see `resolution_kind` below) |
| `Accepted` | Marked `accepted-risk` or `false-positive` in the triage baseline |

Line-number drift does not change an ID — the hash uses the file path, not the line, so an unrelated edit above a finding will not make it look new.

`Resolved` means "no longer in the active register", **not** "proven fixed" —
absence alone is never treated as remediation. Every prior finding absent from
the current register lands in `resolved_findings` with a `resolution_kind`:

| `resolution_kind` | Meaning |
|---|---|
| `superseded` | The defect was re-derived under a new stable ID. `superseded_by` names the successor and `supersession_basis` says whether the link was `qa-declared` (an explicit `supersessions[]` hint from threat-model QA) or `deterministic` (the pipeline's conservative match: a shared evidence anchor or component **and** a shared STRIDE letter or defect family — one dimension alone is never enough). The successor records the prior ID in `supersedes`. |
| `retired` | A human baseline decision of `resolved` dispositioned the finding — the fix claim; `baseline` carries the recorded decision. |
| `accepted-risk` | A human baseline decision accepted the risk — the defect is still live, borne knowingly, not fixed; `baseline` carries the recorded decision. |
| `false-positive` | A human baseline decision found the finding was never a real defect; `baseline` carries the recorded decision. |
| `not-observed` | The finding simply was not derived this run — an explicit uncertainty state, not a fix claim. `not_observed_since` and `unobserved_runs` track the consecutive absence until the finding is superseded or a triage decision dispositions it. |

The disposition precedence is: explicit QA `supersedes` hint first, then
the human baseline decision, then the deterministic successor match. Where
a human decision and an inferred match coexist, the decision's
`resolution_kind` wins and the candidate is recorded only as
`inferred_successor` — the link is visible but not honored. A `supersedes`
hint that contradicts the register — naming an id still active in the
current register or absent from the previous one — is dropped with a
warning and stripped from the emitted field: a persisting finding whose
pending placeholder remaps to the very prior id it named must not ship a
self-loop, and two findings naming each other's prior ids must not ship a
2-cycle.

`delta_summary` reports the buckets separately (`retired`, `superseded`,
`accepted_risk`, `false_positive`, `not_observed`); its `resolved` count
covers every dispositioned exit — all but `not_observed` — so an
unexplained absence never inflates the resolved claim and an accepted
risk never reads as fixed.

The report renders the same split: `### Resolved Since Last Review` is
generated mechanically by `render_prior_findings.py` and inserted by
`finalize_report.py` — one table per bucket (the retired, accepted-risk
and false-positive tables carry the recorded decision/owner/date/reason,
the superseded table names `superseded_by`
and its `qa-declared`/`deterministic` link basis, the not-observed table
carries `not_observed_since`/`unobserved_runs`), under an accounting line
decomposing `Resolved` into every dispositioned kind. The Executive Summary's
delta bullet reports the same counts from `delta_summary`: `New ·
Persisting · Resolved (retired · superseded · accepted-risk ·
false-positive) · Not observed · Accepted`.
Both surfaces read from `findings-delta.json`, so rendered accounting and
the machine-readable register cannot disagree — a delta document whose
`delta_summary` buckets contradict its own `resolved_findings[]` fails
assembly rather than shipping an unreconciled report, and
`validate_report.py` fails a report whose delta bullet counts do not
match `delta_summary` verbatim.

### Recording an accepted risk

The `/security-architecture-review:triage` skill records decisions for you —
bare invocation walks the pending (`New`/`Persisting`) findings and asks per
finding, or `--id SR-… --decision <decision> --reason "…" --owner "…"` records
one directly. Both append through `scripts/record_decision.py`, which never
overwrites a recorded decision. Editing
`<repo>/.devin/sec-review/baseline.json` by hand is equally supported:

```json
{
  "schema_version": "1.0",
  "decisions": [
    {
      "id": "SR-d422dc6f45",
      "decision": "accepted-risk",
      "owner": "J. Smith",
      "reason": "Cache TTL is 5s and ids are GUIDs; residual risk accepted until Q4.",
      "date": "2026-08-10",
      "review_by": "2026-12-01"
    }
  ]
}
```

`decision` is one of `accepted-risk`, `false-positive`, `resolved`. The triage baseline is **yours**: the plugin reads it and may append untriaged stubs, but never overwrites or deletes a decision you recorded.

Accepted findings still appear in the report, in a dedicated subsection. The triage baseline changes how a finding is presented, never whether it appears — hiding triaged risk from a reader who did not make the triage decision would be misleading.

## Quality gate

Every report passes these checks before it is presented:

1. **`scripts/validate_report.py`** — deterministic structural checks: section order, Mermaid fence and `subgraph` balance, register column shape, unique IDs, every finding scored, likelihood × impact consistency with the matrix, register/JSON agreement, citation density, scope completeness, the mandatory dependency-vulnerability and exec-call telemetry disclosures in Coverage and Limitations, banned phrasing, the retired `### Threat Narrative by Component` heading (its reappearance fails the check), and — when `--repo-facts` is supplied — whether high-confidence `repo-facts.json` signals appear in the report or findings.
2. **`scripts/verify_threat_groups.py`** — after all per-group threat-model outputs are produced, this script checks that every group produced the required section, manifest, and `findings.json`, reconciling manifest counts against findings, and — with `--merged-section` — flags any finding whose `components[]` names a component absent from `component-groups.json`. Missing coverage stops the pipeline before aggregation and QA consolidation.
3. **`report-qa-subagent`** — a read-only audit that opens the cited location for every Critical and High finding and confirms the code supports the claim. It now also reconciles `repo-facts.json` with the report, checks that `Micro-Frontend / Shared Runtime Flows` and `Realtime and Async Flows` are documented or explicitly absent, samples detection guidance for presence and quality, and confirms the Threat Model section structure. It has no `write`: an auditor able to quietly fix what it audits would destroy the record of what was wrong.

The orchestrator performs **one** remediation round, then records any residual defects verbatim in the Appendix under "Outstanding QA Defects". A report that failed its own quality gate says so.

If Python is unavailable, the structural check is skipped and the Appendix records that. Unlike the guardrails, the quality gate is a quality control and is permitted to degrade gracefully.
