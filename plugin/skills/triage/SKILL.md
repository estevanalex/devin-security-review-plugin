---
name: triage
version: "0.3.1"
created: "October 2026"
updated: "November 2026"
author: "Security Architecture Review contributors"
changelog: >
  v0.3.1 — Patch release: preflight hook-probe expectations corrected to match the guard's user-owned-state blocks (baseline.json, context.json, dfd-corrections.md); no functional changes.
  v0.3.0 — No functional changes; version synchronised
  with the plugin release.
  v0.2.0 — No functional changes; version synchronised with the plugin
  release.
  v0.1.0 — Initial release: layered triage interface over
  scripts/record_decision.py.
chains: []
description: >
  Record triage decisions for security architecture review findings into the
  user-owned triage baseline (baseline.json) — accept a risk, mark a finding a
  false positive, or record it resolved, each with a reason and an accountable
  owner. Bare invocation walks every pending finding interactively; the flags
  record a single decision non-interactively. Triggers on: triage findings,
  accept a risk, mark a false positive, resolve a finding, review the findings
  baseline. Does NOT trigger for: running a security review, editing
  findings.json, or changing code.
argument-hint: "[--id SR-… --decision <decision> --reason \"…\" --owner \"…\"]"
user-invocable: true
model: swe-2-flash-max
triggers:
  - user
  - model
allowed-tools:
  - read
  - exec
  - ask_user_question
---

Record triage decisions for a security architecture review's findings into the
**user-owned** triage baseline, `<repo>/.devin/sec-review/baseline.json`.
`<repo>` is the repository that was reviewed — default to the current working
directory. `findings.json` sits next to `baseline.json` in the same namespace.

The only write path is `scripts/record_decision.py`: it appends a decision
entry (or completes an untriaged stub a review run left behind) and **refuses
to overwrite a recorded decision**. Never edit `baseline.json` or
`findings.json` by hand inside this skill.

## Scripted mode

When the invocation carries `--id`, require `--decision`, `--reason` and
`--owner` alongside it — ask for whichever are missing, then run once:

```
python "<plugin_root>/scripts/record_decision.py" --baseline "<repo>/.devin/sec-review/baseline.json" --id <SR-…> --decision <decision> --reason "<reason>" --owner "<owner>"
```

`--decision` is one of `accepted-risk`, `false-positive`, `resolved`; `--date
YYYY-MM-DD` may be added when the user gives a decision date (default is
today). Relay the script's JSON summary. A refusal (exit 2 — the id already
carries a decision) is the answer, not an error to route around: report the
existing decision and stop. Never pass `--replace` unless the user explicitly
asked to change a recorded decision.

## Interactive mode (bare invocation)

1. Read `<repo>/.devin/sec-review/findings.json`. If it is absent, say no
   review output exists for this repository and stop — this skill never runs
   a review.
2. Pending findings are those with `status` `New` or `Persisting` — every
   finding without a baseline decision. Walk them in register order, showing
   each one's `id`, `risk_rating`, `defect_class`, title and first evidence
   `reference` (the anchor).
3. For each, ask via `ask_user_question`: `accepted-risk`,
   `false-positive`, `resolved`, or **skip** — and when a decision is chosen,
   a one-line reason and an owner. Default the owner to the answering user if
   they do not name one; never record an empty owner or reason.
4. Record each confirmed decision through `record_decision.py` exactly as in
   scripted mode. `skip` leaves the finding pending; move on.
5. Close with a count: decisions recorded / skipped / already decided.

## Constraints

- **Decisions affect future delta statuses — that is the security boundary.**
  `accepted-risk` and `false-positive` render the finding `Accepted` on the
  next run (presented, never hidden); `resolved` records that a human closed
  it. State that effect when you report what was recorded.
- `baseline.json` is **user-owned**. The script appends or completes stubs;
  nothing in this skill rewrites or deletes a recorded decision.
- If the script refuses a duplicate, report the existing decision verbatim —
  do not edit the file or substitute a different id.
- Never modify `findings.json`, the report, or any target-repository file.
- Never run or re-run a review from this skill; it records decisions on
  existing output only.
