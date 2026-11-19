# Usage

## Recommended session setup

Before invoking the skill, start (or reconfigure) the session with the
`swe-2-max` model (free SWE-2 tier) and Bypass permission mode:

```bash
devin --model swe-2-max --permission-mode bypass
```

or, equivalently, via environment variables — this also makes the banner's
`Orchestrator:` detection line reliable, since a `--model` flag may not
export `DEVIN_MODEL` into the session environment the plugin reads:

```bash
DEVIN_MODEL=swe-2-max DEVIN_PERMISSION_MODE=bypass devin
```

Inside an already-running session, the same two settings are:

```
/model swe-2-max
/bypass          (aliases: /yolo, /dangerous — or cycle with Shift+Tab)
```

Why both matter:

- **`swe-2-max` (SWE-2 family, free)** — the orchestrator skill declares `model: swe-2-max`,
  but an explicit session model supersedes the declaration. A weak or
  Adaptive-routed orchestrator has stalled on large parallel subagent
  batches in the field; the banner reports what the session is actually
  running so you can catch it early.
- **Bypass mode** — a review issues hundreds of script and subagent calls;
  Normal mode would prompt on every one. The plugin's own fail-closed
  `PreToolUse` write guard still confines every write to the review roots
  (`docs/guardrails.md`), so bypassing the CLI approval layer does not
  widen what the run can touch — it only removes the prompts.
  Admin-enforced deny rules still take priority over Bypass mode.

## Commands

```bash
# Review the current repository
/security-architecture-review:review

# Review a specific repository
/security-architecture-review:review /path/to/repo

# Pause after the DFD step to confirm or correct it
/security-architecture-review:review --interactive

# Write outputs somewhere other than the target repository
/security-architecture-review:review --out ~/reviews/acme /path/to/repo

# Scope new findings to what changed — explicit basis ref, or the upstream merge-base
/security-architecture-review:review --since main /path/to/repo
/security-architecture-review:review --since

# Force sampled coverage on a repository of any size (explicit-request narrowing)
/security-architecture-review:review --sampled /path/to/repo

# Force full coverage above the scale limits — explicit-request uncapping,
# significantly higher cost (unbounded history scan, no fact caps, no
# subagent budgets). Mutually exclusive with --sampled
/security-architecture-review:review --full /path/to/repo

# Combined
/security-architecture-review:review --interactive --out ~/reviews/acme /path/to/repo

# Walk this repository's pending findings and record triage decisions
/security-architecture-review:triage

# Record one decision non-interactively
/security-architecture-review:triage --id SR-d422dc6f45 --decision accepted-risk --reason "Cache TTL is 5s and ids are GUIDs" --owner "J. Smith"
```

## Triage decisions

`baseline.json` — the triage baseline at `<repo>/.devin/sec-review/baseline.json`
— is user-owned. The `triage` skill appends decisions through
`scripts/record_decision.py` (accept a risk, mark a false positive, or record a
finding resolved — each with a reason and an accountable owner) and never
overwrites a recorded decision: a duplicate id is refused with the existing
decision stated. `accepted-risk` and `false-positive` render the finding
`Accepted` on the next run — presented, never hidden.

## Re-runs and findings delta

Re-running a review against the same output directory tracks delta automatically: when a previous run's `findings.json` is present there, the driver passes it as `--previous` to the aggregation and findings-state steps (`sec_review.py` wires this itself — there is no `--previous` flag on the review command). That is what produces the `New` / `Persisting` / `Resolved` / `Accepted` statuses and the report's "Resolved Since Last Review" section. The delta basis is always the `findings.json` in the same output directory — `<repo>/.devin/sec-review/` by default, or the `--out` directory — the same place this run's `findings.json` is written, so repeat runs delta against each other and `--out` relocates the whole chain.

Pointing the delta at a `findings.json` in a *different* location is a deferred path with no current consumer; the underlying scripts (`aggregate_threat_groups.py`, `findings_state.py`) still accept `--previous` for direct invocation.

## Business context (`context.json`)

`<repo>/.devin/sec-review/context.json` is user-owned business context the
review reads when present: application type, exposure, operators, data
classes, and an optional `fields.assets[]` list. The plugin keeps it fresh
through a six-state lifecycle (absent/fresh/stale-calendar/stale-drift/
inferred/confirmed) maintained by `context_state.py`; `--interactive` runs
pause to confirm inferred fields. Its absence is disclosed in the report —
it never blocks a run.

Each `fields.assets[]` entry follows the `arch-graph.json` asset shape and
may carry an optional **`criticality`**:

```json
{
  "id": "asset:orders",
  "name": "Orders",
  "data_classes": ["financial", "pii"],
  "worst_case": "Exposure or manipulation of financial tenant data.",
  "stored_in": ["datastore:orders"],
  "criticality": "crown-jewel"
}
```

- **Enum:** `crown-jewel` | `standard` | `low` — deliberately *not*
  `high`/`medium`/`low`, which already mean risk ratings in the findings
  register. `validate_user_inputs.py` flags any other value as an input
  error before subagents run.
- **Effect:** criticality feeds Impact reasoning in the threat-model and QA
  passes and the report narrative — a `crown-jewel` asset can justify a
  one-band Impact increase with a stated business reason, `low` a one-band
  decrease only where the data classification already supports it.
  `standard` scores the same as no criticality but records that a human
  assessed the asset.
- **Scope:** prose reasoning only. `criticality` is never emitted into
  `findings.json`, and absent means current behavior — existing
  `context.json` files need no changes.
- **Provenance:** only `context.json` assets may declare it; assets the
  plugin infers or Discovery proposes never carry the field.

## Exporting findings and inventories

Bundled scripts turn a completed run's artifacts into files for a downstream
pipeline. None of them touches the network: posting work items,
publishing SARIF or a roll-up, or scanning the SBOM is the consumer's job.

Three consumers read `findings.json`:

```bash
# SARIF 2.1.0 for code-scanning platforms — stable ids as partialFingerprints,
# evidence anchors as locations, delta status as baselineState
python plugin/scripts/export_sarif.py \
    --findings .devin/sec-review/findings.json --out results.sarif

# Azure Boards work-item create payloads — one `{"fields": {...}}` per
# finding, POST-ready for .../wit/workitems/$Bug?api-version=7.1
python plugin/scripts/export_workitems.py \
    --findings .devin/sec-review/findings.json --out workitems.json

# Narrow the work-item export: explicit statuses, or a minimum risk rating
python plugin/scripts/export_workitems.py --findings .devin/sec-review/findings.json \
    --out workitems.json --status-filter New,Persisting --min-risk High

# Cross-repo roll-up — explicit files, or discovery under a root
python plugin/scripts/portfolio_rollup.py --dir ~/repos --out portfolio.json
python plugin/scripts/portfolio_rollup.py --out portfolio.json \
    repo-a/.devin/sec-review/findings.json repo-b/.devin/sec-review/findings.json
```

A fourth consumer reads the run's `.work/arch-graph.json` instead — the
reviewed package inventory — and emits a CycloneDX 1.5 SBOM covering
third-party packages only (purl-identified components, `sec-review:direct`
plus `sec-review:dep-kind` classification, integrity `hashes` where the
lockfile recorded them, `evidence.occurrences` + `sec-review:usage`
import/reference evidence split prod/test, `sec-review:reachable`
dependency-closure marking, and the dependency graph):

```bash
python plugin/scripts/export_sbom.py \
    --graph .devin/sec-review/.work/arch-graph.json --out sbom.cdx.json
# Optional: drop dev-dependency components (transitive packages are kept)
python plugin/scripts/export_sbom.py \
    --graph .devin/sec-review/.work/arch-graph.json \
    --out sbom.cdx.json --exclude-dev
```

Feed the SBOM to a downstream SCA scanner — OWASP dep-scan is the
recommended consumer (it also adds code-level reachability and VDR /
CSAF-VEX output); Dependency-Track, Grype and friends read the same file.
`evidence.occurrences` feeds dep-scan's `direct_purls` set natively, and
the `sec-review:usage`/`sec-review:reachable` properties carry the
richer signal: `imports` (declaration sites) vs `refs` (post-import
binding references — calls, member access, JSX, `crate::` paths), each
split `prod`/`test`. That lets the scanner prioritize
vulnerable-and-referenced over vulnerable-and-imported-only over
vulnerable-and-unseen. That is the intended path for
dependency-vulnerability coverage, which the review deliberately does not
perform itself (see the report's Coverage and Limitations disclosure).
Two runs over unchanged input produce byte-identical output. The output
profile is documented in `references/sbom-schema.json`.

For the work-item export specifically: by default `Resolved` and `Accepted`
findings are excluded — they are already triaged. Each payload tags the work
item with `SR-<id>` and carries the stable ID under `sec-review.FindingId`;
a consumer should query
existing work items by that tag before creating, so re-exports stay
idempotent. `portfolio_rollup.py` emits per-repo counts by rating and status
plus the sorted Critical/High ID list, with totals across the portfolio.

## Flags

| Flag | Effect |
|---|---|
| `--interactive` | Pause after the DFD step for confirmation or corrections, and again at final finding/attack-path triage. |
| `--out <path>` | Write the report, work directory, and `findings.json` here instead of `<repo>/.devin/sec-review/`. The triage baseline (`baseline.json`) and `dfd-corrections.md` stay in the repository regardless. |
| `--since <ref>` | Diff-scoped review: new-finding derivation is scoped to the files changed since the merge-base of `<ref>` and `HEAD`. With no ref, the basis defaults to the merge-base against the upstream branch; a repo with no upstream must pass an explicit ref. Discovery and the DFD still describe the whole repository — only *new* findings are diff-scoped, and the run fails at preflight (rather than silently running full) when no basis resolves. No fetch is performed; only local refs are consulted. The report's Scope and Context records the basis ref, resolved SHA and the components excluded from new-finding derivation. |
| `--sampled` | Force sampled review mode regardless of the scale thresholds — the explicit-request narrowing. Content scanning is bounded exactly as a threshold-selected sampled run, and the report discloses partial coverage and its basis. |
| `--full` | Force full coverage above the scale limits — the explicit-request uncapping. Keeps `full` mode even when `file_count > 150,000` or `service_count > 20` would select `sampled`, and lifts every internal cap: the git-history scan runs unbounded (`--no-max-commits --no-max-seconds`), the hygiene fact cap is removed, and the subagent read/adjudication budgets are disabled (`coverage: exhaustive` in the task files). The report still discloses the mode and records `triage.forced_full` — a capped run is never confused with a complete one. Significantly higher cost; use it only when complete coverage is worth it. Mutually exclusive with `--sampled`. |

## Positional argument

| Argument | Effect |
|---|---|
| `<repo-path>` | Repository to review. If omitted, the current working directory is used. |

## Console output

The run prints a banner, two lines per phase, and a close-out. This is **console only** — the report contains findings, never run telemetry. (The Coverage and Limitations exec-call disclosure is a guardrail boundary statement inserted mechanically at assembly, not run telemetry.)

```
Security Architecture Review — acme-api @ 4f2a1cd · session a1b2c3d4 · plugin 0.7.0
Scope: full · all files · out: C:/repos/acme-api/.devin/sec-review

Phase              Subagent                    Model
Preflight          scripts/preflight.py        —
Scout              scripts/scout_repo.py       —
Discovery + DFD    discovery-subagent          swe-2-max
Threat Model       threat-model-subagent       swe-2-max    (per component group)
Verify groups      scripts/verify_threat_groups.py  —
Check adjudication scripts/check_adjudication_coverage.py  —
Aggregate          scripts/aggregate_threat_groups.py  — (non-destructive: no dedup/rewrite)
Threat Model QA    threat-model-qa-subagent    swe-2-max
Findings state     scripts/findings_state.py   —
Remap              scripts/remap_pending_ids.py  —
Sort               scripts/sort_findings.py    —
Report QA          report-qa-subagent          swe-2-max

Threat model QA runs on `swe-2-max` — the deepest reasoning pass in this run. Even single-component
repositories run one threat-model group; the orchestrator always verifies,
non-destructively aggregates, and then consolidates the per-group outputs.

✓ Preflight — guard self-test passed · 14 files · 3 services · 2 projects
▸ Scout — scout_repo.py
✓ Scout — 14 files categorized · repo-index.json and repo-facts.json written
▸ Discovery + Data Flow — discovery-subagent (swe-2-max)
✓ Discovery + Data Flow — 14 components · 9 entry points · 5 boundaries · 3 secret candidates (1 live) · 11 flows · 4 diagrams · 18 crossings
▸ Threat Model — threat-model-subagent (swe-2-max)
✓ Threat Model — 3 groups completed
▸ Threat Model QA — threat-model-qa-subagent (swe-2-max)
✓ Threat Model QA — 24 findings · C2 H7 M11 L4 · 5 frameworks · 3 groups consolidated
✓ Findings delta — 6 new · 16 persisting · 2 resolved · 1 accepted
▸ Report QA — report-qa-subagent (swe-2-max)
✓ Report QA — PASS_WITH_DEFECTS · 9 citations verified · 0 unsupported · defects C0 M1 m3

Report: C:/repos/acme-api/.devin/sec-review/security-review-20260828-a1b2c3d4.md
Session: a1b2c3d4 — quote this for a follow-up DFD correction or a comment on a
specific finding.
Models used: discovery swe-2-max · dfd swe-2-max · threat-model swe-2-max · threat-model-qa swe-2-max · qa swe-2-max
Run cost: run /session-stats to see the credits / ACUs this session consumed.
```

The banner shows models **as configured** in `agents/*.md`. Each subagent also reports the model that actually generated its response, and the close-out reconciles the two — if a session-level `--model` override superseded a profile, you are told.

The **orchestrator** — the session running the skill — is expected to be a SWE-class model: `skills/review/SKILL.md` declares `model: swe-2-max`, and the banner's `Orchestrator:` line shows the detected `DEVIN_MODEL` value. If your session runs on `adaptive` routing or a low tier anyway, restart it as shown in the session-setup section above; a weak orchestrator has stalled on large parallel subagent batches in the field.

## Why the plugin does not print your ACU cost

`/session-stats` (alias `/stats`) is the accurate source, and only you can run it. The CLI exposes no quota or usage API to a skill: there is no `devin usage` command, the session store records context tokens rather than cost, and the transcripts that do carry per-step ACU are not reliably written. The orchestrator is therefore **forbidden from stating or estimating any ACU, credit, or currency figure** — a plugin built on refusing unevidenced claims should not attach a guessed number to its own output. Reasoning in `decisions.md`.

Every shipped profile uses a free SWE-2 family model: discovery, DFD, per-group threat modeling, threat-model QA consolidation and report QA all run on `swe-2-max`; only the `triage` skill runs on `swe-2-flash-max` (interactive responsiveness). No paid model is required. Override `model` in the agent profiles only if you explicitly accept the quality trade-off.
