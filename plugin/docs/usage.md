# Usage

## Recommended session setup

Before invoking the skill, start (or reconfigure) the session with the
`swe-2-high` model and Bypass permission mode:

```bash
devin --model swe-2-high --permission-mode bypass
```

or, equivalently, via environment variables — this also makes the banner's
`Orchestrator:` detection line reliable, since a `--model` flag may not
export `DEVIN_MODEL` into the session environment the plugin reads:

```bash
DEVIN_MODEL=swe-2-high DEVIN_PERMISSION_MODE=bypass devin
```

Inside an already-running session, the same two settings are:

```
/model swe-2-high
/bypass          (aliases: /yolo, /dangerous — or cycle with Shift+Tab)
```

Why both matter:

- **`swe-2-high`** — the review orchestrator skill and the default specialist
  preset use this model. A weak or Adaptive-routed orchestrator has stalled
  on large parallel subagent batches in the field; the banner reports what
  the session is actually running so you can catch it early.
- **Bypass mode** — a review issues hundreds of script and subagent calls;
  Normal mode would prompt on every one. The plugin's own fail-closed
  `PreToolUse` write guard still confines every write to the review roots
  (`docs/guardrails.md`), so bypassing the CLI approval layer does not
  widen what the run can touch — it only removes the prompts.
  Admin-enforced deny rules still take priority over Bypass mode.

## Specialist model presets

The review's four specialist agents — discovery + DFD, per-group threat
modeling, threat-model QA, report QA — run on the preset you choose. Pick one
in the interactive prompt or pass it explicitly:

| Preset | Specialists run on |
|---|---|
| `swe-2-high` (default) | `swe-2-high`, pinned |
| `swe-2-medium` | `swe-2-medium` — faster and cheaper, same checks |
| `auto` | Your configured subagent model, or your team's default (see below) |

```bash
/security-architecture-review:review --model-preset swe-2-medium /path/to/repo
/security-architecture-review:review --model-preset auto /path/to/repo
```

**Using any other model.** The `auto` preset is your customization surface.
Its profiles either carry a `model:` you pinned or resolve to
Devin's default subagent model — so any model your organization allows can
run the specialists.

*Option 1 — pass the model on the review command (recommended).* In the
interactive prompt, pick **Other** and type the model name, or pass it
directly:

```bash
/security-architecture-review:review --subagent-model opus /path/to/repo
```

`--subagent-model` pins `model: opus` into the four `*-subagent-auto`
profiles at `init` time and selects the `auto` preset, so the run uses it
immediately — no separate command to find or run. The pin **persists** in
your installed copy of the plugin: every later `--model-preset auto` run —
yours or a colleague's, on this machine — uses that model until you change
it. Re-apply after a plugin update replaces the profile files.

**A different model per specialist.** Each specialist can be set
independently — useful when you want, say, a deeper model on the
threat-model groups and a cheaper one elsewhere. Per-role flags accept a
preset name *or* any model alias:

```bash
/security-architecture-review:review --model-threat-model opus --model-report-qa gpt-5 /path/to/repo
```

| Flag | Specialist |
|---|---|
| `--model-discovery <preset\|alias>` | Discovery + DFD |
| `--model-threat-model <preset\|alias>` | Per-group threat modeling |
| `--model-threat-model-qa <preset\|alias>` | Threat-model QA consolidation |
| `--model-report-qa <preset\|alias>` | Report QA |

A preset name routes that role to the shipped variant (`auto` clears the
role's pin so it resolves to the default); any other alias is pinned into
that role's `-auto` profile. Per-role flags override `--subagent-model`
for their role; roles without a flag follow `--model-preset` (default
`swe-2-high`). In the interactive prompt, pick `per-role` to answer one
question per specialist. `init` prints the resolved model per specialist
to stderr, `sec_review.py status` lists them for a run in progress, and
the run banner shows them per phase.

To inspect or remove the pin from inside Devin:

```bash
python <plugin>/scripts/sec_review.py run set_subagent_model.py -- --show
python <plugin>/scripts/sec_review.py run set_subagent_model.py -- --clear
```

*Option 2 — set your session's default subagent model.* With no pin in the
`-auto` profiles, `auto` resolves to `agent.subagent_model` from your user
config — `~/.config/devin/config.json` (`%APPDATA%\devin\config.json` on
Windows):

```json
{
  "agent": {
    "subagent_model": "opus"
  }
}
```

If that is unset too, `auto` falls back to your team's configured default
subagent model, or the server-side router. `subagent_model` applies to new
sessions — set it before launching `devin`.

So `auto` resolves in this order: **pin in the `-auto` profiles →
`agent.subagent_model` → team default → router**. Any model your organization
allows works (`opus`, `sonnet`, `gpt-5`, `swe-1-6-fast`, …).

The preset does **not** read Devin's `/model` picker — custom subagents
ignore the session model; profiles pin their own or resolve through
`subagent_model`. Choose a model enabled for your account — the plugin
cannot query model entitlements before spawning agents. The close-out
reports models recorded by the agent manifests so any routing difference is
visible.

One caveat on custom deployments: an alias can be valid for sessions yet
unprovisioned for **subagent dispatch** — the run then aborts at the first
specialist with `no API providers are available for <model>`, naming the
remediation (re-run on `swe-2-high`, repin, or `--clear`). If an org model
fails that way even through the unpinned `auto` path, the model is not
routable to subagents at all — that's a platform issue worth reporting.

## Orchestrator model

The orchestrator — the agent executing this skill — defaults to
`swe-2-high` via the `model:` line in `skills/review/SKILL.md`'s frontmatter,
which overrides the session model while the skill runs. Change it
persistently with a plugin parameter:

```bash
/security-architecture-review:review --orchestrator-model opus /path/to/repo
/security-architecture-review:review --orchestrator-model auto /path/to/repo
```

An alias pins `model: <alias>` into the skill; `auto` removes the pin so
the skill inherits the session's `/model` selection. Because a skill's model
is bound when the session loads it, the change applies from the **next**
invocation — the running review keeps its model. To switch immediately,
restart with `/model <name>` (when the pin is `auto`) or re-invoke the
review. The `triage` skill stays pinned to `swe-2-high`.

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

# Pin the specialists to any Devin model (selects the auto preset; persists)
/security-architecture-review:review --subagent-model opus /path/to/repo

# Different model per specialist — preset name or any alias per role
/security-architecture-review:review --model-threat-model opus --model-report-qa swe-2-medium /path/to/repo

# Repin the orchestrator skill's model — applies from the next invocation
/security-architecture-review:review --orchestrator-model opus /path/to/repo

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

Re-running a review against the same output directory tracks delta automatically: when a previous run's `findings.json` is present there, the driver passes it as `--previous` to the aggregation and findings-state steps (`sec_review.py` wires this itself — there is no `--previous` flag on the review command). That is what produces the `New` / `Persisting` / `Resolved` / `Accepted` statuses and the report's "Resolved Since Last Review" section — which renders the prior-finding lifecycle buckets separately (retired by triage decision, accepted as residual risk, dispositioned as false positive, superseded by a successor finding, not observed this run) rather than folding every absent finding into one "resolved" claim. The delta basis is always the `findings.json` in the same output directory — `<repo>/.devin/sec-review/` by default, or the `--out` directory — the same place this run's `findings.json` is written, so repeat runs delta against each other and `--out` relocates the whole chain. See `docs/findings-baseline-and-quality.md` for the lifecycle semantics.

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
| `--challenge-sweep` | Opt each threat-model group into a second adversarial "what did this group miss?" pass over its own findings and scoped facts — recorded as `challenge_sweep[]` rows in the group's manifest. Roughly doubles per-group threat-model cost; explicit-request only. |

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
Discovery + DFD    discovery-subagent          swe-2-high
Threat Model       threat-model-subagent       swe-2-high      (per component group)
Verify groups      scripts/verify_threat_groups.py  —
Check adjudication scripts/check_adjudication_coverage.py  —
Aggregate          scripts/aggregate_threat_groups.py  — (non-destructive: no dedup/rewrite)
Threat Model QA    threat-model-qa-subagent    swe-2-high
Findings state     scripts/findings_state.py   —
Remap              scripts/remap_pending_ids.py  —
Sort               scripts/sort_findings.py    —
Report QA          report-qa-subagent          swe-2-high

Threat model QA runs on the selected preset (default `swe-2-high`). Even single-component
repositories run one threat-model group; the orchestrator always verifies,
non-destructively aggregates, and then consolidates the per-group outputs.

✓ Preflight — guard self-test passed · 14 files · 3 services · 2 projects
▸ Scout — scout_repo.py
✓ Scout — 14 files categorized · repo-index.json and repo-facts.json written
▸ Discovery + Data Flow — discovery-subagent (swe-2-high)
✓ Discovery + Data Flow — 14 components · 9 entry points · 5 boundaries · 3 secret candidates (1 live) · 11 flows · 4 diagrams · 18 crossings
▸ Threat Model — threat-model-subagent (swe-2-high)
✓ Threat Model — 3 groups completed
▸ Threat Model QA — threat-model-qa-subagent (swe-2-high)
✓ Threat Model QA — 24 findings · C2 H7 M11 L4 · 5 frameworks · 3 groups consolidated
✓ Findings delta — 6 new · 16 persisting · 2 resolved · 1 accepted
▸ Report QA — report-qa-subagent (swe-2-high)
✓ Report QA — PASS_WITH_DEFECTS · 9 citations verified · 0 unsupported · defects C0 M1 m3

Report: C:/repos/acme-api/.devin/sec-review/security-review-20260828-a1b2c3d4.md
Session: a1b2c3d4 — quote this for a follow-up DFD correction or a comment on a
specific finding.
Models used: discovery swe-2-high · dfd swe-2-high · threat-model swe-2-high · threat-model-qa swe-2-high · qa swe-2-high
Run cost: run /session-stats to see the credits / ACUs this session consumed.
```

The banner shows the selected specialist preset and the models **as configured**
in the chosen profiles. The manifests' `model_used` fields report the model that
actually generated each response; the close-out surfaces any difference.

The **orchestrator** — the session running the skill — is expected to be a SWE-class model: `skills/review/SKILL.md` declares `model: swe-2-high`, and the banner's `Orchestrator:` line shows the detected `DEVIN_MODEL` value. If your session runs on `adaptive` routing or a low tier anyway, restart it as shown in the session-setup section above; a weak orchestrator has stalled on large parallel subagent batches in the field.

## Why the plugin does not print your ACU cost

`/session-stats` (alias `/stats`) is the accurate source, and only you can run it. The CLI exposes no quota or usage API to a skill: there is no `devin usage` command, the session store records context tokens rather than cost, and the transcripts that do carry per-step ACU are not reliably written. The orchestrator is therefore **forbidden from stating or estimating any ACU, credit, or currency figure** — a plugin built on refusing unevidenced claims should not attach a guessed number to its own output. Reasoning in `decisions.md`.

Every shipped review profile supports `swe-2-high` (default), `swe-2-medium`, and `auto` for discovery, DFD, per-group threat modeling, threat-model QA consolidation, and report QA — see [Specialist model presets](#specialist-model-presets). The interactive `triage` skill stays pinned to `swe-2-high`.
