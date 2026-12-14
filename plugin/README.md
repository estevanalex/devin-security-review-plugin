# Security Architecture Review & Threat Modeling Plugin

| | | |
|---|---|---|
| Plugin | `security-architecture-review` | 0.10.0 |
| Purpose | Static, design-time security architecture review and threat modeling | |
| Output | Markdown report + `findings.json` + Mermaid diagrams, plus optional SARIF, CycloneDX SBOM, Azure Boards payloads and portfolio roll-up exports | |

## Why this plugin?

Manual security architecture reviews are expensive, inconsistent and hard to repeat. This Devin CLI plugin automates an **evidence-grounded Security Architecture Review & Threat Modeling** pass against a target repository. It does not modify the target repository, execute its code, or touch live environments.

## What it delivers

- A single Markdown report with fixed sections: Executive Summary, Architecture Discovery, Data Flow Diagrams, Threat Model, Findings Register, So What? — Recommendations and Appendix.
- Mermaid diagrams showing components, trust boundaries and data flows.
- A machine-readable `findings.json` register with stable, content-hash IDs and re-run delta tracking (`New`, `Persisting`, `Resolved`, `Accepted`).
- Scored, citation-backed findings and repo-state-aware mitigations carrying detection guidance.
- Stack-agnostic discovery guided by a security-control taxonomy, surfacing pre-verified risk candidates for the DFD and threat-model steps.
- Evidence-first data-flow tracing: flows are read and verified before being drawn, repeated endpoints are sampled as groups, and upstream findings are carried on flows without appearing in the diagrams.
- Threat modeling that triages discovery evidence first and scores each risk by answering the question that would falsify it.
- A deterministic `repo-index.json` plus a `repo-facts.json` produced by `scout_repo.py` that gives every subagent a verified inventory and a starting set of security-relevant facts (secret candidates, credentials, unpinned dependencies, IaC exposure keys, runtime settings, API contracts, high-risk code patterns, MFE/shared runtime, and large/binary files).
- Always-multi-group threat modeling: even single-component repositories get a per-group run. Discovery, DFD, per-group threat modeling, threat-model QA consolidation and the report audit default to `swe-2-high`; pick `swe-2-medium` or `auto` (your configured `agent.subagent_model`) at launch when preferred. A deterministic `aggregate_threat_groups.py` step collects per-group outputs before the threat-model QA subagent consolidates, deduplicates and QA-checks them.
- Interactive DFD review (`--interactive`).
- Diff-scoped reviews (`--since [<ref>]`) that derive only new findings from changed files while discovery still describes the whole repository, explicit sampled coverage (`--sampled`) for large repositories, and explicit full coverage (`--full`) — the opt-in that lifts every internal cap when complete coverage is worth the significantly higher cost.
- A fail-loud guard-arming probe: the run aborts rather than proceed unverified when the write guard cannot be confirmed armed on the current surface, and exec-tool calls are counted and disclosed in the report's coverage section.
- A `triage` skill that records accept-risk / false-positive / resolved decisions — each with reason, owner and date — into the user-owned `baseline.json`, append-only and never overwriting a recorded decision.
- Deterministic finalization and QA scripts (`finalize_report.py`, `repair_citations.py`, `sort_findings.py`, `list_assessed_without_findings.py`) keep report assembly and stable ID assignment reproducible.
- Git-history secret scanning with default caps (`scan_history.py`).
- Deterministic deployment/config hygiene signals (`scan_hygiene.py`) — CI/CD supply-chain posture, package-manager controls, env defaults, framework hardening and bounded-state heuristics — feeding discovery's deep sweep alongside per-bug-class SAST checklists.
- Downstream export scripts covering every artifact a pipeline needs: `findings.json` → SARIF 2.1.0, Azure Boards work-item payloads and a cross-repo portfolio roll-up; `.work/arch-graph.json` → a CycloneDX 1.5 SBOM of the reviewed third-party package inventory for vulnerability scanners.

## Who it is for

- Security architects and AppSec reviewers needing a repeatable first-pass architecture review.
- Engineering teams who want to self-assess design before release or after a significant change.
- Compliance and audit Report readers who need a structured, version-controlled artifact.

## Quick install

Prerequisites: Python 3.10+ on `PATH` as `python`, a Git target repository, and (on Windows) symlink privileges.

Pinned git is the default recommendation for most Plugin installers. The command below is the floating git Distribution lane — easy, but less controlled because updates re-fetch `main`:

```bash
devin plugins install "https://github.com/estevanalex/devin-security-review-plugin#plugin"
```

This repository's root is the development repository, not the plugin itself — `plugin/` is the installable subdirectory. For local development, from the development repository's root:

```bash
devin plugins install --local ./plugin
```

Add `-y` to skip the trust prompt. Verify with:

```bash
devin plugins info security-architecture-review
```

See [`docs/install.md`](docs/install.md) for all three Distribution lanes — floating git, pinned git, and zip upload — plus Windows symlink instructions, `python3` interpreters, how to check whether release artifacts exist, and other setup details.

## Quick usage

Run the session on `swe-2-high` with Bypass permission mode —
the plugin's own write guard still confines writes to the review roots:

```bash
devin --model swe-2-high --permission-mode bypass
# then, inside the session: /model swe-2-high and /bypass
```

The review asks which model to use when invoked interactively — for the
specialist subagents and the orchestrator. Specialist presets: `swe-2-high`
(default), `swe-2-medium`, or `auto`. `auto` runs on the model you pin into
the plugin's `-auto` profiles — pass it directly with
`--subagent-model <alias>` (or type it at the prompt's "Other" option) — or
on your configured `agent.subagent_model`/team default when unpinned, the
way to run the specialists on any org-allowed model. Each specialist can
also be set independently: `--model-discovery`, `--model-threat-model`,
`--model-threat-model-qa`, `--model-report-qa` each take a preset name or
any model alias, and the resolved per-specialist list is printed at `init`
and shown in `status`. `--orchestrator-model
<alias>|auto` repins (or unpins, for the session `/model`) the review
skill's own model for future invocations. Set the flags explicitly for
headless runs; `sec_review.py status` reports the resolved settings.
Devin's `/model` selection does not dynamically reconfigure custom
subagents, and the `triage` skill remains pinned to `swe-2-high`.

```bash
# Review the current repository
/security-architecture-review:review

# Review a specific repository
/security-architecture-review:review /path/to/repo

# Scope new findings to what changed since a ref — explicit basis, or the upstream merge-base
/security-architecture-review:review --since main /path/to/repo
/security-architecture-review:review --since

# Force sampled coverage on a repository of any size (explicit-request narrowing)
/security-architecture-review:review --sampled /path/to/repo

# Force full coverage — lifts every cap; explicit-request only, higher cost
/security-architecture-review:review --full /path/to/repo

# Pause after the DFD step to confirm or correct it
/security-architecture-review:review --interactive

# Write outputs somewhere other than the target repository
/security-architecture-review:review --out ~/reviews/acme /path/to/repo

# Triage pending findings (interactive, or scripted with --id/--decision/--reason/--owner)
/security-architecture-review:triage
```

See [`docs/usage.md`](docs/usage.md) for a full command and flag reference, console output and cost guidance.

## For developers: adding frameworks or standards

This section describes work done in the **development repository** (the parent of this `plugin/` directory), not in an installed copy — an installed plugin does not carry `security-architecture-review-plugin-requirements.md`, `decisions.md`, or the `tools/` validator by design (see the directory-split decision in `decisions.md`).

1. Add a pinned reference file under `plugin/references/frameworks/`.
2. Update `security-architecture-review-plugin-requirements.md` (repository root) if the new framework changes the required framework list or component mapping.
3. Add the framework to the `applicable_frameworks` defaults in `plugin/scripts/sec_review.py` (the driver's `prepare_tasks` step) and to the `Reference files` table in `plugin/skills/threat-model/SKILL.md`.
4. Keep the matching `plugin/agents/threat-model-subagent.md` profile in sync.
5. Run `python tools/validate-sec-review-plugin.py` from the development repository's root.
6. Bump the version in `plugin/.devin-plugin/plugin.json`, `CHANGELOG.md`, `plugin/README.md`, `security-architecture-review-plugin-requirements.md` and each `plugin/skills/*/SKILL.md` if this is a release change, and record the change in `decisions.md`.

See [`docs/extending.md`](docs/extending.md) for the full contributor guide.

## Further reading

- [`docs/index.md`](docs/index.md) — documentation index
- [`docs/install.md`](docs/install.md) — prerequisites, Distribution lanes and installation
- [`docs/usage.md`](docs/usage.md) — commands, flags and console output
- [`docs/output-and-artifacts.md`](docs/output-and-artifacts.md) — generated files and report structure
- [`docs/plugin-structure.md`](docs/plugin-structure.md) — subagents, pipeline and scripts
- [`docs/scripts.md`](docs/scripts.md) — purpose, data flow and output schema for every script
- [`docs/reviewing-platform-controls.md`](docs/reviewing-platform-controls.md) — three-tier control review
- [`docs/frameworks.md`](docs/frameworks.md) — applied frameworks and pinned versions
- [`docs/findings-baseline-and-quality.md`](docs/findings-baseline-and-quality.md) — findings scope, stable IDs and quality gate
- [`docs/ci.md`](docs/ci.md) — running the review in CI: headless invocation, gate exit codes, SARIF publishing and SBOM export
- [`docs/guardrails.md`](docs/guardrails.md) — PreToolUse hook, write scope, and the no-network-access design
- [`docs/interactive-dfd-scaling-portability.md`](docs/interactive-dfd-scaling-portability.md) — interactive DFD, repo scaling and script portability
- [`docs/extending.md`](docs/extending.md) — contributor guide

The following live in the **development repository**, one level above this `plugin/` directory — they are not part of an installed copy, but are worth reading for the full design rationale behind this tool:

- `security-architecture-review-plugin-requirements.md` — requirements specification
- `decisions.md` — design decisions and rationale
- `AGENTS.md` — development session rules
