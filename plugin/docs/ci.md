# Running the review in CI

This page covers the non-interactive use of the plugin: running a review
headless inside a pipeline, gating the build on the result, and publishing
the findings in a form code-scanning surfaces can render.

## Supported surface — read this first

The supported runtime surface is **local Devin CLI and Devin Desktop agents**
(in the requirements spec): plugin hooks are documented to fail open
on surfaces where they do not load, which would silently void the
fail-closed write boundary — so the review driver now *proves* arming at run
start (guard probe: sentinel plus a hook receipt for the session) and aborts
when it cannot. A review driven by a hosted CI runner is outside
that surface — honest options are a **self-hosted agent** where the Devin CLI
runs as a local agent with the plugin installed, or a pipeline that consumes
`findings.json` produced by a review run elsewhere (the artifact is portable;
only the run itself carries the surface constraint). On an unsupported
surface the run now stops with a guard-probe error instead of proceeding
unguarded — that abort is the designed behavior, not a bug to retry around.

`ci_gate.py` and `export_sarif.py` are plain stdlib-Python consumers of
`findings.json`, and `export_sbom.py` is the same kind of emit-only
transform over `.work/arch-graph.json` — they carry no surface constraint
and run anywhere Python does.

## Headless invocation

`devin -p` runs the CLI non-interactively — one prompt in, session out. The
prompt-file pattern (the same precedent `evaluation/` uses to materialise a
corpus, run the plugin against it, then collect `findings.json`):

```bash
devin --model swe-2-high --permission-mode bypass -p "$(cat .devin/review-prompt.txt)"
```

where `.devin/review-prompt.txt` is a checked-in prompt that names the skill,
the target and the output directory, and forbids checkpoint pauses:

```
Run /security-architecture-review:review on this repository with
--out sec-review-out --model-preset swe-2-high. This is a non-interactive CI
run: do not pause for checkpoints, do not ask questions, and do not modify
repository files.
```

`--model swe-2-high --permission-mode bypass` mirrors the interactive session setup
(see `docs/usage.md` — a weak orchestrator tier stalls on the parallel
subagent batches, and the plugin's own write guard still confines writes).
The prompt's `--model-preset swe-2-high` selects the default specialist-agent
profiles without requiring an interactive model question; `swe-2-medium` or
`auto` (the runner's configured default subagent model) work the same way.
A `--since <ref>` flag in the prompt scopes the review to the diff, which is
the natural PR-pipeline shape.

The run writes `sec-review-out/findings.json` plus the Markdown report, and
`.work/` underneath it — including `report-qa-response.txt`, the raw QA audit
manifest carrying the `verdict:` line.

## The hard gate: `ci_gate.py`

```bash
python plugin/scripts/ci_gate.py \
    --findings sec-review-out/findings.json \
    --report-status sec-review-out/.work/report-qa-response.txt
```

`--report-status` may instead point at the Markdown report — the Appendix's
"Outstanding QA Defects" block records the same verdict — or be omitted
entirely, in which case the quality-gate check is skipped with a warning and
the findings scan still applies (`findings.json` carries no machine-readable
verdict; the gate is a downstream consumer of the register, not a pipeline
stage).

| Exit | Meaning |
|---|---|
| `0` | Gate passed. |
| `1` | Gate failed: the report QA verdict is `FAIL`, **or** at least one finding with `status` `New` is rated Critical or High. |
| `2` | An input could not be read or parsed — fail the step and investigate; a gate that could not read its inputs has made no judgment. |

Everything else warns on stderr and never fails: `Persisting`, `Resolved`
and `Accepted` findings, `New` findings below High, a `PASS_WITH_DEFECTS`
verdict (its defects are already disclosed verbatim in the report), and a
`delta_summary.previous_missing` flag (the named previous run was unreadable,
so the delta is unreliable — surface it, do not silently trust the statuses).
The JSON summary on stdout records the verdict source, status counts and
blocking ids for the pipeline log.

The split is deliberate: the quality gate is a reporting-quality
control (fail-soft), while new Critical/High findings are the hard gate —
something first detected by this run that is severe enough to stop the
pipeline.

## SARIF publishing

```bash
python plugin/scripts/export_sarif.py \
    --findings sec-review-out/findings.json \
    --repo . \
    --out sec-review-out/findings.sarif
```

The output is SARIF 2.1.0: stable `SR-` ids ride in
`partialFingerprints["sec-review/v3"]`, evidence anchors become
`locations`, delta status becomes `baselineState` (`Resolved` → `absent`,
`Accepted` → external `accepted` suppression), and CWE ids resolve against a
CWE taxonomy declared on the run. `--repo` binds the artifact URIs to the
checkout root via `originalUriBaseIds.SRCROOT`; omit it when the consumer
resolves relative URIs itself. Attack paths are report-only — no clean SARIF
representation exists — and the exporter reports the skipped count.

- **Azure DevOps** publishes the `.sarif` file as a build artifact
  (`PublishBuildArtifacts@1`) for downstream tooling; Microsoft Defender for
  DevOps consumes SARIF directly where it is enabled.
- **GitHub code scanning** consumes the same file via
  `github/codeql-action/upload-sarif` when the findings file travels to a
  GitHub workflow.

## SBOM export

```bash
python plugin/scripts/export_sbom.py \
    --graph sec-review-out/.work/arch-graph.json \
    --out sec-review-out/sbom.cdx.json
```

The output is a CycloneDX 1.5 JSON bill of materials covering the reviewed
repository's **third-party packages only** — `package` nodes'
`package_coordinates` become purl-identified `library` components across
the ecosystems `scout_repo.py` parses (npm, pnpm and Cargo lockfiles;
other ecosystems' coordinates pass through when present, and unmapped
ecosystems emit without a `purl` rather than a wrongly-typed one),
`direct` vs transitive is preserved as a `sec-review:direct` property
alongside `sec-review:dep-kind` (`prod`/`dev`/`optional`/`transitive`),
lockfile integrity hashes become CycloneDX `hashes`, observed static
usage becomes `component.evidence.occurrences` (import-site file paths —
the standard field dep-scan reads for its `direct_purls` set) plus a
`sec-review:usage` property carrying the nested `imports`/`refs` ×
`prod`/`test` citation detail from the `scout_repo.py` usage scan, and
`sec-review:reachable` marks every package in the used-package
dependency closure, while `resolved_via`/`depends_on` edges become the
`dependencies` graph so downstream reachability triage mirrors the
plugin's own. First-party arch-graph nodes are not components. The export is reproducible — no
wall-clock reads, no network — and the emitted profile is
documented in `references/sbom-schema.json`. Pass `--exclude-dev` to drop
`dep_kind: "dev"` components and their edges; transitive packages are
kept (dev-only transitives are not pruned — that would need the
reachability analysis dep-scan performs downstream).

**Recommended downstream consumer: OWASP dep-scan**
(<https://github.com/owasp-dep-scan/dep-scan>). It vulnerability-analyses
an existing CycloneDX BOM (its `--bom-dir` workflow accepts the `.cdx.json`
this script emits) as well as scanning the repository directly with
cdxgen, adds code-level reachability for supported ecosystems, and emits
VDR / CSAF-VEX attestations. The `sec-review:reachable`/`sec-review:usage`
properties and `evidence.occurrences` are the prioritization input:
combine them with dep-scan's advisory data and slicer reachability so
"vulnerable AND actually called" outranks "vulnerable but merely
imported" outranks "vulnerable but never referenced" — the plugin
marks usage tiers, never vulnerability. Run it outside the
review, in your pipeline — the plugin performs no advisory lookups
itself. Other scanners (Dependency-Track, Grype, ...) consume the same
file.

## Sample Azure Pipelines recipe

```yaml
# azure-pipelines.yml — security review hard gate (excerpt)
# Self-hosted agent with Devin CLI installed and the plugin available.
steps:
- task: UsePythonVersion@0
  inputs:
    versionSpec: '3.12'
  displayName: 'Select Python'

- script: |
    devin --model swe-2-high --permission-mode bypass -p "$(cat .devin/review-prompt.txt)"
  displayName: 'Run security architecture review (headless)'
  env:
    DEVIN_API_TOKEN: $(DEVIN_API_TOKEN)

- script: |
    python plugin/scripts/ci_gate.py --findings sec-review-out/findings.json --report-status sec-review-out/.work/report-qa-response.txt
  displayName: 'Hard gate: QA verdict + new Critical/High findings'
  # Exit 1 fails the build here; exit 2 means the gate could not read its inputs.

- script: |
    python plugin/scripts/export_sarif.py --findings sec-review-out/findings.json --repo . --out sec-review-out/findings.sarif
  condition: succeededOrFailed()
  displayName: 'Export findings as SARIF'

- task: PublishBuildArtifacts@1
  condition: succeededOrFailed()
  inputs:
    pathToPublish: 'sec-review-out'
    artifactName: 'security-review'
  displayName: 'Publish report, findings.json and SARIF'
```

Gate first, then export and publish under `succeededOrFailed()` — a failed
gate is exactly when the artifacts are most needed. The full report,
`findings.json` and `findings.sarif` publish as one artifact so the triage
loop (`/security-architecture-review:triage`) can pick the register up from
the download.
