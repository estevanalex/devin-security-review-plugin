# Glossary — Security Architecture Review Plugin

Domain vocabulary for this repository. Development context only — this file
never ships to `plugin/`.

## Review artefacts and consumers

**Review**:
A single plugin run against a target repository, producing one Markdown
report and one `findings.json` register.
_Avoid_: scan, audit

**Report reader**:
A human consuming the Markdown report, including its embedded diagrams.
_Avoid_: consumer, user

**Consumer**:
A downstream process that reads plugin artefacts programmatically —
`findings.json` directly, or the output of a bundled export script
(SARIF, SBOM, work-item payloads, portfolio roll-up).
_Avoid_: user, reader, pipeline

**Pipeline**:
External automation (CI job, script, orchestrator) that invokes the plugin
headlessly and/or runs its consumers. Never part of the plugin itself.
_Avoid_: consumer, stage

**Finding**:
One confirmed security defect in the register: stable ID, defect class,
evidence citations, likelihood/impact rating, mitigation, delta status.
_Avoid_: issue, vulnerability, result — a finding is a defect class
instance, not necessarily an exploitable CVE

**Attack path**:
A confirmed multi-hop chain of findings/components reported distinctly from
single-step findings; produced by QA confirmation, never mechanically
generated.
_Avoid_: exploit chain, attack tree

**Delta status**:
A finding's re-run state: `New`, `Persisting`, `Resolved`, or `Accepted`.

**Discovery mode**:
How much of the repository the review covers: `full`, `sampled` (above
the documented scale threshold, or forced by the explicit `--sampled`
request — always disclosed), or `diff` (`--since` scopes new-finding
derivation).

**Triage baseline**:
The user-owned `<repo>/.devin/sec-review/baseline.json` recording human
decisions per finding ID (`accepted-risk`, `false-positive`, `resolved`).
_Avoid_: evaluation baseline

**Evaluation baseline**:
`evaluation/baseline.json` — accepted corpus scores for the plugin's own
regression harness.
_Avoid_: triage baseline

**Hard gate**:
A check that fails CI: corpus regression gates and `ci_gate.py` exit 1.
_Avoid_: quality gate

**Quality gate**:
OUT-17's fail-soft reporting gate — `validate_report.py` plus the
report-qa audit; failures are disclosed, not blocking.
_Avoid_: hard gate

**Supported surface**:
Local Devin CLI and Devin Desktop agents only (OUT-21); other surfaces are
out of scope, not degraded-but-supported — and are detected and refused at
runtime by the guard probe rather than merely disclaimed.
_Avoid_: platform, environment

**Guard probe**:
The driver's runtime check that the write guard is actually armed for the
session — sentinel session-matched and TTL-fresh plus at least one hook
receipt (`~/.devin/sec-review/receipts/<session_id>.jsonl`) proving the
platform dispatched `hook_guard.py` on a real tool call. `armed` proceeds;
`unarmed` or still-`inconclusive` after the forced `guard_probe_arm` write
aborts the run; the verdict is recorded in `<work_dir>/guard-probe.json`.
_Avoid_: hook test (that is preflight's static check), self-test

**Exec-call telemetry**:
The disclose-only record of `exec` tool calls a review session made,
written by the `exec_telemetry.py` `PreToolUse` hook (one JSON line per
delivered call in `~/.devin/sec-review/exec-calls.log`, truncated at each
run's arm) and disclosed in Coverage and Limitations by
`finalize_report.py` — a real count plus a heuristic breakdown by
command class (`network-shaped` / `build/tool` / `other` /
`unclassified`) and top program names, or an explicit "unavailable on
this surface" state; never a fabricated number, never a block, and
never the raw command text (it may carry secrets).
_Avoid_: exec guard, exec enforcement

**User-owned review state**:
The three files under `<repo>/.devin/sec-review/` that record human
decisions rather than run output: `baseline.json` (triage baseline),
`context.json` (confirmed business context) and `dfd-corrections.md`
(human DFD corrections). Mutated only by their owning scripts
(`record_decision.py`, `context_state.py`, the review driver) under
`exec`; the write guard refuses `write`/`edit`/`notebook_edit` calls
targeting them. _Avoid_: plugin state, working files

**Reference gap**:
A disclosed shortfall where the pinned framework corpus lacks content a
review needs — recorded, never silently worked around.

**Greenfield control**:
A mitigation flagged because no existing repo pattern exists to extend.

## Risk and assessment vocabulary

**Risk rating**:
The 3×3 Likelihood × Impact matrix result (`references/risk-matrix.md`).
The plugin emits no CVSS vectors by design.
_Avoid_: severity, score

**Criticality**:
Optional business-criticality label on a `context.json` asset:
`crown-jewel | standard | low`. Feeds impact reasoning; deliberately
distinct from risk rating and never emitted into `findings.json` unless a
consumer demands it.
_Avoid_: severity, risk rating, impact, tier

**Detection guidance**:
Prose-level statement of the signal that would evidence exploitation of a
finding — a log line, metric or alert — or an explicit "no detection
surface applicable". Not a schema field.
_Avoid_: monitoring, alerting

**SBOM**:
The plugin's CycloneDX export of the reviewed repository's third-party
package inventory (packages only; first-party components out of scope).
Dependency-vulnerability correlation happens in downstream consumers, not
in the plugin.
_Avoid_: dependency list, bill of materials
