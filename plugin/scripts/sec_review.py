#!/usr/bin/env python3
"""sec_review.py -- pipeline driver and single entry point for the review skill.

The review pipeline is a fixed sequence of script runs, subagent invocations,
user checkpoints and orchestrator-authored files.  This driver owns that
sequence.  The orchestrator (the LLM running ``skills/review/SKILL.md``) is a
thin loop:

    python sec_review.py init --repo <repo> [--out <dir>] [--interactive]
                              [--since [<ref>]] [--sampled | --full]
    repeat:
        python sec_review.py next --work-dir <w>     -> one action as JSON
        execute the action verbatim
        python sec_review.py done <action-id> --work-dir <w> [--exit N]
                                                     [--data <json|@file>]
    until the action is {"action": "done"}

Actions emitted:

    run_script       execute ``cmd`` verbatim; if ``capture_stdout`` is set,
                     write the command's stdout to that path (via the ``write``
                     tool, never shell redirection) before calling ``done``.
    call_subagent    launch ``profile`` with ``prompt``; the subagent must
                     write the files listed in ``writes``; always save the raw
                     subagent response to ``response_path`` before ``done``.
    call_subagents   a batch of call_subagent entries the orchestrator should
                     launch in parallel; call ``done <call-id>`` for each.
    ask_user         present ``questions`` via ask_user_question, then call
                     ``done <id> --data @<answers.json>``.
    write_files      orchestrator-authored files; each entry carries the path
                     and a ``spec`` describing what to write.
    remediate        one QA remediation round; see ``defects`` and ``policy``.
    abort            unrecoverable failure; ``errors`` says why.
    done             pipeline finished; ``report`` and ``summary`` tell the
                     orchestrator what to surface to the user.

Failure recovery is driver-detected: a subagent step
whose ``writes`` are missing after ``done`` triggers a persist_subagent_output
recovery action; threat-model groups that processed zero candidates or failed
the group manifest gate are re-driven once (``group-retry:<name>``) then
noted; a ``verify_manifest`` contract failure re-drives discovery once;
a missing consolidated findings.json triggers the qa_consolidate fallback.
None of this is described to the orchestrator -- it just executes actions.

One check is a hard gate rather than recovery: after preflight and input
validation the driver runs the write-guard probe. The guard
leaves a receipt per enforced call; sentinel-present plus a receipt for this
run's session token means armed. A determined-bad sentinel aborts at once,
and a still-receipt-free run aborts after the one-shot ``guard_probe_arm``
write -- terminally, so a stray ``next`` cannot walk past the refusal.

``python sec_review.py run <script> [args...]`` dispatches to any bundled
script in this directory (the single entry point).

State lives in ``<work_dir>/driver-state.json``; every ``next`` call recomputes
from state plus artifact probes, so the run is resumable after interruption.
"""

import argparse
import json
import os
import re
import subprocess
import sys
from datetime import date, datetime, timezone
from pathlib import Path

# Sibling module: the frontmatter pin/clear helpers shared by
# `init --subagent-model` / `init --orchestrator-model` and the
# `set_subagent_model` maintenance command.
import set_subagent_model as ssm

STATE_NAME = "driver-state.json"
STATE_VERSION = 1

# A single call_subagents action never asks the orchestrator to launch more
# than this many subagents at once — a 53-group batch stalled a live run
# (a large monorepo run, 2026-09-21).  Remaining calls are re-emitted as the next
# batch once the current one is marked done.
SUBAGENT_BATCH = 8
DEFAULT_MODEL_PRESET = "swe-2-high"
MODEL_PRESET_SUFFIXES = {
    "swe-2-high": "",
    "swe-2-medium": "-medium",
    # "auto" profiles carry whatever model the user pinned with
    # `init --subagent-model` / `set_subagent_model.py`; unpinned they resolve
    # to the session's default subagent model (the user's
    # agent.subagent_model config, else the team's admin-pinned or
    # router-selected default). This is how a user runs the specialists on
    # any model their org allows without a per-model profile.
    "auto": "-auto",
}

# The four specialist roles, in pipeline order — derived from the auto
# profile names (strip the "-auto" suffix).
SPECIALIST_ROLES = tuple(n[:-5] for n in ssm.AUTO_PROFILES)

# Per-role init flags: --model-<phase> selects a preset name or any model
# alias for that one specialist.
ROLE_MODEL_ARGS = {
    "model_discovery": "discovery-subagent",
    "model_threat_model": "threat-model-subagent",
    "model_threat_model_qa": "threat-model-qa-subagent",
    "model_report_qa": "report-qa-subagent",
}

# `init --orchestrator-model` writes this file's `model:` frontmatter line;
# "auto" removes it so the skill inherits the session's /model selection.
REVIEW_SKILL = Path("skills") / "review" / "SKILL.md"

# -- emit / io -----------------------------------------------------------------


def _emit(action: dict) -> int:
    print(json.dumps(action, indent=2))
    return 0


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _load_json(path: Path) -> dict | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def _yes(value) -> bool:
    """Treat a manifest flag as set. Subagents sometimes return the component
    list rather than the 'yes' the profile documents — a non-empty list or
    dict means yes."""
    if isinstance(value, (list, dict)):
        return bool(value)
    return str(value or "").strip().lower() == "yes"


def _add_frameworks(frameworks: list, names: list[str]) -> None:
    """Append framework files not already present, comparing by basename —
    the manifest's applicable_frameworks carry the references/ prefix while
    the defaults are bare names."""
    have = {Path(f).name for f in frameworks}
    frameworks += [n for n in names if Path(n).name not in have]


def _state_path(work_dir: Path) -> Path:
    return work_dir / STATE_NAME


def _load_state(work_dir: Path) -> dict | None:
    return _load_json(_state_path(work_dir))


def _save_state(work_dir: Path, state: dict) -> None:
    _state_path(work_dir).write_text(
        json.dumps(state, indent=2) + "\n", encoding="utf-8")


def _script(state: dict, name: str) -> str:
    return str(Path(state["config"]["plugin_root"]) / "scripts" / name)


def _agent_model(plugin_root: str, profile: str) -> str | None:
    """Return the `model:` frontmatter value declared by an agent profile."""
    try:
        head = (Path(plugin_root) / "agents" / f"{profile}.md").read_text(
            encoding="utf-8")[:2000]
    except OSError:
        return None
    for line in head.splitlines():
        if line.startswith("model:"):
            return line.split(":", 1)[1].strip().strip('"').strip("'") or None
    return None


def _agent_profile(state: dict, role: str) -> str:
    """Resolve a role to its pre-shipped profile: a per-role override wins,
    else the run's model preset. A preset name maps to the shipped variant;
    any other value is a model alias pinned into the role's -auto profile
    at init."""
    overrides = state["config"].get("subagent_models") or {}
    selected = overrides.get(role) or \
        state["config"].get("model_preset", DEFAULT_MODEL_PRESET)
    if selected in MODEL_PRESET_SUFFIXES:
        return role + MODEL_PRESET_SUFFIXES[selected]
    return role + "-auto"


def _py() -> str:
    return sys.executable


def _done(state: dict, step_id: str) -> bool:
    return step_id in state["done"]


def _note(state: dict, text: str) -> None:
    state["notes"].append(text)


def _run_action(state: dict, step_id: str, script: str, args: list[str],
                required_writes: list[Path] | None = None,
                optional_writes: list[Path] | None = None,
                capture_stdout: Path | None = None,
                progress_before: str | None = None,
                progress_after: str | None = None,
                on_fail: str = "note") -> dict:
    """Emit a run_script action.

    on_fail: "abort" (a missing required artifact after the step ends the
    run -- the driver probes ``required_writes`` on the next ``next`` call;
    a non-zero exit alone never aborts), "note" (record a defect note and
    proceed), "retry" (re-emit once).
    """
    action = {
        "action": "run_script",
        "id": step_id,
        "cmd": [_py(), _script(state, script), *args],
        "required_writes": [str(p) for p in (required_writes or [])],
        "optional_writes": [str(p) for p in (optional_writes or [])],
        "on_fail": on_fail,
        "then": f"python {_script(state, 'sec_review.py')} done {step_id} "
                f"--work-dir \"{state['config']['work_dir']}\" --exit <code>",
    }
    if capture_stdout is not None:
        action["capture_stdout"] = str(capture_stdout)
    if progress_before:
        action["progress_before"] = progress_before
    if progress_after:
        action["progress_after"] = progress_after
    return action


def _subagent_action(state: dict, step_id: str, profile: str, task_file: Path,
                     prompt: str, writes: list[Path],
                     progress_before: str | None = None,
                     response_path: Path | None = None) -> dict:
    cfg = state["config"]
    return {
        "action": "call_subagent",
        "id": step_id,
        "profile": profile,
        "task_file": str(task_file),
        "prompt": prompt,
        "writes": [str(p) for p in writes],
        "response_path": str(response_path or
                             Path(cfg["work_dir"]) / f"{step_id}-response.txt"),
        "progress_before": progress_before or f"▸ {step_id} — {profile}",
        "then": f"save the raw subagent response to response_path, then run: "
                f"python {_script(state, 'sec_review.py')} done {step_id} "
                f"--work-dir \"{cfg['work_dir']}\" --exit 0",
    }


def _missing(paths: list[Path]) -> list[str]:
    return [str(p) for p in paths if not p.is_file() or p.stat().st_size == 0]


# The subagent dispatcher's deterministic "model not provisioned" error —
# reported when a pinned alias is valid for sessions but has no provider
# for subagent dispatch (org custom deployments hit this). Not transient:
# retrying the same profile fails identically, so the run aborts instead.
PROVIDER_ERROR_RE = re.compile(
    r"no api providers are available(?:\s+for\s+(\S+))?", re.IGNORECASE)


def _provider_failure(response_path: Path) -> str | None:
    """Return the unroutable model alias when a saved subagent response
    carries the dispatcher's provider error, else None."""
    try:
        head = response_path.read_text(encoding="utf-8",
                                       errors="replace")[:8192]
    except OSError:
        return None
    match = PROVIDER_ERROR_RE.search(head)
    if not match:
        return None
    return match.group(1) or "unknown"


def _provider_abort(state: dict, step_id: str,
                    response_path: Path) -> dict | None:
    """Abort action when the subagent's saved response shows the dispatcher
    cannot route the model — deterministic, so persist/retry cycles would
    only reproduce it."""
    model = _provider_failure(response_path)
    if model is None:
        return None
    cfg = state["config"]
    return {"action": "abort", "id": f"{step_id}-provider",
            "errors": [
                f"subagent '{step_id}' could not start: the dispatcher "
                f"reported 'no API providers are available' for model "
                f"'{model}'. An alias valid for sessions may still be "
                "unprovisioned for subagent dispatch in this environment — "
                "retrying the same profile fails identically, so the run "
                "stops here.",
                "Recovery: re-run with a dispatchable model — "
                "`--model-preset swe-2-high` uses the built-in profiles; "
                "or repin with `--subagent-model <alias>` / "
                "`--model-<role> <alias>`; or clear the pin: `sec_review.py "
                "run set_subagent_model.py -- --clear`. The pin persists in "
                "the installed plugin's agents/*-subagent-auto.md "
                f"({cfg.get('plugin_root')}) — an 'auto' re-run keeps using "
                "it until it changes."]}


# -- write-guard probe (fail-closed writes / supported surface) ---------


def _guard_probe_verdict(sentinel_path, receipts_path, session_id: str,
                         *, now: datetime | None = None) -> dict:
    """Assess whether the write-containment guard is armed for this session.

    Three verdicts:

    * ``armed`` — the sentinel is present, session-matched, TTL-fresh and
      names write roots, AND at least one hook receipt exists for this
      run's ``session_id``. The receipt is machine evidence that the
      platform actually dispatched ``hook_guard.py`` on a real tool call —
      the piece preflight's synthetic hook test cannot prove.
    * ``inconclusive`` — the sentinel looks armed but no receipt has been
      observed yet. Either no write-tool call has happened (the driver then
      emits one forced write via ``guard_probe_arm``) or the platform is
      not dispatching plugin hooks on this surface.
    * ``unarmed`` — determined negative: sentinel missing, unparseable,
      expired, belonging to a different run, or naming no write roots.

    Receipt files are per-run (``<guard_dir>/receipts/<session_id>.jsonl``),
    so a non-empty file can only contain this run's receipts — preflight's
    own hook-test payloads carry no ``session_id`` and never write one.
    """
    now = now or datetime.now(timezone.utc)
    verdict = {"verdict": "unarmed", "reason": "", "evidence": {}}
    evidence = verdict["evidence"]

    try:
        data = json.loads(Path(sentinel_path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        verdict["reason"] = (
            f"sentinel missing or unreadable at {sentinel_path}: {exc}")
        return verdict
    if not isinstance(data, dict):
        verdict["reason"] = "sentinel is not a JSON object"
        return verdict

    evidence["sentinel_session_id"] = data.get("session_id")
    if data.get("session_id") != session_id:
        verdict["reason"] = (
            f"sentinel session_id {data.get('session_id')!r} does not match "
            f"this run's {session_id!r} — the armed sentinel belongs to a "
            "different run")
        return verdict

    ttl = data.get("ttl_seconds")
    # TTL bounds inactivity: last_activity (refreshed by the hooks on each
    # delivered call) wins over started, matching hook_guard's predicate.
    activity_str = data.get("last_activity") or data.get("started")
    if ttl is not None and activity_str:
        try:
            activity_dt = datetime.fromisoformat(
                str(activity_str).replace("Z", "+00:00"))
            if activity_dt.tzinfo is None:
                activity_dt = activity_dt.replace(tzinfo=timezone.utc)
            age = (now - activity_dt).total_seconds()
            evidence["sentinel_age_seconds"] = round(age)
            if age > ttl:
                verdict["reason"] = (
                    f"sentinel inactive for {age:.0f}s (> ttl {ttl}s) — the "
                    "guard treats it as absent")
                return verdict
        except (ValueError, TypeError):
            pass  # unparseable timestamp — same tolerance as the guard

    roots = [data.get(k) for k in ("ns_dir", "work_dir", "output_dir")
             if data.get(k)]
    if not roots:
        verdict["reason"] = (
            "sentinel names no allowed write roots — the guard would block "
            "every write rather than contain them")
        return verdict
    evidence["sentinel"] = "present, session-matched, ttl-fresh, roots named"

    rp = Path(receipts_path)
    try:
        receipt_bytes = rp.stat().st_size if rp.is_file() else 0
    except OSError:
        receipt_bytes = 0
    if receipt_bytes > 0:
        verdict["verdict"] = "armed"
        verdict["reason"] = (
            "hook receipt observed — the platform dispatched the write guard "
            "during this session")
        evidence["receipts"] = str(rp)
        evidence["receipt_bytes"] = receipt_bytes
        return verdict

    verdict["verdict"] = "inconclusive"
    verdict["reason"] = (
        "sentinel is armed but no hook receipt has been observed — either no "
        "write-tool call has happened yet or the platform is not dispatching "
        "plugin hooks on this surface")
    return verdict


def _guard_probe_errors(verdict: dict) -> list[str]:
    reason = verdict.get("reason") or "the guard probe did not complete"
    return [
        f"Write guard not verified as armed: {reason}",
        "The fail-closed write boundary cannot be confirmed on this "
        "surface — plugin hooks may not be loaded here (the supported surface "
        "is local Devin CLI and Devin Desktop only), the hooks.json "
        "matcher may not cover this session's write tools, or the guard "
        "failed to record its invocation. Refusing to run unguarded.",
    ]


def _record_guard_probe(state: dict, work_dir: Path, verdict: dict) -> None:
    """Persist the probe verdict as ``<work_dir>/guard-probe.json`` and mark
    the step done. The artifact is the audit trail for the armed/refused
    decision; a write failure is noted, never fatal."""
    doc = {"ts": _now(), **verdict}
    try:
        (Path(work_dir) / "guard-probe.json").write_text(
            json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    except OSError as exc:
        _note(state, f"could not write guard-probe.json: {exc}")
    state["done"]["guard_probe"] = {
        "ts": _now(), "verdict": verdict.get("verdict")}


def _ok(state: dict, step_id: str, required: list[Path]) -> bool:
    """A step is complete when it is marked done and its required artifacts
    exist.  A done-mark with missing artifacts is a failure handled by the
    caller's recovery policy, not by repeating the mark check."""
    return _done(state, step_id) and not _missing(required)


# -- subagent prompt templates (verbatim from the pre-driver SKILL.md) ----------

DISCOVERY_PROMPT = """\
You are the discovery-subagent. Read the profile in "{plugin_root}/agents/discovery-subagent.md"
if you have not already loaded it, then read "{work_dir}/discovery-task.json". Run
"{plugin_root}/scripts/scout_repo.py" with --repo and --work-dir from the task file if
"{work_dir}/repo-index.json" or "{work_dir}/repo-facts.json" is missing, then read both.
If `arch_graph_diagram_path` is set and exists, read its node/edge counts for the
prose under "### High-level Component and Trust-boundary Diagram" — the
deterministic render IS that section's diagram (re-rendered from the post-merge
graph and spliced at assembly); do not embed its Mermaid block and do not draw a
substitute — enrich `graph_additions` instead. If `history_secrets_path` is
set and exists, read it as additional seed evidence for "### Secrets and Credential
Material".
Follow the profile instructions for both parts of the job: write
"{work_dir}/discovery-summary.md", then trace the data flows (Part 2), propose
`graph_additions` on `arch_graph_path`, and write "{work_dir}/dfd-summary.md" —
every documented flow embeds a Mermaid diagram in its `### * Flows` subsection
followed by a `*Covers: F<n>*` caption naming the `flow_id`s it draws;
a text-only annotation is not a produced diagram.
Both sections and all fields land in the single
"{work_dir}/discovery-manifest.json" (including `flows[]` and `graph_additions`) —
there is no separate dfd-manifest.json. Return only the discovery-manifest JSON."""

THREAT_GROUP_PROMPT = """\
You are the threat-model-subagent. Read the profile in
"{plugin_root}/agents/threat-model-subagent.md" if you have not already loaded it,
then read "{group_dir}/threat-model-task.json". Read the
repo index, then `repo_facts_scoped_path` if it is set (otherwise the full
`repo_facts_path`), then the discovery manifest (components, flows,
graph context). Read
`arch_graph_path` (the scoped graph for this group) and, if you need wider
context, `full_arch_graph_path`. You MUST position canonical actors, identify
`enforced` controls for the components in this group, and annotate the edges
findings travel (`edges[]` entries carrying `finding_ids`, `evidence` and —
where you classified a boundary crossing — `boundary_class`), and write them
to "{group_dir}/graph-annotations.json". A sidecar with
empty `controls`, `actors` and `edges` is only acceptable if the group genuinely has no
reachable trust boundary. Do not write a per-component narrative section —
there is no `### Threat Narrative by Component` in this contract; a finding's
`description` carries the architectural context, and components you could not
assess go in `coverage_gaps`. Write
"{group_dir}/threat-model-summary.md",
"{group_dir}/threat-model-manifest.json",
"{group_dir}/findings.json", and
"{group_dir}/graph-annotations.json" with any controls,
edge annotations and actor positions you can confirm, then return only the threat-model-manifest
JSON."""

THREAT_QA_PROMPT = """\
You are the threat-model-qa-subagent. Read the profile in
"{plugin_root}/agents/threat-model-qa-subagent.md" if you have not already loaded it,
then read "{work_dir}/threat-qa-task.json". Deduplicate across component groups,
correlate related findings, verify citations for Critical/High findings, refine
scoring rationale and narrative. While correlating, look for multi-hop attack
paths — chains of findings where one step's compromise enables the next and every
step and hand-off holds against the code. Confirm a chain only when the cited
finding IDs are real and the boundary/edge claims hold up against the DFD and
discovery evidence, not merely because the graph makes it structurally possible.
Also judge whether a confirmed chain's combination genuinely elevates severity
above any individual step's own rating (rule 8,
`agents/threat-model-subagent.md`) — that judgment determines the confirmed
chain's own risk. Emit an `attack_paths[]` array of confirmed chains using
`AP-PENDING-<random>` ID placeholders, and `terminal_data_class` (with
`terminal_asset_id` null) for a chain whose destination has no corresponding
`arch-graph.json` asset. Each confirmed chain also carries the card fields
where the analysis supports them — `preconditions[]`, `attack_technique`
(`{{"framework", "id"}}` — a technique id from the bundled ATT&CK/ATLAS
corpus), `risk_rating` on the chain and each step, and `detection`
(`{{"description", "at_step_finding_id"}}`); `default_deployed` is filled
mechanically from the deployable-unit signal, never authored. Write
`### Attack Paths` honestly: "None identified"
means you looked and confirmed nothing — and list each rejected candidate with
its one-line reason beneath it. `qa-decisions.json` must carry the same list
as `attack_paths_rejected[]` (`{{"summary", "reason"}}` per chain).
Also write `### Controls Observed` from `arch_graph_path`'s enforced controls
and `### Blast Radius` from shared-library consumer fan-in.

Write your consolidation decisions to `{qa_decisions_path}` (rejected findings,
rewrites, correlations, confirmed attack paths) and then run
`python "{plugin_root}/scripts/qa_consolidate_findings.py" --findings-aggregated "{findings_aggregated_path}" --arch-graph "{arch_graph_path}" --work-dir "{work_dir}" --qa-decisions "{qa_decisions_path}" --out-findings "{findings_file}" --out-manifest "{work_dir}/threat-model-manifest.json" --repo "{repo_path}"`.
The script writes the final findings.json, seeds
"{work_dir}/threat-model-manifest.json" with the merged
`flow_checks[]`/`sweep_disposition[]`/`signal_disposition[]` records from
every group's manifest
(`flow_id`s canonicalized to `F<n>`), and prints a JSON summary. If it
exits 1 with `citation_errors`, the consolidated register cites paths or
lines that do not resolve in the target repo — fix the offending evidence
references through `qa-decisions.json` rewrites and re-run the script; if a
reference genuinely cannot be repaired, proceed and let the downstream
citation gate record it. Then write
the consolidated "{work_dir}/threat-model-summary.md" (including `### Controls
Observed`, `### Attack Paths`, and `### Blast Radius`
subsections), "{work_dir}/recommendations.md" (the `## So What? —
Recommendations` section — every recommendation cites the `SR-PENDING-*` IDs
it retires; every active Critical/High/Medium finding is named by at least
one recommendation or declared in the manifest's `recommendation_gaps[]`
with a reason), and complete "{work_dir}/threat-model-manifest.json" — add
your manifest fields to the file the script wrote, keeping every merged
`flow_checks[]`/`sweep_disposition[]`/`signal_disposition[]` row verbatim;
dropping or rewriting
merged rows is a gate-level defect. Emit only
`SR-PENDING-*` and `AP-PENDING-*` IDs. Return only the threat-model-manifest JSON."""

REPORT_QA_PROMPT = """\
You are the report-qa-subagent. Read the profile in
"{plugin_root}/agents/report-qa-subagent.md" if you have not already loaded it,
then read "{work_dir}/qa-task.json". Verify that the report reconciles with the
manifests, the repo index, and `repo-facts.json`. In particular, confirm that
high-confidence repo-facts signals (secret candidates, unpinned dependencies,
IaC exposure keys, runtime security settings, API contracts, high-risk code patterns,
MFE/shared runtime) were triaged into findings or coverage gaps, that the DFD
documents `Micro-Frontend / Shared Runtime Flows` and `Realtime and Async Flows` where relevant,
and that the Threat Model carries no `### Group:` or `### Threat Narrative by Component`
headings — both are retired; coverage is proven by `### Components Assessed — No
Findings`. Return only the QA audit manifest.
You are strictly read-only; do not write or edit any file."""


# -- step helpers ----------------------------------------------------------------


def _write_task(path: Path, task: dict) -> None:
    path.write_text(json.dumps(task, indent=2) + "\n", encoding="utf-8")


def _file_scope(state: dict) -> list[str]:
    """Union of planned_units[].source_roots when a review plan exists
    (interactive Step 1b); empty otherwise."""
    plan = _load_json(Path(state["config"]["work_dir"]) / "review-plan.json")
    if not plan:
        return []
    roots: list[str] = []
    for unit in plan.get("planned_units") or []:
        for root in unit.get("source_roots") or []:
            if root not in roots:
                roots.append(root)
    return roots


def _subagent_gate(state: dict, step_id: str, writes: list[Path],
                   work_dir: Path | None = None) -> dict | None:
    """After a subagent's done-mark: emit the persist_subagent_output
    recovery action once when its declared writes are missing; after that,
    record the degradation once and let the pipeline continue.  Returns an
    action dict, or None when the step is satisfied/degraded."""
    if not _missing(writes):
        return None
    base = work_dir or Path(state["config"]["work_dir"])
    abort = _provider_abort(state, step_id,
                            base / f"{step_id}-response.txt")
    if abort:
        return abort
    recover_id = f"{step_id}-recover"
    if not _done(state, recover_id):
        return _run_action(
            state, recover_id, "persist_subagent_output.py",
            ["--work-dir", str(base),
             "--source", str(base / f"{step_id}-response.txt"),
             "--manifest-out", str(base / f"{step_id}-manifest.json")],
            on_fail="note",
            progress_after=f"✗ {step_id} — section not written; recovering "
                           "from inline response")
    degraded = f"{step_id}-degraded"
    if degraded not in state["done"]:
        _note(state, f"{step_id}: outputs still missing after recovery "
                     f"({', '.join(_missing(writes))}) — subagent returned "
                     "content inline or failed; record in Outstanding QA "
                     "Defects")
        state["done"][degraded] = {"ts": _now()}
        return compute_action(state)
    return None


def _group_dirs(state: dict) -> dict[str, Path]:
    cfg = state["config"]
    groups = _load_json(Path(cfg["work_dir"]) / "component-groups.json") or {}
    base = Path(cfg["work_dir"]) / "threat-groups"
    return {name: base / name for name in groups if isinstance(groups[name], list)}


def _group_writes(group_dir: Path) -> list[Path]:
    return [group_dir / "threat-model-summary.md",
            group_dir / "threat-model-manifest.json",
            group_dir / "findings.json",
            group_dir / "graph-annotations.json"]


def _starved_groups(state: dict) -> list[str]:
    """Driver-side starvation check: a group whose scoped
    repo-facts carried candidates but whose manifest reports zero processed."""
    starved: list[str] = []
    for name, gdir in _group_dirs(state).items():
        manifest = _load_json(gdir / "threat-model-manifest.json") or {}
        adjudication = manifest.get("adjudication") or manifest
        processed = adjudication.get("candidates_processed")
        if processed is None:
            processed = manifest.get("candidates_processed", 0)
        if processed:
            continue
        scoped = _load_json(gdir / "repo-facts-scoped.json")
        facts = scoped or _load_json(
            Path(state["config"]["work_dir"]) / "repo-facts.json") or {}
        candidates = (len(facts.get("secret_candidates") or [])
                      + len(facts.get("high_risk_code_patterns") or []))
        if candidates:
            starved.append(name)
    return starved


_GROUP_MANIFEST_RE = re.compile(
    r"threat-groups[/\\]([^/\\]+)[/\\]threat-model-manifest\.json")


def _group_manifest_defects(state: dict,
                            output_name: str = "verify-groups-output.json"
                            ) -> dict[str, list[str]]:
    """Map ``verify_threat_groups.py`` manifest errors to group names.

    Every ``manifest_errors`` entry carries the offending manifest's path, so
    the group is recovered from the path rather than by re-checking each
    manifest — one re-drive per named group is the retry contract (spec
    #87's generalization of the starvation retry to group defects).
    """
    out = _load_json(Path(state["config"]["work_dir"]) / output_name) or {}
    defects: dict[str, list[str]] = {}
    for err in out.get("manifest_errors") or []:
        match = _GROUP_MANIFEST_RE.search(str(err))
        if match:
            defects.setdefault(match.group(1), []).append(str(err))
    return defects


# -- the state machine ------------------------------------------------------------


def compute_action(state: dict) -> dict:
    cfg = state["config"]
    W = Path(cfg["work_dir"])
    O = Path(cfg["output_dir"])
    N = Path(cfg["ns_dir"])
    R = cfg["repo_path"]
    P = cfg["plugin_root"]
    interactive = cfg.get("interactive", False)
    baseline = N / "baseline.json"
    previous = O / "findings.json"
    context_path = N / "context.json"
    corrections = N / "dfd-corrections.md"

    # ---- Step 0: preflight ---------------------------------------------------
    preflight_json = W / "preflight.json"
    if not _done(state, "preflight"):
        args = ["--repo", R, "--preflight-json", str(preflight_json)]
        if cfg.get("out_arg"):
            args += ["--out", cfg["out_arg"]]
        if cfg.get("since") is not None:
            args += ["--since", cfg["since"]]
        if cfg.get("sampled"):
            args += ["--sampled"]
        if cfg.get("full"):
            args += ["--full"]
        return _run_action(
            state, "preflight", "preflight.py", args,
            required_writes=[preflight_json], on_fail="abort",
            progress_before="▸ Preflight")
    if not _ok(state, "preflight", [preflight_json]):
        return {"action": "abort", "id": "preflight",
                "errors": ["preflight failed or produced no preflight.json — "
                           "report preflight's errors verbatim and stop"]}
    pf = _load_json(preflight_json) or {}
    if pf.get("errors"):
        return {"action": "abort", "id": "preflight", "errors": pf["errors"]}
    mode = pf.get("mode", "full")
    # `mode` is the review mode disclosed to the report (full|sampled|diff);
    # `scan_mode` is the scale-triage mode scout_repo.py understands — a diff
    # run keeps structural discovery full, so only content-scanning bounds
    # still come from the triage decision.
    scan_mode = (pf.get("triage") or {}).get("mode") or (
        "full" if mode == "diff" else mode)
    # forced_full is preflight's authoritative record of an explicit --full
    # request: it lifts every internal cap downstream — history/hygiene scan
    # bounds and the subagent read/adjudication budgets carried in the task
    # files' `coverage` field.
    forced_full = bool((pf.get("triage") or {}).get("forced_full"))
    coverage = "exhaustive" if forced_full else "bounded"
    diff_scope_path = W / "diff-scope.json"
    has_diff = mode == "diff" and diff_scope_path.is_file()
    session_id = pf.get("session_id", "unknown")
    today = pf.get("started", date.today().isoformat())[:10]
    report_path = O / f"security-review-{today}-{session_id}.md"

    # ---- validate user-owned inputs (fail-soft, notes only) ------------------
    if not _done(state, "validate_inputs"):
        return _run_action(
            state, "validate_inputs", "validate_user_inputs.py",
            ["--ns-dir", str(N)], on_fail="note",
            capture_stdout=W / "validate-inputs-output.txt",
            progress_after="✓ Input validation")

    # ---- write-guard probe (fail-closed writes / supported surface) ---
    # The write guard is only real if the platform dispatches its hook. The
    # guard appends a receipt for every enforced call; a write-tool call must
    # already have happened (validate_inputs' capture_stdout, or any earlier
    # one) and produced one. If none is visible yet, emit one forced write
    # (guard_probe_arm's capture_stdout goes through the write tool) and
    # re-check; still nothing means hooks are not loading on this surface —
    # abort rather than run unguarded. A determined-bad sentinel aborts
    # immediately without spending the arm action.
    #
    # A refusal is terminal: ``guard_probe_terminal`` is persisted in the
    # driver state so every later ``next`` re-issues the abort instead of
    # silently continuing past a probe that already said no.
    terminal_probe = state.get("guard_probe_terminal")
    if terminal_probe:
        return {"action": "abort", "id": "guard_probe",
                "errors": _guard_probe_errors(terminal_probe)}
    if not _done(state, "guard_probe"):
        guard_dir = pf.get("guard_dir") or str(
            Path.home() / ".devin" / "sec-review")
        sentinel_path = pf.get("sentinel_path") or str(
            Path.home() / ".devin" / "sec-review-active.json")
        receipts_path = Path(guard_dir) / "receipts" / f"{session_id}.jsonl"
        verdict = _guard_probe_verdict(sentinel_path, receipts_path,
                                       session_id)
        if verdict["verdict"] == "armed":
            _record_guard_probe(state, W, verdict)
            return compute_action(state)
        if verdict["verdict"] == "unarmed":
            state["guard_probe_terminal"] = verdict
            _record_guard_probe(state, W, verdict)
            return {"action": "abort", "id": "guard_probe",
                    "errors": _guard_probe_errors(verdict)}
        if not _done(state, "guard_probe_arm"):
            return _run_action(
                state, "guard_probe_arm", "sec_review.py",
                ["status", "--work-dir", str(W)],
                required_writes=[W / "guard-probe-arm.txt"],
                capture_stdout=W / "guard-probe-arm.txt",
                on_fail="abort",
                progress_before="▸ Guard probe — verifying the write guard "
                                "is armed for this session")
        # The forced write happened and still no receipt: fail closed.
        state["guard_probe_terminal"] = verdict
        _record_guard_probe(state, W, verdict)
        return {"action": "abort", "id": "guard_probe",
                "errors": _guard_probe_errors(verdict)}

    # ---- Step 0c: derive_units / scout / render_dfd / scan_history ----------
    # derive_units runs before scout: scout_repo.py wires the units into
    # arch-graph.json (deployable nodes + compose-projected runtime edges)
    # when deployable-units.json is already in the work dir.
    units = W / "deployable-units.json"
    triage = pf.get("triage") or {}
    if triage.get("derived_unit_count") is None and not _done(state, "derive_units"):
        return _run_action(
            state, "derive_units", "derive_units.py",
            ["--repo", R, "--work-dir", str(W)],
            optional_writes=[units], on_fail="note")

    index = W / "repo-index.json"
    facts = W / "repo-facts.json"
    graph = W / "arch-graph.json"
    if not _done(state, "scout"):
        return _run_action(
            state, "scout", "scout_repo.py",
            ["--repo", R, "--work-dir", str(W), "--mode", scan_mode],
            required_writes=[index, facts, graph], on_fail="abort",
            progress_after="✓ Scout — repo index and facts written")
    if not _ok(state, "scout", [index, facts, graph]):
        return {"action": "abort", "id": "scout",
                "errors": ["scout_repo.py completed but repo-index.json, "
                           "repo-facts.json or arch-graph.json is missing"]}

    diagram = W / "arch-graph-diagram.md"
    if not _done(state, "render_dfd"):
        return _run_action(
            state, "render_dfd", "render_dfd.py",
            ["--graph", str(graph), "--out", str(diagram),
             "--title", "Component and Dependency Structure"],
            optional_writes=[diagram], on_fail="note")

    history = W / "history-secrets.json"
    if not _done(state, "scan_history"):
        hargs = ["--repo", R, "--work-dir", str(W),
                 "--repo-facts", str(facts)]
        if forced_full:
            hargs += ["--no-max-commits", "--no-max-seconds"]
        return _run_action(
            state, "scan_history", "scan_history.py", hargs,
            optional_writes=[history], on_fail="note")

    # Deterministic deployment/config hygiene signals -- additive
    # evidence for discovery, fail-soft like the history scan.
    hygiene = W / "hygiene-facts.json"
    if not _done(state, "scan_hygiene"):
        hy_args = ["--repo", R, "--work-dir", str(W)]
        if forced_full:
            hy_args += ["--no-max-facts"]
        return _run_action(
            state, "scan_hygiene", "scan_hygiene.py", hy_args,
            optional_writes=[hygiene], on_fail="note")

    # ---- Steps 1+2: Discovery subagent (discovery + DFD, one job) ------------
    disc_summary = W / "discovery-summary.md"
    dfd_summary = W / "dfd-summary.md"
    disc_manifest = W / "discovery-manifest.json"
    disc_writes = [disc_summary, dfd_summary, disc_manifest]
    if not _done(state, "discovery"):
        task = {
            "repo_path": R, "work_dir": str(W), "plugin_root": P,
            "repo_index_path": str(index),
            "repo_facts_path": str(facts),
            "arch_graph_path": str(graph),
            "arch_graph_diagram_path": str(diagram) if diagram.is_file() else None,
            "arch_graph_diagram_detailed_path": None,
            "history_secrets_path": str(history) if history.is_file() else None,
            "hygiene_facts_path": str(hygiene) if hygiene.is_file() else None,
            "mode": scan_mode, "coverage": coverage,
            "file_scope": _file_scope(state),
            "diff_scope_path": str(diff_scope_path) if has_diff else None,
            "corrections_path": str(corrections) if corrections.is_file() else None,
            "previous_dfd_summary_path": None,
            "feedback": state.get("answers", {}).get("dfd_feedback"),
        }
        _write_task(W / "discovery-task.json", task)
        profile = _agent_profile(state, "discovery-subagent")
        return _subagent_action(
            state, "discovery", profile, W / "discovery-task.json",
            DISCOVERY_PROMPT.format(plugin_root=P, work_dir=W),
            disc_writes,
            progress_before=f"▸ Discovery + Data Flow — {profile}")
    recovery = _subagent_gate(state, "discovery", disc_writes)
    if recovery:
        return recovery
    if not _done(state, "verify_discovery"):
        if _missing(disc_writes):
            state["done"]["verify_discovery"] = {"ts": _now(),
                                                 "skipped": "degraded"}
            return compute_action(state)
        return _run_action(
            state, "verify_discovery", "verify_manifest.py",
            ["--section", str(disc_summary), "--manifest", str(disc_manifest),
             "--repair", "--model",
             _agent_model(P, _agent_profile(state, "discovery-subagent"))
             or "unknown"],
            capture_stdout=W / "verify-discovery.json",
            on_fail="note")

    # One discovery re-drive on a contract-shape failure (spec #87 -- D7/D8/
    # D9/D14 early detection): verify_manifest's contract_failure flag means
    # the section files or the candidate schema broke the output contract.
    # The subagent gets the error list back once; a still-failing re-verify
    # degrades to Outstanding QA Defects rather than looping.
    if _done(state, "verify_discovery") \
            and not _done(state, "discovery_redrive"):
        vres = _load_json(W / "verify-discovery.json") or {}
        if vres.get("contract_failure"):
            task = _load_json(W / "discovery-task.json") or {}
            errs = [str(e) for e in (vres.get("errors") or [])][:30]
            task["previous_dfd_summary_path"] = (
                str(dfd_summary) if dfd_summary.is_file() else None)
            task["feedback"] = (
                "verify_manifest.py flagged a contract failure on your "
                "outputs — fix every error and rewrite all three output "
                "files:\n" + "\n".join(f"- {e}" for e in errs))
            _write_task(W / "discovery-task.json", task)
            profile = _agent_profile(state, "discovery-subagent")
            return _subagent_action(
                state, "discovery_redrive", profile,
                W / "discovery-task.json",
                DISCOVERY_PROMPT.format(plugin_root=P, work_dir=W),
                disc_writes,
                progress_before="▸ Discovery + Data Flow (contract "
                                f"re-drive) — {profile}")
    if _done(state, "discovery_redrive"):
        recovery = _subagent_gate(state, "discovery_redrive", disc_writes)
        if recovery:
            return recovery
        if not _done(state, "verify_redrive"):
            if _missing(disc_writes):
                state["done"]["verify_redrive"] = {
                    "ts": _now(), "skipped": "degraded"}
                return compute_action(state)
            return _run_action(
                state, "verify_redrive", "verify_manifest.py",
                ["--section", str(disc_summary),
                 "--manifest", str(disc_manifest), "--repair",
                 "--model",
                 _agent_model(
                     P, _agent_profile(state, "discovery-subagent"))
                 or "unknown"],
                capture_stdout=W / "verify-discovery-redrive.json",
                on_fail="note")
        rres = _load_json(W / "verify-discovery-redrive.json") or {}
        if rres.get("contract_failure") \
                and not _done(state, "discovery_redrive_noted"):
            _note(state, "discovery contract re-drive still fails "
                         "verify_manifest checks — residual defects degrade "
                         "to Outstanding QA Defects")
            state["done"]["discovery_redrive_noted"] = {"ts": _now()}
            return compute_action(state)

    # ---- Step 1b: interactive context + scope gate ---------------------------
    review_plan = W / "review-plan.json"
    if interactive:
        if not _done(state, "plan_review"):
            return _run_action(
                state, "plan_review", "plan_review.py",
                ["--units", str(units), "--arch-graph", str(graph),
                 "--discovery-manifest", str(disc_manifest),
                 "--out", str(review_plan)],
                required_writes=[review_plan], on_fail="note")
        if not _done(state, "context_infer"):
            return _run_action(
                state, "context_infer", "context_state.py",
                ["--context", str(context_path), "--repo", R,
                 "--work-dir", str(W), "--infer"],
                capture_stdout=W / "context-infer.json", on_fail="note")
        infer = _load_json(W / "context-infer.json") or {}
        if infer.get("requires_confirmation") and not _done(state, "context_ask"):
            diverging = infer.get("diverging_fields") or [
                "application_type", "exposure", "operators", "data_classes"]
            inferred = infer.get("inferred") or infer
            questions = []
            for field in diverging[:4]:
                questions.append({
                    "header": field,
                    "question": f"Confirm `{field}`: inferred "
                                f"{json.dumps(inferred.get(field))} — "
                                "confirm, or supply the correct value.",
                    "options": [
                        {"label": "Confirm inferred",
                         "description": f"Accept the inferred value for {field}"},
                        {"label": "Reject",
                         "description": "Leave unconfirmed"},
                    ],
                })
            plan = _load_json(review_plan) or {}
            if plan.get("deferred_units"):
                questions.append({
                    "header": "scope",
                    "question": "review-plan.json defers "
                                f"{len(plan['deferred_units'])} unit(s). "
                                "Proceed with the plan, or raise the "
                                "--max-units budget?",
                    "options": [
                        {"label": "Proceed",
                         "description": "Keep the plan as computed"},
                        {"label": "Raise budget",
                         "description": "Other: give the new max-units number"}],
                })
            return {"action": "ask_user", "id": "context_ask",
                    "questions": questions,
                    "then": "write answers as {\"<field>\": \"<value>\", ...} "
                            "(one key per question header; for the scope "
                            "question use \"_max_units\": <int> only when "
                            "raising the budget) to a JSON file in work_dir, "
                            "then run: "
                            f"python {_script(state, 'sec_review.py')} done "
                            f"context_ask --work-dir \"{cfg['work_dir']}\" "
                            "--data @<answers-file>"}
        # Persist confirmed fields (one run_script per answer).
        answers = state.get("answers", {}).get("context_ask") or {}
        if isinstance(answers.get("_max_units"), int) and \
                not _done(state, "plan_review_rerun"):
            return _run_action(
                state, "plan_review_rerun", "plan_review.py",
                ["--units", str(units), "--arch-graph", str(graph),
                 "--discovery-manifest", str(disc_manifest),
                 "--out", str(review_plan),
                 "--max-units", str(answers["_max_units"])],
                required_writes=[review_plan], on_fail="note")
        for field, value in list(answers.items()):
            if field.startswith("_"):
                continue
            mark = f"context_update:{field}"
            if not _done(state, mark):
                return _run_action(
                    state, mark, "context_state.py",
                    ["--context", str(context_path), "--repo", R,
                     "--work-dir", str(W), "--update-field", field,
                     "--value", json.dumps(value), "--source", "confirmed",
                     "--out", str(context_path)],
                    on_fail="note")
        if _done(state, "context_ask") or not infer.get("requires_confirmation"):
            state["done"].setdefault("context_gate", {"ts": _now()})

    # ---- Step 2b: interactive DFD correction gate -----------------------------
    if interactive and not _done(state, "dfd_gate"):
        return {"action": "ask_user", "id": "dfd_gate",
                "questions": [{
                    "header": "DFD gate",
                    "question": "Review the DFD section (flows, trust "
                                "boundaries, categories, boundary controls). "
                                "Continue to threat modeling, or supply "
                                "corrections?",
                    "options": [
                        {"label": "Continue",
                         "description": "Proceed to threat modeling"},
                        {"label": "Re-run DFD",
                         "description": "Re-invoke the discovery subagent"},
                        {"label": "Correct",
                         "description": "Free-text corrections or file:<path>"}],
                }],
                "then": "write {\"choice\": \"continue|rerun|correct\", "
                        "\"feedback\": \"<text>\"} to a JSON file in work_dir, "
                        f"then run: python {_script(state, 'sec_review.py')} "
                        f"done dfd_gate --work-dir \"{cfg['work_dir']}\" "
                        "--data @<answers-file>"}
    if _done(state, "dfd_gate"):
        gate = state.get("answers", {}).get("dfd_gate") or {}
        if _done(state, "dfd_rerun"):
            recovery = _subagent_gate(state, "dfd_rerun", disc_writes)
            if recovery:
                return recovery
            if not _done(state, "verify_dfd_rerun"):
                if _missing(disc_writes):
                    state["done"]["verify_dfd_rerun"] = {
                        "ts": _now(), "skipped": "degraded"}
                    return compute_action(state)
                return _run_action(
                    state, "verify_dfd_rerun", "verify_manifest.py",
                    ["--section", str(disc_summary),
                     "--manifest", str(disc_manifest), "--repair",
                     "--model",
                     _agent_model(
                         P, _agent_profile(state, "discovery-subagent"))
                     or "unknown"],
                    on_fail="note")
        elif gate.get("choice") in ("rerun", "correct") and not _done(state, "dfd_rerun"):
            state["answers"]["dfd_feedback"] = gate.get("feedback")
            # record the correction, then re-invoke the discovery subagent
            # (which owns the DFD job) with feedback
            if gate.get("feedback") and not _done(state, "dfd_correction_record"):
                entry = (f"\n## {today} — interactive correction\n\n"
                         f"{gate['feedback']}\n")
                try:
                    if corrections.is_file():
                        corrections.write_text(
                            corrections.read_text(encoding="utf-8") + entry,
                            encoding="utf-8")
                    else:
                        corrections.write_text(
                            "# DFD corrections\n" + entry, encoding="utf-8")
                except OSError as exc:
                    _note(state, f"could not append dfd-corrections.md: {exc}")
                state["done"]["dfd_correction_record"] = {"ts": _now()}
                return compute_action(state)
            prev = dfd_summary if dfd_summary.is_file() else None
            task = _load_json(W / "discovery-task.json") or {}
            task["previous_dfd_summary_path"] = str(prev) if prev else None
            task["corrections_path"] = str(corrections) if corrections.is_file() else None
            task["feedback"] = gate.get("feedback")
            _write_task(W / "discovery-task.json", task)
            profile = _agent_profile(state, "discovery-subagent")
            return _subagent_action(
                state, "dfd_rerun", profile,
                W / "discovery-task.json",
                DISCOVERY_PROMPT.format(plugin_root=P, work_dir=W),
                disc_writes,
                progress_before=f"▸ Data Flow (corrections) — {profile}")

    # ---- Step 2c-e: merge, assets, seed, drift --------------------------------
    if not _done(state, "merge_dfd"):
        return _run_action(
            state, "merge_dfd", "merge_dfd_graph_edges.py",
            ["--arch-graph", str(graph), "--discovery-manifest", str(disc_manifest),
             "--out", str(graph)],
            on_fail="note")
    if not _done(state, "identify_assets"):
        args = ["--arch-graph", str(graph),
                "--discovery-manifest", str(disc_manifest),
                "--out", str(graph)]
        if context_path.is_file():
            args += ["--context", str(context_path)]
        return _run_action(state, "identify_assets", "identify_assets.py",
                           args, on_fail="note")
    if not _done(state, "seed_controls"):
        return _run_action(
            state, "seed_controls", "seed_controls_actors.py",
            ["--arch-graph", str(graph), "--discovery-manifest", str(disc_manifest),
             "--out", str(graph)],
            on_fail="note")
    prev_graph = W / "arch-graph-previous.json"
    if prev_graph.is_file() and not _done(state, "diff_graph"):
        return _run_action(
            state, "diff_graph", "diff_graph.py",
            ["--before", str(prev_graph), "--after", str(graph),
             "--out", str(W / "arch-graph-diff.json"),
             "--markdown", str(W / "arch-graph-diff.md")],
            optional_writes=[W / "arch-graph-diff.json"], on_fail="note")

    # ---- Step 3a: grouping + per-group prep ------------------------------------
    groups_json = W / "component-groups.json"
    if not _done(state, "group_components"):
        gargs = ["--manifest", str(disc_manifest), "--out", str(groups_json),
                 "--max-per-group", "10"]
        if has_diff:
            gargs += ["--diff-scope", str(diff_scope_path)]
        return _run_action(
            state, "group_components", "group_components.py", gargs,
            required_writes=[groups_json], on_fail="abort")
    if not _ok(state, "group_components", [groups_json]):
        return {"action": "abort", "id": "group_components",
                "errors": ["component-groups.json missing after grouping"]}
    # group_components.py rewrites diff-scope.json with the per-group
    # disposition; excluded groups are disclosed, never silently dropped.
    if has_diff and not _done(state, "diff_excluded_noted"):
        diff_doc = _load_json(diff_scope_path) or {}
        excluded = (diff_doc.get("groups") or {}).get("excluded") or {}
        if excluded:
            _note(state, "diff scope: " + str(len(excluded)) + " threat "
                  "group(s) excluded — no component intersects the "
                  "changed-file set (" + ", ".join(sorted(excluded)) + "); "
                  "disclosed via diff-scope.json and the report's Scope "
                  "section")
        state["done"]["diff_excluded_noted"] = {"ts": _now()}
        return compute_action(state)

    if not _done(state, "scope_facts"):
        return _run_action(
            state, "scope_facts", "scope_group_facts.py",
            ["--repo-facts", str(facts),
             "--discovery-manifest", str(disc_manifest),
             "--component-groups", str(groups_json),
             "--work-dir", str(W),
             # Partition every signal-bearing, file-anchored category so each
             # signal lands in exactly one owning group's scoped file
             # (unassigned items still duplicate to every group): one owner
             # must disposition it, not every group duplicating the ledger.
             "--categories",
             "secret_candidates,high_risk_code_patterns,defect_patterns,"
             "iac_exposure_keys,runtime_security_settings,api_contracts,"
             "dockerfiles_missing_user,proxy_header_signals,"
             "package_source_credentials,unpinned_dependency_manifests,"
             "large_or_binary_files,sensitive_material_files,"
             "gitignored_but_tracked,ai_agentic_signals"],
            on_fail="note")

    if not _done(state, "prepare_tasks"):
        disc = _load_json(disc_manifest) or {}
        frameworks = disc.get("applicable_frameworks") or [
            "stride-per-element.md", "owasp-web-top10.md",
            "owasp-api-top10.md", "mitre-attack-subset.md"]
        if _yes(disc.get("ai_ml_components")):
            _add_frameworks(frameworks,
                            ["owasp-llm-top10.md", "mitre-atlas-techniques.md"])
        if _yes(disc.get("agentic_components")):
            _add_frameworks(frameworks,
                            ["owasp-agentic-top10.md", "csa-maestro-layers.md"])
        args = ["--work-dir", str(W), "--repo", R, "--plugin-root", P,
                "--arch-graph", str(graph),
                "--component-groups", str(groups_json),
                "--discovery-manifest", str(disc_manifest),
                "--repo-index", str(index), "--repo-facts", str(facts),
                "--output-dir", str(O), "--mode", scan_mode,
                "--coverage", coverage,
                "--auto-scope",
                "--applicable-frameworks", json.dumps(frameworks)]
        if (state.get("config") or {}).get("challenge_sweep"):
            args += ["--challenge-sweep"]
        if has_diff:
            args += ["--diff-scope", str(diff_scope_path)]
        scope = _file_scope(state)
        if scope:
            args += ["--file-scope", json.dumps(scope)]
        return _run_action(state, "prepare_tasks", "prepare_threat_tasks.py",
                           args, on_fail="abort")

    # ---- Step 3b: per-group threat-model subagents ------------------------------
    groups = _group_dirs(state)
    pending_calls = []
    for name, gdir in groups.items():
        mark = f"threat-group:{name}"
        if _done(state, mark) and not _missing(_group_writes(gdir)):
            continue
        if _done(state, mark):
            # returned but artifacts missing — recovery first
            abort = _provider_abort(state, mark, gdir / "response.txt")
            if abort:
                return abort
            rec_id = f"{mark}-recover"
            if not _done(state, rec_id):
                return _run_action(
                    state, rec_id, "persist_subagent_output.py",
                    ["--work-dir", str(gdir),
                     "--source", str(gdir / "response.txt"),
                     "--manifest-out", str(gdir / "threat-model-manifest.json")],
                    on_fail="note")
            continue  # recovered or failed; do not re-emit the subagent
        profile = _agent_profile(state, "threat-model-subagent")
        pending_calls.append({
            "id": mark,
            "profile": profile,
            "task_file": str(gdir / "threat-model-task.json"),
            "prompt": THREAT_GROUP_PROMPT.format(plugin_root=P, group_dir=gdir),
            "writes": [str(p) for p in _group_writes(gdir)],
            "response_path": str(gdir / "response.txt"),
            "progress_before": f"▸ Threat Model ({name}) — {profile}",
        })
    if pending_calls:
        batch = pending_calls[:SUBAGENT_BATCH]
        remaining = len(pending_calls) - len(batch)
        note = ("launch every call in parallel — one subagent per "
                "group, never a single meta-task")
        if remaining:
            note = (f"launch this batch's {len(batch)} calls in parallel "
                    f"— one subagent per group, never a single meta-task. "
                    f"{remaining} further group(s) are queued; `next` emits "
                    "the following batch once these are done")
        return {"action": "call_subagents", "id": "threat_groups",
                "calls": batch,
                "note": note,
                "then": f"for each call, save its raw response to "
                        f"response_path, then run: python "
                        f"{_script(state, 'sec_review.py')} done <call-id> "
                        f"--work-dir \"{cfg['work_dir']}\" --exit 0"}

    if not _done(state, "verify_groups"):
        return _run_action(
            state, "verify_groups", "verify_threat_groups.py",
            ["--work-dir", str(W)],
            capture_stdout=W / "verify-groups-output.json",
            on_fail="note")

    # Groups whose artifacts are still missing after recovery get one
    # re-invocation each (driver-detected; SKILL's "re-invoke the offending
    # group" made deterministic).
    for name, gdir in groups.items():
        if not _missing(_group_writes(gdir)):
            continue
        rkey = f"group-missing:{name}"
        if not _done(state, rkey):
            profile = _agent_profile(state, "threat-model-subagent")
            return {"action": "call_subagents", "id": f"missing_{name}",
                    "calls": [{
                        "id": rkey,
                        "profile": profile,
                        "task_file": str(gdir / "threat-model-task.json"),
                        "prompt": THREAT_GROUP_PROMPT.format(
                            plugin_root=P, group_dir=gdir),
                        "writes": [str(p) for p in _group_writes(gdir)],
                        "response_path": str(gdir / "response-missing.txt"),
                        "progress_before":
                            f"▸ Threat Model ({name}, re-invoke) — {profile}",
                    }],
                    "then": f"run: python {_script(state, 'sec_review.py')} "
                            f"done {rkey} --work-dir \"{cfg['work_dir']}\" "
                            "--exit 0"}
        if f"{rkey}-noted" not in state["done"]:
            abort = _provider_abort(state, rkey,
                                    gdir / "response-missing.txt")
            if abort:
                return abort
            _note(state, f"threat group '{name}' produced no usable outputs "
                         "after re-invocation — its components are uncovered; "
                         "record in Outstanding QA Defects")
            state["done"][f"{rkey}-noted"] = {"ts": _now()}
            return compute_action(state)

    # Driver-side starvation check (replaces prompt-described recovery).
    if not _done(state, "adjudication_check"):
        return _run_action(
            state, "adjudication_check", "check_adjudication_coverage.py",
            ["--work-dir", str(W)],
            capture_stdout=W / "adjudication-check.json", on_fail="note")
    starved = _starved_groups(state)
    defects = _group_manifest_defects(state)
    # One re-drive per group with a retryable defect — zero processed
    # candidates or a verify_groups manifest error (e.g. a 'violated'
    # flow_checks row with no finding_id/evidence). The group's retry budget
    # is shared across causes: one re-drive total, not one per defect class.
    retry_pending = []
    recheck_needed = []
    for name, gdir in groups.items():
        causes = []
        if name in starved:
            causes.append("zero candidates processed")
        if name in defects:
            causes.append(f"{len(defects[name])} manifest error(s)")
        if not causes:
            continue
        rkey = f"group-retry:{name}"
        if state["retries"].get(rkey, 0) >= 1:
            if name in defects:
                recheck_needed.append(name)
            if name in starved and not _done(state, f"{rkey}-noted"):
                abort = _provider_abort(
                    state, rkey, groups[name] / "response-retry.txt")
                if abort:
                    return abort
                # append coverage_gaps mechanically, once
                mpath = groups[name] / "threat-model-manifest.json"
                manifest = _load_json(mpath) or {}
                scoped = _load_json(groups[name] / "repo-facts-scoped.json") or {}
                n_cand = (len(scoped.get("secret_candidates") or [])
                          + len(scoped.get("high_risk_code_patterns") or []))
                gaps = manifest.setdefault("coverage_gaps", [])
                gaps.append(f"{n_cand} scoped candidates remain "
                            "unadjudicated after one retry; the group processed "
                            "zero candidates.")
                try:
                    mpath.write_text(json.dumps(manifest, indent=2) + "\n",
                                     encoding="utf-8")
                except OSError as exc:
                    _note(state, f"could not record coverage_gaps for "
                                 f"{name}: {exc}")
                _note(state, f"threat group '{name}' still processed zero "
                             "candidates after one retry — recorded in "
                             "coverage_gaps")
                state["done"][f"{rkey}-noted"] = {"ts": _now()}
                return compute_action(state)
            continue
        if _done(state, rkey):
            continue
        profile = _agent_profile(state, "threat-model-subagent")
        retry_pending.append({
            "id": rkey,
            "profile": profile,
            "task_file": str(gdir / "threat-model-task.json"),
            "prompt": THREAT_GROUP_PROMPT.format(plugin_root=P,
                                                 group_dir=gdir),
            "writes": [str(p) for p in _group_writes(gdir)],
            "response_path": str(gdir / "response-retry.txt"),
            "progress_before": f"▸ Threat Model ({name}, retry — "
                               f"{', '.join(causes)}) — {profile}",
        })
    if retry_pending:
        batch = retry_pending[:SUBAGENT_BATCH]
        return {"action": "call_subagents", "id": "group_retries",
                "calls": batch,
                "note": "group-defect retries — same task files, one "
                        "subagent each, once only"
                        + (f" ({len(retry_pending) - len(batch)} more queued"
                           " for the next batch)"
                           if len(retry_pending) > len(batch) else ""),
                "then": f"for each call run: python "
                        f"{_script(state, 'sec_review.py')} done <call-id> "
                        f"--work-dir \"{cfg['work_dir']}\" --exit 0"}

    # Defect groups that spent their retry get one re-verification of the
    # group manifests; residual errors degrade to Outstanding QA Defects.
    if recheck_needed:
        if not _done(state, "verify_groups_recheck"):
            return _run_action(
                state, "verify_groups_recheck", "verify_threat_groups.py",
                ["--work-dir", str(W)],
                capture_stdout=W / "verify-groups-recheck.json",
                on_fail="note")
        residual = _group_manifest_defects(
            state, "verify-groups-recheck.json")
        for name in recheck_needed:
            nkey = f"group-retry:{name}-noted"
            if _done(state, nkey):
                continue
            if name in residual:
                abort = _provider_abort(
                    state, f"group-retry:{name}",
                    groups[name] / "response-retry.txt")
                if abort:
                    return abort
                _note(state, f"threat group '{name}' still fails manifest "
                             f"checks after one re-drive "
                             f"({len(residual[name])} error(s)) — record in "
                             "Outstanding QA Defects")
            state["done"][nkey] = {"ts": _now()}
            return compute_action(state)

    # ---- Step 3c-iii - 3d: merge annotations, aggregate, anchor ------------------
    if not _done(state, "merge_annotations"):
        return _run_action(
            state, "merge_annotations", "merge_threat_graph_annotations.py",
            ["--arch-graph", str(graph),
             "--annotations-dir", str(W / "threat-groups"),
             "--out", str(graph)],
            on_fail="note")

    # ---- Single-group fast path -------------------------------------
    # One component group cannot produce cross-group duplicates, so the
    # aggregate -> anchor -> threat-model-QA tail is spend without value:
    # consolidate the group's own findings deterministically and copy its
    # summary verbatim as the threat-model section. Pending IDs are remapped
    # in Step 3f as usual.
    groups_data = _load_json(groups_json) or {}
    if isinstance(groups_data, dict) and len(groups_data) == 1:
        gname = next(iter(groups_data))
        gdir = W / "threat-groups" / gname
        findings = W / "findings.json"
        tm_summary = W / "threat-model-summary.md"
        tm_manifest = W / "threat-model-manifest.json"
        if not _done(state, "consolidate_single"):
            args = ["--findings-aggregated", str(gdir / "findings.json"),
                    "--arch-graph", str(graph), "--work-dir", str(W),
                    "--repo", R,
                    "--group-manifest", str(gdir / "threat-model-manifest.json"),
                    "--out-findings", str(findings),
                    "--out-manifest", str(tm_manifest),
                    "--review-date", today]
            return _run_action(
                state, "consolidate_single", "qa_consolidate_findings.py",
                args, required_writes=[findings, tm_manifest],
                on_fail="abort")
        if not _done(state, "copy_group_summary"):
            return {
                "action": "write_files", "id": "copy_group_summary",
                "files": [{
                    "path": str(tm_summary),
                    "spec": f"Copy {gdir / 'threat-model-summary.md'} to this "
                            "path verbatim — it is already the threat-model "
                            "section for the run's only group. No edits, no "
                            "reformatting."}],
                "then": f"python \"{P}/scripts/sec_review.py\" done "
                        f"copy_group_summary --work-dir \"{cfg['work_dir']}\" "
                        "--exit 0"}
        # Skip aggregate/anchor/threat_qa/qa_fallback entirely.
        for sid in ("aggregate", "anchor", "threat_qa"):
            if not _done(state, sid):
                state["done"][sid] = {"ts": _now(), "skipped": "single-group"}

    agg = W / "findings-aggregated.json"
    qa_task = W / "threat-qa-task.json"
    if not _done(state, "aggregate"):
        args = ["--work-dir", str(W), "--plugin-root", P, "--repo", R,
                "--arch-graph", str(graph),
                "--component-groups", str(groups_json),
                "--discovery-manifest", str(disc_manifest),
                "--repo-index", str(index), "--repo-facts", str(facts),
                "--review-date", today,
                "--out-task", str(qa_task),
                "--out-findings", str(agg)]
        if baseline.is_file():
            args += ["--baseline", str(baseline)]
        if previous.is_file():
            args += ["--previous", str(previous)]
        return _run_action(state, "aggregate", "aggregate_threat_groups.py",
                           args, required_writes=[agg, qa_task],
                           on_fail="abort")
    agg_done = state["done"].get("aggregate") or {}
    if "skipped" not in agg_done and not _ok(state, "aggregate", [agg]):
        return {"action": "abort", "id": "aggregate",
                "errors": ["findings-aggregated.json missing after aggregation"]}

    anchored = W / "findings-anchored.json"
    if not _done(state, "anchor"):
        return _run_action(
            state, "anchor", "anchor_findings.py",
            ["--findings", str(agg), "--arch-graph", str(graph),
             "--out", str(anchored)],
            required_writes=[anchored], on_fail="note")

    actor_consistency = W / "actor-consistency.json"
    anchor_src = (anchored if anchored.is_file()
                  else agg if agg.is_file() else W / "findings.json")
    if not _done(state, "actor_consistency"):
        return _run_action(
            state, "actor_consistency", "check_actor_consistency.py",
            ["--findings", str(anchor_src), "--arch-graph", str(graph),
             "--out", str(actor_consistency)],
            on_fail="note")
    if (actor_consistency.is_file() and qa_task.is_file()
            and not _done(state, "actor_consistency_task")):
        qt = _load_json(qa_task)
        if isinstance(qt, dict) and qt:
            qt["actor_consistency_path"] = str(actor_consistency)
            try:
                qa_task.write_text(json.dumps(qt, indent=2) + "\n",
                                   encoding="utf-8")
            except OSError as exc:
                _note(state, f"could not add actor_consistency_path to "
                             f"threat-qa-task.json: {exc}")
        state["done"]["actor_consistency_task"] = {"ts": _now()}
        return compute_action(state)

    # ---- Step 3e: threat-model QA subagent --------------------------------------
    tm_summary = W / "threat-model-summary.md"
    tm_manifest = W / "threat-model-manifest.json"
    recommendations_md = W / "recommendations.md"
    findings = W / "findings.json"
    qa_decisions = W / "qa-decisions.json"
    if not _done(state, "threat_qa"):
        qt = _load_json(qa_task) or {}
        out = qt.get("output") or {}
        prompt = THREAT_QA_PROMPT.format(
            plugin_root=P, work_dir=W,
            qa_decisions_path=qt.get("qa_decisions_path", str(qa_decisions)),
            findings_aggregated_path=qt.get("findings_aggregated_path",
                                            str(anchored if anchored.is_file() else agg)),
            arch_graph_path=qt.get("arch_graph_path", str(graph)),
            findings_file=out.get("findings_file", str(findings)),
            repo_path=R)
        profile = _agent_profile(state, "threat-model-qa-subagent")
        return _subagent_action(
            state, "threat_qa", profile, qa_task, prompt,
            [tm_summary, tm_manifest, recommendations_md],
            progress_before=f"▸ Threat Model QA — {profile}")
    recovery = _subagent_gate(
        state, "threat_qa", [tm_summary, tm_manifest, recommendations_md])
    if recovery:
        return recovery
    if not findings.is_file() and not _done(state, "qa_fallback"):
        return _run_action(
            state, "qa_fallback", "qa_consolidate_findings.py",
            ["--findings-aggregated",
             str(anchored if anchored.is_file() else agg),
             "--arch-graph", str(graph), "--work-dir", str(W),
             "--repo", R,
             "--out-findings", str(findings)],
            required_writes=[findings], on_fail="note")
    if not findings.is_file() and _done(state, "qa_fallback"):
        _note(state, "threat-qa: findings.json missing even after the "
                     "qa_consolidate_findings fallback — findings register "
                     "will be empty")
        state["done"]["findings-missing"] = {"ts": _now()}

    # ---- lapsed-findings gate (hard) ----------------------------------------
    # aggregate_threat_groups.py emitted lapsed_findings.json when a previous
    # register was present; every entry needs one qa-decisions
    # lapsed_adjudications[] row ('fixed' / 'not-observed:reason' /
    # 'still-present:finding'). An unadjudicated lapsed finding is a dropped
    # finding — the failure this contract exists to catch.
    lapsed_gate_out = W / "lapsed-gate.json"
    if (W / "lapsed_findings.json").is_file() and findings.is_file() \
            and not _done(state, "lapsed_gate"):
        return _run_action(
            state, "lapsed_gate", "check_lapsed_adjudication.py",
            ["--work-dir", str(W)],
            capture_stdout=lapsed_gate_out, on_fail="note")
    # After the QA lapsed-retry, re-verify the gate before anything else
    # reads its output -- the recheck overwrites lapsed-gate.json.
    if _done(state, "threat-qa-lapsed-retry") \
            and not _done(state, "lapsed_gate_recheck"):
        return _run_action(
            state, "lapsed_gate_recheck", "check_lapsed_adjudication.py",
            ["--work-dir", str(W)],
            capture_stdout=lapsed_gate_out, on_fail="note")
    lapsed_result = _load_json(lapsed_gate_out) or {}
    lapsed_bad = int(lapsed_result.get("unadjudicated") or 0)
    if lapsed_bad and not _done(state, "lapsed_gate_resolved"):
        if _done(state, "threat_qa") \
                and not _done(state, "threat-qa-lapsed-retry"):
            # One QA re-drive: the gate output names the exact prior_ids to
            # disposition, so this is a fixup, not a re-run. The subagent
            # edits qa-decisions.json and re-runs its own
            # qa_consolidate_findings.py (same task-file command).
            problems = [
                p for p in (lapsed_result.get("problems") or [])
                if isinstance(p, dict)
            ]
            bad_ids = [str(p.get("prior_id") or "?") for p in problems]
            fixup = {
                "repo_path": str(R), "work_dir": str(W),
                "plugin_root": str(P),
                "task": "lapsed-adjudication fixup",
                "lapsed_findings_path": str(W / "lapsed_findings.json"),
                "qa_decisions_path": str(qa_decisions),
                "findings_aggregated_path": str(
                    anchored if anchored.is_file() else agg),
                "unadjudicated_prior_ids": bad_ids,
                "problems": problems,
            }
            _write_task(W / "threat-qa-lapsed-task.json", fixup)
            profile = _agent_profile(state, "threat-model-qa-subagent")
            prompt = (
                f"The lapsed-findings gate failed: {lapsed_bad} baseline "
                "finding(s) left the register without a QA adjudication. "
                f"Read {W / 'threat-qa-lapsed-task.json'} and "
                f"{W / 'lapsed_findings.json'}; for every prior_id listed, "
                f"add one lapsed_adjudications[] row to {qa_decisions}: "
                "'fixed' (defect verified fixed — reason required), "
                "'not-observed' (cannot confirm it persists — reason "
                "required), or 'still-present' (the defect persists — carry "
                "the full prior finding object under 'finding' so it is "
                "re-added). Then re-run the qa_consolidate_findings.py "
                "command from your original task file so findings.json and "
                "lapsed-adjudications.json are regenerated."
            )
            return _subagent_action(
                state, "threat-qa-lapsed-retry", profile,
                W / "threat-qa-lapsed-task.json", prompt,
                [qa_decisions, findings],
                progress_before="▸ Threat Model QA (lapsed adjudication "
                                f"retry) — {profile}")
        # Retry spent or QA never ran: adjudicate mechanically as
        # 'not-observed' — the honest default findings_state.py would
        # compute anyway, now recorded explicitly. Re-running consolidate
        # regenerates lapsed-adjudications.json so the register shows it.
        if not _done(state, "lapsed_defaults"):
            doc = _load_json(qa_decisions) or {}
            rows = doc.setdefault("lapsed_adjudications", [])
            have = {str(r.get("prior_id") or "")
                    for r in rows if isinstance(r, dict)}
            lapsed_entries = (_load_json(W / "lapsed_findings.json") or {}
                              ).get("lapsed") or []
            for e in lapsed_entries:
                pid = str(e.get("prior_id") or "")
                if pid and pid not in have:
                    rows.append({
                        "prior_id": pid,
                        "adjudication": "not-observed",
                        "reason": "unadjudicated by QA after one re-drive; "
                                  "recorded mechanically by the driver",
                    })
            try:
                qa_decisions.write_text(
                    json.dumps(doc, indent=2) + "\n", encoding="utf-8")
            except OSError as exc:
                _note(state, f"lapsed gate: could not write mechanical "
                             f"adjudications: {exc}")
            _note(state, f"lapsed gate: {lapsed_bad} prior finding(s) left "
                         "the register unadjudicated; recorded "
                         "not-observed defaults — list in Outstanding QA "
                         "Defects")
            state["done"]["lapsed_defaults"] = {"ts": _now()}
            return compute_action(state)
        if not _done(state, "lapsed_consolidate"):
            return _run_action(
                state, "lapsed_consolidate", "qa_consolidate_findings.py",
                ["--findings-aggregated",
                 str(anchored if anchored.is_file() else agg),
                 "--arch-graph", str(graph), "--work-dir", str(W),
                 "--repo", R, "--qa-decisions", str(qa_decisions),
                 "--out-findings", str(findings)],
                required_writes=[findings], on_fail="note")
        state["done"]["lapsed_gate_resolved"] = {"ts": _now()}
        return compute_action(state)

    # ---- Step 3f: stable IDs, remap, sort, tenancy links -------------------------
    findings_delta = W / "findings-delta.json"
    if not _done(state, "repair_citations"):
        return _run_action(
            state, "repair_citations", "repair_citations.py",
            ["--findings", str(findings), "--repo", R,
             "--repo-index", str(index), "--out", str(findings)],
            on_fail="note")
    if not _done(state, "findings_state"):
        args = ["--findings", str(findings),
                "--out", str(findings_delta),
                "--review-date", today,
                "--preflight", str(preflight_json)]
        if has_diff:
            args += ["--diff-scope", str(diff_scope_path)]
        if baseline.is_file():
            args += ["--baseline", str(baseline)]
        if previous.is_file():
            args += ["--previous", str(previous)]
        if (W / "lapsed-adjudications.json").is_file():
            args += ["--lapsed-adjudications",
                     str(W / "lapsed-adjudications.json")]
        return _run_action(state, "findings_state", "findings_state.py",
                           args, required_writes=[findings_delta],
                           on_fail="abort")
    if not _ok(state, "findings_state", [findings_delta]):
        return {"action": "abort", "id": "findings_state",
                "errors": ["findings-delta.json missing after findings_state"]}
    delta = _load_json(findings_delta) or {}
    ds = delta.get("delta_summary") or {}
    if ds.get("previous_missing") and not _done(state, "prev_missing_noted"):
        _note(state, "findings_state: --previous named a findings.json that "
                     "does not exist — delta must be presented as untrusted "
                     "first-run shape, not a clean '0 resolved'")
        state["done"]["prev_missing_noted"] = {"ts": _now()}
        return compute_action(state)
    if ds.get("ids_overridden") and not _done(state, "ids_overridden_noted"):
        _note(state, f"findings_state: {ds['ids_overridden']} finding IDs "
                     "were overridden — a subagent supplied computed-looking "
                     "IDs; record in Outstanding QA Defects")
        state["done"]["ids_overridden_noted"] = {"ts": _now()}
        return compute_action(state)

    # Second citation pass, over the delta. findings_state.py merges PRIOR
    # findings' prose verbatim — the resolved_findings[] register on every
    # re-run and carried-forward findings[] entries on diff runs — so none
    # of it saw the pre-delta repair. Same script, --out in place: it also
    # walks resolved_findings[] and is a strict no-op on the already-
    # repaired current register. Runs before remap_ids/sort/link_tenancy so
    # every downstream consumer sees repaired references.
    if not _done(state, "repair_citations_delta"):
        return _run_action(
            state, "repair_citations_delta", "repair_citations.py",
            ["--findings", str(findings_delta), "--repo", R,
             "--repo-index", str(index), "--out", str(findings_delta)],
            on_fail="note")

    if not _done(state, "remap_ids"):
        # arch-graph.json joins the remap set: edge `finding_ids` carry the
        # same SR-PENDING-* placeholders the findings register does.
        a = _run_action(
            state, "remap_ids", "remap_pending_ids.py",
            ["--map", str(W / "pending-to-stable-id.json"),
             str(tm_summary), str(recommendations_md), str(findings_delta),
             str(tm_manifest), str(graph)],
            on_fail="note")
        return a
    if not _done(state, "sort_findings"):
        return _run_action(
            state, "sort_findings", "sort_findings.py",
            ["--findings", str(findings_delta), "--section", str(tm_summary)],
            on_fail="note")
    if not _done(state, "link_tenancy"):
        return _run_action(
            state, "link_tenancy", "link_tenancy_findings.py",
            ["--summary", str(disc_summary),
             "--manifest", str(disc_manifest),
             "--findings", str(findings_delta)],
            on_fail="note")
    if not _done(state, "verify_consolidated"):
        return _run_action(
            state, "verify_consolidated", "verify_threat_groups.py",
            ["--work-dir", str(W), "--merged-section", str(tm_summary)],
            on_fail="note",
            progress_after="✓ Threat Model — consolidated")

    # ---- Step 4b: interactive triage gate ----------------------------------------
    if interactive and not _done(state, "triage_gate"):
        return {"action": "ask_user", "id": "triage_gate",
                "questions": [{
                    "header": "Triage",
                    "question": "Findings register is final (Critical/High "
                                "first, plus any Attack Paths). Accept all as "
                                "reported, or triage individual findings?",
                    "options": [
                        {"label": "Accept all",
                         "description": "Proceed to report assembly"},
                        {"label": "Reject a finding",
                         "description": "Record a baseline decision"},
                        {"label": "Re-scope a finding",
                         "description": "Free-text correction"}],
                }],
                "then": "write {\"choice\": \"accept|reject|rescope\", "
                        "\"decisions\": [{\"id\": \"SR-...\", \"decision\": "
                        "\"false-positive|accepted-risk\", \"reason\": \"...\"}]}"
                        " to a JSON file in work_dir, then run: python "
                        f"{_script(state, 'sec_review.py')} done triage_gate "
                        f"--work-dir \"{cfg['work_dir']}\" --data @<answers-file>"}
    if _done(state, "triage_gate"):
        answers = state.get("answers", {}).get("triage_gate") or {}
        if answers.get("choice") == "rescope" and \
                not _done(state, "rescope_noted"):
            _note(state, "interactive triage re-scoped one or more findings "
                         "— reconcile the recorded note in Step 5; risk "
                         "ratings must keep matching their rationale")
            state["done"]["rescope_noted"] = {"ts": _now()}
            return compute_action(state)
        decisions = answers.get("decisions") or []
        if decisions and not _done(state, "baseline_append"):
            # append to the user-owned baseline; never overwrite
            doc = _load_json(baseline) or {"decisions": []}
            doc.setdefault("decisions", [])
            for d in decisions:
                entry = dict(d)
                entry.setdefault("date", today)
                entry.setdefault("owner", "interactive triage")
                doc["decisions"].append(entry)
            try:
                baseline.write_text(json.dumps(doc, indent=2) + "\n",
                                    encoding="utf-8")
            except OSError as exc:
                _note(state, f"could not append baseline.json: {exc}")
            state["done"]["baseline_append"] = {"ts": _now()}
            return compute_action(state)
        if decisions and not _done(state, "findings_state_rerun"):
            args = ["--findings", str(findings),
                    "--out", str(findings_delta),
                    "--review-date", today,
                    "--preflight", str(preflight_json)]
            if has_diff:
                args += ["--diff-scope", str(diff_scope_path)]
            if baseline.is_file():
                args += ["--baseline", str(baseline)]
            if previous.is_file():
                args += ["--previous", str(previous)]
            if (W / "lapsed-adjudications.json").is_file():
                args += ["--lapsed-adjudications",
                         str(W / "lapsed-adjudications.json")]
            return _run_action(state, "findings_state_rerun",
                               "findings_state.py", args, on_fail="note")
        if decisions and not _done(state, "repair_citations_delta_rerun"):
            # The rerun rewrote findings-delta.json from scratch, re-merging
            # prior findings' unrepaired prose — repair it again in place.
            return _run_action(
                state, "repair_citations_delta_rerun", "repair_citations.py",
                ["--findings", str(findings_delta), "--repo", R,
                 "--repo-index", str(index), "--out", str(findings_delta)],
                on_fail="note")

    # ---- Step 5: coverage list + orchestrator-authored sections + assembly --------
    coverage_md = W / "components-without-findings.md"
    if not _done(state, "coverage_list"):
        return _run_action(
            state, "coverage_list", "list_assessed_without_findings.py",
            ["--component-groups", str(groups_json),
             "--findings", str(findings_delta),
             "--out", str(coverage_md)],
            optional_writes=[coverage_md], on_fail="note")

    if not _done(state, "write_sections"):
        return {"action": "write_files", "id": "write_sections",
                "files": [
                    {"path": str(W / "00-title-and-summary.md"),
                     "spec": "Title block + ## Executive Summary. Shape per "
                             "references/report-template.md; 4-6 bullets, "
                             "**Scope** first, then **Attack paths**, then "
                             "risk-posture counts reconciling exactly with "
                             "the register. If arch-graph-diff.json exists, "
                             "state its nodes/edges/controls summary near the "
                             "metadata header (lead with has_regressions). If "
                             "delta_summary.previous_missing is true, the "
                             "Findings delta bullet must say so explicitly. "
                             "On a re-run the delta bullet reads "
                             "'New: n · Persisting: n · Resolved: n "
                             "(retired r · superseded s · accepted-risk a · "
                             "false-positive f) · Not observed: m · "
                             "Accepted: a' from delta_summary's keys — "
                             "Resolved counts retired+superseded+"
                             "accepted_risk+false_positive (the human "
                             "dispositions keep their own names); "
                             "not_observed is stated as its own count, never "
                             "folded into Resolved. "
                             "When preflight.json's mode is `diff`, the "
                             "Discovery mode line reads `diff`, Scope reads "
                             "`changed files since <basis_ref>` (basis "
                             "`<basis_short_sha>`) from .work/diff-scope.json, "
                             "and the Scope bullet states how many components "
                             "were excluded from new-finding derivation. "
                             "The residual-risk roll-up is inserted by "
                             "finalize_report.py; do not write it."},
                    {"path": str(W / "scope-and-context.md"),
                     "spec": "## Scope and Context. Subsections: Business "
                             "Context (context.json fields incl. assets[] "
                             "criticality when declared, or 'No confirmed "
                             "business context'), Business Context Age, Deferred "
                             "Units (review-plan.json, or 'No units "
                             "deferred'), Platform Assumptions (the "
                             "discovery-summary.md table 4 verbatim), "
                             "Language Coverage (discovery manifest), "
                             "Candidates Not Fully Reviewed (manifest coverage_gaps "
                             "plus rejected_candidates class records). "
                             "When preflight.json's mode is `diff`, add a "
                             "### Diff Scope subsection (after Adjudication "
                             "Tail) from .work/diff-scope.json: basis ref and "
                             "resolved SHA, changed-file count, and the "
                             "count + names of components excluded from "
                             "new-finding derivation (groups.excluded)."},
                    {"path": str(W / "register-extra.md"),
                     "optional": True,
                     "spec": "Only if the QA summary does not already carry "
                             "it: ### Accepted and Suppressed Findings, "
                             "generated from findings-delta.json. ### Resolved "
                             "Since Last Review is rendered mechanically by "
                             "finalize_report.py from findings-delta.json as "
                             "separate retired / accepted-risk / "
                             "false-positive / superseded / not-observed "
                             "buckets — do not write it, and Components "
                             "Assessed — No Findings is inserted by "
                             "finalize_report.py too; do not duplicate it."},
                    {"path": str(W / "appendix.md"),
                     "spec": "## Appendix. Methodology (frameworks + versions "
                             "from threat-model manifest), Coverage and "
                             "Limitations (not-present / declared-only / "
                             "sampled, each with method or n-of-N basis; plus "
                             "the dependency-vulnerability disclosure per "
                             "references/report-template.md — dependency-vulnerability "
                             "classes out of scope, no advisory feed; "
                             "package inventory captured in arch-graph.json; "
                             "SBOM export + downstream scanner is the intended "
                             "path), Outstanding QA Defects (placeholder; "
                             "Step 6 fills it), Artifacts. The exec-call "
                             "telemetry disclosure is inserted by "
                             "finalize_report.py at assembly — do not write "
                             "or restate an exec-call count yourself."},
                ],
                "notes_for_appendix": list(state["notes"]),
                "then": f"write the files, then run: python "
                        f"{_script(state, 'sec_review.py')} done "
                        f"write_sections --work-dir \"{cfg['work_dir']}\" "
                        "--exit 0"}

    if not _done(state, "assemble"):
        return _run_action(
            state, "assemble", "finalize_report.py",
            ["--plugin-root", P, "--repo", R, "--work-dir", str(W),
             "--out-dir", str(O), "--report", str(report_path),
             "--findings", str(findings_delta)],
            required_writes=[report_path, O / "findings.json"],
            on_fail="abort",
            progress_after="✓ Report assembled")
    if not _ok(state, "assemble", [report_path]):
        return {"action": "abort", "id": "assemble",
                "errors": ["report file missing after finalize_report.py"]}

    # ---- Step 6: QA gate ----------------------------------------------------------
    if not _done(state, "validate_report"):
        args = ["--report", str(report_path),
                "--findings", str(O / "findings.json"), "--repo", R,
                "--repo-facts", str(facts),
                "--repo-index", str(index),
                "--discovery-manifest", str(disc_manifest),
                "--threat-model-manifest", str(tm_manifest),
                "--findings-delta", str(findings_delta),
                "--arch-graph", str(graph),
                "--review-plan", str(review_plan)]
        return _run_action(
            state, "validate_report", "validate_report.py", args,
            capture_stdout=W / "validate-report-output.txt", on_fail="note",
            progress_after="✓ Structural validation")
    if not _done(state, "validate_citations"):
        return _run_action(
            state, "validate_citations", "validate_citations.py",
            ["--findings", str(O / "findings.json"), "--repo", R],
            capture_stdout=W / "validate-citations-output.txt", on_fail="note",
            progress_after="✓ Citation validation")

    if not _done(state, "extract_quotes"):
        return _run_action(
            state, "extract_quotes", "extract_citation_quotes.py",
            ["--findings", str(O / "findings.json"), "--repo", R,
             "--out", str(W / "citation-quotes.json")],
            on_fail="note")

    if not _done(state, "report_qa"):
        validator_out = (W / "validate-report-output.txt")
        citations_out = (W / "validate-citations-output.txt")
        quotes = W / "citation-quotes.json"
        task = {
            "repo_path": R, "report_path": str(report_path),
            "findings_path": str(O / "findings.json"),
            "findings_delta_path": str(findings_delta),
            "validator_output": (validator_out.read_text(encoding="utf-8")
                                 if validator_out.is_file() else None),
            "citation_validator_output": (citations_out.read_text(
                encoding="utf-8") if citations_out.is_file() else None),
            "mode": mode, "plugin_root": P,
            "diff_scope_path": str(diff_scope_path) if has_diff else None,
            "repo_index_path": str(index),
            "repo_facts_path": str(facts),
            "discovery_manifest_path": str(disc_manifest),
            "dfd_summary_path": str(dfd_summary),
            "threat_model_manifest_path": str(tm_manifest),
            "qa_decisions_path": str(W / "qa-decisions.json"),
            "citation_quotes_path": str(quotes) if quotes.is_file() else None,
        }
        _write_task(W / "qa-task.json", task)
        profile = _agent_profile(state, "report-qa-subagent")
        return _subagent_action(
            state, "report_qa", profile, W / "qa-task.json",
            REPORT_QA_PROMPT.format(plugin_root=P, work_dir=W),
            [W / "report-qa-response.txt"],
            progress_before=f"▸ Report QA — {profile}",
            response_path=W / "report-qa-response.txt")
    # report_qa is read-only: its manifest is the response file itself.
    resp = W / "report-qa-response.txt"
    if resp.is_file():
        abort = _provider_abort(state, "report_qa", resp)
        if abort:
            return abort
    if not resp.is_file() and not _done(state, "report_qa_missing_noted"):
        _note(state, "report-qa: no response manifest captured — the LLM "
                     "audit did not run or its output was not saved; record "
                     "in Outstanding QA Defects")
        state["done"]["report_qa_missing_noted"] = {"ts": _now()}
        return compute_action(state)
    if not _done(state, "remediate"):
        qa = {}
        if resp.is_file():
            text = resp.read_text(encoding="utf-8", errors="replace")
            start = text.find("{")
            if start >= 0:
                try:
                    qa = json.loads(text[start:])
                except json.JSONDecodeError:
                    qa = {}
        return {"action": "remediate", "id": "remediate",
                "defects": {
                    "validator_output": str(W / "validate-report-output.txt"),
                    "citation_output": str(W / "validate-citations-output.txt"),
                    "qa_manifest": qa,
                },
                "policy": [
                    "structural/banned-phrasing: fix directly with edit",
                    "re-analysis required: do not invent corrections — "
                    "record verbatim",
                    "cannot fix without inventing evidence: record verbatim "
                    "in Appendix Outstanding QA Defects",
                    "if the report file was edited, set report_edited: true",
                    "patch the authoritative source for a field, never a "
                    "derived copy — findings-delta.json is the output "
                    "register, .work/findings.json feeds the "
                    "flow_checks-adjacent checks, arch-graph.json carries "
                    "asset/edge data (see authoritative_sources)",
                ],
                # Per-field authoritative-source table (D16): one logical
                # register fix used to require patching three copies plus
                # the graph; this names the file the pipeline actually
                # reads for each field so a fix lands once and sticks
                # through re-assembly.
                "authoritative_sources": [
                    {"file": str(findings_delta),
                     "fields": "output findings register — stable SR-*/AP-* "
                               "ids, findings[], attack_paths[], "
                               "resolved_findings[]",
                     "note": "finalize_report.py renders the report register "
                             "and copies this file to "
                             "<output-dir>/findings.json; validate_report.py "
                             "reads it via --findings-delta. The output copy "
                             "is generated — never edit it directly."},
                    {"file": str(findings),
                     "fields": "pre-delta register — per-finding fields the "
                               "flow_checks-adjacent checks consult "
                               "(SR-PENDING-*/AP-PENDING-* ids)",
                     "note": "pending-to-stable-id.json in the same "
                             "directory maps pending ids to the stable ids "
                             "findings-delta.json uses — consult it before "
                             "editing ids in either register copy."},
                    {"file": str(graph),
                     "fields": "asset/edge data — asset ids (including "
                               "terminal_asset_id targets), boundary edges, "
                               "controls, actors",
                     "note": "asset/asset_id/terminal_asset_id fixes land "
                             "here and in the register copies that "
                             "reference them."},
                ],
                "then": "write {\"report_edited\": bool, \"residual\": [...], "
                        "\"notes_for_appendix\": [...]} to a JSON file in "
                        "work_dir — notes_for_appendix carries one entry "
                        "per defect note for the Appendix's Outstanding QA "
                        "Defects subsection (generate the subsection from "
                        "the notes, not free prose) — then run: python "
                        f"{_script(state, 'sec_review.py')} done remediate "
                        f"--work-dir \"{cfg['work_dir']}\" --data @<file>"}
    if _done(state, "remediate"):
        result = state.get("answers", {}).get("remediate") or {}
        # D17-write: the remediation's structured notes join the driver's
        # notes feed — the same channel write_sections' notes_for_appendix
        # carried — so the Appendix's Outstanding QA Defects is generated
        # from entries, not hand-written prose.
        if result.get("notes_for_appendix") \
                and not _done(state, "remediate_notes_merged"):
            for entry in result["notes_for_appendix"]:
                if isinstance(entry, str):
                    _note(state, entry)
                elif isinstance(entry, dict):
                    _note(state, str(
                        entry.get("note") or entry.get("text")
                        or entry.get("defect")
                        or json.dumps(entry, sort_keys=True)))
            state["done"]["remediate_notes_merged"] = {"ts": _now()}
            return compute_action(state)
        if result.get("report_edited") and state["retries"].get("reassembly", 0) < 1:
            state["retries"]["reassembly"] = 1
            for sid in ("assemble", "validate_report", "validate_citations"):
                state["done"].pop(sid, None)
            _note(state, "remediation round edited the report — one "
                         "re-assembly + re-validation pass emitted")
            return compute_action(state)

    # ---- Step 7: cleanup -----------------------------------------------------------
    if not _done(state, "cleanup"):
        return _run_action(state, "cleanup", "cleanup_review.py",
                        ["--work-dir", str(W)],
                           on_fail="note",
                           progress_after="✓ Cleanup — sentinel removed")

    return {
        "action": "done",
        "report": str(report_path),
        "findings": str(O / "findings.json"),
        "session_id": session_id,
        "summary": {
            "risk_counts": (delta.get("delta_summary") or {}).get(
                "risk_counts") or "see findings.json",
            "delta": {k: ds.get(k) for k in
                      ("new", "persisting", "resolved", "retired",
                       "superseded", "not_observed", "accepted")
                      if k in ds},
            "mode": mode,
        },
        "notes": list(state["notes"]),
        "tell_user": [
            "report path, findings.json path, session_id (quote it)",
            "risk counts by rating + delta counts on a re-run",
            "QA verdict and outstanding defects",
            "mode and main coverage limitations",
            "baseline path and how to record an accepted risk / false positive",
            "models used (manifest model_used fields) + /session-stats pointer",
        ],
    }


# -- commands ----------------------------------------------------------------------


def cmd_init(args: argparse.Namespace) -> int:
    repo = Path(args.repo).expanduser().resolve()
    if not repo.is_dir():
        print(f"[sec_review] not a directory: {repo}", file=sys.stderr)
        return 2
    out_arg = args.out
    output_dir = (Path(out_arg).expanduser().resolve() if out_arg
                  else repo / ".devin" / "sec-review")
    work_dir = output_dir / ".work"
    work_dir.mkdir(parents=True, exist_ok=True)
    if _state_path(work_dir).is_file():
        if not args.force:
            print(f"[sec_review] a driver state already exists at "
                  f"{_state_path(work_dir)} — this looks like a resumable run; "
                  "use `next`/`status`, or pass --force to start over",
                  file=sys.stderr)
            return 2
        # A fresh run must not mix its generated artifacts with the previous
        # run's: an aborted re-run once left a report validated against a
        # manifest a later attempt rewrote, so the shipped artifacts and the
        # .work/ inputs silently disagreed. Archive the whole work dir
        # (non-destructive) so .work/ always holds exactly one run's state.
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        archive = work_dir.parent / f".work.archive-{stamp}"
        try:
            work_dir.rename(archive)
        except OSError as exc:
            print(f"[sec_review] could not archive the previous work dir "
                  f"{work_dir} -> {archive}: {exc}. Close whatever holds a "
                  "file there and retry, or remove the directory yourself.",
                  file=sys.stderr)
            return 2
        work_dir.mkdir(parents=True, exist_ok=True)
        print(f"[sec_review] archived prior work dir -> {archive}",
              file=sys.stderr)
    plugin_root = Path(__file__).resolve().parent.parent
    if args.model_preset is not None and args.model_preset != "auto" \
            and args.subagent_model is not None:
        print(f"[sec_review] --subagent-model selects the 'auto' preset; "
              f"it cannot be combined with --model-preset "
              f"{args.model_preset}", file=sys.stderr)
        return 2
    overrides: dict[str, str] = {}
    if args.subagent_model is not None:
        for role in SPECIALIST_ROLES:
            overrides[role] = args.subagent_model
    for dest, role in ROLE_MODEL_ARGS.items():
        alias = getattr(args, dest)
        if alias is not None:
            overrides[role] = alias  # a per-role flag wins over the set-all
    if overrides:
        profiles = ssm._profiles(plugin_root)
        pinned = [r for r, s in overrides.items()
                  if s not in MODEL_PRESET_SUFFIXES or s == "auto"]
        missing = [f"{r}-auto" for r in pinned
                   if not profiles[f"{r}-auto"].is_file()]
        if missing:
            print(f"[sec_review] auto profile(s) not found under "
                  f"{plugin_root / 'agents'}: {missing}", file=sys.stderr)
            return 2
        for role, selected in overrides.items():
            if selected in MODEL_PRESET_SUFFIXES:
                if selected == "auto":
                    # An explicit per-role 'auto' owns the profile: drop any
                    # earlier pin so it resolves to the default subagent model.
                    ssm._write_model(profiles[f"{role}-auto"], None)
                continue
            if not ssm.MODEL_RE.match(selected):
                print(f"[sec_review] invalid model alias '{selected}' for "
                      f"{role} — expected a preset name or a Devin model "
                      "alias such as opus, sonnet, gpt-5 or swe-2-high",
                      file=sys.stderr)
                return 2
            ssm._write_model(profiles[f"{role}-auto"], selected)
    model_preset = "auto" if args.subagent_model is not None else (
        args.model_preset or DEFAULT_MODEL_PRESET)
    orchestrator_model = os.environ.get("DEVIN_MODEL")
    # Always surface the resolved per-role models — the run's specialist
    # models are a user-visible setting, and per-role overrides make a bare
    # preset name ambiguous.
    print("[sec_review] specialist models:", file=sys.stderr)
    for role in SPECIALIST_ROLES:
        selected = overrides.get(role) or model_preset
        profile = role + MODEL_PRESET_SUFFIXES.get(selected, "-auto")
        model = _agent_model(str(plugin_root), profile)
        detail = model or ("default subagent model"
                           if profile.endswith("-auto") else selected)
        print(f"[sec_review]   {role}: {detail} ({profile})",
              file=sys.stderr)
    if args.orchestrator_model is not None:
        req = args.orchestrator_model
        pin = None if req == "auto" else req
        if pin is not None and not ssm.MODEL_RE.match(pin):
            print(f"[sec_review] invalid model alias '{req}' — expected a "
                  "Devin model name such as opus, sonnet, gpt-5, swe-2-high "
                  "or 'auto' (inherit the session model)", file=sys.stderr)
            return 2
        skill = plugin_root / REVIEW_SKILL
        if not skill.is_file():
            print(f"[sec_review] review skill not found: {skill}",
                  file=sys.stderr)
            return 2
        ssm._write_model(skill, pin)
        print(f"[sec_review] orchestrator model set to "
              f"'{req}' in {skill.name} — takes effect on the next review "
              "invocation", file=sys.stderr)
    state = {
        "version": STATE_VERSION,
        "config": {
            "repo_path": str(repo),
            "plugin_root": str(plugin_root),
            "output_dir": str(output_dir),
            "work_dir": str(work_dir),
            "ns_dir": str(repo / ".devin" / "sec-review"),
            "interactive": bool(args.interactive),
            "since": args.since,
            "sampled": bool(args.sampled),
            "full": bool(args.full),
            "challenge_sweep": bool(args.challenge_sweep),
            "model_preset": model_preset,
            "subagent_model": args.subagent_model,
            "subagent_models": overrides or None,
            "orchestrator_model_requested": args.orchestrator_model,
            "out_arg": str(Path(out_arg).expanduser().resolve()) if out_arg else None,
            "orchestrator_model": orchestrator_model,
        },
        "done": {},
        "notes": [],
        "answers": {},
        "retries": {},
    }
    weak = orchestrator_model and (
        orchestrator_model == "adaptive"
        or orchestrator_model.endswith(("-low", "-none")))
    if weak:
        _note(state,
              f"orchestrator model is '{orchestrator_model}' — this pipeline "
              "expects a SWE-class orchestrator (the skill declares "
              "`model: swe-2-high`); low-tier models have stalled on large "
              "call_subagents batches. Recommend restarting with "
              "`devin --model swe-2-high`.")
    if args.orchestrator_model and args.orchestrator_model != "auto" \
            and orchestrator_model \
            and orchestrator_model != args.orchestrator_model:
        _note(state,
              f"orchestrator model '{args.orchestrator_model}' was requested "
              "and pinned into the review skill, but the running session is "
              f"on '{orchestrator_model}' — the pin applies to the next "
              "invocation; restart with `/model "
              f"{args.orchestrator_model}` and re-run the review to use it "
              "now.")
    print(f"[sec_review] work dir: {work_dir}", file=sys.stderr)
    action = compute_action(state)
    _save_state(work_dir, state)
    return _emit(action)


def cmd_next(args: argparse.Namespace) -> int:
    work_dir = Path(args.work_dir).expanduser().resolve()
    state = _load_state(work_dir)
    if state is None:
        print(f"[sec_review] no driver state at {_state_path(work_dir)} — "
              "run init first", file=sys.stderr)
        return 2
    action = compute_action(state)
    _save_state(work_dir, state)   # compute_action performs bookkeeping
    return _emit(action)


def cmd_done(args: argparse.Namespace) -> int:
    work_dir = Path(args.work_dir).expanduser().resolve()
    state = _load_state(work_dir)
    if state is None:
        print(f"[sec_review] no driver state at {_state_path(work_dir)}",
              file=sys.stderr)
        return 2
    entry: dict = {"ts": _now()}
    if args.exit is not None:
        entry["exit"] = args.exit
        if args.exit != 0:
            _note(state, f"{args.step_id}: exited {args.exit}")
    state["done"][args.step_id] = entry
    if args.data is not None:
        raw = args.data
        if raw.startswith("@"):
            try:
                raw = Path(raw[1:]).read_text(encoding="utf-8")
            except OSError as exc:
                print(f"[sec_review] cannot read --data file: {exc}",
                      file=sys.stderr)
                return 2
        try:
            state["answers"][args.step_id] = json.loads(raw)
        except json.JSONDecodeError:
            state["answers"][args.step_id] = raw
    # group retry bookkeeping: done group-retry:<name> counts the retry
    # (one re-drive per group, shared across starvation and manifest-error
    # causes)
    if args.step_id.startswith("group-retry:"):
        state["retries"][args.step_id] = state["retries"].get(args.step_id, 0) + 1
    action = compute_action(state)
    _save_state(work_dir, state)   # persist marks, notes and retries the
                                   # compute pass just made
    return _emit(action)


def cmd_status(args: argparse.Namespace) -> int:
    work_dir = Path(args.work_dir).expanduser().resolve()
    state = _load_state(work_dir)
    if state is None:
        print(f"[sec_review] no driver state at {_state_path(work_dir)}",
              file=sys.stderr)
        return 2
    print(f"work_dir:    {work_dir}")
    print(f"interactive: {state['config'].get('interactive')}")
    print(f"model preset: {state['config'].get('model_preset', DEFAULT_MODEL_PRESET)}")
    plugin_root = state["config"].get("plugin_root")
    if plugin_root:
        print("specialist models:")
        for role in SPECIALIST_ROLES:
            profile = _agent_profile(state, role)
            model = _agent_model(plugin_root, profile) or (
                "default subagent model" if profile.endswith("-auto")
                else "?")
            print(f"  {role}: {model} ({profile})")
    if state["config"].get("subagent_model"):
        print(f"subagent model: {state['config']['subagent_model']} "
              "(pinned in -auto profiles)")
    if state["config"].get("orchestrator_model_requested"):
        print(f"orchestrator requested: "
              f"{state['config']['orchestrator_model_requested']} "
              f"(detected: {state['config'].get('orchestrator_model')})")
    print(f"completed:   {len(state['done'])} step(s)")
    for sid, entry in state["done"].items():
        suffix = f" (exit {entry['exit']})" if "exit" in entry else ""
        print(f"  {sid}{suffix}")
    if state["notes"]:
        print("notes:")
        for n in state["notes"]:
            print(f"  - {n}")
    return 0


def cmd_run(args: argparse.Namespace, rest: list[str]) -> int:
    plugin_root = Path(__file__).resolve().parent.parent
    scripts = plugin_root / "scripts"
    name = args.script
    if name.endswith(".py"):
        name = name[:-3]
    if name in ("sec_review",):
        print("[sec_review] cannot dispatch to itself", file=sys.stderr)
        return 2
    target = scripts / f"{name}.py"
    if not target.is_file():
        print(f"[sec_review] no bundled script '{name}'", file=sys.stderr)
        return 2
    proc = subprocess.run([sys.executable, str(target), *rest])
    return proc.returncode


def cmd_scripts(_args: argparse.Namespace) -> int:
    scripts = Path(__file__).resolve().parent
    for p in sorted(scripts.glob("*.py")):
        print(p.stem)
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    # `run` must dispatch before argparse sees the target's flags — otherwise
    # `run foo --help` prints this parser's help instead of foo's.
    if argv and argv[0] == "run":
        if len(argv) < 2:
            print("[sec_review] run requires a script name", file=sys.stderr)
            return 2
        ns = argparse.Namespace(script=argv[1])
        return cmd_run(ns, argv[2:])
    ap = argparse.ArgumentParser(
        prog="sec_review.py",
        description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="command", required=True)

    p = sub.add_parser("init", help="start a review run")
    p.add_argument("--repo", required=True)
    p.add_argument("--out", default=None)
    p.add_argument("--interactive", action="store_true")
    p.add_argument("--model-preset", choices=sorted(MODEL_PRESET_SUFFIXES),
                   default=None,
                   help="model used by specialized review subagents: "
                        "swe-2-high (default), swe-2-medium, or auto "
                        "(the model pinned with --subagent-model, else your "
                        "configured default subagent model)")
    p.add_argument("--subagent-model", default=None, metavar="<alias>",
                   help="pin this Devin model alias into the -auto profiles "
                        "and run ALL specialists on it (selects the auto "
                        "preset; persists in the installed plugin until "
                        "changed or cleared)")
    for dest, role in ROLE_MODEL_ARGS.items():
        phase = role.removesuffix("-subagent")
        p.add_argument(f"--model-{phase}", dest=dest, default=None,
                       metavar="<preset|alias>",
                       help=f"model for {role} only: a preset name "
                            "(swe-2-high, swe-2-medium, auto — auto clears "
                            "that role's pin) or any Devin model alias "
                            "pinned into its -auto profile; overrides "
                            "--subagent-model for this role")
    p.add_argument("--orchestrator-model", default=None, metavar="<alias>",
                   help="model the review orchestrator (this skill) should "
                        "use: a Devin model alias pinned into the skill's "
                        "frontmatter for future invocations, or 'auto' to "
                        "inherit the session /model. The current run keeps "
                        "its already-loaded model")
    p.add_argument("--since", nargs="?", const="", default=None,
                   metavar="<ref>",
                   help="diff-scoped review: with <ref>, new-finding "
                        "derivation is scoped to files changed since the "
                        "merge-base of <ref> and HEAD; bare --since resolves "
                        "the basis from the upstream branch")
    mode_group = p.add_mutually_exclusive_group()
    mode_group.add_argument("--sampled", action="store_true",
                   help="force sampled review mode regardless of the scale "
                        "thresholds (explicit-request narrowing and "
                        "evaluation runs); coverage stays disclosed")
    mode_group.add_argument("--full", action="store_true",
                   help="force full coverage: keep 'full' mode even above "
                        "the scale thresholds and lift every internal cap "
                        "(unbounded history scan, no hygiene fact cap, "
                        "subagent budgets disabled). Explicit-request "
                        "uncapping — significantly higher cost")
    p.add_argument("--challenge-sweep", action="store_true",
                   help="opt each threat group into a second, adversarial "
                        "'what did this group miss?' pass after its contract "
                        "work (extra subagent cost; recorded per group as "
                        "challenge_sweep[] in its manifest)")
    p.add_argument("--force", action="store_true",
                   help="overwrite an existing driver state (restart the run)")

    p = sub.add_parser("next", help="emit the next action")
    p.add_argument("--work-dir", required=True)

    p = sub.add_parser("done", help="record an action's completion")
    p.add_argument("step_id")
    p.add_argument("--work-dir", required=True)
    p.add_argument("--exit", type=int, default=None)
    p.add_argument("--data", default=None,
                   help="inline JSON or @<file> for ask_user/remediate answers")

    p = sub.add_parser("status", help="print run progress")
    p.add_argument("--work-dir", required=True)

    p = sub.add_parser("run", help="dispatch to a bundled script")
    p.add_argument("script")

    sub.add_parser("scripts", help="list dispatchable scripts")

    args, rest = ap.parse_known_args(argv)
    if args.command == "init":
        return cmd_init(args)
    if args.command == "next":
        return cmd_next(args)
    if args.command == "done":
        return cmd_done(args)
    if args.command == "status":
        return cmd_status(args)
    if args.command == "run":
        return cmd_run(args, rest)
    if args.command == "scripts":
        return cmd_scripts(args)
    return 2


if __name__ == "__main__":
    sys.exit(main())
