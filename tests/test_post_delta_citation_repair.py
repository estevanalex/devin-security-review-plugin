#!/usr/bin/env python3
r"""Regression tests for the post-delta citation repair pass (issue #79).

`repair_citations.py` ran only on the pre-delta register, but
`findings_state.py` merges PRIOR findings' prose verbatim into
`findings-delta.json` — `resolved_findings[]` on every re-run and
carried-forward `findings[]` entries on `--diff-scope` runs — so stale
citations (`importer.ts:296-319`, an ambiguous `probe.ts`) shipped
forever. The driver now runs the same script a second time over the
delta, in place, and the script also repairs `resolved_findings[]`.

Asserts:

1. A prior finding carried into `resolved_findings[]` with stale
   citations is repaired by the post-delta pass: an unambiguous bare
   basename resolves to its repo-relative path, an ambiguous basename
   drops with a note (italicized), a generated-file citation is
   removed, and `mitigation.recommendation`/evidence get the same
   treatment.
2. A prior finding carried into `findings[]` under `--diff-scope`
   (unassessed outside the diff) is repaired the same way.
3. Existing semantics are preserved: a root-relative path like
   `docker-compose.yml` resolves unchanged, a suffix-less unresolvable
   token stays prose with no note, and re-running the pass on repaired
   output is a strict no-op (idempotent — no doubled qa_notes).
4. The driver emits `repair_citations_delta` after `findings_state`
   and before `remap_ids`, repairing `findings-delta.json` in place.
5. The interactive triage path reruns `findings_state.py`
   (`findings_state_rerun`), which rewrites the delta and re-merges
   unrepaired prior prose — the driver emits
   `repair_citations_delta_rerun` after it.

Usage
-----
    python tests/test_post_delta_citation_repair.py
"""

import contextlib
import io
import json
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "plugin" / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import sec_review  # noqa: E402


def _run(script: str, args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(SCRIPTS_DIR / script), *args],
        capture_output=True, text=True,
    )


# ---------------------------------------------------------------------------
# Fixtures: a synthetic repo + registers. No real-project content — the file
# names mirror the observed live-run defect shapes (a bare `importer.ts`
# basename, an ambiguous `probe.ts`) without quoting them.
# ---------------------------------------------------------------------------

REPO_FILES = [
    "services/api/src/importer.ts",
    "pkg/a/probe.ts",
    "pkg/b/probe.ts",
    "docker-compose.yml",
    "src/app.ts",
]


def _make_repo(tmp: Path) -> tuple[Path, Path]:
    repo = tmp / "repo"
    repo.mkdir()
    for rel in REPO_FILES:
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("// fixture\n" * 40, encoding="utf-8")
    index = tmp / "repo-index.json"
    index.write_text(json.dumps({"files": REPO_FILES}), encoding="utf-8")
    return repo, index


# The prior finding: bare basenames carried verbatim by findings_state.py.
PRIOR_FINDING = {
    "id": "SR-a1b2c3d4e5",
    "title": "Unauthenticated importer route at importer.ts:296",
    "component": "importer",
    "defect_class": "unauthenticated-entry-point",
    "risk_rating": "High",
    "description": (
        "The route at importer.ts:296-319 reaches the handler without an "
        "auth check, and probe.ts:12 loads the same credential. The compose "
        "file docker-compose.yml:15 publishes the port; the legacy "
        "importer.conf format is still parsed."
    ),
    "evidence": [
        {"reference": "importer.ts:296"},
        {"reference": "probe.ts:12"},
    ],
    "mitigation": {"recommendation": "Move the auth gate before importer.ts:300."},
    "status": "Persisting",
    "first_seen": "2026-01-01",
    "last_seen": "2026-01-01",
}

CURRENT_FINDING = {
    "id": "SR-PENDING-1",
    "title": "Query lacks tenant scope",
    "component": "api",
    "defect_class": "missing-tenant-predicate",
    "risk_rating": "Medium",
    "description": "The list endpoint never scopes by tenant.",
    "evidence": [{"reference": "src/app.ts:10"}],
}


def _delta(tmp: Path, diff_scope: bool = False) -> Path:
    """Run findings_state.py over PRIOR + CURRENT and return the delta path."""
    prev = tmp / "previous-findings.json"
    prev.write_text(json.dumps({"schema_version": "3.0",
                                "findings": [PRIOR_FINDING]}),
                    encoding="utf-8")
    cur = tmp / "findings.json"
    cur.write_text(json.dumps({"findings": [CURRENT_FINDING]}),
                   encoding="utf-8")
    out = tmp / "findings-delta.json"
    args = ["--findings", str(cur), "--previous", str(prev),
            "--out", str(out), "--review-date", "2026-02-01"]
    if diff_scope:
        scope = tmp / "diff-scope.json"
        scope.write_text(json.dumps(
            {"changed_files": ["src/app.ts"], "changed_components": []}),
            encoding="utf-8")
        args += ["--diff-scope", str(scope)]
    r = _run("findings_state.py", args)
    assert r.returncode == 0, r.stderr
    return out


def _repair(repo: Path, index: Path, delta: Path) -> dict:
    r = _run("repair_citations.py",
             ["--findings", str(delta), "--repo", str(repo),
              "--repo-index", str(index), "--out", str(delta)])
    assert r.returncode == 0, r.stderr
    return json.loads(delta.read_text(encoding="utf-8"))


def test_resolved_findings_repaired(tmp: Path) -> None:
    repo, index = _make_repo(tmp)
    delta_path = _delta(tmp)
    before = json.loads(delta_path.read_text(encoding="utf-8"))
    assert before["resolved_findings"], "fixture must produce a resolved entry"
    # The merge is verbatim — unrepaired stale citations are the defect.
    assert "importer.ts:296-319" in before["resolved_findings"][0]["description"]

    doc = _repair(repo, index, delta_path)
    entry = doc["resolved_findings"][0]

    # Unambiguous bare basename resolves to its repo-relative path.
    assert "services/api/src/importer.ts:296-319" in entry["description"], \
        entry["description"]
    assert "services/api/src/importer.ts:296" in entry["title"], entry["title"]
    assert "services/api/src/importer.ts:300" in \
        entry["mitigation"]["recommendation"]

    # Ambiguous basename drops with a note, italicized in place.
    assert "*probe.ts:12*" in entry["description"], entry["description"]
    notes = json.dumps(entry.get("qa_notes") or [])
    assert "ambiguous citation 'probe.ts' dropped" in notes, entry.get("qa_notes")

    # Evidence: resolvable ref rewritten, ambiguous ref removed with a note.
    refs = [e.get("reference") for e in entry["evidence"]]
    assert refs == ["services/api/src/importer.ts:296"], refs

    # Root-relative path resolves to itself — unchanged.
    assert "docker-compose.yml:15" in entry["description"]

    # A suffix-less unresolvable token is prose, untouched and unnoted.
    assert "importer.conf" in entry["description"]
    assert "importer.conf" not in notes


def test_diff_scope_carried_forward_repaired(tmp: Path) -> None:
    repo, index = _make_repo(tmp)
    delta_path = _delta(tmp, diff_scope=True)
    before = json.loads(delta_path.read_text(encoding="utf-8"))
    carried = [f for f in before["findings"] if f["id"] == "SR-a1b2c3d4e5"]
    assert carried, "prior outside the diff must carry forward into findings[]"
    assert carried[0]["status"] == "Persisting"

    doc = _repair(repo, index, delta_path)
    carried = [f for f in doc["findings"] if f["id"] == "SR-a1b2c3d4e5"][0]
    assert "services/api/src/importer.ts:296-319" in carried["description"], \
        carried["description"]
    assert "*probe.ts:12*" in carried["description"]
    refs = [e.get("reference") for e in carried["evidence"]]
    assert refs == ["services/api/src/importer.ts:296"], refs


def test_repair_is_idempotent(tmp: Path) -> None:
    repo, index = _make_repo(tmp)
    delta_path = _delta(tmp)
    once = _repair(repo, index, delta_path)
    twice = _repair(repo, index, delta_path)
    assert once == twice, "second repair pass must be a strict no-op"
    entry = twice["resolved_findings"][0]
    # No doubled notes on the second pass.
    assert len(entry.get("qa_notes") or []) == \
        len(once["resolved_findings"][0].get("qa_notes") or [])


# ---------------------------------------------------------------------------
# Driver seam: sec_review.py must emit the post-delta pass after
# findings_state (and again after the interactive triage rerun).
# ---------------------------------------------------------------------------

def _run_cli(argv: list[str]) -> tuple[int, dict | None]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = sec_review.main(argv)
    try:
        return code, json.loads(buf.getvalue())
    except json.JSONDecodeError:
        return code, None


def _fake_content(path: Path, work_dir: Path) -> str:
    """Placeholder content matching test_sec_review_driver's conventions."""
    name = path.name
    if name == "preflight.json":
        return json.dumps({
            "mode": "full", "session_id": "abc12345",
            "started": "2026-09-01T10:00:00", "errors": [],
            "triage": {"derived_unit_count": 1},
            "guard_dir": str(work_dir / "guard-home"),
            "sentinel_path": str(work_dir / "sentinel-active.json"),
        })
    if name == "component-groups.json":
        return json.dumps({"svc": ["component-a"], "svc2": ["component-b"]})
    if name == "threat-qa-task.json":
        return json.dumps({
            "output": {"findings_file": str(work_dir / "findings.json")},
            "qa_decisions_path": str(work_dir / "qa-decisions.json"),
            "findings_aggregated_path": str(work_dir / "findings-anchored.json"),
            "arch_graph_path": str(work_dir / "arch-graph.json"),
        })
    if name == "findings-delta.json":
        return json.dumps({"delta_summary": {"new": 1}, "findings": []})
    if name in ("findings-anchored.json", "findings-aggregated.json",
                "findings.json"):
        return json.dumps({"findings": []})
    if name == "threat-model-manifest.json":
        return json.dumps({"candidates_processed": 3, "coverage_gaps": []})
    if name == "repo-facts.json":
        return json.dumps({"secret_candidates": [],
                           "high_risk_code_patterns": []})
    if path.suffix == ".json":
        return "{}"
    return "# section\n"


def _simulate_guard(work_dir: Path) -> None:
    try:
        pf = json.loads((work_dir / "preflight.json").read_text(
            encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return
    sentinel_path = pf.get("sentinel_path")
    guard_dir = pf.get("guard_dir")
    session_id = pf.get("session_id")
    if sentinel_path:
        Path(sentinel_path).parent.mkdir(parents=True, exist_ok=True)
        Path(sentinel_path).write_text(json.dumps({
            "ns_dir": str(work_dir.parent),
            "work_dir": str(work_dir),
            "output_dir": str(work_dir.parent),
            "repo_path": "",
            "plugin_root": "",
            "started": datetime.now(timezone.utc).isoformat(),
            "session_id": session_id or "abc12345",
            "ttl_seconds": 14400,
        }), encoding="utf-8")
    if guard_dir and session_id:
        receipts = Path(guard_dir) / "receipts" / f"{session_id}.jsonl"
        receipts.parent.mkdir(parents=True, exist_ok=True)
        with receipts.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps({
                "ts": "2026-09-01T10:00:01+00:00",
                "session_id": session_id,
                "tool_name": "write",
                "decision": "allow",
                "path": "captured stdout",
            }) + "\n")


def _execute(action: dict, work_dir: Path,
             triage_data: str | None = None) -> list[tuple[str, str | None]]:
    kind = action["action"]
    dones: list[tuple[str, str | None]] = []
    if kind == "run_script":
        for p in action["required_writes"] + action["optional_writes"]:
            pp = Path(p)
            pp.parent.mkdir(parents=True, exist_ok=True)
            pp.write_text(_fake_content(pp, work_dir), encoding="utf-8")
        if action.get("capture_stdout"):
            Path(action["capture_stdout"]).write_text(
                "captured stdout\n", encoding="utf-8")
        if action["id"] == "preflight":
            _simulate_guard(work_dir)
        dones.append((action["id"], None))
    elif kind == "call_subagent":
        for p in action["writes"]:
            pp = Path(p)
            pp.parent.mkdir(parents=True, exist_ok=True)
            pp.write_text(_fake_content(pp, work_dir), encoding="utf-8")
        Path(action["response_path"]).write_text("{}", encoding="utf-8")
        dones.append((action["id"], None))
    elif kind == "call_subagents":
        for call in action["calls"]:
            for p in call["writes"]:
                pp = Path(p)
                pp.parent.mkdir(parents=True, exist_ok=True)
                pp.write_text(_fake_content(pp, work_dir), encoding="utf-8")
            Path(call["response_path"]).write_text("{}", encoding="utf-8")
            dones.append((call["id"], None))
    elif kind == "write_files":
        for f in action["files"]:
            pp = Path(f["path"])
            pp.parent.mkdir(parents=True, exist_ok=True)
            pp.write_text("# authored\n", encoding="utf-8")
        dones.append((action["id"], None))
    elif kind == "remediate":
        dones.append((action["id"], '{"report_edited": false, "residual": []}'))
    elif kind == "ask_user":
        data = triage_data if action["id"] == "triage_gate" else "{}"
        dones.append((action["id"], data))
    return dones


def _finish(dones: list[tuple[str, str | None]], work_dir: Path,
            action: dict) -> dict:
    for did, data in dones:
        argv = ["done", did, "--work-dir", str(work_dir), "--exit", "0"]
        if data is not None:
            data_file = work_dir / f"{did.replace(':', '_')}-answers.json"
            data_file.write_text(data, encoding="utf-8")
            argv += ["--data", f"@{data_file}"]
        code, action = _run_cli(argv)
        assert code == 0, (did, action)
    return action


def _walk(repo: Path, work_dir: Path, until: str,
          triage_data: str | None = None) -> dict:
    """Walk the driver until the named action is emitted; return it."""
    _, action = _run_cli(["next", "--work-dir", str(work_dir)])
    for _ in range(300):
        assert action["action"] not in ("done", "abort"), \
            f"terminated before {until}: {action}"
        if action["id"] == until:
            return action
        dones = _execute(action, work_dir, triage_data=triage_data)
        if action["id"] == "threat_qa":
            (work_dir / "findings.json").write_text(
                '{"findings": []}', encoding="utf-8")
        action = _finish(dones, work_dir, action)
    raise AssertionError(f"{until} never emitted")


def test_driver_emits_post_delta_repair(tmp: Path) -> None:
    repo = tmp / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("print(1)\n", encoding="utf-8")
    code, action = _run_cli(["init", "--repo", str(repo)])
    assert code == 0, action
    # The driver resolves --repo at init, so every path it emits is the
    # resolved path; resolve here so 8.3-short-name TEMP dirs (CI Windows
    # runners) compare equal.
    work_dir = (repo / ".devin" / "sec-review" / ".work").resolve()

    action = _walk(repo, work_dir, "findings_state")
    action = _finish(_execute(action, work_dir), work_dir, action)

    # The very next action must repair the delta in place — before remap_ids.
    assert action["action"] == "run_script", action
    assert action["id"] == "repair_citations_delta", action["id"]
    cmd = action["cmd"]
    assert "repair_citations.py" in cmd[1], cmd
    delta = str(work_dir / "findings-delta.json")
    assert cmd[cmd.index("--findings") + 1] == delta, cmd
    assert cmd[cmd.index("--out") + 1] == delta, cmd

    action = _finish(_execute(action, work_dir), work_dir, action)
    assert action["id"] == "remap_ids", action["id"]


def test_driver_repairs_after_triage_rerun(tmp: Path) -> None:
    repo = tmp / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("print(1)\n", encoding="utf-8")
    (repo / ".devin" / "sec-review").mkdir(parents=True)
    code, action = _run_cli(["init", "--repo", str(repo), "--interactive"])
    assert code == 0, action
    work_dir = (repo / ".devin" / "sec-review" / ".work").resolve()

    triage = json.dumps({
        "choice": "reject",
        "decisions": [{"id": "SR-a1b2c3d4e5", "decision": "accepted-risk",
                       "reason": "compensating control"}],
    })
    action = _walk(repo, work_dir, "triage_gate", triage_data=triage)
    action = _finish(_execute(action, work_dir, triage_data=triage),
                     work_dir, action)

    # Decisions trigger baseline_append then a findings_state rerun that
    # rewrites findings-delta.json; the repair pass must follow the rerun.
    assert action["id"] == "findings_state_rerun", action["id"]
    action = _finish(_execute(action, work_dir), work_dir, action)
    assert action["id"] == "repair_citations_delta_rerun", action["id"]
    assert "repair_citations.py" in action["cmd"][1]


def main() -> int:
    tests = [
        test_resolved_findings_repaired,
        test_diff_scope_carried_forward_repaired,
        test_repair_is_idempotent,
        test_driver_emits_post_delta_repair,
        test_driver_repairs_after_triage_rerun,
    ]
    failures = 0
    for t in tests:
        with tempfile.TemporaryDirectory() as td:
            try:
                t(Path(td))
                print(f"[PASS] {t.__name__}")
            except AssertionError as exc:
                failures += 1
                print(f"[FAIL] {t.__name__}: {exc}")
            except Exception as exc:  # noqa: BLE001
                failures += 1
                print(f"[ERROR] {t.__name__}: {exc}")
    print(f"\n{len(tests) - failures}/{len(tests)} passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
