#!/usr/bin/env python3
"""Regression test for sec_review.py — the Phase-3 pipeline driver.

Walks the non-interactive state machine end-to-end with synthetic artifacts
(no real subagents, no real scripts executed) and asserts:

1. The action sequence is the documented pipeline order — preflight through
   cleanup to a terminal ``done`` action.
2. Driver-detected recovery (Phase 3.2): a subagent step marked done whose
   declared writes are missing emits a ``persist_subagent_output`` recovery
   action, then degrades with a note instead of stalling.
3. Starved-group handling: a group with scoped candidates and
   ``candidates_processed: 0`` gets one re-invocation; if it still processes zero candidates, the
   driver appends the ``coverage_gaps`` line itself and proceeds.
4. ``init`` refuses to overwrite an existing driver state without --force.

Usage
-----
    python tests/test_sec_review_driver.py
"""

import contextlib
import io
import json
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "plugin" / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import sec_review  # noqa: E402


def _run_cli(argv: list[str]) -> tuple[int, dict | None]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = sec_review.main(argv)
    out = buf.getvalue()
    try:
        return code, json.loads(out)
    except json.JSONDecodeError:
        return code, None


def _fake_content(path: Path, work_dir: Path) -> str:
    """Valid placeholder content for artifacts the driver later parses."""
    name = path.name
    if name == "preflight.json":
        # guard_dir/sentinel_path stand in for the real ~/.devin locations —
        # the guard probe (ticket: fail loudly when the write guard is not
        # armed) reads receipts under guard_dir and the sentinel at
        # sentinel_path, so the fake run keeps them inside the temp tree.
        return json.dumps({
            "mode": "full", "session_id": "abc12345",
            "started": "2026-09-01T10:00:00", "errors": [],
            "triage": {"derived_unit_count": 1},
            "guard_dir": str(work_dir / "guard-home"),
            "sentinel_path": str(work_dir / "sentinel-active.json"),
        })
    if name == "component-groups.json":
        # Two groups keep the walkthrough on the multi-group path; the
        # single-group fast path (Phase 6.2) is covered by its own test
        # which overwrites this file after group_components runs.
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
    if name == "findings-anchored.json" or name == "findings-aggregated.json":
        return json.dumps({"findings": []})
    if name == "threat-model-manifest.json":
        return json.dumps({"candidates_processed": 3, "coverage_gaps": []})
    if name == "repo-facts.json":
        return json.dumps({"secret_candidates": [], "high_risk_code_patterns": []})
    if name == "findings.json":
        return json.dumps({"findings": []})
    if path.suffix == ".json":
        return "{}"
    return "# section\n"


def _simulate_hook_receipt(work_dir: Path) -> None:
    """Simulate what a real write-tool call does on an armed surface: the
    PreToolUse hook fires and hook_guard.py appends a receipt under
    <guard_dir>/receipts/<session_id>.jsonl. Reads the paths back out of the
    fake preflight.json so the simulation follows the driver's own data
    flow rather than hardcoding locations."""
    try:
        pf = json.loads((work_dir / "preflight.json").read_text(
            encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return
    guard_dir = pf.get("guard_dir")
    session_id = pf.get("session_id")
    if not guard_dir or not session_id:
        return
    receipts = Path(guard_dir) / "receipts" / f"{session_id}.jsonl"
    receipts.parent.mkdir(parents=True, exist_ok=True)
    with receipts.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({
            "ts": "2026-09-01T10:00:01+00:00",
            "session_id": session_id,
            "platform_session_id": "fake-platform-session",
            "tool_name": "write",
            "decision": "allow",
            "path": "captured stdout",
        }) + "\n")


def _simulate_sentinel(work_dir: Path) -> None:
    """Simulate the sentinel preflight.py leaves behind on an armed run."""
    try:
        pf = json.loads((work_dir / "preflight.json").read_text(
            encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return
    sentinel_path = pf.get("sentinel_path")
    if not sentinel_path:
        return
    Path(sentinel_path).parent.mkdir(parents=True, exist_ok=True)
    Path(sentinel_path).write_text(json.dumps({
        "ns_dir": str(work_dir.parent),
        "work_dir": str(work_dir),
        "output_dir": str(work_dir.parent),
        "repo_path": "",
        "plugin_root": "",
        "started": datetime.now(timezone.utc).isoformat(),
        "session_id": pf.get("session_id", "abc12345"),
        "ttl_seconds": 14400,
    }), encoding="utf-8")


def _execute(action: dict, work_dir: Path,
             skip_writes: bool = False,
             simulate_guard: bool = True) -> list[tuple[str, str | None]]:
    """Simulate the orchestrator executing one action.  Returns (id, data)
    pairs — data is a JSON string to pass as ``done --data``, or None."""
    kind = action["action"]
    dones: list[tuple[str, str | None]] = []
    if kind == "run_script":
        if not skip_writes:
            for p in action["required_writes"] + action["optional_writes"]:
                pp = Path(p)
                pp.parent.mkdir(parents=True, exist_ok=True)
                pp.write_text(_fake_content(pp, work_dir), encoding="utf-8")
            if action.get("capture_stdout"):
                Path(action["capture_stdout"]).write_text(
                    "captured stdout\n", encoding="utf-8")
        if simulate_guard:
            if action["id"] == "preflight":
                _simulate_sentinel(work_dir)
            if action.get("capture_stdout"):
                # the capture_stdout write goes through the write tool, which
                # fires the PreToolUse hook on an armed surface
                _simulate_hook_receipt(work_dir)
        dones.append((action["id"], None))
    elif kind == "call_subagent":
        if not skip_writes:
            for p in action["writes"]:
                pp = Path(p)
                pp.parent.mkdir(parents=True, exist_ok=True)
                pp.write_text(_fake_content(pp, work_dir), encoding="utf-8")
            Path(action["response_path"]).write_text(
                "{}", encoding="utf-8")
        dones.append((action["id"], None))
    elif kind == "call_subagents":
        for call in action["calls"]:
            if not skip_writes:
                for p in call["writes"]:
                    pp = Path(p)
                    pp.parent.mkdir(parents=True, exist_ok=True)
                    pp.write_text(_fake_content(pp, work_dir),
                                  encoding="utf-8")
                Path(call["response_path"]).write_text(
                    "{}", encoding="utf-8")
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
        dones.append((action["id"], "{}"))
    return dones


def _finish(dones: list[tuple[str, str | None]], work_dir: Path,
            action: dict) -> tuple[int, dict]:
    for did, data in dones:
        argv = ["done", did, "--work-dir", str(work_dir), "--exit", "0"]
        if data is not None:
            data_file = work_dir / f"{did.replace(':', '_')}-answers.json"
            data_file.write_text(data, encoding="utf-8")
            argv += ["--data", f"@{data_file}"]
        code, action = _run_cli(argv)
        assert code == 0, (did, action)
    return 0, action


def test_full_walkthrough() -> None:
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td) / "repo"
        repo.mkdir()
        (repo / "app.py").write_text("print(1)\n")
        code, action = _run_cli(["init", "--repo", str(repo)])
        assert code == 0 and action["action"] == "run_script", action
        work_dir = repo / ".devin" / "sec-review" / ".work"
        assert (work_dir / "driver-state.json").is_file()

        seen: list[str] = []
        for _ in range(200):
            if action["action"] in ("done", "abort"):
                break
            seen.append(action["id"])
            dones = _execute(action, work_dir)
            # threat_qa's subagent runs qa_consolidate itself — simulate it
            if action["id"] == "threat_qa":
                (work_dir / "findings.json").write_text(
                    '{"findings": []}', encoding="utf-8")
            _, action = _finish(dones, work_dir, action)

        assert action["action"] == "done", action
        expected_order = [
            "preflight", "validate_inputs", "scout", "render_dfd",
            "scan_history", "discovery", "verify_discovery",
            "merge_dfd", "identify_assets", "seed_controls",
            "group_components", "scope_facts", "prepare_tasks",
            "threat_groups", "verify_groups", "adjudication_check",
            "merge_annotations", "aggregate", "anchor", "threat_qa",
            "repair_citations", "findings_state", "repair_citations_delta",
            "remap_ids",
            "sort_findings", "link_tenancy", "verify_consolidated",
            "coverage_list", "write_sections", "assemble",
            "validate_report", "validate_citations", "report_qa",
            "remediate", "cleanup",
        ]
        missing = [s for s in expected_order if s not in seen]
        assert not missing, f"steps never emitted: {missing}\nseen: {seen}"
        positions = [seen.index(s) for s in expected_order]
        assert positions == sorted(positions), f"out of order: {seen}"
        assert "security-review-" in action["report"]


def test_alternate_presets_route_each_specialist_profile() -> None:
    for preset, suffix in (("swe-2-medium", "-medium"), ("auto", "-auto")):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            repo.mkdir()
            (repo / "app.py").write_text("print(1)\n")
            code, action = _run_cli([
                "init", "--repo", str(repo), "--model-preset", preset])
            assert code == 0 and action["action"] == "run_script", action
            work_dir = repo / ".devin" / "sec-review" / ".work"
            profiles: set[str] = set()
            for _ in range(200):
                if action["action"] in ("done", "abort"):
                    break
                if action["action"] == "call_subagent":
                    profiles.add(action["profile"])
                elif action["action"] == "call_subagents":
                    profiles.update(call["profile"] for call in action["calls"])
                dones = _execute(action, work_dir)
                if action["id"] == "threat_qa":
                    (work_dir / "findings.json").write_text(
                        '{"findings": []}', encoding="utf-8")
                _, action = _finish(dones, work_dir, action)

            assert action["action"] == "done", action
            assert profiles == {
                f"discovery-subagent{suffix}",
                f"threat-model-subagent{suffix}",
                f"threat-model-qa-subagent{suffix}",
                f"report-qa-subagent{suffix}",
            }, (preset, profiles)


def test_missing_subagent_output_recovers_then_degrades() -> None:
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td) / "repo"
        repo.mkdir()
        _run_cli(["init", "--repo", str(repo)])
        work_dir = repo / ".devin" / "sec-review" / ".work"

        # walk to the discovery action
        action = None
        for _ in range(50):
            _, action = _run_cli(["next", "--work-dir", str(work_dir)])
            if action["id"] == "discovery":
                break
            _, action = _finish(_execute(action, work_dir), work_dir, action)
        assert action["id"] == "discovery", action

        # subagent returns but writes nothing — expect the recovery action
        _, action = _run_cli(["done", "discovery", "--work-dir",
                              str(work_dir), "--exit", "0"])
        assert action["action"] == "run_script", action
        assert action["id"] == "discovery-recover", action
        assert any("persist_subagent_output.py" in c for c in action["cmd"]), \
            action["cmd"]

        # recovery also produces nothing → degrade, note, move on
        _, action = _run_cli(["done", "discovery-recover", "--work-dir",
                              str(work_dir), "--exit", "0"])
        state = sec_review._load_state(work_dir)
        assert "discovery-degraded" in state["done"], state["done"]
        assert any("discovery" in n for n in state["notes"]), state["notes"]
        # the pipeline must keep moving (not stall on verify_discovery)
        for _ in range(10):
            if action["id"] == "merge_dfd":
                break
            _, action = _finish(_execute(action, work_dir), work_dir, action)
        assert action["id"] == "merge_dfd", action


def test_starved_group_retry_and_coverage_gap() -> None:
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td) / "repo"
        repo.mkdir()
        _run_cli(["init", "--repo", str(repo)])
        work_dir = repo / ".devin" / "sec-review" / ".work"

        action = None
        for _ in range(100):
            _, action = _run_cli(["next", "--work-dir", str(work_dir)])
            if action["action"] in ("done", "abort"):
                raise AssertionError(f"terminated early: {action}")
            if action["id"] == "threat_groups":
                break
            _, action = _finish(_execute(action, work_dir), work_dir, action)
        assert action["action"] == "call_subagents", action

        # the group returns but processed zero candidates despite scoped ones
        gdir = work_dir / "threat-groups" / "svc"
        for call in action["calls"]:
            for p in call["writes"]:
                pp = Path(p)
                pp.parent.mkdir(parents=True, exist_ok=True)
                pp.write_text(_fake_content(pp, work_dir), encoding="utf-8")
            Path(call["response_path"]).write_text("{}", encoding="utf-8")
            _, action = _run_cli(["done", call["id"], "--work-dir",
                                  str(work_dir), "--exit", "0"])
        # starve it: manifest says 0 processed, scoped facts carry candidates
        (gdir / "threat-model-manifest.json").write_text(
            '{"candidates_processed": 0}', encoding="utf-8")
        (gdir / "repo-facts-scoped.json").write_text(
            '{"secret_candidates": [{"file": "a.py"}], '
            '"high_risk_code_patterns": []}', encoding="utf-8")

        for _ in range(20):
            _, action = _run_cli(["next", "--work-dir", str(work_dir)])
            if action["id"] == "starved_retries":
                break
            _, action = _finish(_execute(action, work_dir), work_dir, action)
        assert action["id"] == "starved_retries", action
        assert action["calls"][0]["id"] == "starved-retry:svc"

        # retry still produces nothing new — driver must not loop forever
        _, action = _run_cli(["done", "starved-retry:svc", "--work-dir",
                              str(work_dir), "--exit", "0"])
        # keep the starvation inputs intact; driver appends coverage_gaps
        for _ in range(10):
            manifest = json.loads(
                (gdir / "threat-model-manifest.json").read_text())
            if manifest.get("coverage_gaps"):
                break
            if action["action"] in ("done", "abort"):
                break
            dones = _execute(action, work_dir)
            if dones:
                _, action = _finish(dones, work_dir, action)
            else:
                _, action = _run_cli(["next", "--work-dir", str(work_dir)])
        manifest = json.loads(
            (gdir / "threat-model-manifest.json").read_text())
        assert manifest.get("coverage_gaps"), manifest
        assert "zero candidates" in manifest["coverage_gaps"][0]


def test_single_group_fast_path() -> None:
    """group_count == 1 skips aggregate -> anchor -> threat_qa entirely:
    the group's own findings.json is consolidated deterministically and its
    summary copied verbatim as the threat-model section (Phase 6.2)."""
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td) / "repo"
        repo.mkdir()
        (repo / "app.py").write_text("print(1)\n")
        _run_cli(["init", "--repo", str(repo)])
        work_dir = repo / ".devin" / "sec-review" / ".work"

        seen: list[str] = []
        action = None
        for _ in range(200):
            _, action = _run_cli(["next", "--work-dir", str(work_dir)])
            if action["action"] in ("done", "abort"):
                break
            seen.append(action["id"])
            dones = _execute(action, work_dir)
            # Collapse to one group right after group_components writes the
            # default two-group file — the driver re-reads it every `next`.
            if action["id"] == "group_components":
                (work_dir / "component-groups.json").write_text(
                    json.dumps({"svc": ["component-a"]}), encoding="utf-8")
            _, action = _finish(dones, work_dir, action)

        assert "consolidate_single" in seen, seen
        assert "copy_group_summary" in seen, seen
        for skipped in ("aggregate", "anchor", "threat_qa", "qa_fallback"):
            assert skipped not in seen, f"{skipped} ran on single-group: {seen}"
        # fast path must land between merge_annotations and Step 3f
        assert seen.index("consolidate_single") > seen.index("merge_annotations")
        assert seen.index("copy_group_summary") < seen.index("repair_citations")
        assert action["action"] == "done", action

        state = sec_review._load_state(work_dir)
        for sid in ("aggregate", "anchor", "threat_qa"):
            assert state["done"][sid].get("skipped") == "single-group", \
                state["done"].get(sid)


def test_threat_group_batching() -> None:
    """More than SUBAGENT_BATCH groups are emitted as successive batched
    call_subagents actions rather than one giant parallel dispatch —
    a single 53-call action stalled a live run (a large monorepo run, 2026-09-21)."""
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td) / "repo"
        repo.mkdir()
        (repo / "app.py").write_text("print(1)\n")
        _run_cli(["init", "--repo", str(repo)])
        work_dir = repo / ".devin" / "sec-review" / ".work"

        n_groups = sec_review.SUBAGENT_BATCH + 3
        group_names = {f"group-{i:02d}": [f"component-{i:02d}"]
                       for i in range(n_groups)}
        batches: list[list[str]] = []
        notes: list[str] = []
        action = None
        for _ in range(400):
            _, action = _run_cli(["next", "--work-dir", str(work_dir)])
            if action["action"] in ("done", "abort"):
                break
            dones = _execute(action, work_dir)
            if action["id"] == "group_components":
                (work_dir / "component-groups.json").write_text(
                    json.dumps(group_names), encoding="utf-8")
            if action["action"] == "call_subagents" \
                    and action["id"] == "threat_groups":
                assert len(action["calls"]) <= sec_review.SUBAGENT_BATCH, \
                    f"batch too large: {len(action['calls'])}"
                batches.append([c["id"] for c in action["calls"]])
                notes.append(action.get("note") or "")
            # threat_qa's subagent runs qa_consolidate itself — simulate it
            if action["id"] == "threat_qa":
                (work_dir / "findings.json").write_text(
                    '{"findings": []}', encoding="utf-8")
            _, action = _finish(dones, work_dir, action)

        assert action["action"] == "done", action
        assert len(batches) == 2, f"expected 2 batches, got {batches}"
        assert len(batches[0]) == sec_review.SUBAGENT_BATCH
        assert len(batches[1]) == 3
        assert sorted(c for b in batches for c in b) == \
            sorted(f"threat-group:{n}" for n in group_names)
        assert "queued" in notes[0], notes[0]


def test_init_refuses_overwrite() -> None:
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td) / "repo"
        repo.mkdir()
        code, _ = _run_cli(["init", "--repo", str(repo)])
        assert code == 0
        code, _ = _run_cli(["init", "--repo", str(repo)])
        assert code == 2
        code, action = _run_cli(["init", "--repo", str(repo), "--force"])
        assert code == 0 and action["action"] == "run_script"


def test_run_dispatch() -> None:
    code, _ = _run_cli(["run", "nonexistent_script_xyz"])
    assert code == 2
    code, _ = _run_cli(["run", "sec_review"])
    assert code == 2


def main() -> int:
    tests = [
        test_full_walkthrough,
        test_alternate_presets_route_each_specialist_profile,
        test_missing_subagent_output_recovers_then_degrades,
        test_starved_group_retry_and_coverage_gap,
        test_single_group_fast_path,
        test_threat_group_batching,
        test_init_refuses_overwrite,
        test_run_dispatch,
    ]
    failures = 0
    for t in tests:
        try:
            t()
            print(f"[PASS] {t.__name__}")
        except AssertionError as exc:
            failures += 1
            print(f"[FAIL] {t.__name__}: {exc}")
        except Exception as exc:  # noqa: BLE001
            failures += 1
            import traceback
            traceback.print_exc()
            print(f"[ERROR] {t.__name__}: {exc}")
    print(f"\n{len(tests) - failures}/{len(tests)} passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
