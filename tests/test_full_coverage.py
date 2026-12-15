#!/usr/bin/env python3
"""Regression tests for `review --full` (explicit-request uncapping).

Asserts:

1. Mode selection — ``preflight._select_mode``'s ``forced_full`` arm
   overrides the scale thresholds back to ``full``; ``--sampled`` still
   narrows unconditionally.
2. Mutual exclusion — argparse rejects ``--sampled --full`` together on
   both ``sec_review.py init`` and ``preflight.py`` itself.
3. Preflight provenance — above the scale thresholds, ``--full`` writes
   ``mode: "full"``, ``scale_mode: "sampled"``, ``forced_full: true``, a
   warning naming the explicit request, and a scope note disclosing the
   lifted caps. Below the thresholds it still records ``forced_full`` and
   discloses the lifted caps.
4. Driver plumbing — ``init --full`` stores ``config.full`` and forwards
   ``--full`` to preflight; a run whose preflight.json carries
   ``triage.forced_full`` adds ``--no-max-commits --no-max-seconds`` to
   scan_history, ``--no-max-facts`` to scan_hygiene, and
   ``coverage: "exhaustive"`` to discovery-task.json. A bounded run gets
   none of those and ``coverage: "bounded"``.
5. ``--full`` composes with ``--since`` — diff mode still scopes
   derivation while the scans run unbounded.
6. ``prepare_threat_tasks.py --coverage`` passthrough into every task
   file, ``bounded`` by default.
7. ``scan_hygiene.py --no-max-facts`` unbounds the collector and reports
   truthful coverage metadata; ``--max-facts`` still truncates.

Usage
-----
    python tests/test_full_coverage.py
"""

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest.mock as mock
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "plugin" / "scripts"
PLUGIN_ROOT = REPO_ROOT / "plugin"

sys.path.insert(0, str(SCRIPTS_DIR))

import preflight  # noqa: E402
import scan_hygiene  # noqa: E402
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


def _make_repo(dest: Path) -> Path:
    dest.mkdir(parents=True, exist_ok=True)
    for args in (["init", "-q", "-b", "main"],
                 ["config", "user.email", "a@b.c"],
                 ["config", "user.name", "test"]):
        subprocess.run(["git", *args], cwd=str(dest), check=True,
                       capture_output=True)
    (dest / "app.py").write_text("print('hi')\n", encoding="utf-8")
    subprocess.run(["git", "add", "-A"], cwd=str(dest), check=True,
                   capture_output=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=str(dest),
                   check=True, capture_output=True)
    return dest


def _make_overscaled_repo(dest: Path) -> Path:
    """A repo whose service count alone trips SERVICE_COUNT_THRESHOLD:
    21 directories each carrying a Dockerfile → service_dirs = 21 > 20."""
    repo = _make_repo(dest)
    for i in range(21):
        d = repo / f"svc{i:02d}"
        d.mkdir()
        (d / "Dockerfile").write_text("FROM scratch\n", encoding="utf-8")
    subprocess.run(["git", "add", "-A"], cwd=str(repo), check=True,
                   capture_output=True)
    subprocess.run(["git", "commit", "-q", "-m", "services"], cwd=str(repo),
                   check=True, capture_output=True)
    return repo


# ---------------------------------------------------------------------------
# 1. _select_mode
# ---------------------------------------------------------------------------
def test_select_mode_forced_full() -> None:
    assert preflight._select_mode(0, 0, forced_full=True) == "full"
    assert preflight._select_mode(150_001, 0, forced_full=True) == "full"
    assert preflight._select_mode(0, 21, forced_full=True) == "full"
    # Thresholds still narrow when --full is absent.
    assert preflight._select_mode(150_001, 0) == "sampled"
    assert preflight._select_mode(0, 21) == "sampled"
    # --sampled still narrows unconditionally.
    assert preflight._select_mode(0, 0, forced_sampled=True) == "sampled"
    # Defence in depth: if both forces ever arrive (unreachable via the
    # CLIs — argparse rejects the pair), the cheaper mode wins.
    assert preflight._select_mode(
        0, 0, forced_sampled=True, forced_full=True) == "sampled"


# ---------------------------------------------------------------------------
# 2. Mutual exclusion
# ---------------------------------------------------------------------------
def test_init_full_sampled_mutually_exclusive() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        repo = _make_repo(Path(tmp) / "repo")
        stderr = io.StringIO()
        try:
            with contextlib.redirect_stderr(stderr):
                sec_review.main(
                    ["init", "--repo", str(repo), "--sampled", "--full"])
        except SystemExit as exc:
            assert exc.code == 2, exc.code
        else:
            raise AssertionError(
                "init accepted --sampled and --full together")


def test_preflight_full_sampled_mutually_exclusive() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        repo = _make_repo(Path(tmp) / "repo")
        proc = subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / "preflight.py"),
             "--repo", str(repo), "--sampled", "--full"],
            capture_output=True, text=True)
        assert proc.returncode == 2, proc.stdout + proc.stderr
        assert "not allowed with" in proc.stderr, proc.stderr


# ---------------------------------------------------------------------------
# 3. Preflight provenance (home-dir writes redirected into the temp tree)
# ---------------------------------------------------------------------------
def _run_preflight(repo: Path, guard_home: Path,
                   extra: list[str]) -> tuple[int, dict]:
    """Run preflight.main in-process with every home-directory write
    redirected under ``guard_home``.

    Two redirections are needed: the module constants GUARD_DIR,
    GUARD_DEST, SENTINEL and EXEC_CALLS_LOG were computed at import time
    (patch each attribute for in-process uses), and the hook-test probes
    are ``python -c`` subprocesses that resolve ``Path.home()`` on their
    own (patch HOME/USERPROFILE so those lookups also land in the temp
    tree — hence GUARD_DIR is patched to the exact
    ``<guard_home>/.devin/sec-review`` path the probes compute)."""
    guard_dir = guard_home / ".devin" / "sec-review"
    pj = guard_home / "preflight.json"
    argv = ["preflight.py", "--repo", str(repo),
            "--preflight-json", str(pj), "--skip-sentinel", *extra]
    env = {"HOME": str(guard_home), "USERPROFILE": str(guard_home)}
    with mock.patch.dict(os.environ, env), \
            mock.patch.object(preflight, "GUARD_DIR", guard_dir), \
            mock.patch.object(preflight, "GUARD_DEST",
                              guard_dir / "hook_guard.py"), \
            mock.patch.object(preflight, "SENTINEL",
                              guard_home / ".devin" /
                              "sec-review-active.json"), \
            mock.patch.object(preflight, "EXEC_CALLS_LOG",
                              guard_dir / "exec-calls.log"):
        code = preflight.main(argv)
    assert pj.is_file(), "preflight did not write --preflight-json"
    return code, json.loads(pj.read_text(encoding="utf-8"))


def test_preflight_forced_full_provenance() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        repo = _make_overscaled_repo(Path(tmp) / "repo")
        code, pf = _run_preflight(repo, Path(tmp) / "guard-home",
                                  ["--full"])
        assert code == 0, pf.get("errors")
        triage = pf["triage"]
        # The thresholds alone would sample; --full held the mode at full.
        assert triage["service_count"] > 20, triage
        assert triage["scale_mode"] == "sampled", triage
        assert triage["mode"] == "full", triage
        assert triage["forced_full"] is True, triage
        assert triage["forced_sampled"] is False, triage
        assert pf["mode"] == "full", pf["mode"]
        warnings = " ".join(pf.get("warnings") or [])
        assert "--full" in warnings, warnings
        assert "explicitly requested" in warnings, warnings
        notes = " ".join(pf.get("scope_notes") or [])
        assert "--full" in notes, notes
        assert "higher cost" in notes, notes


def test_preflight_full_below_thresholds() -> None:
    """--full on a repo that already scans full keeps mode 'full' but
    still records forced_full and discloses the lifted caps."""
    with tempfile.TemporaryDirectory() as tmp:
        repo = _make_repo(Path(tmp) / "repo")
        code, pf = _run_preflight(repo, Path(tmp) / "guard-home",
                                  ["--full"])
        assert code == 0, pf.get("errors")
        triage = pf["triage"]
        assert triage["scale_mode"] == "full", triage
        assert triage["mode"] == "full", triage
        assert triage["forced_full"] is True, triage
        notes = " ".join(pf.get("scope_notes") or [])
        assert "--full" in notes and "caps lifted" in notes, notes


def test_preflight_default_keeps_sampled_above_thresholds() -> None:
    """No --full above the thresholds → the existing sampled behavior is
    unchanged."""
    with tempfile.TemporaryDirectory() as tmp:
        repo = _make_overscaled_repo(Path(tmp) / "repo")
        code, pf = _run_preflight(repo, Path(tmp) / "guard-home", [])
        assert code == 0, pf.get("errors")
        triage = pf["triage"]
        assert triage["scale_mode"] == "sampled", triage
        assert triage["mode"] == "sampled", triage
        assert triage["forced_full"] is False, triage


# ---------------------------------------------------------------------------
# 4./5. Driver plumbing — walk the state machine to the scan steps
# ---------------------------------------------------------------------------
def _fake_content(path: Path, work_dir: Path, forced_full: bool,
                  mode: str = "full") -> str:
    name = path.name
    if name == "preflight.json":
        triage = {"derived_unit_count": 1, "mode": "full"}
        if forced_full:
            triage.update({"scale_mode": "sampled", "forced_full": True})
        data = {
            "mode": mode, "session_id": "abc12345",
            "started": "2026-09-01T10:00:00", "errors": [],
            "triage": triage,
            "guard_dir": str(work_dir / "guard-home"),
            "sentinel_path": str(work_dir / "sentinel-active.json"),
        }
        if mode == "diff":
            data["diff_scope_path"] = str(work_dir / "diff-scope.json")
        return json.dumps(data)
    if name == "repo-facts.json":
        return json.dumps(
            {"secret_candidates": [], "high_risk_code_patterns": []})
    if path.suffix == ".json":
        return "{}"
    return "# section\n"


def _simulate_sentinel(work_dir: Path) -> None:
    try:
        pf = json.loads(
            (work_dir / "preflight.json").read_text(encoding="utf-8"))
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


def _simulate_hook_receipt(work_dir: Path) -> None:
    try:
        pf = json.loads(
            (work_dir / "preflight.json").read_text(encoding="utf-8"))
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


def _walk_to(work_dir: Path, first_action: dict, stop_id: str,
             forced_full: bool, mode: str = "full") -> dict:
    """Simulate the orchestrator executing run_script actions (writing the
    declared artifacts with fake content) until the action named
    ``stop_id`` is emitted, then return that action."""
    action = first_action
    for _ in range(20):
        if action["action"] in ("done", "abort"):
            raise AssertionError(f"pipeline ended before {stop_id}: {action}")
        if action["id"] == stop_id:
            return action
        assert action["action"] == "run_script", (
            f"unexpected {action['action']} action before {stop_id}")
        for p in action["required_writes"] + action["optional_writes"]:
            pp = Path(p)
            pp.parent.mkdir(parents=True, exist_ok=True)
            pp.write_text(_fake_content(pp, work_dir, forced_full, mode),
                          encoding="utf-8")
        if action.get("capture_stdout"):
            Path(action["capture_stdout"]).write_text(
                "captured stdout\n", encoding="utf-8")
        if action["id"] == "preflight":
            _simulate_sentinel(work_dir)
            if mode == "diff":
                # preflight writes diff-scope.json for real --since runs;
                # it is not one of the action's declared writes, so the
                # simulation drops it next to the fake preflight.json.
                (work_dir / "diff-scope.json").write_text(json.dumps({
                    "basis_sha": "deadbeef",
                    "changed_files": ["app.py"],
                }), encoding="utf-8")
        if action.get("capture_stdout"):
            _simulate_hook_receipt(work_dir)
        code, action = _run_cli(
            ["done", action["id"], "--work-dir", str(work_dir),
             "--exit", "0"])
        assert code == 0, (stop_id, action)
    raise AssertionError(f"never reached {stop_id}")


def _scan_pipeline_actions(forced_full: bool, since: bool = False):
    """init a run (with --full when forced_full), then walk the state
    machine and capture the init, scan_history, scan_hygiene and
    discovery actions plus the written discovery-task.json."""
    tmp = tempfile.TemporaryDirectory()
    repo = _make_repo(Path(tmp.name) / "repo")
    argv = ["init", "--repo", str(repo)]
    if forced_full:
        argv.append("--full")
    if since:
        argv += ["--since", "HEAD"]
    code, action = _run_cli(argv)
    assert code == 0 and action["action"] == "run_script", action
    init_action = action
    work_dir = repo / ".devin" / "sec-review" / ".work"
    mode = "diff" if since else "full"

    history = _walk_to(work_dir, action, "scan_history", forced_full,
                       mode)
    code, action = _run_cli(
        ["done", "scan_history", "--work-dir", str(work_dir),
         "--exit", "0"])
    assert code == 0
    hygiene = _walk_to(work_dir, action, "scan_hygiene", forced_full,
                       mode)
    code, action = _run_cli(
        ["done", "scan_hygiene", "--work-dir", str(work_dir),
         "--exit", "0"])
    assert code == 0
    discovery = _walk_to(work_dir, action, "discovery", forced_full,
                         mode)
    task = json.loads(
        (work_dir / "discovery-task.json").read_text(encoding="utf-8"))
    return tmp, init_action, history, hygiene, discovery, task, work_dir


def test_init_plumbs_full() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        repo = _make_repo(Path(tmp) / "repo")
        code, action = _run_cli(["init", "--repo", str(repo), "--full"])
        assert code == 0 and action["action"] == "run_script", action
        cmd = action["cmd"]
        assert "--full" in cmd, cmd
        assert "--sampled" not in cmd, cmd
        state = json.loads(
            (repo / ".devin" / "sec-review" / ".work" /
             "driver-state.json").read_text(encoding="utf-8"))
        assert state["config"]["full"] is True, state["config"]
        assert state["config"]["sampled"] is False, state["config"]


def test_init_default_forwards_neither_flag() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        repo = _make_repo(Path(tmp) / "repo")
        code, action = _run_cli(["init", "--repo", str(repo)])
        assert code == 0
        cmd = action["cmd"]
        assert "--full" not in cmd and "--sampled" not in cmd, cmd
        state = json.loads(
            (repo / ".devin" / "sec-review" / ".work" /
             "driver-state.json").read_text(encoding="utf-8"))
        assert state["config"]["full"] is False, state["config"]


def test_forced_full_lifts_scan_caps() -> None:
    tmp, init, history, hygiene, discovery, task, work_dir = (
        _scan_pipeline_actions(forced_full=True))
    with tmp:
        hcmd = " ".join(history["cmd"])
        assert "--no-max-commits" in hcmd, hcmd
        assert "--no-max-seconds" in hcmd, hcmd
        assert "--no-max-facts" in " ".join(hygiene["cmd"]), hygiene["cmd"]
        assert task["coverage"] == "exhaustive", task


def test_bounded_run_keeps_scan_caps() -> None:
    tmp, init, history, hygiene, discovery, task, work_dir = (
        _scan_pipeline_actions(forced_full=False))
    with tmp:
        hcmd = " ".join(history["cmd"])
        assert "--no-max-commits" not in hcmd, hcmd
        assert "--no-max-seconds" not in hcmd, hcmd
        assert "--no-max-facts" not in " ".join(hygiene["cmd"]), \
            hygiene["cmd"]
        assert task["coverage"] == "bounded", task


def test_full_composes_with_since() -> None:
    """--full + --since: the scans still run unbounded (coverage lifted)
    while mode 'diff' keeps new-finding derivation scoped to the diff —
    the task file carries both facts."""
    tmp, init, history, hygiene, discovery, task, work_dir = (
        _scan_pipeline_actions(forced_full=True, since=True))
    with tmp:
        icmd = " ".join(init["cmd"])
        assert "--full" in icmd and "--since" in icmd, icmd
        hcmd = " ".join(history["cmd"])
        assert "--no-max-commits" in hcmd, hcmd
        assert "--no-max-seconds" in hcmd, hcmd
        assert task["coverage"] == "exhaustive", task
        assert task["diff_scope_path"], task


# ---------------------------------------------------------------------------
# 6. prepare_threat_tasks --coverage passthrough
# ---------------------------------------------------------------------------
def _run_prepare_tasks(work: Path, repo: Path, out: Path,
                       extra: list[str],
                       discovery_manifest: dict | None = None) -> dict:
    for name in ("arch-graph.json", "repo-index.json",
                 "repo-facts.json"):
        (work / name).write_text("{}", encoding="utf-8")
    (work / "discovery-manifest.json").write_text(
        json.dumps(discovery_manifest or {}), encoding="utf-8")
    (work / "component-groups.json").write_text(
        json.dumps({"svc": ["comp-a"]}), encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, str(SCRIPTS_DIR / "prepare_threat_tasks.py"),
         "--work-dir", str(work), "--repo", str(repo),
         "--plugin-root", str(PLUGIN_ROOT),
         "--arch-graph", str(work / "arch-graph.json"),
         "--component-groups", str(work / "component-groups.json"),
         "--discovery-manifest", str(work / "discovery-manifest.json"),
         "--repo-index", str(work / "repo-index.json"),
         "--repo-facts", str(work / "repo-facts.json"),
         "--output-dir", str(out), "--no-use-scoped-graph", *extra],
        capture_output=True, text=True)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    task_path = work / "threat-groups" / "svc" / "threat-model-task.json"
    assert task_path.is_file(), f"no task file written: {proc.stdout}"
    return json.loads(task_path.read_text(encoding="utf-8"))


def test_prepare_tasks_coverage_passthrough() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        work, repo, out = root / "work", root / "repo", root / "out"
        for d in (work, repo, out):
            d.mkdir()
        task = _run_prepare_tasks(work, repo, out,
                                  ["--coverage", "exhaustive"])
        assert task["coverage"] == "exhaustive", task


def test_prepare_tasks_coverage_defaults_bounded() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        work, repo, out = root / "work", root / "repo", root / "out"
        for d in (work, repo, out):
            d.mkdir()
        task = _run_prepare_tasks(work, repo, out, [])
        assert task["coverage"] == "bounded", task


def test_prepare_tasks_canonical_flow_ids() -> None:
    """D3 prompt-side pin: every task file carries the discovery
    manifest's canonical flows[] id list so the group's
    flow_checks[].flow_id values are drawn verbatim from it."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        work, repo, out = root / "work", root / "repo", root / "out"
        for d in (work, repo, out):
            d.mkdir()
        manifest = {
            "flows": [
                {"flow_id": "F1", "category": "Authentication"},
                {"flow_id": "F2", "category": "CRUD"},
                {"flow_id": "F10", "category": "Webhooks (inbound)"},
                # Duplicate id -- deduped once, order preserved.
                {"flow_id": "F2", "category": "CRUD"},
                # Legacy 'id' alias is normalized by verify_manifest;
                # tolerate it here too.
                {"id": "F3", "category": "CRUD"},
                # A flow with no id at all contributes nothing.
                {"category": "CRUD"},
            ],
        }
        task = _run_prepare_tasks(work, repo, out, [],
                                  discovery_manifest=manifest)
        assert task["canonical_flow_ids"] == ["F1", "F2", "F10", "F3"], task


def test_prepare_tasks_canonical_flow_ids_empty() -> None:
    """A discovery manifest with no flows[] still emits the field — the
    pin is vacuous, never absent."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        work, repo, out = root / "work", root / "repo", root / "out"
        for d in (work, repo, out):
            d.mkdir()
        task = _run_prepare_tasks(work, repo, out, [])
        assert task["canonical_flow_ids"] == [], task


# ---------------------------------------------------------------------------
# 7. scan_hygiene --no-max-facts
# ---------------------------------------------------------------------------
def _env_repo(dest: Path, secrets: int = 10) -> Path:
    """.env.example with `secrets` assignable secret literals — enough
    env_hygiene facts to exceed a small --max-facts cap."""
    dest.mkdir(parents=True, exist_ok=True)
    lines = [f"API_KEY_{i:03d}=deadbeef{i:04d}" for i in range(secrets)]
    (dest / ".env.example").write_text("\n".join(lines) + "\n",
                                       encoding="utf-8")
    return dest


def _run_hygiene(repo: Path, work: Path,
                 extra: list[str]) -> dict:
    proc = subprocess.run(
        [sys.executable, str(SCRIPTS_DIR / "scan_hygiene.py"),
         "--repo", str(repo), "--work-dir", str(work), *extra],
        capture_output=True, text=True)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    return json.loads(
        (work / "hygiene-facts.json").read_text(encoding="utf-8"))


def test_hygiene_no_max_facts_unbounds_collector() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        repo = _env_repo(root / "repo")

        capped = _run_hygiene(repo, root / "w-capped", ["--max-facts", "5"])
        assert capped["coverage"]["facts_truncated"] is True, \
            capped["coverage"]
        assert len(capped["facts"]) == 5, capped["coverage"]
        assert capped["coverage"]["max_facts"] == 5, capped["coverage"]

        uncapped = _run_hygiene(repo, root / "w-full",
                                ["--no-max-facts"])
        assert uncapped["coverage"]["facts_truncated"] is False, \
            uncapped["coverage"]
        assert uncapped["coverage"]["max_facts"] is None, \
            uncapped["coverage"]
        assert len(uncapped["facts"]) > 5, uncapped["coverage"]
        assert (len(uncapped["facts"])
                == uncapped["coverage"]["facts_total"]), \
            uncapped["coverage"]

        default = _run_hygiene(repo, root / "w-default", [])
        assert default["coverage"]["max_facts"] == 800, \
            default["coverage"]
        assert default["coverage"]["facts_truncated"] is False, \
            default["coverage"]


if __name__ == "__main__":
    failures = 0
    for name, fn in sorted(list(globals().items())):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                print(f"PASS {name}")
            except Exception as exc:  # noqa: BLE001
                failures += 1
                print(f"FAIL {name}: {exc}")
    sys.exit(1 if failures else 0)
