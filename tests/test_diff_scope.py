#!/usr/bin/env python3
"""Regression tests for `review --since` (diff-scoped review, OUT-16/OUT-18).

Asserts:

1. Basis resolution — an explicit `--since <ref>` wins and resolves to the
   merge-base of that ref and HEAD; a bare `--since` resolves the merge-base
   against the configured upstream; and an unresolvable basis (no upstream,
   or a bogus ref) fails with a clear error rather than silently running
   full.
2. The `diff-scope.json` artifact shape written by preflight.
3. Group scoping — group_components.py drops a group only when every member
   provably misses the changed-file set, and discloses the exclusion back
   into diff-scope.json.
4. Findings state — under `--diff-scope`, a candidate anchored entirely
   outside the diff is not emitted as New, previous findings outside the
   diff carry forward instead of resolving, and the emitted findings.json
   carries `review.mode: "diff"` with no new schema fields.
5. Driver plumbing — `sec_review.py init --since` stores the flag and
   forwards it to preflight.

Usage
-----
    python tests/test_diff_scope.py
"""

import contextlib
import io
import json
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "plugin" / "scripts"

sys.path.insert(0, str(SCRIPTS_DIR))

import findings_state  # noqa: E402
import preflight  # noqa: E402
import sec_review  # noqa: E402


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True, text=True,
    )
    assert proc.returncode == 0, f"git {' '.join(args)} failed: {proc.stderr}"
    return proc


def _sha(repo: Path, ref: str = "HEAD") -> str:
    return _git(repo, "rev-parse", ref).stdout.strip()


def make_repo(dest: Path) -> Path:
    """Two commits: A adds src/api/orders.py, B adds docs/readme.md."""
    dest.mkdir(parents=True, exist_ok=True)
    _git(dest, "init", "-q", "-b", "main")
    _git(dest, "config", "user.email", "a@b.c")
    _git(dest, "config", "user.name", "test")
    (dest / "src" / "api").mkdir(parents=True)
    (dest / "src" / "api" / "orders.py").write_text("# orders\n", encoding="utf-8")
    _git(dest, "add", "-A")
    _git(dest, "commit", "-q", "-m", "add orders")
    _git(dest, "tag", "v0")
    (dest / "docs").mkdir()
    (dest / "docs" / "readme.md").write_text("# readme\n", encoding="utf-8")
    _git(dest, "add", "-A")
    _git(dest, "commit", "-q", "-m", "add docs")
    return dest


def _run(script: str, args: list) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(SCRIPTS_DIR / script), *args],
        capture_output=True, text=True,
    )


def _finding(reference: str, defect_class: str, component: str) -> dict:
    return {
        "id": "SR-PENDING-x",
        "title": f"Finding at {reference}",
        "component": component,
        "defect_class": defect_class,
        "evidence": [{"reference": reference}],
        "risk_rating": "High",
    }


def test_explicit_ref_wins() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        repo = make_repo(Path(tmp) / "repo")
        basis = preflight._resolve_diff_basis(str(repo), "v0")
        assert "error" not in basis, basis
        assert basis["since_ref"] == "v0", basis
        assert basis["basis_ref"] == "v0", basis
        # v0 is an ancestor of HEAD, so the merge-base is the tag commit.
        assert basis["basis_sha"] == _sha(repo, "v0"), basis
        assert basis["basis_short_sha"], basis
        assert basis["upstream"] is None, basis


def test_merge_base_default() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        repo = make_repo(Path(tmp) / "repo")
        # A local branch pinned at the first commit stands in for upstream;
        # --set-upstream-to works on local refs with no network involved.
        _git(repo, "branch", "release-base", "v0")
        _git(repo, "branch", "--set-upstream-to=release-base")
        basis = preflight._resolve_diff_basis(str(repo), None)
        assert "error" not in basis, basis
        assert basis["upstream"] == "release-base", basis
        assert basis["basis_ref"] == "release-base", basis
        assert basis["basis_sha"] == _sha(repo, "v0"), basis


def test_unresolvable_basis_fails_cleanly() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        repo = make_repo(Path(tmp) / "repo")
        basis = preflight._resolve_diff_basis(str(repo), None)
        assert "error" in basis, basis
        assert "upstream" in basis["error"], basis["error"]
        bogus = preflight._resolve_diff_basis(str(repo), "nosuchref")
        assert "error" in bogus, bogus
        assert "does not resolve" in bogus["error"], bogus["error"]


def test_diff_scope_artefact_shape() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        work_dir = Path(tmp) / "work"
        work_dir.mkdir()
        basis = {
            "since_ref": "v0",
            "basis_ref": "v0",
            "basis_sha": "a" * 40,
            "basis_short_sha": "aaaaaaa",
            "upstream": None,
        }
        path = preflight.write_diff_scope(
            work_dir, basis, ["src/api/orders.py"], "bbbbbbb")
        doc = json.loads(path.read_text(encoding="utf-8"))
        assert doc["mode"] == "diff", doc
        assert doc["basis_ref"] == "v0", doc
        assert doc["basis_sha"] == "a" * 40, doc
        assert doc["basis_short_sha"] == "aaaaaaa", doc
        assert doc["since_ref"] == "v0", doc
        assert doc["changed_files"] == ["src/api/orders.py"], doc
        assert doc["changed_file_count"] == 1, doc
        assert doc["head_sha"] == "bbbbbbb", doc


def test_group_components_scopes_groups() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        manifest = root / "discovery-manifest.json"
        manifest.write_text(json.dumps({
            "components": [
                {"name": "Orders API", "service": "core", "type": "api",
                 "root_path": "src/api"},
                {"name": "User Docs", "service": "docs", "type": "docs",
                 "root_path": "docs"},
                {"name": "Mystery Box", "type": "other"},
            ]
        }), encoding="utf-8")
        scope = root / "diff-scope.json"
        scope.write_text(json.dumps({
            "mode": "diff",
            "basis_ref": "v0",
            "basis_sha": "a" * 40,
            "basis_short_sha": "aaaaaaa",
            "changed_files": ["src/api/orders.py"],
            "changed_file_count": 1,
        }), encoding="utf-8")
        out = root / "component-groups.json"
        proc = _run("group_components.py", [
            "--manifest", str(manifest), "--out", str(out),
            "--diff-scope", str(scope)])
        assert proc.returncode == 0, proc.stderr
        groups = json.loads(out.read_text(encoding="utf-8"))
        names = {n for members in groups.values() for n in members}
        # Orders API intersects; Mystery Box has no root_path so it
        # conservatively stays in scope; User Docs is provably outside.
        assert "Orders API" in names, groups
        assert "Mystery Box" in names, groups
        assert "User Docs" not in names, groups
        doc = json.loads(scope.read_text(encoding="utf-8"))
        excluded = doc["groups"]["excluded"]
        assert len(excluded) == 1, doc
        assert next(iter(excluded.values()))["components"] == ["User Docs"]
        in_scope = doc["groups"]["in_scope"]
        api_group = next(v for v in in_scope.values()
                         if v["changed_components"] == ["Orders API"])
        assert api_group["changed_files"] == ["src/api/orders.py"], api_group
        assert any("Mystery Box" in v["unscoped_components"]
                   for v in in_scope.values()), in_scope
        assert doc["excluded_components"] == ["User Docs"], doc
        assert doc["excluded_component_count"] == 1, doc


def test_prepare_threat_tasks_embeds_diff_scope() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        work = root / "work"
        work.mkdir()
        for name in ("arch-graph.json", "discovery-manifest.json",
                     "repo-index.json", "repo-facts.json"):
            (work / name).write_text("{}", encoding="utf-8")
        groups = root / "component-groups.json"
        groups.write_text(json.dumps({"core__api": ["Orders API"]}),
                          encoding="utf-8")
        scope = root / "diff-scope.json"
        scope.write_text(json.dumps({
            "mode": "diff",
            "basis_ref": "v0",
            "basis_sha": "a" * 40,
            "basis_short_sha": "aaaaaaa",
            "changed_files": ["src/api/orders.py"],
            "groups": {"in_scope": {
                "core__api": {
                    "changed_components": ["Orders API"],
                    "unscoped_components": [],
                    "changed_files": ["src/api/orders.py"],
                }}, "excluded": {}},
        }), encoding="utf-8")
        proc = _run("prepare_threat_tasks.py", [
            "--work-dir", str(work), "--repo", str(root),
            "--plugin-root", str(REPO_ROOT / "plugin"),
            "--arch-graph", str(work / "arch-graph.json"),
            "--component-groups", str(groups),
            "--discovery-manifest", str(work / "discovery-manifest.json"),
            "--repo-index", str(work / "repo-index.json"),
            "--repo-facts", str(work / "repo-facts.json"),
            "--output-dir", str(root / "out"),
            "--no-use-scoped-graph",
            "--diff-scope", str(scope)])
        assert proc.returncode == 0, proc.stderr
        task = json.loads(
            (work / "threat-groups" / "core__api" / "threat-model-task.json")
            .read_text(encoding="utf-8"))
        assert task["diff_scope"]["basis_ref"] == "v0", task
        assert task["diff_scope"]["basis_sha"] == "a" * 40, task
        assert task["diff_scope"]["changed_components"] == ["Orders API"], task
        assert task["diff_scope"]["changed_files"] == ["src/api/orders.py"], task


def test_findings_state_diff_mode() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        scope = root / "diff-scope.json"
        scope.write_text(json.dumps({
            "mode": "diff",
            "basis_ref": "v0",
            "basis_sha": "a" * 40,
            "basis_short_sha": "aaaaaaa",
            "changed_files": ["src/api/orders.py"],
            "changed_file_count": 1,
        }), encoding="utf-8")
        preflight_json = root / "preflight.json"
        preflight_json.write_text(json.dumps({
            "mode": "diff",
            "repo_path": str(root / "repo"),
            "plugin_version": "0.1.0",
            "head_sha": "bbbbbbb",
            "session_id": "deadbeef",
        }), encoding="utf-8")
        current = root / "findings.json"
        current.write_text(json.dumps({
            "findings": [
                _finding("src/api/orders.py:10", "missing-tenant-predicate",
                         "Orders API"),
                _finding("docs/readme.md:5", "sql-injection-sink", "User Docs"),
            ]
        }), encoding="utf-8")
        previous = root / "previous.json"
        # In-diff but not re-derived this run -> not-observed (issue #68:
        # absence alone is not remediation). A different defect class on the
        # same file keeps its content-hash ID distinct, and the current
        # register shares no STRIDE letter or defect family with it, so no
        # successor link is fabricated.
        prev_in = _finding("src/api/orders.py:1", "sql-injection-sink",
                           "Orders API")
        prev_in["id"] = "SR-1111111111"
        prev_in["status"] = "Persisting"
        # Out-of-diff and not re-derived -> carried forward, never Resolved.
        prev_out = _finding("src/legacy/old.py:3", "missing-tenant-predicate",
                            "Legacy")
        prev_out["id"] = "SR-2222222222"
        prev_out["status"] = "Persisting"
        previous.write_text(json.dumps({"findings": [prev_in, prev_out]}),
                            encoding="utf-8")
        out = root / "findings-delta.json"
        proc = _run("findings_state.py", [
            "--findings", str(current), "--previous", str(previous),
            "--preflight", str(preflight_json),
            "--diff-scope", str(scope), "--out", str(out)])
        assert proc.returncode == 0, proc.stderr
        data = json.loads(out.read_text(encoding="utf-8"))

        # Mode disclosure, and no fields beyond the schema's review block.
        assert data["review"]["mode"] == "diff", data["review"]
        schema = json.loads((REPO_ROOT / "plugin" / "references"
                             / "findings-schema.json").read_text("utf-8"))
        allowed = set(schema["properties"]["review"]["properties"])
        assert set(data["review"]) <= allowed, set(data["review"]) - allowed

        by_title = {f["title"]: f for f in data["findings"]}
        in_diff = by_title["Finding at src/api/orders.py:10"]
        assert in_diff["status"] == "New", in_diff
        assert "Finding at docs/readme.md:5" not in by_title, by_title
        carried = by_title["Finding at src/legacy/old.py:3"]
        assert carried["status"] == "Persisting", carried
        assert carried["id"] == "SR-2222222222", carried
        absent = [f for f in data["resolved_findings"]
                  if f["title"] == "Finding at src/api/orders.py:1"]
        assert len(absent) == 1, absent
        assert absent[0]["resolution_kind"] == "not-observed", absent[0]
        assert absent[0]["unobserved_runs"] == 1, absent[0]
        assert data["delta_summary"]["new"] == 1, data["delta_summary"]
        assert data["delta_summary"]["persisting"] == 1, data["delta_summary"]
        assert data["delta_summary"]["resolved"] == 0, data["delta_summary"]
        assert data["delta_summary"]["not_observed"] == 1, data["delta_summary"]

        doc = json.loads(scope.read_text(encoding="utf-8"))
        excluded = doc["new_findings_excluded"]
        assert [e["title"] for e in excluded] == [
            "Finding at docs/readme.md:5"], excluded
        assert doc["carried_forward_ids"] == ["SR-2222222222"], doc


def test_driver_init_plumbs_since() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        repo = make_repo(Path(tmp) / "repo")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = sec_review.main(
                ["init", "--repo", str(repo), "--since", "v0"])
        assert rc == 0, rc
        action = json.loads(buf.getvalue())
        assert action["action"] == "run_script", action
        cmd = action["cmd"]
        i = cmd.index("--since")
        assert cmd[i + 1] == "v0", cmd
        state = json.loads(
            (repo / ".devin" / "sec-review" / ".work" / "driver-state.json")
            .read_text(encoding="utf-8"))
        assert state["config"]["since"] == "v0", state["config"]

    with tempfile.TemporaryDirectory() as tmp:
        repo = make_repo(Path(tmp) / "repo")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = sec_review.main(["init", "--repo", str(repo), "--since"])
        assert rc == 0, rc
        action = json.loads(buf.getvalue())
        cmd = action["cmd"]
        i = cmd.index("--since")
        assert cmd[i + 1] == "", cmd  # bare --since -> upstream merge-base
        state = json.loads(
            (repo / ".devin" / "sec-review" / ".work" / "driver-state.json")
            .read_text(encoding="utf-8"))
        assert state["config"]["since"] == "", state["config"]


def main() -> int:
    tests = [
        test_explicit_ref_wins,
        test_merge_base_default,
        test_unresolvable_basis_fails_cleanly,
        test_diff_scope_artefact_shape,
        test_group_components_scopes_groups,
        test_prepare_threat_tasks_embeds_diff_scope,
        test_findings_state_diff_mode,
        test_driver_init_plumbs_since,
    ]
    for test in tests:
        try:
            test()
        except AssertionError as exc:
            print(f"FAILED: {test.__name__}: {exc}", file=sys.stderr)
            return 1
        except Exception as exc:  # noqa: BLE001 - surface unexpected failure as a test failure
            print(f"ERROR: {test.__name__}: {exc!r}", file=sys.stderr)
            return 1
        print(f"passed: {test.__name__}")
    print("OK: diff-scope smoke test passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
