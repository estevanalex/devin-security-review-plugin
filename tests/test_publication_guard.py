#!/usr/bin/env python3
"""Regression tests for the publication guard residual (ticket #100).

Spec item 12 (P10 residual) — the gitignore coverage guard already warns
when the review namespace or an in-repo ``--out`` is not ignored. What
remained:

1. A CONFIDENTIAL classification marker in the report header:
   ``finalize_report._insert_confidential_marker`` must insert
   ``finalize_report.CONFIDENTIAL_MARKER`` directly under the
   ``# Security Architecture Review`` title of ``00-title-and-summary.md``
   when the authored header lacks a confidential line, be idempotent, and
   honor an already-present authored marker verbatim.

2. A tracked-path / docs-site warning: ``preflight.py`` warns — never
   fails — when a prior ``security-review-*.md`` report sits on a path git
   tracks or under a docs-site root a site build would publish, and when
   ``--out`` itself points inside a docs-site root. No warning on a clean
   repo or for a report in its normal (untracked) namespace location.

Usage
-----
    python tests/test_publication_guard.py

Exit codes
----------
0   all assertions passed
1   an assertion failed
"""

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest.mock as mock
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "plugin" / "scripts"

sys.path.insert(0, str(SCRIPTS_DIR))

import finalize_report  # noqa: E402
import preflight  # noqa: E402


# ------------------------------------------------------------------ fixtures

HEADER_NO_MARKER = (
    "# Security Architecture Review - acme-api\n"
    "\n"
    "**Repository:** `/repos/acme-api`\n"
    "**Review date:** 2026-10-05\n"
    "**Commit:** `e55dd16`\n"
    "**Branch:** `main`\n"
    "**Session:** `a1b2c3d4`\n"
    "**Discovery mode:** full  ·  **Scope:** full repository\n"
    "**Plugin version:** 1.1.0\n"
    "\n"
    "## Executive Summary\n"
    "\n"
    "- **Scope.** Full review.\n"
)

HEADER_AUTHORED_MARKER = (
    "# Security Architecture Review - acme-api\n"
    "\n"
    "**Classification:** CONFIDENTIAL - authored wording kept verbatim.\n"
    "\n"
    "**Repository:** `/repos/acme-api`\n"
    "**Plugin version:** 1.1.0\n"
    "\n"
    "## Executive Summary\n"
    "\n"
    "- **Scope.** Full review.\n"
)

REPORT_NAME = "security-review-20261005-a1b2c3d4.md"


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


def _commit(repo: Path, rel: str, content: str = "x\n") -> None:
    path = repo / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    subprocess.run(["git", "add", "-A"], cwd=str(repo), check=True,
                   capture_output=True)
    subprocess.run(["git", "commit", "-q", "-m", f"add {rel}"],
                   cwd=str(repo), check=True, capture_output=True)


def _run_preflight(repo: Path, guard_home: Path,
                   extra: list[str]) -> tuple[int, dict]:
    """Run preflight.main in-process with home-directory writes redirected
    under ``guard_home`` (same redirection pattern as
    test_full_coverage.py: module constants patched for in-process uses,
    HOME/USERPROFILE patched for the hook-test subprocesses)."""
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


# ---------------------------------------------------------------------------
# 1. finalize_report._insert_confidential_marker
# ---------------------------------------------------------------------------

def test_marker_inserted_under_title() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp) / "00-title-and-summary.md"
        p.write_text(HEADER_NO_MARKER, encoding="utf-8")
        assert finalize_report._insert_confidential_marker(p) is True
        text = p.read_text(encoding="utf-8")
        assert finalize_report.CONFIDENTIAL_MARKER in text
        title_end = text.index("\n")
        marker_at = text.index(finalize_report.CONFIDENTIAL_MARKER)
        meta_at = text.index("**Repository:**")
        # Directly under the title, ahead of the metadata block.
        assert title_end < marker_at < meta_at


def test_marker_idempotent() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp) / "00-title-and-summary.md"
        p.write_text(HEADER_NO_MARKER, encoding="utf-8")
        assert finalize_report._insert_confidential_marker(p) is True
        once = p.read_text(encoding="utf-8")
        assert finalize_report._insert_confidential_marker(p) is True
        assert p.read_text(encoding="utf-8") == once
        assert once.count(finalize_report.CONFIDENTIAL_MARKER) == 1


def test_marker_authored_variant_preserved() -> None:
    """An authored header line that already marks the report CONFIDENTIAL
    satisfies the contract and is left byte-for-byte intact."""
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp) / "00-title-and-summary.md"
        p.write_text(HEADER_AUTHORED_MARKER, encoding="utf-8")
        assert finalize_report._insert_confidential_marker(p) is True
        assert p.read_text(encoding="utf-8") == HEADER_AUTHORED_MARKER


def test_marker_missing_file() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp) / "00-title-and-summary.md"
        assert finalize_report._insert_confidential_marker(p) is False


def test_marker_no_title_prepends() -> None:
    """A section file with no ``# `` title still gets the marker — at the
    top, before the first ``## `` section."""
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp) / "00-title-and-summary.md"
        p.write_text("## Executive Summary\n\n- body\n", encoding="utf-8")
        assert finalize_report._insert_confidential_marker(p) is True
        text = p.read_text(encoding="utf-8")
        assert text.startswith(finalize_report.CONFIDENTIAL_MARKER), text
        assert "## Executive Summary" in text


# ---------------------------------------------------------------------------
# 2. preflight.find_publishable_reports — unit level
# ---------------------------------------------------------------------------

def test_find_publishable_reports_tracked() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        hits = preflight.find_publishable_reports(
            repo, ["app.py", REPORT_NAME, "sub/notes.md"])
        assert hits["tracked_reports"] == [REPORT_NAME], hits
        assert hits["docs_site_reports"] == [], hits


def test_find_publishable_reports_docs_site_untracked() -> None:
    """A report on disk under a docs-site root is publishable by a site
    build even though git does not track it."""
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        docs = repo / "docs"
        docs.mkdir()
        (docs / REPORT_NAME).write_text("report\n", encoding="utf-8")
        hits = preflight.find_publishable_reports(repo, ["docs/index.md"])
        assert hits["tracked_reports"] == [], hits
        assert hits["docs_site_reports"] == [f"docs/{REPORT_NAME}"], hits


def test_find_publishable_reports_dedup() -> None:
    """A tracked report under docs/ is reported once — as tracked (the
    stronger case), not again as a docs-site hit."""
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        docs = repo / "docs"
        docs.mkdir()
        rel = f"docs/{REPORT_NAME}"
        (docs / REPORT_NAME).write_text("report\n", encoding="utf-8")
        hits = preflight.find_publishable_reports(repo, [rel])
        assert hits["tracked_reports"] == [rel], hits
        assert hits["docs_site_reports"] == [], hits


def test_find_publishable_reports_namespace_ignored() -> None:
    """A report in its normal location (.devin/sec-review/, untracked) is
    neither tracked nor on a docs-site path — no hit."""
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        ns = repo / ".devin" / "sec-review"
        ns.mkdir(parents=True)
        (ns / REPORT_NAME).write_text("report\n", encoding="utf-8")
        hits = preflight.find_publishable_reports(repo, ["app.py"])
        assert hits["tracked_reports"] == [], hits
        assert hits["docs_site_reports"] == [], hits


def test_find_publishable_reports_clean() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        hits = preflight.find_publishable_reports(repo, ["app.py"])
        assert hits["tracked_reports"] == [], hits
        assert hits["docs_site_reports"] == [], hits


# ---------------------------------------------------------------------------
# 3. preflight end-to-end — warn, never fail
# ---------------------------------------------------------------------------

def test_preflight_tracked_report_warns_not_fails() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        repo = _make_repo(Path(tmp) / "repo")
        _commit(repo, REPORT_NAME, "# old report\n")
        code, pf = _run_preflight(repo, Path(tmp) / "guard-home", [])
        assert code == 0, pf.get("errors")
        guard = pf["publication_guard"]
        assert REPORT_NAME in guard["tracked_reports"], guard
        warnings = " ".join(pf.get("warnings") or [])
        assert "tracked" in warnings and "report" in warnings, warnings
        notes = " ".join(pf.get("scope_notes") or [])
        assert REPORT_NAME in notes, notes


def test_preflight_docs_site_report_warns() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        repo = _make_repo(Path(tmp) / "repo")
        _commit(repo, "docs/index.md", "# site\n")
        # Untracked report dropped onto the docs-site path.
        (repo / "docs" / REPORT_NAME).write_text(
            "# leaked report\n", encoding="utf-8")
        code, pf = _run_preflight(repo, Path(tmp) / "guard-home", [])
        assert code == 0, pf.get("errors")
        guard = pf["publication_guard"]
        assert f"docs/{REPORT_NAME}" in guard["docs_site_reports"], guard
        warnings = " ".join(pf.get("warnings") or [])
        assert "docs-site" in warnings or "docs site" in warnings, warnings


def test_preflight_out_under_docs_root_warns() -> None:
    """--out inside a docs-site root would drop this run's report on a
    published path — warned before the report is even written."""
    with tempfile.TemporaryDirectory() as tmp:
        repo = _make_repo(Path(tmp) / "repo")
        _commit(repo, "docs/index.md", "# site\n")
        code, pf = _run_preflight(repo, Path(tmp) / "guard-home",
                                ["--out", str(repo / "docs" / "review")])
        assert code == 0, pf.get("errors")
        guard = pf["publication_guard"]
        assert guard["output_dir_docs_site"], guard
        warnings = " ".join(pf.get("warnings") or [])
        assert "docs" in warnings and "--out" in warnings, warnings


def test_preflight_clean_repo_no_warning() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        repo = _make_repo(Path(tmp) / "repo")
        code, pf = _run_preflight(repo, Path(tmp) / "guard-home", [])
        assert code == 0, pf.get("errors")
        guard = pf["publication_guard"]
        assert guard["tracked_reports"] == [], guard
        assert guard["docs_site_reports"] == [], guard
        assert not guard["output_dir_docs_site"], guard
        warnings = " ".join(pf.get("warnings") or [])
        assert "security-review-" not in warnings, warnings


def test_preflight_ns_report_no_warning() -> None:
    """A prior report in its normal gitignored namespace location —
    untracked, not a docs-site path — earns no warning."""
    with tempfile.TemporaryDirectory() as tmp:
        repo = _make_repo(Path(tmp) / "repo")
        ns = repo / ".devin" / "sec-review"
        ns.mkdir(parents=True, exist_ok=True)
        (ns / REPORT_NAME).write_text("# prior report\n", encoding="utf-8")
        _commit(repo, ".gitignore", ".devin/sec-review/\n")
        code, pf = _run_preflight(repo, Path(tmp) / "guard-home", [])
        assert code == 0, pf.get("errors")
        guard = pf["publication_guard"]
        assert guard["tracked_reports"] == [], guard
        assert guard["docs_site_reports"] == [], guard


# ---------------------------------------------------------------------------

def main() -> int:
    tests = [(name, fn) for name, fn in sorted(globals().items())
             if name.startswith("test_") and callable(fn)]
    failures = 0
    for name, fn in tests:
        try:
            fn()
            print(f"PASS {name}")
        except Exception as exc:  # noqa: BLE001 — test harness
            failures += 1
            print(f"FAIL {name}: {exc}")
    print(f"{len(tests) - failures}/{len(tests)} passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
