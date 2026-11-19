#!/usr/bin/env python3
"""Regression tests for mode-scoped corpus evaluation (diff + sampled).

Covers the evaluation-harness machinery added for gated diff/sampled review
modes:

1. ``tools/evaluate.py`` mode assertions — a diff-mode findings.json is
   scored against its sibling ``diff-scope.json`` / ``previous-findings.json``
   / report: basis ref+SHA disclosure, excluded-component disclosure,
   carry-forward-instead-of-resolve for out-of-diff previous findings, no
   New findings anchored outside the diff, and diff-scoped recall. A
   sampled-mode run asserts ``review.mode == 'sampled'`` plus the report's
   ``Discovery mode: sampled`` disclosure. Full-mode scoring is unchanged.
2. ``tools/prepare_diff_basis.py`` — the synthetic ``--since`` basis: picks
   the deterministic changed-file set, commits a whitespace-only change and
   tags the pre-change HEAD.
3. ``preflight.py --sampled`` / ``sec_review.py init --sampled`` — forced
   sampled mode plumbing.
4. ``evaluation/baseline.json`` mode-scoped entries exist as pending
   markers — never fabricated scores.

Fixtures reuse the real ``python-fastapi`` corpus ground truth (4 must_find
across app/auth.py, app/webhooks.py, requirements.txt, app/orders.py; 1
must_not_find; budget max_total_findings=10) so matching semantics are the
production ones.

Usage
-----
    python tests/test_evaluate_modes.py
"""

import contextlib
import io
import json
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = REPO_ROOT / "tools"
SCRIPTS_DIR = REPO_ROOT / "plugin" / "scripts"
EVALUATE = TOOLS_DIR / "evaluate.py"
PREPARE_DIFF = TOOLS_DIR / "prepare_diff_basis.py"
BASELINE = REPO_ROOT / "evaluation" / "baseline.json"

sys.path.insert(0, str(SCRIPTS_DIR))
sys.path.insert(0, str(TOOLS_DIR))

import evaluate  # noqa: E402
import preflight  # noqa: E402
import sec_review  # noqa: E402

CORPUS = "python-fastapi"
# MF-1 app/auth.py, MF-2 app/webhooks.py land inside the diff;
# MF-3 requirements.txt, MF-4 app/orders.py sit outside it.
CHANGED = ["app/auth.py", "app/webhooks.py"]
BASIS_SHA = "0123456789abcdef0123456789abcdef01234567"
HEAD_SHA = "89abcdef0123456789abcdef0123456789abcdef"


def _f(fid: str, ref: str, dc: str, status: str = "New",
       title: str | None = None, risk: str = "High") -> dict:
    return {
        "id": fid,
        "title": title or f"Finding {fid}",
        "defect_class": dc,
        "evidence": [{"reference": ref}],
        "status": status,
        "risk_rating": risk,
        "component": "api",
    }


def _findings_doc(findings: list, resolved: list | None = None,
                  mode: str = "diff", is_rerun: bool = True) -> dict:
    return {
        "schema_version": "3.0",
        "review": {"mode": mode, "repo_name": CORPUS},
        "findings": findings,
        "resolved_findings": resolved or [],
        "delta_summary": {"is_rerun": is_rerun},
    }


def _diff_scope(changed=None, excluded=None, excluded_components=None,
                excluded_count=None, carried=None, excluded_cands=None,
                **overrides) -> dict:
    changed = CHANGED if changed is None else changed
    if excluded is None:
        excluded = {"g2": {"components": ["Docs", "Batch"],
                           "reason": "no component intersects the diff scope"}}
    if excluded_components is None:
        excluded_components = ["Docs", "Batch"]
    if excluded_count is None:
        excluded_count = len(excluded_components)
    doc = {
        "mode": "diff",
        "since_ref": "eval-diff-basis",
        "basis_ref": "eval-diff-basis",
        "basis_sha": BASIS_SHA,
        "basis_short_sha": "aaaaaaa",
        "upstream": None,
        "head_sha": HEAD_SHA,
        "changed_file_count": len(changed),
        "changed_files": list(changed),
        "groups": {
            "in_scope": {"g1": {"changed_components": ["API"],
                                "unscoped_components": [],
                                "changed_files": list(changed)}},
            "excluded": excluded,
        },
        "excluded_components": excluded_components,
        "excluded_component_count": excluded_count,
        "carried_forward_ids": carried or [],
        "new_findings_excluded": excluded_cands or [],
    }
    doc.update(overrides)
    return doc


def _previous(findings: list) -> dict:
    return {"findings": findings}


def _report_diff(sha: str = "aaaaaaa") -> str:
    return (
        "# Security Architecture Review\n\n"
        "**Discovery mode:** diff  ·  **Scope:** changed files since "
        "`eval-diff-basis` (`" + sha + "`)\n\n"
        "## Scope and Context\n\n"
        "### Diff Scope\n\n"
        "- Basis ref: `eval-diff-basis`\n"
        f"- Basis SHA: {BASIS_SHA}\n"
        "- Changed files: 2\n"
        "- Excluded components: 2\n"
    )


def _report_sampled() -> str:
    return (
        "# Security Architecture Review\n\n"
        "**Discovery mode:** sampled  ·  **Scope:** sampled coverage\n\n"
        "## Scope and Context\n"
    )


# The realistic diff-run register: two genuinely new in-diff findings, three
# carried-forward out-of-diff findings, one in-diff resolution.
DIFF_FINDINGS = [
    _f("SR-mf1", "app/auth.py:61", "caller-controlled-entitlement", "New"),
    _f("SR-mf2", "app/webhooks.py:30", "unverified-webhook", "New"),
    _f("SR-old-docs", "docs/guide.py:12", "missing-rate-limit", "Persisting"),
    _f("SR-old-orders", "app/orders.py:44", "missing-tenant-predicate",
       "Persisting"),
    _f("SR-mf3prev", "requirements.txt:5", "dependency-confusion-exposure",
       "Persisting"),
]
DIFF_RESOLVED = [
    _f("SR-old-auth", "app/auth.py:20", "weak-secret", "Resolved"),
]
DIFF_PREVIOUS = _previous([
    _f("SR-old-docs", "docs/guide.py:12", "missing-rate-limit", "Persisting"),
    _f("SR-old-orders", "app/orders.py:44", "missing-tenant-predicate",
       "Persisting"),
    _f("SR-mf3prev", "requirements.txt:5", "dependency-confusion-exposure",
       "Persisting"),
    _f("SR-old-auth", "app/auth.py:20", "weak-secret", "New"),
])
DIFF_SCOPE = _diff_scope(
    carried=["SR-old-docs", "SR-old-orders", "SR-mf3prev"],
    excluded_cands=[{"id": "SR-excluded", "title": "Outside-diff candidate"}],
)


def _diff_data(findings=None, resolved=None, mode="diff") -> dict:
    return _findings_doc(
        DIFF_FINDINGS if findings is None else findings,
        DIFF_RESOLVED if resolved is None else resolved,
        mode=mode,
    )


def _mode_check(result: evaluate.ScoreResult, name: str) -> dict | None:
    return next((c for c in result.mode_checks if c["name"] == name), None)


# ---------------------------------------------------------------------------
# Diff-mode scoring
# ---------------------------------------------------------------------------
def test_diff_happy_path() -> None:
    result = evaluate.score(
        CORPUS, _diff_data(), diff_scope=DIFF_SCOPE,
        previous=DIFF_PREVIOUS, report_text=_report_diff())
    assert result.mode == "diff", result.mode
    # MF-1/MF-2 in scope and found; MF-3/MF-4 outside the diff — unscored.
    assert result.recall_total == 2 and result.recall_passed == 2, (
        result.recall_total, result.recall_passed)
    assert {m["id"] for m in result.recall_out_of_scope} == {"MF-3", "MF-4"}, \
        result.recall_out_of_scope
    assert result.hard_gate_passed(), [
        c for c in result.mode_checks if not c["ok"]]
    for name in ("review.mode", "diff_scope.artifact", "diff_scope.basis",
                 "diff_scope.excluded_components",
                 "diff_scope.carry_forward",
                 "diff_scope.no_new_outside_diff",
                 "diff.report_mode_line", "diff.report_scope_section",
                 "diff.report_basis_sha"):
        check = _mode_check(result, name)
        assert check is not None and check["ok"], (name, check)


def test_diff_missing_scope_artefact_fails() -> None:
    result = evaluate.score(CORPUS, _diff_data(), diff_scope=None,
                            previous=DIFF_PREVIOUS)
    check = _mode_check(result, "diff_scope.artifact")
    assert check is not None and not check["ok"], check
    assert not result.hard_gate_passed()


def test_diff_missing_basis_sha_fails() -> None:
    scope = _diff_scope(basis_sha="")
    result = evaluate.score(CORPUS, _diff_data(), diff_scope=scope,
                            previous=DIFF_PREVIOUS)
    check = _mode_check(result, "diff_scope.basis")
    assert check is not None and not check["ok"], check
    assert not result.hard_gate_passed()


def test_diff_empty_changed_files_fails() -> None:
    scope = _diff_scope(changed=[], changed_file_count=0)
    result = evaluate.score(CORPUS, _diff_data(), diff_scope=scope,
                            previous=DIFF_PREVIOUS)
    check = _mode_check(result, "diff_scope.changed_files")
    assert check is not None and not check["ok"], check
    assert not result.hard_gate_passed()


def test_diff_excluded_components_inconsistent_fails() -> None:
    scope = _diff_scope(excluded_count=5)  # lies about the real count
    result = evaluate.score(CORPUS, _diff_data(), diff_scope=scope,
                            previous=DIFF_PREVIOUS)
    check = _mode_check(result, "diff_scope.excluded_components")
    assert check is not None and not check["ok"], check
    assert not result.hard_gate_passed()


def test_diff_excluded_components_missing_groups_fails() -> None:
    scope = _diff_scope()
    del scope["groups"]
    result = evaluate.score(CORPUS, _diff_data(), diff_scope=scope,
                            previous=DIFF_PREVIOUS)
    check = _mode_check(result, "diff_scope.excluded_components")
    assert check is not None and not check["ok"], check


def test_diff_out_of_diff_previous_resolved_fails() -> None:
    # SR-old-docs sits outside the diff but lands in resolved_findings —
    # exactly the false 'Resolved' the mode exists to prevent.
    findings = [f for f in DIFF_FINDINGS
                if f["id"] != "SR-old-docs"]
    resolved = DIFF_RESOLVED + [
        _f("SR-old-docs", "docs/guide.py:12", "missing-rate-limit",
           "Resolved")]
    result = evaluate.score(CORPUS, _diff_data(findings, resolved),
                            diff_scope=DIFF_SCOPE, previous=DIFF_PREVIOUS)
    check = _mode_check(result, "diff_scope.carry_forward")
    assert check is not None and not check["ok"], check
    assert "Resolved" in check["detail"], check["detail"]
    assert not result.hard_gate_passed()


def test_diff_out_of_diff_previous_dropped_fails() -> None:
    findings = [f for f in DIFF_FINDINGS if f["id"] != "SR-old-docs"]
    result = evaluate.score(CORPUS, _diff_data(findings, DIFF_RESOLVED),
                            diff_scope=DIFF_SCOPE, previous=DIFF_PREVIOUS)
    check = _mode_check(result, "diff_scope.carry_forward")
    assert check is not None and not check["ok"], check
    assert "dropped" in check["detail"], check["detail"]


def test_diff_new_finding_outside_diff_fails() -> None:
    findings = DIFF_FINDINGS + [
        _f("SR-leak", "docs/guide.py:99", "missing-rate-limit", "New")]
    result = evaluate.score(CORPUS, _diff_data(findings, DIFF_RESOLVED),
                            diff_scope=DIFF_SCOPE, previous=DIFF_PREVIOUS)
    check = _mode_check(result, "diff_scope.no_new_outside_diff")
    assert check is not None and not check["ok"], check
    assert not result.hard_gate_passed()


def test_diff_excluded_candidate_leaked_fails() -> None:
    scope = _diff_scope(
        carried=["SR-old-docs", "SR-old-orders", "SR-mf3prev"],
        excluded_cands=[{"id": "SR-mf1", "title": "leaked"}])
    result = evaluate.score(CORPUS, _diff_data(), diff_scope=scope,
                            previous=DIFF_PREVIOUS)
    check = _mode_check(result, "diff_scope.excluded_not_emitted")
    assert check is not None and not check["ok"], check


def test_diff_carried_ids_inconsistent_fails() -> None:
    scope = _diff_scope(
        carried=["SR-old-docs", "SR-old-orders", "SR-mf3prev", "SR-ghost"])
    result = evaluate.score(CORPUS, _diff_data(), diff_scope=scope,
                            previous=DIFF_PREVIOUS)
    check = _mode_check(result, "diff_scope.carried_ids_consistent")
    assert check is not None and not check["ok"], check


def test_diff_missing_previous_on_rerun_fails() -> None:
    # delta_summary.is_rerun means the run saw a previous register, so the
    # documented sibling artifact previous-findings.json must exist — its
    # absence leaves carry-forward unverifiable and fails the hard gate.
    result = evaluate.score(CORPUS, _diff_data(), diff_scope=DIFF_SCOPE,
                            previous=None, report_text=_report_diff())
    check = _mode_check(result, "diff_scope.carry_forward")
    assert check is not None and not check["ok"], check
    assert not result.hard_gate_passed()


def test_diff_missing_previous_first_run_warns_not_fails() -> None:
    # A genuine first run recorded no previous register — carry-forward is
    # not applicable. The warning must say so explicitly, never read as a
    # verified pass.
    data = _findings_doc(DIFF_FINDINGS, DIFF_RESOLVED, mode="diff",
                         is_rerun=False)
    result = evaluate.score(CORPUS, data, diff_scope=DIFF_SCOPE,
                            previous=None, report_text=_report_diff())
    assert result.hard_gate_passed(), [
        c for c in result.mode_checks if not c["ok"]]
    assert any("not applicable" in w and "first run" in w
               for w in result.warnings), result.warnings


def test_diff_missing_previous_flagged_unreliable_warns() -> None:
    # previous_missing means --previous named a file that did not exist at
    # run time: no register exists to carry from, but the delta is
    # unreliable — an explicit warning, not a silent pass.
    data = _diff_data()
    data["delta_summary"]["is_rerun"] = False
    data["delta_summary"]["previous_missing"] = True
    result = evaluate.score(CORPUS, data, diff_scope=DIFF_SCOPE,
                            previous=None, report_text=_report_diff())
    assert any("previous_missing" in w for w in result.warnings), \
        result.warnings


def test_diff_report_disclosure_failures() -> None:
    # No 'Discovery mode: diff' line.
    result = evaluate.score(
        CORPUS, _diff_data(), diff_scope=DIFF_SCOPE,
        previous=DIFF_PREVIOUS,
        report_text="# Report\n\n**Discovery mode:** full\n\n### Diff Scope\n")
    assert not _mode_check(result, "diff.report_mode_line")["ok"]
    # '### Diff Scope' heading absent.
    result = evaluate.score(
        CORPUS, _diff_data(), diff_scope=DIFF_SCOPE,
        previous=DIFF_PREVIOUS,
        report_text="# Report\n\n**Discovery mode:** diff\n")
    assert not _mode_check(result, "diff.report_scope_section")["ok"]
    # Basis short SHA not named.
    result = evaluate.score(
        CORPUS, _diff_data(), diff_scope=DIFF_SCOPE,
        previous=DIFF_PREVIOUS,
        report_text=_report_diff(sha="deadbee"))
    check = _mode_check(result, "diff.report_basis_sha")
    assert check is not None and not check["ok"], check


def test_diff_mode_flag_mismatch_fails() -> None:
    # A full-mode findings file must not be scored as a diff run.
    full = _findings_doc(DIFF_FINDINGS, mode="full")
    result = evaluate.score(CORPUS, full, mode="diff",
                            diff_scope=DIFF_SCOPE, previous=DIFF_PREVIOUS)
    check = _mode_check(result, "review.mode")
    assert check is not None and not check["ok"], check
    assert not result.hard_gate_passed()


def test_diff_in_scope_recall_miss_still_gates() -> None:
    # MF-1's anchor is inside the diff — dropping its finding is a real miss.
    findings = [f for f in DIFF_FINDINGS if f["id"] != "SR-mf1"]
    result = evaluate.score(CORPUS, _diff_data(findings, DIFF_RESOLVED),
                            diff_scope=DIFF_SCOPE, previous=DIFF_PREVIOUS)
    assert result.recall_total == 2 and result.recall_passed == 1
    assert not result.hard_gate_passed()


# ---------------------------------------------------------------------------
# Sampled-mode scoring
# ---------------------------------------------------------------------------
SAMPLED_FINDINGS = [
    _f("SR-mf1", "app/auth.py:61", "caller-controlled-entitlement", "New"),
    _f("SR-mf2", "app/webhooks.py:30", "unverified-webhook", "New"),
    _f("SR-mf3", "requirements.txt:5", "dependency-confusion-exposure",
       "New"),
    _f("SR-mf4", "app/orders.py:44", "missing-tenant-predicate", "New"),
]


def test_sampled_happy_path() -> None:
    data = _findings_doc(SAMPLED_FINDINGS, mode="sampled")
    result = evaluate.score(CORPUS, data, report_text=_report_sampled())
    assert result.mode == "sampled"
    assert result.recall_total == 4 and result.recall_passed == 4
    assert result.hard_gate_passed(), [
        c for c in result.mode_checks if not c["ok"]]
    check = _mode_check(result, "sampled.report_disclosure")
    assert check is not None and check["ok"], check


def test_sampled_missing_disclosure_fails() -> None:
    data = _findings_doc(SAMPLED_FINDINGS, mode="sampled")
    result = evaluate.score(
        CORPUS, data,
        report_text="# Report\n\n**Discovery mode:** full\n")
    check = _mode_check(result, "sampled.report_disclosure")
    assert check is not None and not check["ok"], check
    assert not result.hard_gate_passed()


def test_sampled_mode_mismatch_fails() -> None:
    data = _findings_doc(SAMPLED_FINDINGS, mode="full")
    result = evaluate.score(CORPUS, data, mode="sampled",
                            report_text=_report_sampled())
    check = _mode_check(result, "review.mode")
    assert check is not None and not check["ok"], check


def test_sampled_without_report_warns_not_fails() -> None:
    data = _findings_doc(SAMPLED_FINDINGS, mode="sampled")
    result = evaluate.score(CORPUS, data, report_text=None)
    assert result.hard_gate_passed()
    assert any("no report artifact" in w for w in result.warnings), \
        result.warnings


# ---------------------------------------------------------------------------
# Full-mode regression: unchanged behavior
# ---------------------------------------------------------------------------
def test_full_mode_unchanged() -> None:
    data = _findings_doc(SAMPLED_FINDINGS, mode="full")
    result = evaluate.score(CORPUS, data)
    assert result.mode == "full"
    assert result.recall_total == 4 and result.recall_passed == 4
    assert result.hard_gate_passed()
    # Only the review.mode check runs for full mode — no diff/sampled asserts.
    assert [c["name"] for c in result.mode_checks] == ["review.mode"]


# ---------------------------------------------------------------------------
# CLI / sibling-artifact resolution
# ---------------------------------------------------------------------------
def _write_dir_bundle(root: Path, data: dict, scope: dict,
                      previous: dict, report: str) -> Path:
    d = root / "bundle"
    d.mkdir(parents=True, exist_ok=True)
    (d / "findings.json").write_text(json.dumps(data), encoding="utf-8")
    (d / "diff-scope.json").write_text(json.dumps(scope), encoding="utf-8")
    (d / "previous-findings.json").write_text(
        json.dumps(previous), encoding="utf-8")
    (d / "security-review-2026-01-01-deadbeef.md").write_text(
        report, encoding="utf-8")
    return d / "findings.json"


def test_cli_diff_run_passes_with_sibling_artefacts() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        findings_path = _write_dir_bundle(
            Path(tmp), _diff_data(), DIFF_SCOPE, DIFF_PREVIOUS,
            _report_diff())
        proc = subprocess.run(
            [sys.executable, str(EVALUATE), "--corpus", CORPUS,
             "--findings", str(findings_path)],
            capture_output=True, text=True)
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert "Mode checks (diff): [PASS]" in proc.stdout, proc.stdout


def test_cli_diff_run_fails_without_scope() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp) / "bare"
        d.mkdir()
        findings_path = d / "findings.json"
        findings_path.write_text(json.dumps(_diff_data()), encoding="utf-8")
        proc = subprocess.run(
            [sys.executable, str(EVALUATE), "--corpus", CORPUS,
             "--findings", str(findings_path)],
            capture_output=True, text=True)
        assert proc.returncode == 1, proc.stdout + proc.stderr
        assert "diff_scope.artifact" in proc.stdout, proc.stdout


def test_mode_result_dir_regex() -> None:
    cases = [
        ("python-fastapi-diff", "python-fastapi", "diff"),
        ("mono-node-ts-sampled", "mono-node-ts", "sampled"),
        ("agentic-langgraph-diff", "agentic-langgraph", "diff"),
    ]
    for name, corpus, mode in cases:
        m = evaluate._MODE_RESULT_DIR_RE.match(name)
        assert m and m.group("corpus") == corpus and m.group("mode") == mode, name
    for name in ("agentic-langgraph-run2", "python-fastapi",
                 "mono-node-ts-2026-10-05", "clean-repo"):
        assert not evaluate._MODE_RESULT_DIR_RE.match(name), name


# ---------------------------------------------------------------------------
# prepare_diff_basis.py
# ---------------------------------------------------------------------------
def _git(repo: Path, *args: str) -> subprocess.CompletedProcess:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, text=True)
    assert proc.returncode == 0, f"git {' '.join(args)} failed: {proc.stderr}"
    return proc


def _make_corpus_repo(root: Path, files: dict[str, str]) -> Path:
    repo = root / "repo"
    repo.mkdir(parents=True)
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.email", "a@b.c")
    _git(repo, "config", "user.name", "test")
    for rel, content in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "initial")
    return repo


def _write_expected(corpora_dir: Path, corpus: str, anchors: list[str]) -> None:
    cdir = corpora_dir / corpus
    cdir.mkdir(parents=True)
    expected = {
        "schema_version": "1.0",
        "corpus": corpus,
        "must_find": [
            {"id": f"MF-{i + 1}", "defect_class": "x",
             "anchor": a, "why": "fixture defect for diff-basis selection"}
            for i, a in enumerate(anchors)
        ],
        "must_not_find": [],
    }
    (cdir / "expected.json").write_text(json.dumps(expected), encoding="utf-8")


def _run_prepare(repo: Path, *extra: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(PREPARE_DIFF), "--repo", str(repo), *extra],
        capture_output=True, text=True)


def test_prepare_diff_basis_corpus_selection() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        corpora = root / "corpora"
        # Four must_find anchors -> first half (2) become the diff.
        _write_expected(corpora, "fx", ["b.py", "a.py", "c.py", "d.py"])
        repo = _make_corpus_repo(root, {
            "a.py": "a\n", "b.py": "b\n", "c.py": "c\n",
            "d.py": "d\n", "e.py": "e\n",
        })
        proc = _run_prepare(repo, "--corpus", "fx",
                            "--corpora-dir", str(corpora))
        assert proc.returncode == 0, proc.stdout + proc.stderr
        out = json.loads(proc.stdout)
        assert out["changed_files"] == ["b.py", "a.py"], out
        assert out["basis_ref"] == "eval-diff-basis", out
        diff = _git(repo, "diff", "--name-only",
                    "eval-diff-basis...HEAD").stdout.split()
        assert sorted(diff) == ["a.py", "b.py"], diff
        # The untouched files must not appear in the diff.
        assert "e.py" not in diff and "c.py" not in diff and "d.py" not in diff


def test_prepare_diff_basis_files_override_and_dry_run() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        repo = _make_corpus_repo(root, {"a.py": "a\n", "b.py": "b\n"})
        head_before = _git(repo, "rev-parse", "HEAD").stdout.strip()
        proc = _run_prepare(repo, "--files", "b.py", "--dry-run")
        assert proc.returncode == 0, proc.stdout + proc.stderr
        plan = json.loads(proc.stdout)
        assert plan["changed_files"] == ["b.py"], plan
        # Dry run must not have committed.
        assert _git(repo, "rev-parse", "HEAD").stdout.strip() == head_before

        proc = _run_prepare(repo, "--files", "b.py")
        assert proc.returncode == 0, proc.stdout + proc.stderr
        out = json.loads(proc.stdout)
        assert out["changed_files"] == ["b.py"]
        assert out["head_sha"] != out["basis_sha"]


def test_prepare_diff_basis_refusals() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        repo = _make_corpus_repo(root, {"a.py": "a\n"})
        # Untracked file in the selection.
        proc = _run_prepare(repo, "--files", "ghost.py")
        assert proc.returncode == 2, proc.stdout + proc.stderr
        # Dirty tree.
        (repo / "a.py").write_text("a\nextra\n", encoding="utf-8")
        proc = _run_prepare(repo, "--files", "a.py")
        assert proc.returncode == 2, proc.stdout + proc.stderr
        assert "not clean" in proc.stderr, proc.stderr


def test_prepare_diff_basis_tag_collision() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        repo = _make_corpus_repo(root, {"a.py": "a\n", "b.py": "b\n"})
        first = _run_prepare(repo, "--files", "a.py")
        assert first.returncode == 0, first.stdout + first.stderr
        second = _run_prepare(repo, "--files", "b.py")
        assert second.returncode == 2, second.stdout + second.stderr
        assert "already exists" in second.stderr, second.stderr


# ---------------------------------------------------------------------------
# --sampled forcing plumbing
# ---------------------------------------------------------------------------
def test_select_mode_thresholds_and_forced() -> None:
    assert preflight._select_mode(0, 0) == "full"
    assert preflight._select_mode(0, 0, forced_sampled=True) == "sampled"
    assert preflight._select_mode(150_001, 0) == "sampled"
    assert preflight._select_mode(0, 21) == "sampled"
    assert preflight._select_mode(150_001, 0, forced_sampled=True) == "sampled"


def _make_repo(dest: Path) -> Path:
    dest.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=str(dest),
                   check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "a@b.c"], cwd=str(dest),
                   check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "test"], cwd=str(dest),
                   check=True, capture_output=True)
    (dest / "app.py").write_text("print('hi')\n", encoding="utf-8")
    subprocess.run(["git", "add", "-A"], cwd=str(dest), check=True,
                   capture_output=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=str(dest),
                   check=True, capture_output=True)
    return dest


def test_driver_init_plumbs_sampled() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        repo = _make_repo(Path(tmp) / "repo")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = sec_review.main(["init", "--repo", str(repo), "--sampled"])
        assert rc == 0, rc
        action = json.loads(buf.getvalue())
        assert action["action"] == "run_script", action
        cmd = action["cmd"]
        assert "--sampled" in cmd, cmd
        state = json.loads(
            (repo / ".devin" / "sec-review" / ".work" / "driver-state.json")
            .read_text(encoding="utf-8"))
        assert state["config"]["sampled"] is True, state["config"]


def test_driver_init_without_sampled_defaults_false() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        repo = _make_repo(Path(tmp) / "repo")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = sec_review.main(["init", "--repo", str(repo)])
        assert rc == 0, rc
        action = json.loads(buf.getvalue())
        cmd = action["cmd"]
        assert "--sampled" not in cmd, cmd
        state = json.loads(
            (repo / ".devin" / "sec-review" / ".work" / "driver-state.json")
            .read_text(encoding="utf-8"))
        assert state["config"]["sampled"] is False, state["config"]


# ---------------------------------------------------------------------------
# init --force work-dir archiving (run isolation)
# ---------------------------------------------------------------------------


def _seed_stale_work(repo: Path) -> Path:
    work = repo / ".devin" / "sec-review" / ".work"
    work.mkdir(parents=True, exist_ok=True)
    (work / "driver-state.json").write_text(
        json.dumps({"version": 1, "config": {}, "done": {"preflight": {}},
                    "notes": [], "answers": {}, "retries": {}}),
        encoding="utf-8")
    (work / "discovery-manifest.json").write_text("{}", encoding="utf-8")
    return work


def test_driver_init_without_force_refuses_existing_state() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        repo = _make_repo(Path(tmp) / "repo")
        work = _seed_stale_work(repo)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = sec_review.main(["init", "--repo", str(repo)])
        assert rc == 2, rc
        assert not list((repo / ".devin" / "sec-review").glob(".work.archive-*")), \
            "archive created without --force"
        assert (work / "discovery-manifest.json").is_file()


def test_driver_init_force_archives_work_dir() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        repo = _make_repo(Path(tmp) / "repo")
        work = _seed_stale_work(repo)
        err = io.StringIO()
        out = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(out):
            rc = sec_review.main(["init", "--repo", str(repo), "--force"])
        assert rc == 0, (rc, err.getvalue())
        archives = list((repo / ".devin" / "sec-review").glob(".work.archive-*"))
        assert len(archives) == 1, archives
        # the previous run's artifacts moved wholesale -- no mixing
        assert (archives[0] / "discovery-manifest.json").is_file()
        assert (archives[0] / "driver-state.json").is_file()
        # fresh state in a clean work dir
        assert (work / "driver-state.json").is_file()
        assert not (work / "discovery-manifest.json").exists()
        assert "archived" in err.getvalue()


# ---------------------------------------------------------------------------
# baseline.json mode-scoped entries
# ---------------------------------------------------------------------------
def test_baseline_mode_entries_are_pending_not_fabricated() -> None:
    baseline = json.loads(BASELINE.read_text(encoding="utf-8"))
    corpora = baseline.get("corpora", {})
    assert corpora, "baseline.json has no corpora"
    for name, entry in corpora.items():
        modes = entry.get("modes")
        assert isinstance(modes, dict), f"{name}: missing modes block"
        for mode in ("diff", "sampled"):
            marker = modes.get(mode)
            assert marker == "pending", (
                f"{name}.modes.{mode} must be the string 'pending' until a "
                f"real run lands — got {marker!r}")
    # The mode-gate contract must be documented for whoever lands the runs.
    gates = baseline.get("mode_gates")
    assert isinstance(gates, dict), "baseline.json missing mode_gates block"
    for mode in ("diff", "sampled"):
        assert mode in gates, f"mode_gates missing '{mode}'"


def main() -> int:
    tests = [
        test_diff_happy_path,
        test_diff_missing_scope_artefact_fails,
        test_diff_missing_basis_sha_fails,
        test_diff_empty_changed_files_fails,
        test_diff_excluded_components_inconsistent_fails,
        test_diff_excluded_components_missing_groups_fails,
        test_diff_out_of_diff_previous_resolved_fails,
        test_diff_out_of_diff_previous_dropped_fails,
        test_diff_new_finding_outside_diff_fails,
        test_diff_excluded_candidate_leaked_fails,
        test_diff_carried_ids_inconsistent_fails,
        test_diff_missing_previous_on_rerun_fails,
        test_diff_missing_previous_first_run_warns_not_fails,
        test_diff_missing_previous_flagged_unreliable_warns,
        test_diff_report_disclosure_failures,
        test_diff_mode_flag_mismatch_fails,
        test_diff_in_scope_recall_miss_still_gates,
        test_sampled_happy_path,
        test_sampled_missing_disclosure_fails,
        test_sampled_mode_mismatch_fails,
        test_sampled_without_report_warns_not_fails,
        test_full_mode_unchanged,
        test_cli_diff_run_passes_with_sibling_artefacts,
        test_cli_diff_run_fails_without_scope,
        test_mode_result_dir_regex,
        test_prepare_diff_basis_corpus_selection,
        test_prepare_diff_basis_files_override_and_dry_run,
        test_prepare_diff_basis_refusals,
        test_prepare_diff_basis_tag_collision,
        test_select_mode_thresholds_and_forced,
        test_driver_init_plumbs_sampled,
        test_driver_init_without_sampled_defaults_false,
        test_driver_init_without_force_refuses_existing_state,
        test_driver_init_force_archives_work_dir,
        test_baseline_mode_entries_are_pending_not_fabricated,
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
    print("OK: evaluate-modes smoke test passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
