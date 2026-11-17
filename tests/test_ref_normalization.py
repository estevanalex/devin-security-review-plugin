#!/usr/bin/env python3
"""Regression tests for the shared citation/path normalization helpers.

``plugin/scripts/findings_state.py`` is the sole authority for
"citation reference -> repo-relative file path" normalization; the dev
tooling (``tools/evaluate.py``, ``tools/prepare_diff_basis.py``,
``tools/measure_id_stability.py``) delegates to it. These tests pin the
contract every consumer relies on:

1. ``normalise_repo_path`` — bare paths: forward slashes, literal leading
   ``'./'`` segments and ``'/'`` stripped, dot-directories (``.github/``,
   ``.devcontainer/``) preserved, ``'..'`` parent segments preserved, and
   ``'#'``/``':line'`` suffixes NOT stripped (bare paths may contain them).
2. ``normalise_ref_path`` — citation refs additionally drop ``'#fragment'``
   and a trailing ``':N'``/``':N-M'`` line window.
3. ``normalise_changed_files`` / ``evidence_paths`` / ``in_diff_scope`` —
   the diff-scope membership contract, including the ``'./'``-prefixed
   evidence divergence that previously split findings_state.py from
   evaluate.py.
4. ``_first_evidence`` (the v3 ID basis) is deliberately DIFFERENT: it
   keeps ``'#key'`` config fragments for hashing and does NOT strip a
   leading ``'./'`` — changing either would re-base every stable ID.
5. ``tools/evaluate.py`` anchor extraction and ``tools/prepare_diff_basis.py``
   ``normalise_anchor`` route through the same helpers — including the
   ``.lstrip("./")`` dot-directory corruption they previously carried.

Usage
-----
    python tests/test_ref_normalization.py
"""

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "plugin" / "scripts"
TOOLS_DIR = REPO_ROOT / "tools"

sys.path.insert(0, str(SCRIPTS_DIR))
sys.path.insert(0, str(TOOLS_DIR))

import evaluate  # noqa: E402
import findings_state  # noqa: E402
import prepare_diff_basis  # noqa: E402


def _finding(*refs) -> dict:
    return {"evidence": [{"reference": r} for r in refs]}


# ---------------------------------------------------------------------------
# normalise_repo_path — bare path canonicalisation
# ---------------------------------------------------------------------------
def test_repo_path_strips_literal_dot_slash_only() -> None:
    n = findings_state.normalise_repo_path
    assert n("src/x.py") == "src/x.py"
    assert n("./src/x.py") == "src/x.py"
    assert n("././src/x.py") == "src/x.py"
    # The regression this helper exists for: lstrip("./") ate the leading
    # dot of dot-directories; only a literal './' prefix may be removed.
    assert n(".github/workflows/deploy.yml") == ".github/workflows/deploy.yml"
    assert n(".devcontainer/devcontainer.json") == \
        ".devcontainer/devcontainer.json"
    assert n("./.github/workflows/deploy.yml") == \
        ".github/workflows/deploy.yml"
    # Parent segments can never name a repo-relative file — preserved, not
    # silently collapsed into a matchable path.
    assert n("../outside.py") == "../outside.py"
    assert n("..") == ".."


def test_repo_path_separators_and_prefixes() -> None:
    n = findings_state.normalise_repo_path
    assert n("src\\x.py") == "src/x.py"
    assert n("src\\dir\\x.py") == "src/dir/x.py"
    assert n("  src/x.py  ") == "src/x.py"
    assert n("/src/x.py") == "src/x.py"
    assert n("/./src/x.py") == "src/x.py"
    assert n("./src/x.py") == n("src/x.py")
    # Bare paths keep '#' and ':line' — they may be part of a real filename.
    assert n("data:2024.json") == "data:2024.json"
    assert n("weird#name.py") == "weird#name.py"
    assert n("") == ""
    assert n(None) == ""


# ---------------------------------------------------------------------------
# normalise_ref_path — citation reference -> file path
# ---------------------------------------------------------------------------
def test_ref_path_strips_fragment_and_line_tail() -> None:
    n = findings_state.normalise_ref_path
    assert n("src/x.py") == "src/x.py"
    assert n("src/x.py:10") == "src/x.py"
    assert n("src/x.py:10-20") == "src/x.py"
    assert n("src/x.py#Conn.Default") == "src/x.py"
    assert n("src/x.py:10-20#Conn.Default") == "src/x.py"
    assert n("src/x.py#Conn.Default:10") == "src/x.py"
    assert n("./src/x.py:10") == "src/x.py"
    assert n("src\\x.py:10") == "src/x.py"
    # ':digits' only counts as a line tail at the END of the ref.
    assert n("src/x.py:10extra") == "src/x.py:10extra"
    assert n("src/x.py:abc") == "src/x.py:abc"


def test_ref_path_preserves_dot_directories() -> None:
    n = findings_state.normalise_ref_path
    assert n(".github/workflows/deploy.yml:12") == \
        ".github/workflows/deploy.yml"
    assert n(".devcontainer/devcontainer.json") == \
        ".devcontainer/devcontainer.json"
    assert n("./.github/workflows/deploy.yml") == \
        ".github/workflows/deploy.yml"


# ---------------------------------------------------------------------------
# changed-file set + diff-scope membership
# ---------------------------------------------------------------------------
def test_changed_files_set_is_symmetric() -> None:
    changed = findings_state.normalise_changed_files(
        ["src/x.py", "./src/y.py", "src\\z.py", "  ", ""])
    assert changed == {"src/x.py", "src/y.py", "src/z.py"}
    assert findings_state.normalise_changed_files(None) == set()


def test_in_diff_scope_membership() -> None:
    changed = {"src/x.py", ".github/workflows/deploy.yml"}
    # Every evidence anchor outside the diff -> outside scope.
    assert not findings_state.in_diff_scope(
        _finding("docs/a.md:1", "docs/b.md"), changed)
    # Any anchor inside -> in scope.
    assert findings_state.in_diff_scope(_finding("docs/a.md", "src/x.py:9"),
                                        changed)
    # No usable anchor -> conservatively in scope.
    assert findings_state.in_diff_scope({"evidence": []}, changed)
    assert findings_state.in_diff_scope(_finding(""), changed)
    # changed=None (no diff scope) -> everything in scope.
    assert findings_state.in_diff_scope(_finding("docs/a.md"), None)
    # Bare-string evidence entries work too.
    assert findings_state.in_diff_scope(
        {"evidence": ["src/x.py:3"]}, changed)


def test_in_diff_scope_dot_slash_divergence_fixed() -> None:
    """'./src/x.py' evidence must match 'src/x.py' in changed_files — the
    divergence that previously made findings_state.py treat it as outside
    the diff while evaluate.py's buggy lstrip matched it."""
    changed = findings_state.normalise_changed_files(["src/x.py"])
    assert findings_state.in_diff_scope(_finding("./src/x.py:10"), changed)
    # And the evaluate-side check agrees (same authority now).
    assert evaluate._in_diff_scope(_finding("./src/x.py:10"), changed)
    # '.github/' anchors match on both sides without losing the dot.
    changed_github = findings_state.normalise_changed_files(
        [".github/workflows/deploy.yml"])
    assert findings_state.in_diff_scope(
        _finding(".github/workflows/deploy.yml:12"), changed_github)
    assert evaluate._in_diff_scope(
        _finding(".github/workflows/deploy.yml:12"), changed_github)


def test_evidence_paths_covers_every_ref() -> None:
    paths = findings_state.evidence_paths(_finding(
        "src/a.py:1", "./src/b.py#key", "src\\c.py:2-4"))
    assert paths == ["src/a.py", "src/b.py", "src/c.py"]


# ---------------------------------------------------------------------------
# ID basis (_first_evidence) — deliberately different semantics
# ---------------------------------------------------------------------------
def test_first_evidence_id_basis_unchanged() -> None:
    fe = findings_state.first_evidence_anchor
    # '#key' config fragments are the stable ID basis — kept whole.
    assert fe(_finding("appsettings.json#Conn.Default")) == \
        "appsettings.json#Conn.Default"
    # ':line' stripped only when there is no '#'.
    assert fe(_finding("src/x.py:118")) == "src/x.py"
    assert fe(_finding("src/x.py:10-20")) == "src/x.py"
    assert fe(_finding("src/x.py:10#key")) == "src/x.py:10#key"
    # Backslashes normalize; whitespace trims.
    assert fe(_finding("  src\\x.py:9 ")) == "src/x.py"
    # A leading './' is NOT stripped — the ID basis never had that
    # normalization and adding it would re-base stored IDs.
    assert fe(_finding("./src/x.py")) == "./src/x.py"


def test_id_basis_divergence_is_intentional() -> None:
    """The same ref yields different forms on purpose: file-level path for
    diff/matching vs fragment-preserving anchor for ID hashing."""
    ref = "appsettings.json#Conn.Default"
    assert findings_state.normalise_ref_path(ref) == "appsettings.json"
    assert findings_state.first_evidence_anchor(_finding(ref)) == ref


# ---------------------------------------------------------------------------
# Dev-tool delegation — evaluate.py and prepare_diff_basis.py
# ---------------------------------------------------------------------------
def test_evaluate_anchor_extraction_uses_shared_helper() -> None:
    # The old _normalise_anchor used lstrip("./") — '.github/' anchors were
    # corrupted to 'github/...' and could never match.
    f = _finding(".github/workflows/deploy.yml:12")
    assert evaluate._extract_anchor(f) == ".github/workflows/deploy.yml"
    assert evaluate._extract_anchor(_finding("./src/x.py:10")) == "src/x.py"
    assert evaluate._extract_anchor(
        _finding("src\\x.py#key")) == "src/x.py"
    # Expected-side anchors get the same treatment.
    assert evaluate._finding_matches(
        _finding(".github/workflows/deploy.yml:1"),
        ".github/workflows/deploy.yml", "some-class") is True


def test_evaluate_anchor_parts_line_windows() -> None:
    path, lo, hi = evaluate._anchor_parts("src/x.py:10-20")
    assert (path, lo, hi) == ("src/x.py", 10, 20)
    path, lo, hi = evaluate._anchor_parts("src/x.py:10")
    assert (path, lo, hi) == ("src/x.py", 10, 10)
    path, lo, hi = evaluate._anchor_parts(".github/x.yml")
    assert (path, lo, hi) == (".github/x.yml", None, None)
    path, lo, hi = evaluate._anchor_parts("src/x.py:5#frag")
    assert (path, lo, hi) == ("src/x.py", 5, 5)


def test_prepare_diff_basis_anchor_delegates() -> None:
    n = prepare_diff_basis.normalise_anchor
    assert n("src/x.py") == "src/x.py"
    assert n("./src/x.py:10") == "src/x.py"
    assert n("src/x.py#key") == "src/x.py"
    # The real bug this fixes: '.github/' anchors corrupted by lstrip.
    assert n(".github/workflows/deploy.yml") == \
        ".github/workflows/deploy.yml"
    assert n("src\\x.py:3-9") == "src/x.py"


def main() -> int:
    tests = [
        test_repo_path_strips_literal_dot_slash_only,
        test_repo_path_separators_and_prefixes,
        test_ref_path_strips_fragment_and_line_tail,
        test_ref_path_preserves_dot_directories,
        test_changed_files_set_is_symmetric,
        test_in_diff_scope_membership,
        test_in_diff_scope_dot_slash_divergence_fixed,
        test_evidence_paths_covers_every_ref,
        test_first_evidence_id_basis_unchanged,
        test_id_basis_divergence_is_intentional,
        test_evaluate_anchor_extraction_uses_shared_helper,
        test_evaluate_anchor_parts_line_windows,
        test_prepare_diff_basis_anchor_delegates,
    ]
    for test in tests:
        try:
            test()
        except AssertionError as exc:
            print(f"FAILED: {test.__name__}: {exc}", file=sys.stderr)
            return 1
        except Exception as exc:  # noqa: BLE001
            print(f"ERROR: {test.__name__}: {exc!r}", file=sys.stderr)
            return 1
        print(f"passed: {test.__name__}")
    print("OK: ref-normalization smoke test passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
