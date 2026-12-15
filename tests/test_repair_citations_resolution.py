#!/usr/bin/env python3
r"""Regression tests for repair_citations.py resolution precedence (issue #83).

A live run resolved the partial-path citation `routes/auth.ts` to the wrong
same-basename file: component-name substring scoring ("frontend") outranked
both literal-structure signals — the citation's own `routes/` directory
segment and the finding's resolved sibling evidence. Resolution precedence is
now: root-relative exists, generated-file drop, single candidate, partial-path
suffix match, sibling-evidence deepest directory, component-name scoring,
drop with note.

Asserts:

1. A multi-segment partial path suffix-matches the correct candidate before
   any name heuristic runs (`routes/auth.ts` -> `pkg/backend/src/routes/auth.ts`,
   not the component-named frontend file).
2. Multiple suffix hits narrow the candidate set; a non-suffix candidate can
   no longer win on a component-name substring, and the drop note lists only
   the suffix-matched candidates.
3. Sibling-evidence directory context outranks component-name scoring for a
   bare basename (the second instance of the same defect class).
4. The suffix compare is case-insensitive on directory segments while the
   resolved path keeps the repo-index casing.
5. `_resolve_simple` applies the same suffix match so partial-path sibling
   evidence contributes to context_paths.
6. The repaired-field set covers `mitigation.existing_pattern`,
   `verification`, `rationale.likelihood`, `rationale.impact`,
   `detection.signal` — every field that can carry a `path:line` citation.
7. An unresolvable `existing_pattern` is left verbatim with a note, never
   nulled.
8. Component-name scoring still resolves a bare basename when no structure
   signal exists (precedence is demotion, not removal).
9. A still-ambiguous bare basename drops with a note, unchanged.

Usage
-----
    python tests/test_repair_citations_resolution.py
"""

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "plugin" / "scripts"))

import repair_citations as rc


def _repo(tmp: Path, files: list[str]) -> tuple[Path, dict]:
    """Materialize files and return (repo, basename_index) like main() builds."""
    index: dict = {}
    for rel in files:
        p = tmp / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("line\n" * 50, encoding="utf-8")
        index.setdefault(Path(rel).name, []).append(rel)
    return tmp, index


TWO_AUTHS = [
    "pkg/backend/src/routes/auth.ts",
    "pkg/frontend/src/api/hooks/auth.ts",
]


def test_partial_path_suffix_beats_component_scoring(tmp: Path) -> None:
    repo, idx = _repo(tmp, TWO_AUTHS)
    new, note = rc._repair_path("routes/auth.ts", "frontend", idx, repo)
    assert new == "pkg/backend/src/routes/auth.ts", (new, note)


def test_multi_suffix_hit_narrows_candidates(tmp: Path) -> None:
    repo, idx = _repo(tmp, [
        "a/routes/auth.ts", "b/routes/auth.ts", "c/services/auth.ts",
    ])
    # Component "c" would win on the substring heuristic — but c is not a
    # suffix match, so it must be excluded: still ambiguous among a/b,
    # drop with a note naming only the suffix-matched candidates.
    new, note = rc._repair_path("routes/auth.ts", "c", idx, repo)
    assert new is None, (new, note)
    assert "a/routes/auth.ts" in note and "b/routes/auth.ts" in note, note
    assert "c/services/auth.ts" not in note, note


def test_context_depth_beats_component_scoring(tmp: Path) -> None:
    repo, idx = _repo(tmp, [
        "pkg/a/probe.ts", "pkg/b/probe.ts", "pkg/b/nested/deep.ts",
    ])
    new, note = rc._repair_path("probe.ts", "a", idx, repo,
                                context_paths=["pkg/b/nested/deep.ts"])
    assert new == "pkg/b/probe.ts", (new, note)


def test_suffix_compare_is_case_insensitive(tmp: Path) -> None:
    repo, idx = _repo(tmp, TWO_AUTHS)
    new, note = rc._repair_path("Routes/auth.ts", "", idx, repo)
    assert new == "pkg/backend/src/routes/auth.ts", (new, note)


def test_resolve_simple_uses_suffix_match(tmp: Path) -> None:
    repo, idx = _repo(tmp, TWO_AUTHS)
    got = rc._resolve_simple("routes/auth.ts", idx, repo)
    assert got == "pkg/backend/src/routes/auth.ts", got


def _finding(extra: dict | None = None) -> dict:
    finding = {
        "id": "SR-aaaaaaaaaa",
        "component": "backend",
        "title": "Route bypasses auth",
        "description": "The handler at routes/auth.ts:4 has no guard.",
        "evidence": [{"reference": "routes/auth.ts:3"}],
        "rationale": {
            "likelihood": "routes/auth.ts:7 is reachable from the gateway.",
            "impact": "Any caller reaches routes/auth.ts:8 unauthenticated.",
        },
        "detection": {
            "status": "names-signal",
            "signal": "No alert fires for routes/auth.ts:11.",
        },
        "verification": "Re-run the check described at routes/auth.ts:9.",
        "mitigation": {
            "recommendation": "Add the guard used by routes/auth.ts:12.",
            "existing_pattern": "routes/auth.ts",
        },
    }
    finding.update(extra or {})
    return finding


def test_repaired_field_set_covers_all_citation_fields(tmp: Path) -> None:
    repo, idx = _repo(tmp, ["pkg/backend/src/routes/auth.ts"])
    out = rc._repair_finding(_finding(), idx, repo)
    full = "pkg/backend/src/routes/auth.ts"
    assert out["evidence"][0]["reference"] == f"{full}:3", out["evidence"]
    assert f"{full}:9" in out["verification"], out["verification"]
    assert f"{full}:7" in out["rationale"]["likelihood"], out["rationale"]
    assert f"{full}:8" in out["rationale"]["impact"], out["rationale"]
    assert f"{full}:11" in out["detection"]["signal"], out["detection"]
    assert out["mitigation"]["existing_pattern"] == full, out["mitigation"]


def test_unresolvable_existing_pattern_stays_verbatim(tmp: Path) -> None:
    repo, idx = _repo(tmp, ["pkg/backend/src/routes/auth.ts"])
    out = rc._repair_finding(
        _finding({"mitigation": {"recommendation": "x" * 30,
                                 "existing_pattern": "missing/pattern.ts"}}),
        idx, repo)
    assert out["mitigation"]["existing_pattern"] == "missing/pattern.ts", \
        out["mitigation"]
    notes = " ".join(out.get("qa_notes") or [])
    assert "missing/pattern.ts" in notes, notes


def test_component_scoring_still_resolves_bare_basename(tmp: Path) -> None:
    repo, idx = _repo(tmp, ["pkg/a/probe.ts", "pkg/b/probe.ts"])
    new, note = rc._repair_path("probe.ts", "a", idx, repo)
    assert new == "pkg/a/probe.ts", (new, note)


def test_ambiguous_bare_basename_still_drops(tmp: Path) -> None:
    repo, idx = _repo(tmp, ["pkg/a/probe.ts", "pkg/b/probe.ts"])
    new, note = rc._repair_path("probe.ts", "", idx, repo)
    assert new is None and "probe.ts" in note, (new, note)


def main() -> int:
    tests = [
        test_partial_path_suffix_beats_component_scoring,
        test_multi_suffix_hit_narrows_candidates,
        test_context_depth_beats_component_scoring,
        test_suffix_compare_is_case_insensitive,
        test_resolve_simple_uses_suffix_match,
        test_repaired_field_set_covers_all_citation_fields,
        test_unresolvable_existing_pattern_stays_verbatim,
        test_component_scoring_still_resolves_bare_basename,
        test_ambiguous_bare_basename_still_drops,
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
