#!/usr/bin/env python3
"""Regression test for evaluation-corpus structure and ground-truth hygiene.

Guards the corpus contract that ``tools/evaluate.py``,
``tools/materialise_corpus.py`` and ``evaluation/baseline.json`` rely on but
nothing else checks mechanically:

1. Every ``evaluation/corpora/<name>/`` has ``README.md``, ``manifest.json``,
   ``expected.json`` and a ``repo/`` tree; ``manifest.name`` matches the
   directory name and declares a git materialisation.
2. ``expected.json`` carries the ground-truth shape the harness scores:
   ``schema_version`` 1.0, ``corpus`` == directory name, ``must_find`` entries
   with ``MF-`` ids whose ``defect_class`` is drawn from the LIVE
   defect-class vocabulary (``plugin/references/defect-classes.md``,
   Deprecated section excluded), a repo-relative ``anchor`` and a
   substantive ``why``. ``must_not_find`` entries may additionally cite
   deprecated classes — they exist to prove deprecated classes stay
   unreported (e.g. mono-node-ts MNF-1).
3. Anchors that name files must resolve inside ``repo/`` after applying the
   manifest's ``rename`` map — for corpora whose manifest replays git
   history via ``write`` commits, anchors may legitimately name files that
   only exist in history, so the check applies only to static-tree corpora.
4. ``expected_attack_paths`` steps reference real ``must_find`` ids.
5. ``reachable_by`` values come from the canonical threat-actor vocabulary.
6. ``evaluation/baseline.json`` records an entry for every corpus directory,
   with the ``modes`` block introduced for diff/sampled gates — ``'pending'``
   until a real run lands, never a fabricated score.

Usage
-----
    python tests/test_corpus_contract.py

Exit codes
----------
0   all assertions passed
1   an assertion failed
"""

import json
import os
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
CORPORA_DIR = REPO_ROOT / "evaluation" / "corpora"
BASELINE = REPO_ROOT / "evaluation" / "baseline.json"
DEFECT_CLASSES = REPO_ROOT / "plugin" / "references" / "defect-classes.md"
THREAT_ACTORS = REPO_ROOT / "plugin" / "references" / "threat-actors.md"

MF_ID_RE = re.compile(r"^MF-\d+$")
MNF_ID_RE = re.compile(r"^MNF-\d+$")
AP_ID_RE = re.compile(r"^AP-\d+$")
CLASS_ROW_RE = re.compile(r"^\|\s*`([a-z0-9-]+)`", re.MULTILINE)
RISK_VALUES = {"Low", "Medium", "High", "Critical"}
LINE_SUFFIX_RE = re.compile(r":\d+(?:-\d+)?$")


def _load_json(path: Path, label: str) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise AssertionError(f"{label} missing: {path}")
    except json.JSONDecodeError as exc:
        raise AssertionError(f"{label} is not valid JSON ({path}): {exc}")


def _corpus_dirs() -> list[Path]:
    return sorted(p for p in CORPORA_DIR.iterdir() if p.is_dir())


def _defect_vocab() -> tuple[set, set]:
    """(live_classes, deprecated_classes) from defect-classes.md."""
    text = DEFECT_CLASSES.read_text(encoding="utf-8")
    head, _, tail = text.partition("## Deprecated")
    live = set(CLASS_ROW_RE.findall(head))
    deprecated = set(CLASS_ROW_RE.findall(tail)) if tail else set()
    assert live, "defect-classes.md parsed to zero live classes"
    return live, deprecated


def _actor_vocab() -> set:
    """Canonical actor ids from threat-actors.md's 'canonical eight' table."""
    text = THREAT_ACTORS.read_text(encoding="utf-8")
    actors = set()
    for line in text.splitlines():
        m = re.match(r"^\|\s*`([a-z_]+)`\s*\|", line)
        if m and m.group(1) not in ("id",):
            actors.add(m.group(1))
    # The table header row is not backticked; guard against drift anyway.
    actors.discard("id")
    assert len(actors) >= 8, f"expected >=8 threat actors, parsed {actors}"
    return actors


def _materialised_paths(corpus_dir: Path, manifest: dict) -> set:
    """Repo-relative paths as they exist after materialise (renames applied).

    Returns None when the manifest replays git history via ``write``
    commits — anchors may then name files that exist only in history.
    """
    commits = ((manifest.get("materialise") or {}).get("git") or {}).get("commits") or []
    if any("write" in c for c in commits):
        return None
    repo = corpus_dir / "repo"
    paths = set()
    # os.walk rather than Path.rglob: glob-style APIs skip dotfiles on
    # Python 3.13+, and corpus trees legitimately contain them (.env.example,
    # .github/, .terraform.lock.hcl).
    for dirpath, _dirnames, filenames in os.walk(repo):
        for filename in filenames:
            full = Path(dirpath) / filename
            paths.add(full.relative_to(repo).as_posix())
    for entry in (manifest.get("materialise") or {}).get("rename", []):
        src, dst = entry.get("from"), entry.get("to")
        if src in paths and dst:
            paths.discard(src)
            paths.add(dst)
    return paths


def _anchor_resolves(anchor: str, paths: set) -> bool:
    """True when a must_find/must_not_find anchor names something in `paths`.

    Anchors may be files, directories (trailing ``/`` or a path prefix of
    deeper files) or carry a line window (``path:12`` / ``path:12-40``) and
    a ``#fragment`` — all normalized the same way evaluate.py does for
    matching, except that matching is deliberately loose while this check
    verifies the corpus author pointed at a real path.
    """
    ref = anchor.split("#", 1)[0].strip().replace("\\", "/")
    ref = LINE_SUFFIX_RE.sub("", ref)
    # Normalize a leading './' or absolute '/' prefix only — a bare
    # lstrip would eat the leading dot of dotfiles like '.env.example'.
    while ref.startswith("./"):
        ref = ref[2:]
    ref = ref.lstrip("/")
    if not ref:
        return True
    if ref in paths:
        return True
    # Directory anchors: 'charts/' or a prefix shared by deeper files.
    prefix = ref.rstrip("/") + "/"
    return any(p.startswith(prefix) for p in paths)


def _check_expected(corpus_dir: Path, live: set, all_classes: set,
                    actors: set) -> None:
    name = corpus_dir.name
    manifest = _load_json(corpus_dir / "manifest.json", f"{name}/manifest.json")
    expected = _load_json(corpus_dir / "expected.json", f"{name}/expected.json")

    assert manifest.get("name") == name, (
        f"{name}: manifest.name {manifest.get('name')!r} != directory name")
    git_spec = (manifest.get("materialise") or {}).get("git") or {}
    assert git_spec.get("init") is True, f"{name}: manifest.git.init is not true"
    assert git_spec.get("commits"), f"{name}: manifest declares no commits"

    assert (corpus_dir / "README.md").is_file(), f"{name}: missing README.md"
    assert (corpus_dir / "repo").is_dir(), f"{name}: missing repo/ tree"

    assert expected.get("schema_version") == "1.0", (
        f"{name}: expected.json schema_version != '1.0'")
    assert expected.get("corpus") == name, (
        f"{name}: expected.json corpus {expected.get('corpus')!r} != directory")
    assert len(str(expected.get("description", ""))) >= 20, (
        f"{name}: expected.json description too short")

    mf_ids = set()
    for mf in expected.get("must_find", []):
        mid = mf.get("id", "")
        assert MF_ID_RE.match(mid), f"{name}: bad must_find id {mid!r}"
        mf_ids.add(mid)
        dc = mf.get("defect_class")
        assert dc in live, (
            f"{name}: {mid} defect_class {dc!r} not in the live "
            "defect-class vocabulary")
        assert str(mf.get("anchor") or "").strip(), (
            f"{name}: {mid} has an empty anchor")
        assert len(str(mf.get("why", ""))) >= 15, (
            f"{name}: {mid} why is missing or too short")
        for key in ("min_risk", "max_risk"):
            if mf.get(key) is not None:
                assert mf[key] in RISK_VALUES, (
                    f"{name}: {mid} {key} {mf[key]!r} not a risk rating")
        for actor in mf.get("reachable_by") or []:
            assert actor in actors, (
                f"{name}: {mid} reachable_by {actor!r} not a canonical "
                "threat actor")

    for mnf in expected.get("must_not_find", []):
        nid = mnf.get("id", "")
        assert MNF_ID_RE.match(nid), f"{name}: bad must_not_find id {nid!r}"
        assert len(str(mnf.get("why", ""))) >= 15, (
            f"{name}: {nid} why is missing or too short")
        dc = mnf.get("defect_class")
        if dc is not None:
            assert dc in all_classes, (
                f"{name}: {nid} defect_class {dc!r} not in the "
                "defect-class vocabulary (live or deprecated)")

    for ap in expected.get("expected_attack_paths") or []:
        aid = ap.get("id", "")
        assert AP_ID_RE.match(aid), f"{name}: bad attack-path id {aid!r}"
        steps = ap.get("steps") or []
        assert len(steps) >= 2, f"{name}: {aid} has fewer than 2 steps"
        for step in steps:
            assert step in mf_ids, (
                f"{name}: {aid} step {step!r} is not a must_find id")

    # Anchor existence — static-tree corpora only (see _materialised_paths).
    paths = _materialised_paths(corpus_dir, manifest)
    if paths is not None:
        for section in ("must_find", "must_not_find"):
            for entry in expected.get(section, []):
                anchor = entry.get("anchor")
                if not anchor:
                    continue
                assert _anchor_resolves(anchor, paths), (
                    f"{name}: {entry.get('id')} anchor {anchor!r} does not "
                    "resolve to a file or directory under repo/")


def test_corpus_structure_and_expected_json() -> None:
    live, deprecated = _defect_vocab()
    all_classes = live | deprecated
    actors = _actor_vocab()
    corpora = _corpus_dirs()
    assert corpora, f"no corpus directories under {CORPORA_DIR}"
    for corpus_dir in corpora:
        _check_expected(corpus_dir, live, all_classes, actors)
    print(f"checked {len(corpora)} corpus(es)")


def test_baseline_covers_every_corpus() -> None:
    baseline = _load_json(BASELINE, "evaluation/baseline.json")
    corpora_entries = baseline.get("corpora") or {}
    for corpus_dir in _corpus_dirs():
        name = corpus_dir.name
        entry = corpora_entries.get(name)
        assert isinstance(entry, dict), (
            f"baseline.json has no entry for corpus {name!r}")
        modes = entry.get("modes")
        assert isinstance(modes, dict), (
            f"baseline.json {name}: missing modes block")
        for mode in ("diff", "sampled"):
            marker = modes.get(mode)
            assert marker == "pending" or isinstance(marker, dict), (
                f"baseline.json {name}.modes.{mode} must be 'pending' or a "
                f"scored entry — got {marker!r}")


def main() -> int:
    tests = [
        test_corpus_structure_and_expected_json,
        test_baseline_covers_every_corpus,
    ]
    for test in tests:
        try:
            test()
        except AssertionError as exc:
            print(f"FAILED: {test.__name__}: {exc}", file=sys.stderr)
            return 1
        except Exception as exc:  # noqa: BLE001 - surface unexpected failure
            print(f"ERROR: {test.__name__}: {exc!r}", file=sys.stderr)
            return 1
        print(f"passed: {test.__name__}")
    print("OK: corpus contract smoke test passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
