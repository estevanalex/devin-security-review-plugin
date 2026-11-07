#!/usr/bin/env python3
"""Measure finding-ID stability between two runs of the same corpus.

Usage
-----
    # Auto-discover <corpus>/ + <corpus>-run2/ pairs under evaluation/results/
    measure_id_stability.py [--results-dir evaluation/results]

    # Explicit pairs (each PATH is a findings.json or a dir containing one)
    measure_id_stability.py --pair NAME PATH_A PATH_B [--pair ...]

    # Also write the recomputed findings.json files for evaluate.py --baseline
    measure_id_stability.py --emit-dir <dir>

    # Machine-readable report
    measure_id_stability.py --json <path>

Why this exists
---------------
``tools/evaluate.py --baseline`` compares the IDs stored in two findings
files, which only works when both files were produced under the SAME ID
basis. After a basis change (v1 -> v2 -> v3), stored IDs from older runs
are not comparable at all -- the ~7% (5/72) measurement that motivated the
schema-3.0 rebase was taken on the v2 basis and says nothing about whether
`defect_class | file-anchor` actually stabilised IDs.

This tool closes that gap WITHOUT re-running the pipeline: it feeds each
run's findings.json through ``plugin/scripts/findings_state.py`` -- the
sole ID authority, which always recomputes rather than trusting stored
IDs -- and compares the recomputed ID sets. The result is the counterfactual
question the rebase needed answered: "given the run-to-run finding variance
these corpora actually exhibited, would the current ID basis have kept the
IDs stable?"

Honesty boundary
----------------
This is a BASIS-level measurement over historical finding sets, not a fresh
pipeline run. A real second run can differ in the findings themselves
(different defect_class or evidence[0] anchor chosen by the subagents),
which this method cannot predict. Treat the numbers as evidence about the
ID basis, and re-measure with real run pairs when they exist.

What is compared
----------------
* ``findings[].id`` -- the stable ``SR-`` IDs (recomputed).
* ``attack_paths[].id`` -- the ``AP-`` IDs (recomputed from resolved step
  finding IDs, so they stabilise only if the underlying findings do).
* Per-(defect_class, anchor) basis groups: how many bases were observed in
  BOTH runs and how many produced identical ID *sets*. This separates "the
  same defect got a different ID" (basis instability -- the thing the rebase
  targeted) from "the runs simply found different findings" (set variance).

Exit codes
----------
0   measurement completed (stability is data, not a gate)
2   operational error (missing file, findings_state failure, bad args)

Stdlib only -- no third-party dependencies.
"""

import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = REPO_ROOT / "evaluation" / "results"
FINDINGS_STATE = REPO_ROOT / "plugin" / "scripts" / "findings_state.py"

# findings_state.py is the sole ID authority; importing it (read-only use of
# its normalisation helpers) keeps this tool's basis key byte-identical to
# the one the plugin hashes. The recompute itself always goes through the
# script as a subprocess so collision salting and attack-path IDs are
# produced by the real code path, not a re-implementation.
sys.path.insert(0, str(FINDINGS_STATE.parent))
import findings_state  # noqa: E402

_normalise = findings_state.normalise_text
_first_evidence = findings_state.first_evidence_anchor


def die(msg: str) -> "None":
    print(f"[measure_id_stability] ERROR: {msg}", file=sys.stderr)
    sys.exit(2)


def basis_key(finding: dict) -> str:
    """The unsalted v3 ID basis `defect_class|file-anchor` for a finding.

    Mirrors findings_state._id_basis() but deliberately skips its closed-
    vocabulary validation: a measurement tool must report on whatever a
    historical file contains, and findings_state.py itself will already
    have died loudly during the recompute step if a defect_class is invalid.
    """
    defect_class = _normalise(finding.get("defect_class", ""))
    anchor = _normalise(_first_evidence(finding))
    return "|".join((defect_class, anchor))


def plain_id(finding: dict) -> str:
    """The unsalted SR- id a finding's basis hashes to (no collision salt)."""
    digest = hashlib.sha256(basis_key(finding).encode("utf-8")).hexdigest()[:10]
    return f"SR-{digest}"


def _resolve_findings_path(path: Path) -> Path:
    """Accept a findings.json file or a directory containing one."""
    if path.is_dir():
        candidate = path / "findings.json"
        if not candidate.is_file():
            die(f"no findings.json inside directory: {path}")
        return candidate
    if not path.is_file():
        die(f"findings file not found: {path}")
    return path


def recompute_ids(findings_path: Path, out_path: Path) -> dict:
    """Run findings_state.py on a findings file; return the recomputed doc.

    findings_state.py always recomputes IDs from defect_class + evidence
    anchor under the CURRENT basis, so this both re-bases older-schema files
    and verifies that already-current files carry correct IDs.
    """
    out_path.parent.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        [
            sys.executable,
            str(FINDINGS_STATE),
            "--findings", str(findings_path),
            "--out", str(out_path),
        ],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        die(
            f"findings_state.py failed on {findings_path} "
            f"(exit {proc.returncode}): {proc.stderr.strip()}"
        )
    try:
        return json.loads(out_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        die(f"recomputed output unreadable ({out_path}): {exc}")


def _section_ids(doc: dict, section: str) -> list:
    entries = doc.get(section)
    if not isinstance(entries, list):
        return []
    return [e.get("id") for e in entries if isinstance(e, dict) and e.get("id")]


def _overlap_stats(ids_a: list, ids_b: list) -> dict:
    set_a, set_b = set(ids_a), set(ids_b)
    inter, union = set_a & set_b, set_a | set_b
    return {
        "overlap": len(inter),
        "union": len(union),
        "ratio": (len(inter) / len(union)) if union else 1.0,
    }


def _basis_groups(doc: dict) -> dict:
    """Map unsalted basis key -> sorted list of assigned finding IDs."""
    groups: dict[str, list] = {}
    for finding in doc.get("findings") or []:
        if not isinstance(finding, dict):
            continue
        groups.setdefault(basis_key(finding), []).append(finding.get("id"))
    return {k: sorted(v) for k, v in groups.items()}


def _salted_count(doc: dict) -> int:
    """Findings whose assigned ID is not the plain (unsalted) basis hash --
    i.e. members of a collision group that received a deterministic salt."""
    count = 0
    for finding in doc.get("findings") or []:
        if not isinstance(finding, dict) or not finding.get("id"):
            continue
        if finding["id"] != plain_id(finding):
            count += 1
    return count


def compare_runs(doc_a: dict, doc_b: dict) -> dict:
    """Compare two RECOMPUTED findings docs on the current ID basis."""
    ids_a = _section_ids(doc_a, "findings")
    ids_b = _section_ids(doc_b, "findings")
    ap_a = _section_ids(doc_a, "attack_paths")
    ap_b = _section_ids(doc_b, "attack_paths")

    groups_a, groups_b = _basis_groups(doc_a), _basis_groups(doc_b)
    shared = sorted(set(groups_a) & set(groups_b))
    only_a = sorted(set(groups_a) - set(groups_b))
    only_b = sorted(set(groups_b) - set(groups_a))
    stable = [b for b in shared if groups_a[b] == groups_b[b]]

    return {
        "finding_ids": _overlap_stats(ids_a, ids_b),
        "attack_path_ids": _overlap_stats(ap_a, ap_b),
        "bases": {
            "shared": len(shared),
            "stable": len(stable),
            "only_a": len(only_a),
            "only_b": len(only_b),
            # Detail for the report: bases observed in both runs whose ID
            # sets diverged (collision-group membership or salt order differed).
            "unstable": sorted(set(shared) - set(stable)),
        },
        "collision_salted": {"a": _salted_count(doc_a), "b": _salted_count(doc_b)},
        "counts": {"a": len(ids_a), "b": len(ids_b)},
    }


def discover_pairs(results_dir: Path) -> list:
    """Find <corpus>/findings.json + <corpus>-run2/findings.json pairs.

    Returns a sorted list of (name, path_a, path_b) where paths point at the
    findings.json files. A directory named '<x>-run2' is only ever the B side
    of pair '<x>'; it is never itself discovered as an A side unless a
    '<x>-run2-run2' sibling exists (it does not, by convention).
    """
    pairs = []
    if not results_dir.is_dir():
        return pairs
    for entry in sorted(results_dir.iterdir()):
        if not entry.is_dir() or entry.name.endswith("-run2"):
            continue
        findings_a = entry / "findings.json"
        findings_b = results_dir / f"{entry.name}-run2" / "findings.json"
        if findings_a.is_file() and findings_b.is_file():
            pairs.append((entry.name, findings_a, findings_b))
    return pairs


def _fmt_overlap(stats: dict) -> str:
    return f"{stats['overlap']}/{stats['union']} ({stats['ratio'] * 100:.0f}%)"


def measure_pair(name: str, path_a: Path, path_b: Path, work_dir: Path,
                 emit_dir: "Path | None") -> dict:
    """Recompute both sides under the current ID basis and compare."""
    src_a = _resolve_findings_path(path_a)
    src_b = _resolve_findings_path(path_b)
    pair_work = work_dir / name
    pair_work.mkdir(parents=True, exist_ok=True)
    out_a = pair_work / "a.recomputed.json"
    out_b = pair_work / "b.recomputed.json"

    doc_a = recompute_ids(src_a, out_a)
    doc_b = recompute_ids(src_b, out_b)

    if emit_dir is not None:
        emit_dir.mkdir(parents=True, exist_ok=True)
        for tag, doc in (("a", doc_a), ("b", doc_b)):
            (emit_dir / f"{name}-{tag}.recomputed.json").write_text(
                json.dumps(doc, indent=2) + "\n", encoding="utf-8"
            )

    result = compare_runs(doc_a, doc_b)
    result["name"] = name
    result["sources"] = {"a": str(src_a), "b": str(src_b)}
    return result


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Measure finding-ID stability between two runs of a corpus "
                    "under the current ID basis (recomputed via findings_state.py).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument(
        "--results-dir",
        default=str(RESULTS_DIR),
        help="Directory scanned for <corpus>/ + <corpus>-run2/ pairs "
             "(default: evaluation/results/).",
    )
    p.add_argument(
        "--pair",
        nargs=3,
        metavar=("NAME", "PATH_A", "PATH_B"),
        action="append",
        default=[],
        help="Explicit pair to measure; repeatable. PATH may be a "
             "findings.json or a directory containing one. When any --pair "
             "is given, auto-discovery is skipped.",
    )
    p.add_argument(
        "--emit-dir",
        help="Write each side's recomputed findings.json here as "
             "<name>-a.recomputed.json / <name>-b.recomputed.json, for "
             "feeding to evaluate.py --baseline.",
    )
    p.add_argument("--json", help="Write the machine-readable report to this path.")
    return p.parse_args()


def main() -> int:
    args = parse_args()

    if args.pair:
        jobs = [
            (name, Path(a), Path(b)) for name, a, b in args.pair
        ]
    else:
        jobs = discover_pairs(Path(args.results_dir))
        if not jobs:
            print(
                f"No <corpus>-run2 pairs found under {args.results_dir}.",
                file=sys.stderr,
            )
            return 2

    emit_dir = Path(args.emit_dir) if args.emit_dir else None
    results = []
    with tempfile.TemporaryDirectory(prefix="id-stability-") as tmp:
        for name, path_a, path_b in jobs:
            try:
                result = measure_pair(name, path_a, path_b, Path(tmp), emit_dir)
            except SystemExit:
                raise
            except Exception as exc:  # noqa: BLE001
                die(f"pair '{name}' failed: {exc}")
            results.append(result)
            fi = result["finding_ids"]
            ap = result["attack_path_ids"]
            bases = result["bases"]
            salted = result["collision_salted"]
            print(f"\n{name}")
            print(f"  findings      : {result['counts']['a']} vs {result['counts']['b']} "
                  f"-> ID overlap {_fmt_overlap(fi)}")
            print(f"  attack paths  : ID overlap {_fmt_overlap(ap)}")
            print(f"  bases         : {bases['shared']} shared, "
                  f"{bases['stable']} stable, "
                  f"{bases['only_a']} only-A, {bases['only_b']} only-B")
            if bases["unstable"]:
                print(f"  unstable bases: {', '.join(bases['unstable'])}")
            print(f"  salted IDs    : a={salted['a']} b={salted['b']} "
                  "(collision-group members)")

    # Overall roll-up across all measured pairs.
    total_inter = sum(r["finding_ids"]["overlap"] for r in results)
    total_union = sum(r["finding_ids"]["union"] for r in results)
    ap_inter = sum(r["attack_path_ids"]["overlap"] for r in results)
    ap_union = sum(r["attack_path_ids"]["union"] for r in results)
    bases_shared = sum(r["bases"]["shared"] for r in results)
    bases_stable = sum(r["bases"]["stable"] for r in results)
    report = {
        "pairs": results,
        "overall": {
            "finding_id_overlap": f"{total_inter}/{total_union} "
                                  f"({(total_inter / total_union * 100) if total_union else 0:.1f}%)",
            "attack_path_id_overlap": f"{ap_inter}/{ap_union} "
                                      f"({(ap_inter / ap_union * 100) if ap_union else 0:.1f}%)",
            "bases_shared": bases_shared,
            "bases_stable": bases_stable,
        },
    }

    print("\n" + "=" * 60)
    print("OVERALL")
    print(f"  finding IDs   : {report['overall']['finding_id_overlap']}")
    print(f"  attack-path IDs: {report['overall']['attack_path_id_overlap']}")
    print(f"  bases         : {bases_stable}/{bases_shared} stable")
    print("=" * 60)

    if args.json:
        Path(args.json).write_text(
            json.dumps(report, indent=2) + "\n", encoding="utf-8"
        )
        print(f"report written: {args.json}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
