"""
tools/ci.py — Regression gate for the security architecture review plugin.

Runs two checks in sequence and fails if either fails:

  1. Plugin structure validation (tools/validate-sec-review-plugin.py)
  2. Harness scoring (tools/evaluate.py --all) — only if evaluation/results/
     contains at least one findings file — followed by a findings-count
     drift check against evaluation/baseline.json, including mode-scoped
     <corpus>-<mode>/ result directories.

Usage
-----
  python tools/ci.py              # full gate
  python tools/ci.py --skip-eval # structure only (before any run exists)

Exit codes
----------
  0   All gates passed.
  1   One or more gates failed.
  2   Error (subprocess failure, file not found).

Stdlib only — no third-party dependencies.
"""

import argparse
import pathlib
import subprocess
import sys

REPO_ROOT = pathlib.Path(__file__).parent.parent.resolve()
RESULTS_DIR = REPO_ROOT / "evaluation" / "results"
BASELINE_FILE = REPO_ROOT / "evaluation" / "baseline.json"


def run(cmd: list[str], label: str) -> bool:
    """Run a command, print output, and return True on success."""
    print(f"\n{'=' * 60}")
    print(f"Running: {label}")
    print(f"Command: {' '.join(str(c) for c in cmd)}")
    print("=" * 60)
    result = subprocess.run(cmd, capture_output=False)
    if result.returncode == 0:
        print(f"\n[PASS] {label}")
    else:
        print(f"\n[FAIL] {label} (exit {result.returncode})")
    return result.returncode == 0


def _envelope_check(label: str, count: int, base: int) -> bool:
    lo, hi = int(base * 0.75), int(base * 1.25) + 1
    if lo <= count <= hi:
        print(f"  PASS  {label}: {count} findings (baseline {base}, envelope {lo}–{hi})")
        return True
    print(f"  FAIL  {label}: {count} findings outside baseline envelope "
          f"{lo}–{hi} (baseline {base})")
    return False


def check_baseline_regression(results_dir: pathlib.Path) -> bool:
    """
    Compare per-corpus findings counts in evaluation/results/ against
    evaluation/baseline.json. A count outside the baseline's ±25% envelope
    is a regression — the same envelope convention the corpus budgets use.
    Mode-scoped runs under <corpus>-<mode>/ are checked against
    corpora.<corpus>.modes.<mode>.findings once a numeric entry exists.
    Returns True if no regressions (or baseline absent — first run).
    """
    if not BASELINE_FILE.is_file():
        print(
            "Note: evaluation/baseline.json not found. "
            "Regression comparison skipped — run is being treated as establishing the baseline."
        )
        return True

    import json
    baseline = json.loads(BASELINE_FILE.read_text(encoding="utf-8"))
    corpora = baseline.get("corpora", {})
    print(f"Baseline loaded: {len(corpora)} corpus entries")
    ok = True
    for result_file in sorted(results_dir.glob("*.json")):
        name = result_file.stem
        entry = corpora.get(name)
        if not entry or not isinstance(entry.get("findings"), int):
            print(f"  note  {name}: no baseline count — skipped")
            continue
        try:
            findings = json.loads(result_file.read_text(encoding="utf-8"))
            count = len(findings.get("findings", []))
        except (json.JSONDecodeError, AttributeError) as exc:
            print(f"  FAIL  {name}: unreadable results file ({exc})")
            ok = False
            continue
        if not _envelope_check(name, count, entry["findings"]):
            ok = False

    # Mode-scoped results live in <corpus>-<mode>/ directories.
    for result_dir in sorted(results_dir.iterdir()):
        if not result_dir.is_dir():
            continue
        if result_dir.name.endswith("-diff"):
            corpus, mode = result_dir.name[:-5], "diff"
        elif result_dir.name.endswith("-sampled"):
            corpus, mode = result_dir.name[:-8], "sampled"
        else:
            continue
        entry = (corpora.get(corpus) or {}).get("modes", {}).get(mode)
        if not isinstance(entry, dict) or not isinstance(
                entry.get("findings"), int):
            print(f"  note  {result_dir.name}: no mode baseline count — skipped")
            continue
        findings_file = result_dir / "findings.json"
        try:
            findings = json.loads(findings_file.read_text(encoding="utf-8"))
            count = len(findings.get("findings", []))
        except (json.JSONDecodeError, AttributeError, OSError) as exc:
            print(f"  FAIL  {result_dir.name}: unreadable findings.json ({exc})")
            ok = False
            continue
        if not _envelope_check(result_dir.name, count, entry["findings"]):
            ok = False
    return ok


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="CI regression gate for the security architecture review plugin."
    )
    p.add_argument(
        "--skip-eval",
        action="store_true",
        help="Skip the evaluate.py step (structure validation only).",
    )
    p.add_argument(
        "--skip-validate",
        action="store_true",
        help="Skip the validate-sec-review-plugin.py step.",
    )
    return p.parse_args()


def main() -> int:
    args = parse_args()
    passed = True

    # Step 1: plugin structure validation.
    if not args.skip_validate:
        validator = REPO_ROOT / "tools" / "validate-sec-review-plugin.py"
        if not validator.is_file():
            print(f"ERROR: validator not found: {validator}", file=sys.stderr)
            return 2
        ok = run([sys.executable, str(validator)], "Plugin structure validation")
        if not ok:
            passed = False

    # Step 2: evaluation harness (only if results exist).
    if not args.skip_eval:
        if not RESULTS_DIR.is_dir() or not list(RESULTS_DIR.glob("*.json")):
            print(
                "\nNote: evaluation/results/ is empty — no findings files to score. "
                "Run the plugin against a materialised corpus first, save the "
                "findings.json to evaluation/results/<corpus>.json, then re-run ci.py."
            )
        else:
            evaluator = REPO_ROOT / "tools" / "evaluate.py"
            if not evaluator.is_file():
                print(f"ERROR: evaluator not found: {evaluator}", file=sys.stderr)
                return 2
            ok = run([sys.executable, str(evaluator), "--all"], "Evaluation harness")
            if not ok:
                passed = False

            # Baseline regression check.
            if not check_baseline_regression(RESULTS_DIR):
                passed = False

    print(f"\n{'=' * 60}")
    print(f"CI gate: {'PASS' if passed else 'FAIL'}")
    print("=" * 60)
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
