#!/usr/bin/env python3
"""Validate user-owned input files before they are consumed by the plugin.

User-owned files live inside the review namespace (<repo>/.devin/sec-review/)
and can be created or edited by security engineers to tune plugin behaviour.
A malformed file (accidental or adversarial) can corrupt an entire review run.
This script gates on the files it can validate before the subagents start.

Files validated
---------------
baseline.json      Human triage decisions keyed by finding ID. Malformed
                   baselines silently widen scope (findings_state.py skips
                   unknown keys) or crash the ID step. Checked for valid JSON
                   and expected schema shape.

context.json       Business context (application type, exposure, operators,
                   data classes). If malformed, discovery starts with no
                   context and produces generic findings. Checked for valid
                   JSON and required fields.

dfd-corrections.md Optional Markdown with YAML frontmatter corrections to the
                   auto-generated DFD. Checked for valid YAML frontmatter.

Usage
-----
    python scripts/validate_user_inputs.py
        --ns-dir <repo>/.devin/sec-review
        [--verbose]

Exit codes
----------
0   All files valid (or absent — absent optional files are not an error).
1   At least one file is invalid.
2   Error (bad arguments, missing required argument).

Stdlib only. No third-party dependencies.
"""

import argparse
import json
import pathlib
import re
import sys

# Minimal baseline entry shape (subset of findings-schema.json baseline block).
BASELINE_DECISION_VALUES = {"accepted-risk", "false-positive", "resolved"}
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

# Required fields for context.json.
CONTEXT_REQUIRED_FIELDS = {"application_type", "exposure"}


def error(msg: str) -> None:
    print(f"  ERROR: {msg}", file=sys.stderr)


def warn(msg: str) -> None:
    print(f"  WARN:  {msg}")


def ok(msg: str) -> None:
    print(f"  OK:    {msg}")


def check_absent(path: pathlib.Path, label: str) -> None:
    print(f"{label}: not present (skipped)")


# ---------------------------------------------------------------------------
# baseline.json
# ---------------------------------------------------------------------------
def validate_baseline(path: pathlib.Path, verbose: bool) -> int:
    """Return number of errors found."""
    if not path.is_file():
        check_absent(path, "baseline.json")
        return 0

    print("baseline.json:")
    errs = 0

    try:
        raw = path.read_text(encoding="utf-8")
        data = json.loads(raw)
    except json.JSONDecodeError as e:
        error(f"invalid JSON: {e}")
        return 1

    if not isinstance(data, dict):
        error("baseline.json must be a JSON object")
        return 1

    # Two valid shapes:
    # (a) the new evaluation/baseline.json: {"schema_version": "...", "corpora": {...}}
    # (b) the per-repo findings baseline: {"SR-...": {"decision": ..., "owner": ..., ...}}
    if "corpora" in data:
        # evaluation/baseline.json shape — just check it's parseable
        ok(f"evaluation baseline shape (corpora={len(data.get('corpora', {}))} entries)")
        return 0

    # Per-repo baseline: each key must be an SR- ID, each value a baseline block.
    for finding_id, entry in data.items():
        if not isinstance(finding_id, str):
            error(f"key {finding_id!r} is not a string")
            errs += 1
            continue
        if not isinstance(entry, dict):
            error(f"{finding_id}: value must be an object, got {type(entry).__name__}")
            errs += 1
            continue
        decision = entry.get("decision")
        if decision not in BASELINE_DECISION_VALUES:
            error(
                f"{finding_id}: decision '{decision}' must be one of "
                f"{sorted(BASELINE_DECISION_VALUES)}"
            )
            errs += 1
        owner = entry.get("owner", "")
        if not owner:
            warn(f"{finding_id}: no 'owner' field — who approved this baseline entry?")
        date = entry.get("date", "")
        if date and not DATE_RE.match(date):
            error(f"{finding_id}: date '{date}' is not YYYY-MM-DD")
            errs += 1
        review_by = entry.get("review_by")
        if review_by and not DATE_RE.match(str(review_by)):
            error(f"{finding_id}: review_by '{review_by}' is not YYYY-MM-DD")
            errs += 1
        if verbose:
            ok(f"{finding_id}: {decision}")

    total = len(data)
    if errs == 0:
        ok(f"{total} baseline entries valid")
    else:
        error(f"{errs}/{total} baseline entries invalid")

    return errs


# ---------------------------------------------------------------------------
# context.json
# ---------------------------------------------------------------------------
def validate_context(path: pathlib.Path, verbose: bool) -> int:
    if not path.is_file():
        check_absent(path, "context.json")
        return 0

    print("context.json:")
    errs = 0

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        error(f"invalid JSON: {e}")
        return 1

    if not isinstance(data, dict):
        error("context.json must be a JSON object")
        return 1

    missing = CONTEXT_REQUIRED_FIELDS - data.keys()
    for field in sorted(missing):
        error(f"missing required field '{field}'")
        errs += 1

    if errs == 0:
        ok(f"required fields present: {sorted(CONTEXT_REQUIRED_FIELDS)}")

    return errs


# ---------------------------------------------------------------------------
# dfd-corrections.md
# ---------------------------------------------------------------------------
def validate_dfd_corrections(path: pathlib.Path, verbose: bool) -> int:
    if not path.is_file():
        check_absent(path, "dfd-corrections.md")
        return 0

    print("dfd-corrections.md:")
    content = path.read_text(encoding="utf-8")

    if not content.startswith("---"):
        # No YAML frontmatter — valid, just a plain Markdown file.
        ok("no YAML frontmatter (plain Markdown, accepted)")
        return 0

    # Minimal YAML frontmatter extraction.
    end = content.find("\n---", 3)
    if end == -1:
        error("opened frontmatter with '---' but no closing '---' found")
        return 1

    fm_block = content[3:end].strip()
    # Very basic check: lines must be "key: value" or "- value" (YAML list).
    bad_lines = []
    for i, line in enumerate(fm_block.splitlines(), start=2):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not (re.match(r"^\w[\w\- ]*:", line) or stripped.startswith("- ")):
            bad_lines.append(f"line {i}: {line!r}")

    if bad_lines:
        for bl in bad_lines:
            error(f"suspicious YAML: {bl}")
        return len(bad_lines)

    ok("YAML frontmatter well-formed (basic parse)")
    return 0


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Validate user-owned plugin input files before a review run.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument(
        "--ns-dir",
        required=True,
        help="The plugin namespace directory: <repo>/.devin/sec-review/",
    )
    p.add_argument("--verbose", "-v", action="store_true")
    return p.parse_args()


def main() -> int:
    args = parse_args()
    ns_dir = pathlib.Path(args.ns_dir)
    if not ns_dir.is_dir():
        print(f"Note: namespace directory does not exist: {ns_dir} — no files to validate.")
        return 0

    files_checked = 0
    total_errors = 0

    for check_fn, path in [
        (validate_baseline, ns_dir / "baseline.json"),
        (validate_context, ns_dir / "context.json"),
        (validate_dfd_corrections, ns_dir / "dfd-corrections.md"),
    ]:
        files_checked += 1
        total_errors += check_fn(path, args.verbose)

    sep = "-" * 50
    print(f"\n{sep}")
    print(f"Checked {files_checked} file(s): {total_errors} error(s)")
    print(sep)
    return 0 if total_errors == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
