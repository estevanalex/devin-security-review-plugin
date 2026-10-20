#!/usr/bin/env python3
"""Lifecycle manager for the user-owned business context file.

Usage
-----
    context_state.py --context <path> --repo <path> [--work-dir <path>] --state
    context_state.py --context <path> --repo <path> --work-dir <path> --infer
    context_state.py --context <path> --update-field <name> --value <json>
                      --source confirmed [--confirmed-by <name>] [--out <path>]

`context.json` (schema: references/context-schema.json) lives at
`<repo>/.devin/sec-review/context.json`, is committed by the repository owner,
and carries four required fields (application_type, exposure, operators,
data_classes), each with {value, source: inferred|confirmed, evidence[]}.

This script implements three independent operations, selected by mutually
exclusive flags (this plugin's scripts use a flat-flag CLI, not argparse
subparsers):

--state
    Determine which of the calendar/fingerprint states applies to an existing
    (or absent) context.json, without running inference. Prints a JSON object
    with "state" in {absent, fresh, stale-calendar, stale-drift}.

--infer
    Re-run the cheap, conservative inference heuristics against the repository
    (and, if available, <work-dir>/deployable-units.json, arch-graph.json,
    repo-facts.json), compare the results field-by-field against whatever is
    on disk, and write an updated context.json. A field whose stored value has
    source "confirmed" is NEVER overwritten; if the freshly inferred value
    disagrees with it, the field is reported in "diverging_fields" instead so
    a human can be asked, per the "propose and append, never overwrite
    a confirmed value without asking".

--update-field
    Record a human confirmation for exactly one field: sets its value, marks
    source "confirmed", stamps confirmed_by/confirmed_on.

A caller-supplied `--assume-context` (Unattended mode, the sixth
state) is accepted here only so the flag can be documented in one place; it
has no effect on this script's own output, since it governs whether a *caller*
skips asking the user about the state this script reports, not how the state
is computed.

Exit codes
----------
0   success; JSON on stdout is authoritative
2   hard failure (bad arguments, --repo does not exist, cannot write --out)

Standard library only. No third-party dependencies.
"""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

SCHEMA_VERSION = "1.0"
FRESHNESS_DAYS = 30
REQUIRED_FIELDS = ("application_type", "exposure", "operators", "data_classes")

# Duplicated from preflight.py's PROJECT_MANIFEST_RE rather than imported --
# this plugin's scripts avoid cross-script imports so each remains
# independently runnable/testable.
MANIFEST_RE = re.compile(
    r"(^|/)("
    r"package\.json"
    r"|[^/]+\.csproj"
    r"|[^/]+\.sln"
    r"|requirements[^/]*\.txt"
    r"|pyproject\.toml"
    r"|pom\.xml"
    r"|go\.mod"
    r"|Cargo\.toml"
    r"|composer\.json"
    r")$",
    re.IGNORECASE,
)

# Narrower subset of manifests worth grepping for framework/dependency
# substrings -- these are the files that plausibly list package names.
DEPENDENCY_MANIFEST_RE = re.compile(
    r"(^|/)(package\.json|requirements[^/]*\.txt|pyproject\.toml)$",
    re.IGNORECASE,
)

AI_KEYWORDS = ("langchain", "langgraph", "model-context-protocol", "mcp-", "\"mcp\"", "openai", "anthropic")
WEB_KEYWORDS = ("express", "flask", "fastapi", "django", "spring-boot", "springframework", "aspnetcore", "asp.net")
CLI_KIND_HINTS = ("cli", "script", "job", "worker")

WALK_EXCLUDE_DIRS = {
    ".git", "node_modules", "vendor", ".venv", "venv", "__pycache__",
    "dist", "build", "bin", "obj", ".idea", ".vscode", ".mypy_cache",
    ".pytest_cache", "target",
}


def today_str() -> str:
    return datetime.now(timezone.utc).date().isoformat()


def parse_date(s: str):
    try:
        return datetime.strptime(s, "%Y-%m-%d").date()
    except (ValueError, TypeError):
        return None


# ---------------------------------------------------------------- file listing
def git_ls_files(repo: Path) -> list[str] | None:
    """Return tracked file paths (posix-style, repo-relative), or None if git
    is unavailable / this is not a git repository."""
    try:
        proc = subprocess.run(
            ["git", "-c", f"safe.directory={Path(repo).as_posix()}",
             "-C", str(repo), "ls-files"],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=60,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    return [l.strip() for l in proc.stdout.splitlines() if l.strip()]


def walk_files(repo: Path) -> list[str]:
    """Fallback file listing when git is unavailable: os.walk excluding the
    usual noise directories."""
    out: list[str] = []
    for dirpath, dirnames, filenames in os.walk(repo):
        dirnames[:] = [d for d in dirnames if d not in WALK_EXCLUDE_DIRS]
        for fn in filenames:
            rel = os.path.relpath(os.path.join(dirpath, fn), repo)
            out.append(rel.replace(os.sep, "/"))
    return out


def list_tracked_files(repo: Path) -> tuple[list[str], str]:
    files = git_ls_files(repo)
    if files is not None:
        return files, "git"
    return walk_files(repo), "walk"


# ---------------------------------------------------------------- fingerprint
def compute_fingerprint(repo: Path, work_dir: Path | None) -> tuple[str, str]:
    """Hash the sorted list of dependency-manifest paths plus, if present, the
    raw content of <work_dir>/deployable-units.json and arch-graph.json.

    Returns (hex_digest, method) where method is "git" or "walk" depending on
    how the file list was obtained.
    """
    files, method = list_tracked_files(repo)
    manifests = sorted(f for f in files if MANIFEST_RE.search(f))
    h = hashlib.sha256()
    for m in manifests:
        h.update(m.encode("utf-8"))
        h.update(b"\n")
    if work_dir:
        for name in ("deployable-units.json", "arch-graph.json"):
            p = work_dir / name
            if p.is_file():
                try:
                    h.update(p.read_bytes())
                except OSError:
                    pass
    return h.hexdigest(), method


# ---------------------------------------------------------------- context IO
def load_context(context_path: Path) -> dict | None:
    if not context_path.is_file():
        return None
    try:
        data = json.loads(context_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def empty_context() -> dict:
    return {
        "schema_version": SCHEMA_VERSION,
        "fields": {},
        "inferred_on": today_str(),
        "confirmed_on": None,
        "confirmed_by": None,
        "inference_fingerprint": "",
    }


# ---------------------------------------------------------------- state calc
def classify_state(context: dict | None, current_fingerprint: str) -> tuple[str, int | None, bool | None]:
    """Return (state, age_days, fingerprint_match) for the four file-derived
    states this script can determine without re-running inference."""
    if context is None:
        return "absent", None, None

    stored_fp = context.get("inference_fingerprint") or ""
    fingerprint_match = stored_fp == current_fingerprint

    inferred_on = parse_date(context.get("inferred_on", ""))
    if inferred_on is None:
        age_days = None
    else:
        age_days = (datetime.now(timezone.utc).date() - inferred_on).days

    if not fingerprint_match:
        return "stale-drift", age_days, fingerprint_match
    if age_days is not None and age_days > FRESHNESS_DAYS:
        return "stale-calendar", age_days, fingerprint_match
    return "fresh", age_days, fingerprint_match


# ---------------------------------------------------------------- inference
def read_json_file(path: Path) -> dict | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def read_text_capped(path: Path, limit: int = 200_000) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")[:limit]
    except OSError:
        return ""


def infer_application_type(repo: Path, files: list[str], units_data: dict | None) -> tuple[str, list[str]]:
    units = (units_data or {}).get("units") or []
    dep_manifests = sorted(f for f in files if DEPENDENCY_MANIFEST_RE.search(f))

    ai_evidence: list[str] = []
    web_evidence: list[str] = []
    for rel in dep_manifests:
        text = read_text_capped(repo / rel, 60_000).lower()
        if not text:
            continue
        if any(kw in text for kw in AI_KEYWORDS):
            ai_evidence.append(rel)
        if any(kw in text for kw in WEB_KEYWORDS):
            web_evidence.append(rel)

    # Direct manifest evidence (an actual grep hit on a dependency name) is a
    # stronger, cheaper signal than the presence of a deployable unit -- a
    # repository can obviously be a FastAPI service with no Dockerfile, so
    # gating on unit_count alone would mislabel it as a library. Unit
    # detection is used to sharpen "no evidence at all" into "library" versus
    # a more generic "web application", and to catch CLI-shaped units.
    if ai_evidence:
        return "agentic/AI application", ai_evidence

    if web_evidence:
        return "web API", web_evidence

    if not units:
        return "library/package (no deployable unit detected)", []

    if any(str(u.get("kind", "")).lower() in CLI_KIND_HINTS for u in units):
        cli_units = [u for u in units if str(u.get("kind", "")).lower() in CLI_KIND_HINTS]
        evidence = sorted({e for u in cli_units for e in (u.get("entry_point_evidence") or [])})
        return "CLI tool", evidence

    evidence = sorted({e for u in units for e in (u.get("entry_point_evidence") or [])})[:5]
    return "web application", evidence


def infer_exposure(units_data: dict | None) -> tuple[str, list[str]]:
    units = (units_data or {}).get("units") or []
    internet_facing = [u for u in units if u.get("internet_facing_hint") is True]
    if internet_facing:
        evidence = sorted({e for u in internet_facing for e in (u.get("entry_point_evidence") or [])})
        return "internet-facing", evidence
    return "internal-only or undetermined", []


def infer_operators() -> tuple[str, list[str]]:
    return "unknown -- not inferable from repository content alone", []


def infer_data_classes(facts_data: dict | None) -> tuple[list, list[str]]:
    if not facts_data:
        return [], []
    evidence: list[str] = []
    for key in ("secret_candidates", "iac_exposure_keys"):
        entries = facts_data.get(key) or []
        for entry in entries[:5]:
            if isinstance(entry, dict) and entry.get("file"):
                line = entry.get("line")
                evidence.append(f"{entry['file']}:{line}" if line else str(entry["file"]))
    return [], sorted(set(evidence))


def infer_all_fields(repo: Path, work_dir: Path | None) -> dict:
    files, _ = list_tracked_files(repo)
    units_data = read_json_file(work_dir / "deployable-units.json") if work_dir else None
    facts_data = read_json_file(work_dir / "repo-facts.json") if work_dir else None

    app_type_value, app_type_evidence = infer_application_type(repo, files, units_data)
    exposure_value, exposure_evidence = infer_exposure(units_data)
    operators_value, operators_evidence = infer_operators()
    data_classes_value, data_classes_evidence = infer_data_classes(facts_data)

    return {
        "application_type": {"value": app_type_value, "evidence": app_type_evidence},
        "exposure": {"value": exposure_value, "evidence": exposure_evidence},
        "operators": {"value": operators_value, "evidence": operators_evidence},
        "data_classes": {"value": data_classes_value, "evidence": data_classes_evidence},
    }


def merge_inference(context: dict, inferred: dict) -> tuple[dict, list[str], list[dict]]:
    """Merge freshly inferred field values into `context` in place.

    Returns (context, fields_updated, diverging_fields). A field currently
    stored with source "confirmed" is never overwritten; if the inferred
    value disagrees, it is reported as diverging instead.
    """
    fields = context.setdefault("fields", {})
    fields_updated: list[str] = []
    diverging_fields: list[dict] = []

    for name in REQUIRED_FIELDS:
        new_value = inferred[name]["value"]
        new_evidence = inferred[name]["evidence"]
        existing = fields.get(name)

        if existing is None:
            fields[name] = {"value": new_value, "source": "inferred", "evidence": new_evidence}
            fields_updated.append(name)
            continue

        if existing.get("source") == "confirmed":
            if existing.get("value") != new_value:
                diverging_fields.append({
                    "field": name,
                    "confirmed_value": existing.get("value"),
                    "inferred_value": new_value,
                    "evidence": new_evidence,
                })
            # Never overwrite a confirmed value.
            continue

        # source == "inferred" (or unrecognised): a fresher inference wins.
        fields[name] = {"value": new_value, "source": "inferred", "evidence": new_evidence}
        fields_updated.append(name)

    return context, fields_updated, diverging_fields


# ---------------------------------------------------------------------- main
def cmd_state(args) -> int:
    repo = Path(args.repo).expanduser().resolve()
    if not repo.is_dir():
        print(json.dumps({"errors": [f"repo path does not exist: {repo}"]}, indent=2))
        return 2
    work_dir = Path(args.work_dir).expanduser().resolve() if args.work_dir else None

    context_path = Path(args.context).expanduser()
    context = load_context(context_path)
    current_fp, method = compute_fingerprint(repo, work_dir)
    state, age_days, fingerprint_match = classify_state(context, current_fp)

    print(json.dumps({
        "state": state,
        "context_path": str(context_path),
        "age_days": age_days,
        "fingerprint_match": fingerprint_match,
        "current_fingerprint": current_fp,
        "fingerprint_method": method,
    }, indent=2))
    return 0


def cmd_infer(args) -> int:
    repo = Path(args.repo).expanduser().resolve()
    if not repo.is_dir():
        print(json.dumps({"errors": [f"repo path does not exist: {repo}"]}, indent=2))
        return 2
    work_dir = Path(args.work_dir).expanduser().resolve() if args.work_dir else None

    context_path = Path(args.context).expanduser()
    out_path = Path(args.out).expanduser() if args.out else context_path

    existing = load_context(context_path)
    current_fp, method = compute_fingerprint(repo, work_dir)
    state_before, _, _ = classify_state(existing, current_fp)

    context = existing if existing is not None else empty_context()
    context.setdefault("schema_version", SCHEMA_VERSION)
    context.setdefault("fields", {})
    context.setdefault("confirmed_on", None)
    context.setdefault("confirmed_by", None)

    inferred = infer_all_fields(repo, work_dir)
    context, fields_updated, diverging_fields = merge_inference(context, inferred)

    context["inferred_on"] = today_str()
    context["inference_fingerprint"] = current_fp

    try:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(context, indent=2) + "\n", encoding="utf-8")
    except OSError as exc:
        print(json.dumps({"errors": [f"cannot write {out_path}: {exc}"]}, indent=2))
        return 2

    print(json.dumps({
        "context_path": str(out_path),
        "state_before": state_before,
        "fields_updated": fields_updated,
        "diverging_fields": diverging_fields,
        "requires_confirmation": bool(diverging_fields) or state_before == "absent",
        "fingerprint_method": method,
    }, indent=2))
    return 0


def cmd_update_field(args) -> int:
    context_path = Path(args.context).expanduser()
    out_path = Path(args.out).expanduser() if args.out else context_path

    try:
        value = json.loads(args.value)
    except (json.JSONDecodeError, ValueError) as exc:
        print(json.dumps({"errors": [f"--value is not valid JSON: {exc}"]}, indent=2))
        return 2

    context = load_context(context_path)
    if context is None:
        context = empty_context()
    context.setdefault("schema_version", SCHEMA_VERSION)
    fields = context.setdefault("fields", {})

    fields[args.update_field] = {
        "value": value,
        "source": "confirmed",
        "evidence": [],
        "confirmed_by": args.confirmed_by,
    }
    context["confirmed_on"] = today_str()
    if args.confirmed_by:
        context["confirmed_by"] = args.confirmed_by

    try:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(context, indent=2) + "\n", encoding="utf-8")
    except OSError as exc:
        print(json.dumps({"errors": [f"cannot write {out_path}: {exc}"]}, indent=2))
        return 2

    print(json.dumps({
        "context_path": str(out_path),
        "field": args.update_field,
        "value": value,
    }, indent=2))
    return 0


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--context", required=True, help="path to context.json (may not exist yet)")
    ap.add_argument("--repo", help="absolute path to the target repository (required for --state/--infer)")
    ap.add_argument("--work-dir", help="directory containing deployable-units.json/arch-graph.json/repo-facts.json")
    ap.add_argument("--out", help="write result here instead of back to --context")

    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--state", action="store_true", help="report the current lifecycle state")
    mode.add_argument("--infer", action="store_true", help="re-run inference and merge into context.json")
    mode.add_argument("--update-field", metavar="FIELD", help="record a human confirmation for one field")

    ap.add_argument("--value", help="JSON-literal value for --update-field")
    ap.add_argument("--source", choices=["confirmed", "inferred"], help="provenance for --update-field (only 'confirmed' is meaningful here)")
    ap.add_argument("--confirmed-by", help="free-text identity of the confirming human")
    ap.add_argument(
        "--assume-context",
        action="store_true",
        help=(
            "Unattended-mode marker for the CALLER: this script still reports the "
            "underlying file-derived state; the caller decides whether to skip "
            "asking the user about it. No effect on this script's own output."
        ),
    )

    args = ap.parse_args(argv[1:])

    if args.state or args.infer:
        if not args.repo:
            print(json.dumps({"errors": ["--repo is required with --state/--infer"]}, indent=2))
            return 2

    if args.state:
        return cmd_state(args)
    if args.infer:
        if not args.work_dir:
            print(json.dumps({"errors": ["--work-dir is required with --infer"]}, indent=2))
            return 2
        return cmd_infer(args)

    # --update-field
    if args.value is None:
        print(json.dumps({"errors": ["--value is required with --update-field"]}, indent=2))
        return 2
    if args.source != "confirmed":
        print(json.dumps({"errors": ["--source must be 'confirmed' for --update-field"]}, indent=2))
        return 2
    return cmd_update_field(args)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
