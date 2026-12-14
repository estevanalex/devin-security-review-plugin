#!/usr/bin/env python3
"""verify_manifest.py — verify and optionally repair a subagent handoff.

Checks that the section Markdown file and the manifest JSON file both exist and
are non-empty, that the manifest is valid JSON, and that the manifest's own
path pointers match the files supplied on the command line.

With `--repair`, common subagent output defects are fixed in place (or written
to `--out`):

- Trailing non-JSON text after the first top-level JSON object is stripped.
- Missing `section_file`, `manifest_file`, or `model_used` are populated from
  the command-line defaults.
- Double-encoded (cp1252-mangled) UTF-8 in manifest string values is reverted —
  e.g. pointer headings emitted as `â€"` instead of `—`, which otherwise can
  never match the assembled report's headings.

This script is intentionally small and cross-platform: no shell pipelines,
no POSIX-only utilities, and no assumption about the working directory.
"""

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import report_integrity  # noqa: E402

REQUIRED_KEYS = ("section_file", "manifest_file", "model_used")


def _demojibake(value: str) -> str:
    """Undo cp1252 double-encoding of UTF-8 text, sequence by sequence.

    Delegates to ``report_integrity.repair_text`` -- the shared segment-
    scoped repair -- so a corrupted pointer inside otherwise clean prose is
    fixed even when the whole string cannot round-trip through cp1252, and
    sequences the old ``â€|Ã[\\x80-\\xbf]|Â\\xa0`` signature missed (e.g. a
    latin-1 misread surfacing raw C1 chars) are repaired too. Unrecoverable
    text is left for validate_report.py to flag.
    """
    fixed, _ = report_integrity.repair_text(value)
    return fixed


def _repair_mojibake(obj: object, path: str = "$",
                     changes: list[str] | None = None) -> list[str]:
    """Walk a decoded JSON structure, repairing mojibake in string values.
    Returns a list of change descriptions."""
    if changes is None:
        changes = []
    if isinstance(obj, dict):
        for key, val in list(obj.items()):
            child = f"{path}.{key}"
            if isinstance(val, str):
                fixed = _demojibake(val)
                if fixed != val:
                    obj[key] = fixed
                    changes.append(f"{child}: repaired double-encoded text")
            else:
                _repair_mojibake(val, child, changes)
    elif isinstance(obj, list):
        for i, val in enumerate(obj):
            child = f"{path}[{i}]"
            if isinstance(val, str):
                fixed = _demojibake(val)
                if fixed != val:
                    obj[i] = fixed
                    changes.append(f"{child}: repaired double-encoded text")
            else:
                _repair_mojibake(val, child, changes)
    return changes


def _repair_collections(manifest: dict, changes: list[str]) -> None:
    """Normalise drifted field names in the discovery manifest's collections.

    Subagents sometimes emit alias keys (`id`, `verification_question`,
    `title`, `data_classification`, `candidates`) where the contract names
    `candidate_id`, `question_to_verify`, `title_hint`, `data_class` and
    `candidate_ids`. The canonical key is set from the alias; the alias is
    left in place so nothing downstream that happened to read it breaks.
    No values are invented — a missing canonical field with no alias stays
    missing and is still reported by validate_report.
    """
    flows = manifest.get("flows")
    if isinstance(flows, list):
        for i, flow in enumerate(flows):
            if not isinstance(flow, dict):
                continue
            if "flow_id" not in flow and "id" in flow:
                flow["flow_id"] = flow["id"]
                changes.append(f"flows[{i}]: id -> flow_id")
            if "data_class" not in flow and "data_classification" in flow:
                flow["data_class"] = flow["data_classification"]
                changes.append(f"flows[{i}]: data_classification -> data_class")
            cands = flow.get("candidates")
            if ("candidate_ids" not in flow and isinstance(cands, list)
                    and all(isinstance(x, str) for x in cands)):
                flow["candidate_ids"] = cands
                changes.append(f"flows[{i}]: candidates -> candidate_ids")

    candidates = manifest.get("security_finding_candidates")
    if isinstance(candidates, list):
        aliases = (
            ("candidate_id", "id"),
            ("question_to_verify", "verification_question"),
            ("title_hint", "title"),
        )
        for i, cand in enumerate(candidates):
            if not isinstance(cand, dict):
                continue
            for canonical, alias in aliases:
                if canonical not in cand and alias in cand:
                    cand[canonical] = cand[alias]
                    changes.append(
                        f"security_finding_candidates[{i}]: {alias} -> {canonical}")

    _assign_missing_ids(manifest, changes)


def _numeric_ids(values) -> set[int]:
    """Integer suffixes of `PREFIX-<n>` / `PREFIX<n>` style IDs."""
    out = set()
    for v in values:
        m = re.fullmatch(r"[A-Za-z]+-?(\d+)", str(v or ""))
        if m:
            out.add(int(m.group(1)))
    return out


def _assign_missing_ids(manifest: dict, changes: list[str]) -> None:
    """Deterministically assign candidate_id/flow_id where neither the
    canonical key nor an alias survived.

    Suffixes continue after the highest numeric ID already present and skip
    numbers a flow's candidate_ids already references, so an assigned ID can
    never collide with — or silently steal — a reference the subagent wrote.
    """
    candidates = manifest.get("security_finding_candidates")
    flows = manifest.get("flows")

    referenced: set[int] = set()
    if isinstance(flows, list):
        for flow in flows:
            if not isinstance(flow, dict):
                continue
            cids = flow.get("candidate_ids") or flow.get("candidates")
            if isinstance(cids, list):
                referenced |= _numeric_ids(cids)

    if isinstance(candidates, list):
        existing = _numeric_ids(
            c.get("candidate_id") or c.get("id")
            for c in candidates if isinstance(c, dict))
        taken = existing | referenced
        nxt = 1
        for i, cand in enumerate(candidates):
            if not isinstance(cand, dict) or cand.get("candidate_id"):
                continue
            while nxt in taken:
                nxt += 1
            cand["candidate_id"] = f"DC-{nxt}"
            taken.add(nxt)
            changes.append(
                f"security_finding_candidates[{i}]: assigned candidate_id DC-{nxt}")
            nxt += 1

    if isinstance(flows, list):
        existing = _numeric_ids(
            f.get("flow_id") or f.get("id")
            for f in flows if isinstance(f, dict))
        nxt = 1
        for i, flow in enumerate(flows):
            if not isinstance(flow, dict) or flow.get("flow_id"):
                continue
            while nxt in existing:
                nxt += 1
            flow["flow_id"] = f"F{nxt}"
            existing.add(nxt)
            changes.append(f"flows[{i}]: assigned flow_id F{nxt}")
            nxt += 1


def _extract_first_json(text: str) -> tuple[dict, str | None]:
    """Try to parse the first top-level JSON object from text.

    Returns (manifest, None) on success, or ({}, error_message) on failure.
    """
    try:
        return json.loads(text), None
    except json.JSONDecodeError as exc:
        if "Extra data" in str(exc):
            # Try to decode the first top-level JSON value, ignoring trailing text.
            decoder = json.JSONDecoder()
            try:
                value, _ = decoder.raw_decode(text)
                if isinstance(value, dict):
                    return value, None
                return {}, "manifest first value is not a JSON object"
            except json.JSONDecodeError as nested_exc:
                return {}, f"manifest first JSON object is not valid: {nested_exc}"
    return {}, "manifest is not valid JSON"


def _repair_manifest(manifest: dict, section_path: Path, manifest_path: Path) -> tuple[dict, list[str]]:
    changes: list[str] = []
    if "section_file" not in manifest:
        manifest["section_file"] = str(section_path)
        changes.append(f"added section_file: {section_path}")
    if "manifest_file" not in manifest:
        manifest["manifest_file"] = str(manifest_path)
        changes.append(f"added manifest_file: {manifest_path}")
    if "model_used" not in manifest:
        manifest["model_used"] = "unknown"
        changes.append("added model_used: unknown")
    return manifest, changes


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify a subagent section/manifest handoff."
    )
    parser.add_argument(
        "--section", required=True, help="path to the section Markdown file"
    )
    parser.add_argument(
        "--manifest", required=True, help="path to the manifest JSON file"
    )
    parser.add_argument(
        "--findings",
        help="optional findings.json to validate threat-model manifest counts",
    )
    parser.add_argument(
        "--repair", action="store_true",
        help="repair common manifest defects and overwrite the manifest"
    )
    parser.add_argument(
        "--out",
        help="path to write the repaired manifest (default: overwrite --manifest)"
    )
    parser.add_argument(
        "--expected-model",
        help="fail if the manifest's model_used does not match this value (use to detect subagent model swaps)"
    )
    parser.add_argument(
        "--model",
        help="with --repair, stamp model_used when it is missing or 'unknown'"
    )
    args = parser.parse_args()

    errors = []
    result = {
        "ok": False,
        "section_file": args.section,
        "manifest_file": args.manifest,
        "errors": [],
        "repaired": False,
        "changes": [],
    }

    section_path = Path(args.section)
    manifest_path = Path(args.manifest)
    out_path = Path(args.out) if args.out else manifest_path

    if not section_path.is_file():
        errors.append(f"section file not found: {section_path}")
    elif section_path.stat().st_size == 0:
        errors.append(f"section file is empty: {section_path}")

    manifest = None
    if not manifest_path.is_file():
        errors.append(f"manifest file not found: {manifest_path}")
    else:
        try:
            raw = manifest_path.read_text(encoding="utf-8")
        except OSError as exc:
            errors.append(f"cannot read manifest {manifest_path}: {exc}")
        else:
            manifest, parse_error = _extract_first_json(raw)
            if parse_error:
                errors.append(f"manifest is not valid JSON ({manifest_path}): {parse_error}")
            else:
                result["manifest"] = manifest
                missing = [k for k in REQUIRED_KEYS if k not in manifest]
                if args.repair:
                    manifest, changes = _repair_manifest(manifest, section_path, manifest_path)
                    _repair_collections(manifest, changes)
                    changes.extend(_repair_mojibake(manifest))
                    if args.model and manifest.get("model_used") in (None, "", "unknown"):
                        manifest["model_used"] = args.model
                        changes.append(f"model_used -> {args.model}")
                    if changes:
                        result["changes"] = changes
                        try:
                            out_path.parent.mkdir(parents=True, exist_ok=True)
                            out_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
                            result["repaired"] = True
                        except OSError as exc:
                            errors.append(f"cannot write repaired manifest {out_path}: {exc}")
                    missing = [k for k in REQUIRED_KEYS if k not in manifest]
                if missing:
                    errors.append(f"manifest missing required keys: {missing}")
                manifest_section = manifest.get("section_file")
                if manifest_section and Path(manifest_section) != section_path:
                    errors.append(
                        f"manifest section_file {manifest_section!r} "
                        f"does not match --section {section_path}"
                    )
                manifest_manifest = manifest.get("manifest_file")
                if manifest_manifest and Path(manifest_manifest) != manifest_path:
                    errors.append(
                        f"manifest manifest_file {manifest_manifest!r} "
                        f"does not match --manifest {manifest_path}"
                    )

                if args.expected_model:
                    actual = str(manifest.get("model_used") or "")
                    if actual != args.expected_model:
                        errors.append(
                            f"manifest model_used {actual!r} does not match "
                            f"--expected-model {args.expected_model!r}"
                        )

            if args.findings:
                try:
                    findings_path = Path(args.findings)
                    findings_data = json.loads(findings_path.read_text(encoding="utf-8"))
                    if (
                        isinstance(findings_data, dict)
                        and isinstance(findings_data.get("findings"), list)
                    ):
                        actual_total = len(findings_data["findings"])
                        declared_total = manifest.get("findings_total") if manifest else None
                        if isinstance(declared_total, int) and declared_total != actual_total:
                            errors.append(
                                f"manifest findings_total {declared_total} does not match "
                                f"{actual_total} entries in {findings_path}"
                            )
                        if isinstance(declared_total, float) and declared_total.is_integer():
                            if int(declared_total) != actual_total:
                                errors.append(
                                    f"manifest findings_total {declared_total} does not match "
                                    f"{actual_total} entries in {findings_path}"
                                )
                except (OSError, json.JSONDecodeError) as exc:
                    errors.append(f"could not validate against findings file: {exc}")

    result["errors"] = errors
    result["ok"] = not errors
    print(json.dumps(result, indent=2))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
