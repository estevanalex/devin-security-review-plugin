#!/usr/bin/env python3
"""Hard gate: every lapsed baseline finding must carry a QA adjudication.

Usage
-----
    check_lapsed_adjudication.py --work-dir <work_dir>

Reads ``<work_dir>/lapsed_findings.json`` (emitted by
``aggregate_threat_groups.py`` when a previous register was present) and
``<work_dir>/qa-decisions.json`` (the threat-model QA subagent's decisions
file). Every entry in ``lapsed[]`` needs exactly one
``lapsed_adjudications[]`` row naming its ``prior_id`` with:

  - ``adjudication``: ``fixed`` | ``not-observed`` | ``still-present``
  - ``reason``:       required for ``fixed`` and ``not-observed``
  - ``finding``:      required for ``still-present`` (the re-added defect)

A baseline finding that left the register without an adjudication is a
dropped finding — the failure this contract exists to catch.

Exit codes
----------
0   every lapsed entry is adjudicated (or no lapsed_findings.json exists)
1   one or more lapsed entries are unadjudicated or malformed
2   hard failure: inputs unreadable/invalid
"""

import argparse
import json
import re
import sys
from pathlib import Path

_SR_ID_RE = re.compile(r"^SR-[0-9a-f]{10}$")
_VALID = ("fixed", "not-observed", "still-present")


def die(msg: str) -> "None":
    print(f"[check_lapsed_adjudication] ERROR: {msg}", file=sys.stderr)
    sys.exit(2)


def _load(path: Path, what: str, required: bool):
    if not path.is_file():
        if required:
            die(f"{what} not found: {path}")
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        die(f"{what} could not be parsed ({path}): {exc}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--work-dir", required=True)
    args = ap.parse_args(argv)

    work_dir = Path(args.work_dir).expanduser().resolve()
    lapsed_doc = _load(work_dir / "lapsed_findings.json",
                       "lapsed_findings.json", required=False)
    if not isinstance(lapsed_doc, dict):
        # No baseline or no lapsed entries -- nothing to gate.
        print(json.dumps({"ok": True, "lapsed": 0, "unadjudicated": 0}))
        return 0
    lapsed = [e for e in (lapsed_doc.get("lapsed") or [])
              if isinstance(e, dict)]
    if not lapsed:
        print(json.dumps({"ok": True, "lapsed": 0, "unadjudicated": 0}))
        return 0

    decisions = _load(work_dir / "qa-decisions.json",
                      "qa-decisions.json", required=False) or {}
    adjudications = {}
    for i, a in enumerate(decisions.get("lapsed_adjudications") or []):
        if not isinstance(a, dict):
            die(f"lapsed_adjudications[{i}] is not an object")
        pid = str(a.get("prior_id") or "")
        adjudications.setdefault(pid, []).append(a)

    problems = []
    for entry in lapsed:
        pid = str(entry.get("prior_id") or "")
        rows = adjudications.get(pid) or []
        if not rows:
            problems.append(
                {"prior_id": pid, "title": entry.get("title"),
                 "problem": "no lapsed_adjudications[] row -- a prior "
                            "finding left the register unadjudicated"})
            continue
        if len(rows) > 1:
            problems.append(
                {"prior_id": pid, "title": entry.get("title"),
                 "problem": f"{len(rows)} adjudication rows -- exactly one "
                            "is required"})
            continue
        row = rows[0]
        adj = str(row.get("adjudication") or "")
        if adj not in _VALID:
            problems.append(
                {"prior_id": pid, "title": entry.get("title"),
                 "problem": f"adjudication {adj!r} must be one of "
                            f"{'/'.join(_VALID)}"})
            continue
        if adj in ("fixed", "not-observed") and not str(
                row.get("reason") or "").strip():
            problems.append(
                {"prior_id": pid, "title": entry.get("title"),
                 "problem": f"'{adj}' requires a non-empty reason"})
        if adj == "still-present" and not isinstance(
                row.get("finding"), dict):
            problems.append(
                {"prior_id": pid, "title": entry.get("title"),
                 "problem": "'still-present' requires a 'finding' object "
                            "re-adding the defect"})

    # An adjudication for a prior_id that is not lapsed is stale bookkeeping.
    lapsed_ids = {str(e.get("prior_id") or "") for e in lapsed}
    for pid in adjudications:
        if pid not in lapsed_ids:
            problems.append(
                {"prior_id": pid,
                 "problem": "adjudication names a prior_id not in "
                            "lapsed_findings.json"})

    summary = {
        "ok": not problems,
        "lapsed": len(lapsed),
        "unadjudicated": len(problems),
        "problems": problems,
    }
    print(json.dumps(summary, indent=2))
    if problems:
        print(f"[check_lapsed_adjudication] {len(problems)} lapsed "
              "finding(s) unadjudicated -- QA must disposition each with "
              "'fixed', 'not-observed:<reason>', or "
              "'still-present:<re-added finding>'", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
