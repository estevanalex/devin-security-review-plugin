#!/usr/bin/env python3
"""Record a human triage decision into the user-owned baseline.json (OUT-4).

This is the single write path for triage decisions: the `triage` skill's
interactive and scripted modes both append through this script, exactly as a
review run's --update-baseline appends untriaged stubs -- one file, one
mechanism. The baseline is USER-OWNED and a recorded decision is
accountability, so this script never silently overwrites one: an id that
already carries a recognized decision is refused (unless --replace, which
prints what it replaced), a decision value findings_state.py would not
recognize is refused outright, and an untriaged stub (decision null) is
completed in place rather than duplicated under a second entry.

Usage
-----
    record_decision.py --baseline <baseline.json> --id SR-<10 hex>
                       --decision {accepted-risk|false-positive|resolved}
                       --reason "..." --owner "..."
                       [--date YYYY-MM-DD] [--review-by YYYY-MM-DD]
                       [--title "..."] [--risk-rating "..."] [--replace]

Exit codes
----------
0   decision recorded (appended, or an untriaged stub completed)
2   refused: bad arguments, an unreadable/malformed baseline, or the id
    already carries a recorded decision

Design notes
------------
The baseline shape, the valid decision vocabulary, and the id -> entry index
mirror findings_state.py (VALID_DECISIONS, index_baseline, and the
--update-baseline skeleton). This plugin's scripts do not import each other,
so that minimum is duplicated here deliberately. After writing, the file is
re-read and re-indexed through the same semantics the pipeline uses, so a
decision that would not round-trip fails loudly instead of pretending to be
recorded.

Standard library only. No third-party dependencies.
"""

import argparse
import datetime as _dt
import json
import re
import sys
from pathlib import Path

ID_RE = re.compile(r"^SR-[0-9a-f]{10}$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
VALID_DECISIONS = ("accepted-risk", "false-positive", "resolved")


def die(msg: str) -> "None":
    print(f"[record_decision] ERROR: {msg}", file=sys.stderr)
    sys.exit(2)


def warn(msg: str) -> None:
    print(f"[record_decision] WARNING: {msg}", file=sys.stderr)


def _skeleton() -> dict:
    return {
        "schema_version": "1.0",
        "note": (
            "User-owned triage decisions for security review findings. "
            "Set 'decision' to accepted-risk, false-positive, or resolved, "
            "and fill in owner and reason. The plugin never overwrites or "
            "deletes entries here."
        ),
        "decisions": [],
    }


def index_decisions(baseline: dict) -> dict:
    """Map finding id -> decision record, including each entry's aliases[].

    Mirrors findings_state.py's index_baseline: only entries whose 'decision'
    is a recognized value are indexed; untriaged stubs and malformed entries
    are skipped, so an id absent from this index is still pending triage.
    """
    out = {}
    for entry in baseline.get("decisions", []):
        if not isinstance(entry, dict):
            continue
        if entry.get("decision") not in VALID_DECISIONS:
            continue
        fid = entry.get("id")
        if fid:
            out[fid] = entry
        for alias in entry.get("aliases") or []:
            if isinstance(alias, str):
                out[alias] = entry
    return out


def find_entry(baseline: dict, fid: str):
    """Return (entry, kind) for the decisions[] entry claiming fid.

    kind is 'decided' (a recognized decision recorded), 'malformed' (a
    non-empty decision value findings_state.py would refuse to index), or
    'stub' (decision null/absent -- the --update-baseline placeholder a human
    is expected to fill in). A decided entry always wins over a stub claiming
    the same id.
    """
    found = {}
    for entry in baseline["decisions"]:
        if not isinstance(entry, dict):
            continue
        ids = [entry.get("id")]
        ids += [a for a in (entry.get("aliases") or []) if isinstance(a, str)]
        if fid not in ids:
            continue
        decision = entry.get("decision")
        if decision in VALID_DECISIONS:
            return entry, "decided"
        found.setdefault("malformed" if decision else "stub", entry)
    for kind in ("malformed", "stub"):
        if kind in found:
            return found[kind], kind
    return None, None


def _valid_date(value: str, flag: str) -> str:
    if not DATE_RE.match(value):
        die(f"{flag} must be YYYY-MM-DD -- got {value!r}")
    try:
        _dt.date.fromisoformat(value)
    except ValueError:
        die(f"{flag} is not a real date -- got {value!r}")
    return value


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--baseline", required=True, help="user-owned baseline.json")
    ap.add_argument("--id", required=True, help="finding id, SR-<10 lowercase hex>")
    ap.add_argument("--decision", required=True, choices=VALID_DECISIONS)
    ap.add_argument("--reason", required=True, help="why this decision was made")
    ap.add_argument("--owner", required=True, help="accountable person or role")
    ap.add_argument("--date", help="decision date, YYYY-MM-DD (default: today)")
    ap.add_argument("--review-by", help="optional revisit date, YYYY-MM-DD")
    ap.add_argument("--title", help="finding title, recorded for readability")
    ap.add_argument("--risk-rating", help="finding rating, recorded for readability")
    ap.add_argument(
        "--replace",
        action="store_true",
        help="replace an existing recorded decision and print what was "
             "replaced. Correcting a decision is normally a human edit of "
             "baseline.json, not a script call -- use only for a retry loop "
             "that must fix its own mistake.",
    )
    args = ap.parse_args()

    if not ID_RE.match(args.id):
        die(f"--id '{args.id}' is not a finding id (expected SR-<10 lowercase hex>)")
    if not args.reason.strip():
        die("--reason must not be empty -- a decision without a reason is not triage")
    if not args.owner.strip():
        die("--owner must not be empty -- a decision without an owner is not triage")
    date = _valid_date(args.date, "--date") if args.date else _dt.date.today().isoformat()
    review_by = _valid_date(args.review_by, "--review-by") if args.review_by else None

    baseline_path = Path(args.baseline)
    if baseline_path.is_file():
        try:
            baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError) as exc:
            die(f"baseline could not be parsed ({baseline_path}): {exc}")
        if not isinstance(baseline, dict):
            die(f"baseline must be a JSON object ({baseline_path})")
        if not isinstance(baseline.get("decisions"), list):
            die(
                f"baseline has no 'decisions' array ({baseline_path}) -- "
                "refusing to append to a file that is not a recognized baseline"
            )
    else:
        baseline = _skeleton()

    entry, kind = find_entry(baseline, args.id)
    action = "appended"
    replaced = None
    if kind == "decided":
        if not args.replace:
            die(
                f"{args.id} already has a recorded decision: "
                f"'{entry.get('decision')}' (owner {entry.get('owner')}, "
                f"date {entry.get('date')}, reason: {entry.get('reason')}). "
                "A triage decision is accountability -- correct it by editing "
                "baseline.json by hand, or re-run with --replace."
            )
        replaced = {
            "decision": entry.get("decision"),
            "owner": entry.get("owner"),
            "reason": entry.get("reason"),
            "date": entry.get("date"),
            "review_by": entry.get("review_by"),
        }
        warn(
            f"replacing recorded decision on {args.id}: "
            f"'{replaced['decision']}' by {replaced['owner']} "
            f"({replaced['date']}) -- {replaced['reason']}"
        )
        action = "replaced"
    elif kind == "malformed":
        die(
            f"{args.id} carries an unrecognised decision value "
            f"{entry.get('decision')!r}, which findings_state.py would ignore. "
            "Fix the entry by hand -- refusing to overwrite what a human wrote."
        )
    elif kind == "stub":
        action = "completed-stub"

    if entry is not None:
        entry["decision"] = args.decision
        entry["owner"] = args.owner
        entry["reason"] = args.reason
        entry["date"] = date
        if review_by is not None:
            entry["review_by"] = review_by
        if args.title is not None:
            entry["title"] = args.title
        if args.risk_rating is not None:
            entry["risk_rating"] = args.risk_rating
    else:
        entry = {
            "id": args.id,
            "title": args.title,
            "risk_rating": args.risk_rating,
            "decision": args.decision,
            "owner": args.owner,
            "reason": args.reason,
            "date": date,
            "review_by": review_by,
        }
        baseline["decisions"].append(entry)

    baseline_path.parent.mkdir(parents=True, exist_ok=True)
    baseline_path.write_text(json.dumps(baseline, indent=2) + "\n", encoding="utf-8")

    try:
        reloaded = json.loads(baseline_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        die(f"baseline unreadable after write ({baseline_path}): {exc}")
    got = index_decisions(reloaded).get(args.id)
    if not got or got.get("decision") != args.decision:
        die(
            f"post-write check failed: {args.id} is not indexed with decision "
            f"'{args.decision}' in {baseline_path}"
        )

    print(json.dumps({
        "baseline": str(baseline_path),
        "action": action,
        "entry": {k: entry.get(k) for k in
                  ("id", "decision", "owner", "reason", "date", "review_by")},
        "replaced": replaced,
        "decisions_total": len(baseline["decisions"]),
    }, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
