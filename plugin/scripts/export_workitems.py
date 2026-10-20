#!/usr/bin/env python3
"""Export findings.json as Azure Boards work-item create payloads.

Usage
-----
    export_workitems.py --findings <findings.json> --out <workitems.json>
        [--status-filter New,Persisting] [--min-risk High]

What it emits
-------------
A JSON array of Azure DevOps work-item create bodies — one payload per
finding, each a `{"fields": {...}}` object ready for

    POST {org}/{project}/_apis/wit/workitems/$Bug?api-version=7.1

with `System.Title` = `[SR-<id>] <title>`, `System.Description` carrying the
evidence anchors, scoring rationale and mitigation as HTML, `System.Tags` =
`security-review; <defect_class>; <risk_rating>; SR-<id>`, and
`Microsoft.VSTS.Common.Priority` mapped from the risk rating (Critical -> 1,
High -> 2, Medium -> 3, Low -> 4). Stable ID, defect class and evidence
anchors are also carried under `sec-review.*` fields in the payload.

Boundary (OUT-14)
-----------------
This script performs no network access — it writes the payload file and
stops. Posting to Azure Boards is a separate pipeline step the consumer
owns. Dedup is likewise the consumer's concern: query existing work items
by the `SR-<id>` tag before creating, since the stable finding ID is the
dedup key and is stated per payload (`sec-review.FindingId` and the tag).

Filters
-------
`Resolved` and `Accepted` findings are excluded by default — they are
already triaged. `--status-filter` overrides the default with an explicit
comma-separated status list; `--min-risk` keeps only findings at or above
the given rating.

Standard library only.
"""

import argparse
import html
import json
import sys
from pathlib import Path

RISK_ORDER = ["Low", "Medium", "High", "Critical"]
PRIORITY = {"Critical": 1, "High": 2, "Medium": 3, "Low": 4}
DEFAULT_EXCLUDED_STATUSES = {"Resolved", "Accepted"}


def die(msg: str) -> "None":
    print(f"[export_workitems] ERROR: {msg}", file=sys.stderr)
    sys.exit(2)


def load_json(path: Path, what: str) -> dict:
    if not path.is_file():
        die(f"{what} not found: {path}")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        die(f"{what} could not be parsed ({path}): {exc}")


def _esc(value) -> str:
    return html.escape(str(value or ""), quote=True)


def description_html(finding: dict) -> str:
    parts = [
        f"<p><strong>{_esc(finding.get('defect_class'))}</strong> — "
        f"{_esc(finding.get('component'))} · "
        f"risk {_esc(finding.get('risk_rating'))} "
        f"(L {_esc(finding.get('likelihood'))} / "
        f"I {_esc(finding.get('impact'))}) · "
        f"status {_esc(finding.get('status'))} · "
        f"effort {_esc(finding.get('effort'))}</p>",
        f"<p>{_esc(finding.get('description'))}</p>",
    ]
    evidence = finding.get("evidence") or []
    if evidence:
        items = []
        for entry in evidence:
            if not isinstance(entry, dict):
                continue
            ref = _esc(entry.get("reference"))
            note = entry.get("note")
            items.append(
                f"<li><code>{ref}</code>{' — ' + _esc(note) if note else ''}</li>"
            )
        parts.append("<h4>Evidence</h4><ul>" + "".join(items) + "</ul>")
    rationale = finding.get("rationale") or {}
    if rationale:
        parts.append(
            "<h4>Rationale</h4><p>"
            f"Likelihood: {_esc(rationale.get('likelihood'))}<br/>"
            f"Impact: {_esc(rationale.get('impact'))}</p>"
        )
    mitigation = finding.get("mitigation") or {}
    if mitigation.get("recommendation"):
        extra = ""
        if mitigation.get("existing_pattern"):
            extra = (
                f"<br/>Builds on: "
                f"<code>{_esc(mitigation['existing_pattern'])}</code>"
            )
        elif mitigation.get("greenfield"):
            extra = "<br/>Greenfield control, no existing pattern to extend"
        parts.append(
            "<h4>Mitigation</h4>"
            f"<p>{_esc(mitigation['recommendation'])}{extra}</p>"
        )
    if finding.get("verification"):
        parts.append(
            f"<h4>Verification</h4><p>{_esc(finding['verification'])}</p>"
        )
    return "".join(parts)


def to_payload(finding: dict) -> dict:
    fid = str(finding.get("id") or "")
    rating = str(finding.get("risk_rating") or "")
    defect_class = str(finding.get("defect_class") or "")
    anchors = [
        str(e.get("reference"))
        for e in (finding.get("evidence") or [])
        if isinstance(e, dict) and e.get("reference")
    ]
    tags = ["security-review", defect_class, rating, fid]
    return {
        "fields": {
            "System.Title": f"[{fid}] {finding.get('title', '')}".strip(),
            "System.Description": description_html(finding),
            "System.Tags": "; ".join(t for t in tags if t),
            "Microsoft.VSTS.Common.Priority": PRIORITY.get(rating, 4),
            "sec-review.FindingId": fid,
            "sec-review.DefectClass": defect_class,
            "sec-review.EvidenceAnchors": "; ".join(anchors),
        }
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--findings", required=True, help="final findings.json for this run")
    ap.add_argument("--out", required=True, help="path to write the work-item payloads JSON")
    ap.add_argument(
        "--status-filter", default=None,
        help="comma-separated statuses to include (overrides the default "
             "exclusion of Resolved/Accepted)",
    )
    ap.add_argument(
        "--min-risk", default=None, choices=RISK_ORDER,
        help="keep only findings at or above this risk rating",
    )
    args = ap.parse_args(argv)

    findings_path = Path(args.findings).expanduser()
    out_path = Path(args.out).expanduser()

    doc = load_json(findings_path, "findings.json")
    if not isinstance(doc, dict) or not isinstance(doc.get("findings"), list):
        die(f"{findings_path} must be a JSON object with a 'findings' array")

    if args.status_filter is not None:
        allowed = {s.strip() for s in args.status_filter.split(",") if s.strip()}
        keep = lambda f: f.get("status") in allowed
    else:
        keep = lambda f: f.get("status") not in DEFAULT_EXCLUDED_STATUSES

    min_rank = RISK_ORDER.index(args.min_risk) if args.min_risk else None

    payloads, skipped = [], 0
    for finding in doc["findings"]:
        if not isinstance(finding, dict) or not keep(finding):
            skipped += 1
            continue
        if min_rank is not None:
            rating = finding.get("risk_rating")
            if rating not in RISK_ORDER or RISK_ORDER.index(rating) < min_rank:
                skipped += 1
                continue
        payloads.append(to_payload(finding))

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps(payloads, indent=2) + "\n", encoding="utf-8")

    print(json.dumps({
        "output_path": str(out_path),
        "emitted": len(payloads),
        "skipped": skipped,
    }, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
