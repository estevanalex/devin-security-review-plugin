#!/usr/bin/env python3
"""Aggregate per-repo findings.json files into a portfolio roll-up.

Usage
-----
    portfolio_rollup.py --out <portfolio.json> <findings.json> [...]
    portfolio_rollup.py --dir <root> --out <portfolio.json>

`--dir` discovers `**/.devin/sec-review/findings.json` under the given root;
positional paths name files directly. The two may be combined.

Emits
-----
    { generated_at,
      repos: [ { repo_name, session, generated, counts_by_rating,
                 counts_by_status, critical_high_ids: [...] } ],
      totals: { repos, findings, counts_by_rating, counts_by_status,
                critical_high } }

Repo sections key on `review.repo_name` (falling back to the `repo_path`
basename) and `review.session_id` already present in each findings.json.
Output is sorted for stable diffs: repos by (repo_name, session), IDs and
count keys ordered canonically. `generated_at` is the only volatile field.

This script performs no network access (OUT-14) — it writes the roll-up
file; publishing it is the consumer pipeline's concern.

Exit 0 on success, 2 on unreadable input. Standard library only.
"""

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

RATING_ORDER = ["Critical", "High", "Medium", "Low"]
STATUS_ORDER = ["New", "Persisting", "Resolved", "Accepted"]
DISCOVERY_GLOB = "**/.devin/sec-review/findings.json"


def die(msg: str) -> "None":
    print(f"[portfolio_rollup] ERROR: {msg}", file=sys.stderr)
    sys.exit(2)


def load_json(path: Path) -> dict:
    if not path.is_file():
        die(f"findings.json not found: {path}")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        die(f"findings.json could not be parsed ({path}): {exc}")


def _ordered(counts: dict, order: list[str]) -> dict:
    out = {k: counts[k] for k in order if counts.get(k)}
    for k in sorted(counts):
        if k not in out:
            out[k] = counts[k]
    return out


def repo_section(path: Path) -> dict:
    doc = load_json(path)
    if not isinstance(doc, dict) or not isinstance(doc.get("findings"), list):
        die(f"{path} must be a JSON object with a 'findings' array")
    review = doc.get("review") or {}
    repo_name = review.get("repo_name") or Path(
        str(review.get("repo_path") or path)).name

    by_rating: dict[str, int] = {}
    by_status: dict[str, int] = {}
    crit_high: list[str] = []
    for finding in doc["findings"]:
        if not isinstance(finding, dict):
            continue
        rating = str(finding.get("risk_rating") or "Unrated")
        status = str(finding.get("status") or "Unstated")
        by_rating[rating] = by_rating.get(rating, 0) + 1
        by_status[status] = by_status.get(status, 0) + 1
        if rating in ("Critical", "High") and finding.get("id"):
            crit_high.append(str(finding["id"]))

    return {
        "repo_name": str(repo_name),
        "session": str(review.get("session_id") or ""),
        "generated": str(review.get("review_date") or ""),
        "findings": len(doc["findings"]),
        "counts_by_rating": _ordered(by_rating, RATING_ORDER),
        "counts_by_status": _ordered(by_status, STATUS_ORDER),
        "critical_high_ids": sorted(crit_high),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("findings", nargs="*", help="findings.json files to roll up")
    ap.add_argument("--dir", default=None,
                    help=f"root to scan for {DISCOVERY_GLOB}")
    ap.add_argument("--out", required=True, help="path to write portfolio.json")
    args = ap.parse_args(argv)

    paths = [Path(p).expanduser() for p in args.findings]
    if args.dir:
        root = Path(args.dir).expanduser()
        if not root.is_dir():
            die(f"--dir root not found: {root}")
        paths.extend(sorted(root.glob(DISCOVERY_GLOB)))
    if not paths:
        die("no findings.json inputs given (positional paths or --dir)")

    repos = sorted(
        (repo_section(p) for p in paths),
        key=lambda r: (r["repo_name"], r["session"]),
    )

    total_rating: dict[str, int] = {}
    total_status: dict[str, int] = {}
    crit_high_total = 0
    for repo in repos:
        for k, v in repo["counts_by_rating"].items():
            total_rating[k] = total_rating.get(k, 0) + v
        for k, v in repo["counts_by_status"].items():
            total_status[k] = total_status.get(k, 0) + v
        crit_high_total += len(repo["critical_high_ids"])

    doc = {
        "generated_at": datetime.now(timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"),
        "repos": repos,
        "totals": {
            "repos": len(repos),
            "findings": sum(r["findings"] for r in repos),
            "counts_by_rating": _ordered(total_rating, RATING_ORDER),
            "counts_by_status": _ordered(total_status, STATUS_ORDER),
            "critical_high": crit_high_total,
        },
    }

    out_path = Path(args.out).expanduser()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")

    print(json.dumps({
        "output_path": str(out_path),
        "repos": len(repos),
        "findings": doc["totals"]["findings"],
    }, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
