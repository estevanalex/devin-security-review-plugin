#!/usr/bin/env python3
"""Deterministic CI hard gate over a completed review's findings.json.

Usage
-----
    ci_gate.py --findings <findings.json> [--report-status <path>]

Exit codes
----------
0   gate passed.
1   gate failed: the report QA verdict is FAIL, or at least one finding
    with status "New" is rated Critical or High.
2   an input could not be read or parsed.

What fails, what warns (roadmap Q16)
------------------------------------
The gate fails on exactly two conditions: a quality-gate `FAIL` verdict,
or a *new* Critical/High finding -- something first detected this run that
is severe enough to block the pipeline. `Persisting`, `Resolved` and
`Accepted` findings, `New` findings below High, and a
`delta_summary.previous_missing` flag warn on stderr but never fail.

`--report-status` points at either artefact the verdict lands in: the raw
report-QA audit manifest (`.work/report-qa-response.txt`, which carries a
`- verdict: <PASS|PASS_WITH_DEFECTS|FAIL>` line) or the final Markdown
report (the Appendix's "Outstanding QA Defects" block records it). A
`PASS_WITH_DEFECTS` verdict warns -- OUT-17's quality gate is a
reporting-quality control, not a security boundary, and its defects are
already disclosed verbatim in the report.

`findings.json` itself carries no machine-readable verdict (schema 3.0 adds
none -- this script is a downstream consumer, not a pipeline stage), so
when `--report-status` is absent or holds no parseable verdict the gate
warns that the quality-gate check was skipped; the findings scan still
applies. That asymmetry is deliberate: the quality gate is fail-soft, the
new-Critical/High scan is the hard gate.

A JSON summary is printed to stdout on every non-error exit.
Standard library only.
"""

import argparse
import json
import re
import sys
from pathlib import Path

BLOCKING_RATINGS = ("Critical", "High")
WARN_STATUSES = ("Persisting", "Resolved", "Accepted")
VERDICTS = ("PASS", "PASS_WITH_DEFECTS", "FAIL")
VERDICT_RE = re.compile(
    r"verdict[\"']?\s*[:=]?\s*\**\s*(PASS_WITH_DEFECTS|PASS|FAIL)\b"
)


def die(msg: str) -> "None":
    print(f"[ci_gate] ERROR: {msg}", file=sys.stderr)
    sys.exit(2)


def warn(msg: str) -> None:
    print(f"[ci_gate] WARN: {msg}", file=sys.stderr)


def load_json(path: Path, what: str) -> dict:
    if not path.is_file():
        die(f"{what} not found: {path}")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        die(f"{what} could not be parsed ({path}): {exc}")


def read_verdict(path: Path) -> str | None:
    """Parse the QA verdict out of a report-QA manifest or the final report."""
    if not path.is_file():
        die(f"--report-status not found: {path}")
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        die(f"--report-status could not be read ({path}): {exc}")
    stripped = text.lstrip()
    if stripped.startswith("{"):
        try:
            verdict = str(json.loads(text).get("verdict") or "")
            if verdict.upper() in VERDICTS:
                return verdict.upper()
        except json.JSONDecodeError:
            pass
    match = VERDICT_RE.search(text)
    return match.group(1) if match else None


def review_block_verdict(doc: dict) -> str | None:
    """Fallback: findings.json's review block carries no verdict under schema
    3.0, but probe it so a future field is honoured without a script change."""
    review = doc.get("review")
    if not isinstance(review, dict):
        return None
    for key in ("quality_gate", "qa_verdict", "verdict"):
        value = review.get(key)
        if isinstance(value, str) and value.strip().upper() in VERDICTS:
            return value.strip().upper()
    return None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--findings", required=True, help="final findings.json for this run")
    ap.add_argument(
        "--report-status",
        help="report-QA audit manifest (.work/report-qa-response.txt) or the "
             "final Markdown report -- the artefact carrying the QA verdict",
    )
    args = ap.parse_args(argv)

    findings_path = Path(args.findings).expanduser()
    doc = load_json(findings_path, "findings.json")
    if not isinstance(doc, dict) or not isinstance(doc.get("findings"), list):
        die(f"{findings_path} must be a JSON object with a 'findings' array")

    reasons = []

    # ---- quality-gate verdict ------------------------------------------
    verdict, verdict_source = None, None
    if args.report_status:
        report_path = Path(args.report_status).expanduser()
        if not report_path.is_file():
            die(f"--report-status not found: {report_path}")
        verdict = read_verdict(report_path)
        verdict_source = str(report_path)
        if verdict is None:
            warn(f"no parseable QA verdict in {report_path} -- "
                 "quality-gate check skipped")
    if verdict is None:
        verdict = review_block_verdict(doc)
        if verdict:
            verdict_source = "findings.json review block"
    if verdict == "FAIL":
        reasons.append(
            f"report QA verdict is FAIL ({verdict_source or 'verdict source'})"
        )
    elif verdict == "PASS_WITH_DEFECTS":
        warn(f"report QA verdict is PASS_WITH_DEFECTS ({verdict_source}) -- "
             "see the report's Outstanding QA Defects; warning only")
    elif verdict is None:
        warn("no machine-readable QA verdict found (no --report-status artefact "
             "and no verdict in findings.json's review block) -- quality-gate "
             "check skipped")

    # ---- findings scan --------------------------------------------------
    entries = []
    for key in ("findings", "resolved_findings"):
        value = doc.get(key)
        if isinstance(value, list):
            entries.extend(f for f in value if isinstance(f, dict))

    counts: dict[str, int] = {}
    blocking = []
    for finding in entries:
        status = str(finding.get("status") or "unknown")
        counts[status] = counts.get(status, 0) + 1
        if status == "New" and finding.get("risk_rating") in BLOCKING_RATINGS:
            blocking.append(str(finding.get("id") or "<no id>"))

    if blocking:
        reasons.append(
            f"{len(blocking)} new finding(s) rated Critical/High: "
            + ", ".join(sorted(blocking))
        )
    for status in WARN_STATUSES:
        if counts.get(status):
            warn(f"{counts[status]} {status} finding(s) present -- "
                 "warning only, never fails the gate")

    delta = doc.get("delta_summary")
    previous_missing = bool(
        isinstance(delta, dict) and delta.get("previous_missing")
    )
    if previous_missing:
        warn("delta_summary.previous_missing is true -- the previous run's "
             "findings were named but unreadable, so this run's delta "
             "(New/Persisting/Resolved) is unreliable")

    summary = {
        "gate": "FAIL" if reasons else "PASS",
        "reasons": reasons,
        "blocking_findings": sorted(blocking),
        "qa_verdict": verdict,
        "qa_verdict_source": verdict_source,
        "status_counts": counts,
        "new_below_high": counts.get("New", 0) - len(blocking),
        "previous_missing": previous_missing,
        "findings_checked": len(entries),
    }
    print(json.dumps(summary, indent=2))
    return 1 if reasons else 0


if __name__ == "__main__":
    sys.exit(main())
