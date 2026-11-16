#!/usr/bin/env python3
"""Export a review's findings.json to SARIF 2.1.0 for code-scanning consumers.

Usage
-----
    export_sarif.py --findings <findings.json> --out <sarif.json> [--repo <path>]

Why this exists
---------------
`findings.json` is a bespoke schema; SARIF is the interchange format that
code-scanning surfaces (GitHub code scanning, Azure DevOps, IDE
integrations) already consume. This is a pure, read-only transform of the
register -- it adds no fields to findings.json and changes nothing upstream
of it (OUT-19: a downstream consumer, not a pipeline stage).

Mapping
-------
* `id` -> `partialFingerprints["sec-review/v3"]` -- the schema-3.0 stable-ID
  basis, namespaced so SARIF consumers can correlate re-runs.
* `evidence[]` anchors -> `locations[].physicalLocation`: `path:line` and
  `path:start-end` parse to `region` line numbers; `path#key` refs degrade
  to an artifact-only location. Evidence whose `role` is `context` or
  `counter-example` lands in `relatedLocations` instead -- those citations
  are not defect sites and must not be rendered as such.
* `risk_rating` -> `level` (Critical/High -> error, Medium -> warning,
  Low -> note) and `properties.risk_rating`.
* `cwe[]` -> `properties.tags` (`external/cwe/cwe-<n>`) plus `relationships`
  on the rule and `taxa` references on the result, pointing into a CWE
  taxonomy component declared on the run.
* `title`/`description`/`mitigation` -> `message.text`. SARIF's `result`
  object has no `help` member (help lives on the rule descriptor, and a
  per-finding recommendation cannot sit there), so the recommendation and
  verification hint fold into the message and `properties.mitigation`.
* `defect_class`, `status`, `likelihood`/`impact`, `effort`,
  `first_seen`/`last_seen`, `resolved_on` -> `properties`.
* Delta `status` -> `baselineState`: New -> `new`, Persisting ->
  `unchanged`, Resolved -> `absent` (the marker SARIF consumers render as
  resolved). `Accepted` findings additionally carry an external `accepted`
  suppression -- the triage decision lives in `baseline.json`, outside the
  source. Every status also remains visible in `properties.status`.
* `rules[]` are derived from the defect classes present across
  `findings[]` and `resolved_findings[]` -- both arrays are exported, so a
  register carrying Resolved findings emits them with `baselineState:
  absent`.
* `attack_paths[]` is deliberately NOT exported: a multi-hop chain over
  findings has no clean SARIF representation. Attack paths stay report-only; the skipped count is reported in the summary.

`--repo` names the reviewed checkout: its URI becomes
`originalUriBaseIds.SRCROOT` and every artifact location is emitted
relative to it. Without it, artifact URIs are emitted repo-relative with no
base declared -- consumers resolve them against the checkout root.

Output conforms to the external SARIF 2.1.0 schema
(https://json.schemastore.org/sarif-2.1.0.json) -- deliberately not vendored.

Exit codes: 0 success; 2 unreadable/invalid input or unwritable output.
A JSON summary is printed to stdout. Standard library only.
"""

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from secret_mask import mask_jsonable  # noqa: E402

LEVELS = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note"}
BASELINE_STATES = {
    "New": "new",
    "Persisting": "unchanged",
    "Accepted": "unchanged",
    "Resolved": "absent",
}
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFORMATION_URI = "https://example.com/security-architecture-review"
CWE_HELP_URI = "https://cwe.mitre.org/data/definitions/{}.html"
FINGERPRINT_KEY = "sec-review/v3"


def die(msg: str) -> "None":
    print(f"[export_sarif] ERROR: {msg}", file=sys.stderr)
    sys.exit(2)


def load_json(path: Path, what: str) -> dict:
    if not path.is_file():
        die(f"{what} not found: {path}")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        die(f"{what} could not be parsed ({path}): {exc}")


def _pascal(kebab: str) -> str:
    return "".join(part.title() for part in kebab.split("-") if part)


def _split_reference(ref) -> tuple:
    """Split 'path:line' / 'path:start-end' / 'path#key' / 'path' into
    (uri_path, start_line, end_line). `path#key` refs degrade to an
    artifact-only location: a config key has no line anchor."""
    path = str(ref or "")
    path, _, _key = path.partition("#")
    start = end = None
    head, sep, tail = path.rpartition(":")
    if sep and head:
        m = re.fullmatch(r"(\d+)-(\d+)", tail)
        if m:
            path, start, end = head, int(m.group(1)), int(m.group(2))
        elif tail.isdigit():
            path, start = head, int(tail)
    return path.replace("\\", "/"), start, end


def _physical_location(ref: str, uri_base: str | None) -> dict | None:
    path, start, end = _split_reference(ref)
    if not path:
        return None
    artifact = {"uri": path}
    if uri_base:
        artifact["uriBaseId"] = uri_base
    physical = {"artifactLocation": artifact}
    if start is not None:
        region = {"startLine": start}
        if end and end > start:
            region["endLine"] = end
        physical["region"] = region
    return physical


def _locations(evidence: list, uri_base: str | None) -> tuple:
    """Split evidence into result locations (defect sites) and related
    locations (context/counter-example citations)."""
    locations, related = [], []
    for ev in evidence:
        if not isinstance(ev, dict):
            continue
        physical = _physical_location(ev.get("reference"), uri_base)
        if physical is None:
            continue
        role = str(ev.get("role") or "affected")
        if role == "affected":
            locations.append({"physicalLocation": physical})
            continue
        note = str(ev.get("note") or "").strip()
        entry = {"id": len(related) + 1, "physicalLocation": physical}
        entry["message"] = {"text": f"{role}: {note}" if note else role}
        related.append(entry)
    if not locations:
        # Degrade honestly rather than emit a result with no location at all:
        # a findings.json whose every citation is non-'affected' still points
        # somewhere real.
        locations = [{"physicalLocation": r["physicalLocation"]} for r in related]
        related = []
    return locations, related


def _cwe_tags(cwes: list) -> list[str]:
    return [f"external/cwe/{str(c).lower()}" for c in cwes]


def _taxon_ref(cwe: str, cwe_index: dict) -> dict:
    return {
        "id": cwe,
        "index": cwe_index[cwe],
        "toolComponent": {"name": "CWE", "index": 0},
    }


def _message_text(finding: dict) -> str:
    title = str(finding.get("title") or "").strip()
    desc = str(finding.get("description") or "").strip()
    parts = [title or "Untitled finding"]
    if desc and desc != title:
        parts.append(desc)
    mitigation = finding.get("mitigation")
    rec = str(mitigation.get("recommendation") or "").strip() if isinstance(mitigation, dict) else ""
    if rec:
        parts.append(f"Mitigation: {rec}")
    ver = str(finding.get("verification") or "").strip()
    if ver:
        parts.append(f"Verification: {ver}")
    return "\n\n".join(parts)


def _result_properties(finding: dict, cwes: list) -> dict:
    props = {}
    for key in (
        "defect_class", "status", "risk_rating", "likelihood", "impact",
        "effort", "component", "resolved_on", "first_seen", "last_seen",
    ):
        value = finding.get(key)
        if value not in (None, ""):
            props[key] = value
    components = finding.get("components")
    if isinstance(components, list) and components:
        props["components"] = components
    if finding.get("inferred"):
        props["inferred"] = True
    baseline = finding.get("baseline")
    if isinstance(baseline, dict) and baseline.get("decision"):
        props["baseline_decision"] = baseline["decision"]
    mitigation = finding.get("mitigation")
    if isinstance(mitigation, dict) and mitigation.get("recommendation"):
        props["mitigation"] = str(mitigation["recommendation"]).strip()
    if cwes:
        props["cwe"] = list(cwes)
    props["tags"] = ["security"] + _cwe_tags(cwes)
    return props


def to_sarif(doc: dict, repo: Path | None) -> tuple:
    review = doc.get("review") if isinstance(doc.get("review"), dict) else {}

    entries, seen_ids = [], set()
    for key in ("findings", "resolved_findings"):
        value = doc.get(key)
        if not isinstance(value, list):
            continue
        for finding in value:
            if not isinstance(finding, dict):
                continue
            fid = finding.get("id")
            if fid and fid in seen_ids:
                continue
            if fid:
                seen_ids.add(fid)
            entries.append(finding)

    classes: dict[str, set] = {}
    cwe_ordered: list[str] = []
    for finding in entries:
        defect_class = str(finding.get("defect_class") or "")
        cwes = [str(c) for c in (finding.get("cwe") or []) if isinstance(c, str)]
        if defect_class:
            classes.setdefault(defect_class, set()).update(cwes)
        for cwe in cwes:
            if cwe not in cwe_ordered:
                cwe_ordered.append(cwe)
    cwe_index = {cwe: i for i, cwe in enumerate(sorted(cwe_ordered))}

    rules, rule_index = [], {}
    for defect_class in sorted(classes):
        rule_index[defect_class] = len(rules)
        cwes = sorted(classes[defect_class])
        rule = {
            "id": defect_class,
            "name": _pascal(defect_class),
            "shortDescription": {
                "text": f"{defect_class} defect class -- see references/defect-classes.md"
            },
            "properties": {"tags": ["security"] + _cwe_tags(cwes)},
        }
        if cwes:
            rule["relationships"] = [
                {"target": _taxon_ref(cwe, cwe_index), "kinds": ["relevant"]}
                for cwe in cwes
            ]
        rules.append(rule)

    uri_base = "SRCROOT" if repo is not None else None
    results = []
    for finding in entries:
        cwes = [str(c) for c in (finding.get("cwe") or []) if isinstance(c, str)]
        result = {
            "level": LEVELS.get(str(finding.get("risk_rating") or ""), "warning"),
            "message": {"text": _message_text(finding)},
            "properties": _result_properties(finding, cwes),
        }
        defect_class = str(finding.get("defect_class") or "")
        if defect_class in rule_index:
            result["ruleId"] = defect_class
            result["ruleIndex"] = rule_index[defect_class]
        locations, related = _locations(finding.get("evidence") or [], uri_base)
        if locations:
            result["locations"] = locations
        if related:
            result["relatedLocations"] = related
        if finding.get("id"):
            result["partialFingerprints"] = {
                FINGERPRINT_KEY: str(finding["id"])
            }
        status = str(finding.get("status") or "")
        if status in BASELINE_STATES:
            result["baselineState"] = BASELINE_STATES[status]
        if status == "Accepted":
            # The triage decision lives in baseline.json, outside the source
            # tree -- an external suppression is its honest SARIF rendering.
            result["suppressions"] = [{"kind": "external", "status": "accepted"}]
        if cwes:
            result["taxa"] = [_taxon_ref(cwe, cwe_index) for cwe in sorted(set(cwes))]
        results.append(result)

    driver = {
        "name": "security-architecture-review",
        "version": str(review.get("plugin_version") or "0.0.0"),
        "informationUri": INFORMATION_URI,
        "rules": rules,
    }
    if cwe_index:
        driver["supportedTaxonomies"] = [{"name": "CWE", "index": 0}]

    run = {
        "tool": {"driver": driver},
        "columnKind": "utf16CodeUnits",
        "results": results,
    }
    if cwe_index:
        run["taxonomies"] = [
            {
                "name": "CWE",
                "organization": "MITRE",
                "shortDescription": {
                    "text": "The MITRE Common Weakness Enumeration"
                },
                "taxa": [
                    {
                        "id": cwe,
                        "helpUri": CWE_HELP_URI.format(cwe.split("-", 1)[-1]),
                    }
                    for cwe in sorted(cwe_index)
                ],
            }
        ]
    if repo is not None:
        base = repo.resolve().as_uri().rstrip("/") + "/"
        run["originalUriBaseIds"] = {"SRCROOT": {"uri": base}}
    provenance = {
        "findingsSchemaVersion": doc.get("schema_version"),
        "reviewSessionId": review.get("session_id"),
        "reviewMode": review.get("mode"),
        "reviewDate": review.get("review_date"),
        "reviewCommit": review.get("commit_sha"),
    }
    run["properties"] = {
        key: str(value) for key, value in provenance.items()
        if value not in (None, "")
    }

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [run],
    }, len(entries), len(rules), len(cwe_index)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--findings", required=True, help="final findings.json for this run")
    ap.add_argument("--out", required=True, help="path to write the SARIF 2.1.0 document")
    ap.add_argument("--repo", help="reviewed checkout root; becomes originalUriBaseIds.SRCROOT")
    args = ap.parse_args(argv)

    findings_path = Path(args.findings).expanduser()
    out_path = Path(args.out).expanduser()
    repo = Path(args.repo).expanduser() if args.repo else None
    if repo is not None and not repo.is_dir():
        die(f"--repo is not a directory: {repo}")

    doc = load_json(findings_path, "findings.json")
    if not isinstance(doc, dict) or not isinstance(doc.get("findings"), list):
        die(f"{findings_path} must be a JSON object with a 'findings' array")

    sarif, count, rule_count, taxa_count = to_sarif(doc, repo)
    attack_paths = doc.get("attack_paths")
    skipped = len(attack_paths) if isinstance(attack_paths, list) else 0

    out_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        # Public export: secret-shaped spans become <redacted:kind> — a
        # reproduced credential value must never reach a SARIF upload.
        out_path.write_text(
            json.dumps(mask_jsonable(sarif), indent=2) + "\n",
            encoding="utf-8")
    except OSError as exc:
        die(f"could not write {out_path}: {exc}")

    print(json.dumps({
        "output_path": str(out_path),
        "results": count,
        "rules": rule_count,
        "cwe_taxa": taxa_count,
        "attack_paths_not_exported": skipped,
    }, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
