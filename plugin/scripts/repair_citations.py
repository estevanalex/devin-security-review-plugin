#!/usr/bin/env python3
"""Deterministic citation repair for findings.json.

Usage
-----
    repair_citations.py --findings <findings.json> --repo <repo-path> \
        [--repo-index <repo-index.json>] --out <repaired.json>

The pipeline runs this twice: once on the pre-delta `findings.json`, and
again on `findings-delta.json` after `findings_state.py` — the delta
merge carries PRIOR findings' prose verbatim (carried-forward
`findings[]` entries on diff runs, and `resolved_findings[]` on every
re-run), and none of it passed through the first repair. Both arrays are
repaired here; `resolved_findings` is absent on the pre-delta input, so
the first pass is unaffected.

Fixes the common citation defects observed in reviews without an ad-hoc
model-authored patch:

- Bare basenames (`File.cs:10`) are resolved to repo-relative paths using the
  file list in `repo-index.json`.
- Doubled path prefixes (a directory prepended twice) are collapsed.
- References to generated work-dir files (`repo-index.json`, `discovery-manifest.json`)
  that are not real evidence are removed and replaced with a prose note in the
  finding's `description` so the claim is not silently dropped.

The script never invents a path that does not exist. If a repair is ambiguous
or impossible, the reference is dropped and a QA note is appended.

Exit codes
----------
0   success (even if nothing changed)
1   input error
2   cannot write output

Standard library only.
"""

import argparse
import json
import re
import sys
from pathlib import Path


# C0 control characters corrupt path tokens; strip them before any matching.
_C0_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

# Generated/plugin artifacts that should never be cited as repository evidence.
_INVALID_EVIDENCE_FILES = {
    "repo-index.json",
    "discovery-manifest.json",
    "threat-model-manifest.json",
    "qa-decisions.json",
    "findings.json",
    "findings-aggregated.json",
    "findings-anchored.json",
    "findings-state.json",
    "component-groups.json",
    "arch-graph.json",
    "arch-graph-scoped.json",
    "repo-facts.json",
    "repo-facts-scoped.json",
    "threat-qa-task.json",
}

# Matches repo-relative path:line, path:line-line, or path#key references.
_CITATION_RE = re.compile(
    r"`?([^`\s]+?\.[A-Za-z][A-Za-z0-9]{0,9})(?::(\d+)(?:-(\d+))?|#([\w.\-\[\]]+))?`?"
)

# Fallback for path:line tokens whose path has no dotted extension --
# `Dockerfile:16`, `.env:3`, `charts/api/templates/NOTES:5` all fail the
# primary pattern and used to be silently dropped. The path part must
# either contain a directory separator, be a dotfile (`.gitignore:5`), or
# be a well-known extensionless build/container filename. This is
# deliberately narrow: a bare `word:12` token in prose ("note:12") is not
# a citation, and `host:8080` must not match.
_KNOWN_EXTENSIONLESS = {
    "dockerfile", "containerfile", "makefile", "gnumakefile", "justfile",
    "taskfile", "jenkinsfile", "procfile", "tiltfile", "caddyfile",
    "vagrantfile", "brewfile", "gemfile", "rakefile", "guardfile",
    "fastfile", "podfile", "cartfile", "build", "workspace", "codeowners",
    "readme", "license", "licence", "copying", "changelog", "authors",
    "contributors", "notice", "news",
}
_CITATION_NOEXT_RE = re.compile(
    r"`?((?:\.[\w.\-]+|[^`\s]*[\\/][^`\s]*|[^`\s]+)):(\d+)(?:-(\d+))?`?"
)


def _load_json(path: Path, what: str) -> dict | list:
    try:
        return json.loads(_C0_CONTROL_RE.sub("", path.read_text(encoding="utf-8")))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"[repair_citations] cannot read {what} {path}: {exc}", file=sys.stderr)
        sys.exit(1)


def _build_basename_index(repo_index: dict) -> dict[str, list[str]]:
    """Map basename -> list of repo-relative paths from repo-index.json."""
    index: dict[str, list[str]] = {}
    files = repo_index.get("files") if isinstance(repo_index, dict) else repo_index
    if not isinstance(files, list):
        return index
    for entry in files:
        if isinstance(entry, str):
            path = entry
        elif isinstance(entry, dict) and entry.get("path"):
            path = entry["path"]
        else:
            continue
        path = str(path).replace("\\", "/")
        basename = Path(path).name
        index.setdefault(basename, []).append(path)
    return index


def _repo_file_exists(repo: Path, rel: str) -> bool:
    return (repo / rel).is_file()


def _split_citation(token: str) -> tuple[str | None, str | None]:
    """Return (path_part, suffix_part) for a path:line or path#key token.

    path_part is None when the token is not a citation at all (URL,
    `word:12` prose, host:port, etc.) -- callers must not attempt repair
    on None."""
    m = _CITATION_RE.fullmatch(token)
    if m:
        path = m.group(1)
        if "://" in path or "(" in path or ")" in path:
            return None, None  # a URL, or prose glued to a path (abc(dir/f:1))
        suffix = None
        if m.group(2):
            suffix = f"{m.group(2)}-{m.group(3)}" if m.group(3) else m.group(2)
        elif m.group(4):
            suffix = f"#{m.group(4)}"
        return path, suffix

    # Extensionless path:line -- Dockerfile:16, .env:3, dir/name:5.
    m = _CITATION_NOEXT_RE.fullmatch(token)
    if not m:
        return None, None
    path = m.group(1)
    if "://" in path or "(" in path or ")" in path:
        return None, None
    # The no-slash alternative is only valid for dotfiles and known
    # extensionless filenames; otherwise `word:12` is prose, not a citation.
    if "/" not in path and "\\" not in path and not path.startswith("."):
        if Path(path).name.lower() not in _KNOWN_EXTENSIONLESS:
            return None, None
    if m.group(3):
        return path, f"{m.group(2)}-{m.group(3)}"
    return path, m.group(2)


def _shared_dir_depth(a: str, b: str) -> int:
    """Count leading directory components two repo-relative paths share."""
    da, db = a.split("/")[:-1], b.split("/")[:-1]
    depth = 0
    for x, y in zip(da, db):
        if x != y:
            break
        depth += 1
    return depth


def _repair_path(path: str, component: str, basename_index: dict, repo: Path,
                 context_paths: list[str] | None = None) -> tuple[str | None, str | None]:
    """Try to repair a single path. Returns (new_path_or_note, qa_note)."""
    path = path.replace("\\", "/").strip("`'*")  # normalize slashes, stray quotes/emphasis

    # Doubled prefix: collapse A/B/A/B/file -> A/B/file.
    parts = path.split("/")
    if len(parts) >= 4:
        # If the path is X/Y/X/Y/..., there is likely a duplicated prefix.
        for i in range(1, len(parts) // 2 + 1):
            prefix = parts[:i]
            rest = parts[i:]
            if len(rest) >= i and rest[:i] == prefix and "/".join(prefix) != "":
                path = "/".join(prefix + rest[i:])
                break

    # If the path already exists, accept it (after normalization).
    if "/" in path and _repo_file_exists(repo, path):
        return path, None

    basename = Path(path).name

    # If it is a generated work-dir file, drop it.
    if basename in _INVALID_EVIDENCE_FILES:
        return None, f"removed citation to generated file '{basename}'"

    # Bare basename or path that does not exist: look up repo-index.
    candidates = basename_index.get(basename, [])
    if not candidates:
        if not _repo_file_exists(repo, path):
            return None, f"could not resolve citation path '{path}'"
        return path, None

    if len(candidates) == 1:
        return candidates[0], None

    # Multiple candidates: a multi-segment partial path carries its own
    # directory segments -- literal structure that outranks every name
    # heuristic. `routes/auth.ts` resolves to the candidate ending with
    # `routes/auth.ts`, not to the same-basename file whose path mentions
    # the component name.
    if "/" in path:
        p_lower = path.lower()
        suffix_hits = [c for c in candidates
                       if c.lower() == p_lower
                       or c.lower().endswith("/" + p_lower)]
        if len(suffix_hits) == 1:
            return suffix_hits[0], (
                f"resolved ambiguous path '{path}' to '{suffix_hits[0]}'")
        if len(suffix_hits) > 1:
            candidates = suffix_hits

    # Next literal-structure signal: the candidate sharing the deepest
    # directory prefix with this finding's other resolved evidence paths --
    # a finding about charts/orders-service/* that also cites a bare
    # 'deployment.yaml' almost certainly means that chart's deployment.yaml,
    # not the identically-named file in a sibling chart.
    if context_paths:
        depth_scored = sorted(
            ((max((_shared_dir_depth(c, ctx) for ctx in context_paths), default=0), c)
             for c in candidates),
            key=lambda x: (-x[0], x[1]),
        )
        if depth_scored[0][0] > 0:
            leaders = [c for s, c in depth_scored if s == depth_scored[0][0]]
            if len(leaders) == 1:
                return leaders[0], (
                    f"resolved ambiguous basename '{basename}' to '{leaders[0]}' "
                    "via sibling evidence paths"
                )

    # Weakest signal, last resort: prefer the candidate whose directory
    # contains the component name.
    component_parts = [p.lower() for p in re.split(r"[/\\._-]", component or "") if p]
    scored = []
    for c in candidates:
        c_lower = c.lower()
        score = sum(1 for p in component_parts if p and p in c_lower)
        scored.append((score, c))
    scored.sort(key=lambda x: (-x[0], x[1]))
    top_score = scored[0][0]
    leaders = [c for s, c in scored if s == top_score]
    if top_score > 0 and len(leaders) == 1:
        return leaders[0], f"resolved ambiguous basename '{basename}' to '{leaders[0]}'"

    # Still ambiguous: a guessed citation is a data-integrity defect, so drop
    # the reference rather than risk citing the wrong file.
    return None, (
        f"ambiguous citation '{basename}' dropped; candidates: "
        + ", ".join(sorted(candidates))
    )


def _repair_token(token: str, component: str, basename_index: dict, repo: Path,
                  context_paths: list[str] | None = None) -> str | None:
    path, suffix = _split_citation(token)
    if path is None:
        return None
    new_path, note = _repair_path(path, component, basename_index, repo, context_paths)
    if new_path is None:
        return None
    return f"{new_path}:{suffix}" if suffix else new_path


def _repair_text(text: str, component: str, basename_index: dict, repo: Path,
                 notes: list[str], context_paths: list[str] | None = None) -> str:
    """Repair path:line tokens embedded in prose."""
    def repl(m: re.Match) -> str:
        token = m.group(0)
        # Tokens containing `*` are markdown emphasis (`*http.server*`,
        # `*(e.g*.`, `*Handler.do*_GET`), never citations -- repairing them
        # mangles the prose and can swallow a real `:N` suffix inside the
        # markers. Leave them untouched.
        if "*" in token:
            return token
        # A match that starts mid-token is a suffix of a longer token, not a
        # citation: `/workflows/ci.yml:19` inside `*(.github/workflows/...)*`,
        # `8080` inside `host:8080`, etc. Require a token boundary before the
        # match (start of string, whitespace, or an opening delimiter).
        start = m.start()
        if start > 0 and m.string[start - 1] not in " \t\n(\"'`[*<":
            return token
        # Peel wrapping delimiters so `(path:12)` and `` `path:12` `` repair
        # as `path:12` while keeping the delimiters.
        lead_len = 0
        while lead_len < len(token) and token[lead_len] in "(`\"'":
            lead_len += 1
        lead, body = token[:lead_len], token[lead_len:]
        trail = ""
        while body and body[-1] in ")\"'`":
            trail = body[-1] + trail
            body = body[:-1]
        path, suffix = _split_citation(body)
        if path is None:
            return token
        new_path, note = _repair_path(path, component, basename_index, repo, context_paths)
        if new_path is None:
            if suffix is None:
                # Bare `word.ext` token with no :N/#key suffix that does not
                # resolve is prose (a domain, a bare filename mention), not a
                # broken citation -- leave it untouched, no note.
                return token
            if note:
                notes.append(note)
            # Replace with an italicised prose note so the sentence still reads.
            return f"{lead}*{body}*{trail}"
        if note:
            notes.append(note)
        core = f"{new_path}:{suffix}" if suffix else new_path
        return f"{lead}{core}{trail}"

    # Primary pass rewrites extensioned citations; the fallback pass then
    # visits extensionless ones (Dockerfile:16, .env:3) that the primary
    # pattern cannot match.
    return _CITATION_NOEXT_RE.sub(repl, _CITATION_RE.sub(repl, text))


def _component_context(finding: dict) -> str:
    """All component identifiers a finding carries, for ambiguity scoring."""
    parts = []
    if finding.get("component"):
        parts.append(str(finding["component"]))
    for c in finding.get("components") or []:
        parts.append(str(c))
    return " ".join(parts)


def _resolve_simple(path: str, basename_index: dict, repo: Path) -> str | None:
    """Return the resolved path when it is unambiguous, else None.

    Used to gather sibling-evidence context before repairing ambiguous
    basenames.
    """
    path = path.replace("\\", "/").strip("`'")
    if "/" in path and _repo_file_exists(repo, path):
        return path
    candidates = basename_index.get(Path(path).name, [])
    if len(candidates) == 1:
        return candidates[0]
    # Same partial-path suffix match as _repair_path: a multi-segment
    # citation's own directory segments disambiguate it, and the resolved
    # path then anchors context for the rest of the finding.
    if "/" in path and len(candidates) > 1:
        p_lower = path.lower()
        hits = [c for c in candidates
                if c.lower() == p_lower or c.lower().endswith("/" + p_lower)]
        if len(hits) == 1:
            return hits[0]
    return None


def _repair_finding(finding: dict, basename_index: dict, repo: Path) -> dict:
    component = _component_context(finding)
    notes: list[str] = []

    # Gather context first: evidence paths that resolve unambiguously anchor
    # the finding's directory neighbourhood, which then disambiguates bare
    # basenames (deployment.yaml in a 9-chart repo).
    context_paths: list[str] = []
    for ev in finding.get("evidence") or []:
        if not isinstance(ev, dict):
            continue
        ref = ev.get("reference", "")
        if not ref:
            continue
        path, _suffix = _split_citation(ref)
        if path is None:
            continue
        simple = _resolve_simple(path, basename_index, repo)
        if simple:
            context_paths.append(simple)

    # Repair evidence references.
    for ev in finding.get("evidence") or []:
        if not isinstance(ev, dict):
            continue
        ref = ev.get("reference", "")
        if not ref:
            continue
        path, suffix = _split_citation(ref)
        new_path, note = _repair_path(path if path is not None else ref,
                                      component, basename_index, repo,
                                      context_paths)
        if new_path is None:
            if note:
                notes.append(note)
            ev["reference"] = ""
            ev["note"] = (ev.get("note") or "") + f" [citation removed: {note}]" if note else ev.get("note")
        else:
            ev["reference"] = f"{new_path}:{suffix}" if suffix else new_path
            if note:
                notes.append(note)

    # Remove evidence entries with empty references.
    finding["evidence"] = [
        ev for ev in finding.get("evidence", [])
        if isinstance(ev, dict) and ev.get("reference")
    ]

    # Repair prose citations in every string field that can carry them.
    for key in ("title", "description", "verification"):
        if isinstance(finding.get(key), str):
            finding[key] = _repair_text(finding[key], component, basename_index, repo, notes, context_paths)

    rationale = finding.get("rationale") or {}
    if isinstance(rationale, dict):
        for key in ("likelihood", "impact"):
            if isinstance(rationale.get(key), str):
                rationale[key] = _repair_text(
                    rationale[key], component, basename_index, repo,
                    notes, context_paths)

    detection = finding.get("detection") or {}
    if isinstance(detection, dict):
        for key in ("signal", "justification"):
            if isinstance(detection.get(key), str):
                detection[key] = _repair_text(
                    detection[key], component, basename_index, repo,
                    notes, context_paths)

    mitigation = finding.get("mitigation") or {}
    if isinstance(mitigation, dict) and isinstance(mitigation.get("recommendation"), str):
        mitigation["recommendation"] = _repair_text(
            mitigation["recommendation"], component, basename_index, repo, notes, context_paths
        )
        # existing_pattern is a declared repo-relative citation, not prose:
        # repair it as a path. On failure keep it verbatim with a note --
        # never null it; the citation is information even when unresolvable.
        ep = mitigation.get("existing_pattern")
        if isinstance(ep, str) and ("/" in ep or "\\" in ep or Path(ep).suffix):
            ep_path, ep_suffix = _split_citation(ep)
            new_ep, note = _repair_path(ep_path if ep_path is not None else ep,
                                        component, basename_index, repo,
                                        context_paths)
            if new_ep:
                mitigation["existing_pattern"] = (
                    f"{new_ep}:{ep_suffix}" if ep_suffix else new_ep)
            if note:
                notes.append(note)

    if notes:
        existing = finding.get("qa_notes") or []
        if not isinstance(existing, list):
            existing = []
        finding["qa_notes"] = existing + notes

    return finding


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--findings", required=True)
    ap.add_argument("--repo", required=True)
    ap.add_argument("--repo-index", default=None, help="repo-index.json for basename lookup")
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)

    repo = Path(args.repo).expanduser().resolve()
    findings_path = Path(args.findings).expanduser().resolve()
    out_path = Path(args.out).expanduser().resolve()

    data = _load_json(findings_path, "findings")
    if not isinstance(data, dict):
        print("[repair_citations] findings file must be a JSON object", file=sys.stderr)
        return 1

    repo_index: dict = {}
    if args.repo_index:
        repo_index = _load_json(Path(args.repo_index).expanduser().resolve(), "repo-index")
    # Fallback: try the canonical repo-index path in the same directory as findings.
    else:
        candidate = findings_path.parent / "repo-index.json"
        if candidate.is_file():
            repo_index = _load_json(candidate, "repo-index")

    basename_index = _build_basename_index(repo_index)

    findings = data.get("findings") or []
    if not isinstance(findings, list):
        print("[repair_citations] 'findings' must be a list", file=sys.stderr)
        return 1

    repaired = [_repair_finding(f, basename_index, repo) for f in findings]
    data["findings"] = repaired

    # Post-delta input (findings-delta.json) also carries resolved_findings[]:
    # prior findings findings_state.py merged verbatim -- their prose never
    # saw the pre-delta pass, so repair it under the same rules. Absent on a
    # plain findings.json, making this a no-op on the pre-delta run.
    resolved = data.get("resolved_findings")
    if isinstance(resolved, list):
        data["resolved_findings"] = [
            _repair_finding(f, basename_index, repo) if isinstance(f, dict) else f
            for f in resolved
        ]

    try:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    except OSError as exc:
        print(f"[repair_citations] cannot write {out_path}: {exc}", file=sys.stderr)
        return 2

    print(json.dumps({"out": str(out_path), "findings": len(repaired)}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
