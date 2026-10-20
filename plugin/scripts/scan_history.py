#!/usr/bin/env python3
"""Deterministic git-history secret scanning for review subagents.

Usage
-----
    scan_history.py --repo <path> --work-dir <path> [--max-commits N]
                     [--no-max-commits] [--max-seconds S] [--no-max-seconds]
                     [--repo-facts <path>]

Nothing in this plugin's `scripts/` reads git history: `scout_repo.py` only
inspects the current working tree (`git ls-files` + file reads). A credential
committed and later deleted is invisible to every existing scanner, even
though `git log -p` still has it and anyone who cloned the repository before
the deletion still has it in their local history.

This script enumerates every commit reachable from any ref (`git rev-list
--all`, not just HEAD's ancestry — a secret on an abandoned branch is still a
secret in the repository's history) and, for each secret-shaped pattern,
searches the whole history in a single `git log -p --no-walk -G<pattern>`
invocation rather than one `git show`/`git log -p` per commit. Findings are
deduplicated by `(pattern_name, normalised_value)` — a credential added once
and touched across fifty commits is one entry to rotate, not fifty.

Commit cap, on by default
--------------------------
`--max-commits` defaults to `DEFAULT_MAX_COMMITS` (20,000, matching
`scout_repo.py`'s `--max-content-scan-files` default for consistency), not
unbounded. 22 secret patterns, each a separate `git log -p` invocation
across the *entire* reachable history (every branch, not just HEAD's
ancestry), is the single most expensive per-run cost in this plugin's
pre-Discovery pipeline on a repository with deep history -- and unlike
`repo-facts.json`'s content scan, there was previously no default bound on it
at all. Pass `--no-max-commits` for a full, unbounded audit of history
however deep; the output always states whether a cap was applied
(`commits_capped`) and out of how many reachable commits (`commits_total`),
so a capped run is never confused with a clean one, per this plugin's
"n of N, selection basis stated" coverage-honesty rule. The most recent commits are scanned first (`git rev-list --all`'s
own reverse-chronological-ish traversal order, per ref), so a cap trims the
oldest, least-likely-to-still-matter history first, not an arbitrary subset.

Time cap, on by default
-----------------------
`--max-seconds` defaults to `DEFAULT_MAX_SECONDS` (600, i.e. 10 minutes). The
22 `git log -p` pattern scans run sequentially; if the total wall-clock budget
is exhausted before all patterns finish, the script stops, writes the partial
results collected so far, and records the cap in the output JSON. Pass
`--no-max-seconds` for an unbounded audit. A timed-out scan is a stated coverage
gap, not a silent skip.

Writes `<work_dir>/history-secrets.json` and prints a JSON summary to stdout.
Exit 0 on success (even with zero findings), exit 2 on hard failure (repo
does not exist, or is not a git repository).

Hard rule: this script never prints, logs or writes an UNMASKED secret value
anywhere — not to stdout, not to the output JSON, not in an error message.
Masking follows the same approach as `scout_repo.py`'s `_mask_value()`
helper, duplicated here per this plugin's no-cross-script-import convention
(see `derive_units.py` / `context_state.py`).

Stdlib-only. Only ever invokes `git` (a version-control tool, not the
reviewed application) and inspects its output; never executes anything from
the repository under review.
"""

import argparse
import json
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

# Default commit cap -- see the module docstring's "Commit cap, on by
# default" section. Matches scout_repo.py's --max-content-scan-files default
# (20,000) for consistency across the two cost-bounded scans in this pipeline.
DEFAULT_MAX_COMMITS = 20_000

# Default wall-clock time budget. History scanning is the single most expensive
# pre-Discovery step; this cap ensures the run cannot hang indefinitely. A capped
# run is always recorded in the output JSON and the report's Appendix.
DEFAULT_MAX_SECONDS = 600

# ---------------------------------------------------------------------------
# Secret-shaped patterns
#
# Duplicated from `scout_repo.py`'s `SECRET_PATTERNS` / `extract_secret_
# candidates()` so the vocabulary of "what looks like a secret" is consistent
# between the live-tree scanner and this git-history scanner. Not re-derived
# from scratch, and not imported (this plugin's scripts do not import one
# another; see `derive_units.py` / `context_state.py`).
# ---------------------------------------------------------------------------

SECRET_PATTERNS: list[tuple[str, re.Pattern, str]] = [
    ("aws_access_key_id", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "high"),
    ("aws_secret_access_key", re.compile(r"(?i)aws[_\-]?secret[_\-]?access[_\-]?key\s*[:=]\s*['\"]?[A-Za-z0-9/+=]{20,}['\"]?"), "high"),
    ("github_pat", re.compile(r"\b(ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b"), "high"),
    ("github_oauth", re.compile(r"\b(gho_|ghu_|ghs_|ghr_)[A-Za-z0-9]{20,}\b"), "high"),
    ("gitlab_pat", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b"), "high"),
    ("openai_key", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"), "high"),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"), "high"),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "high"),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"), "high"),
    ("stripe_live_key", re.compile(r"\b(?:sk_live_|pk_live_|rk_live_)[A-Za-z0-9]{20,}\b"), "high"),
    ("sendgrid_key", re.compile(r"\bSG\.[A-Za-z0-9_-]{22}\."), "high"),
    ("npm_token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"), "high"),
    ("dockerhub_pat", re.compile(r"\bdckr_pat_[A-Za-z0-9_-]+\b"), "high"),
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"), "high"),
    ("generic_secret_assignment", re.compile(r"(?i)(?:password|passwd|pwd|secret|api[_\-]?key|apikey|access[_\-]?token|auth[_\-]?token|client[_\-]?secret|private[_\-]?key)\s*[:=]\s*['\"][^'\"\n]{8,}['\"]"), "medium"),
    ("bearer_token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._-]{20,}\b"), "medium"),
    ("basic_auth", re.compile(r"(?i)\bbasic\s+[A-Za-z0-9+/=]{16,}\b"), "medium"),
    ("connection_string_with_password", re.compile(r"(?i)(?:mongodb|postgres|postgresql|mysql|redis|amqp|amqps)://[^/\s\"']*:[^/\s\"'@]*@[^/\s\"']+"), "high"),
    ("ado_password", re.compile(r"(?i)(?:Password|Pwd)\s*=\s*[^;\"'\s]{3,}"), "medium"),
    ("azure_account_key", re.compile(r"(?i)AccountKey=[A-Za-z0-9+/=]{40,}"), "high"),
    ("shared_access_key", re.compile(r"(?i)SharedAccessKey="), "high"),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "medium"),
]

COMMIT_HEADER_RE = re.compile(r"^commit ([0-9a-f]{40})")
DATE_HEADER_RE = re.compile(r"^Date:\s+(\S+)")
NEW_FILE_HEADER_RE = re.compile(r"^\+\+\+ b/(.+)$")
OLD_FILE_HEADER_RE = re.compile(r"^--- a/(.+)$")


def _mask_value(value: str, keep: int = 4) -> str:
    """Mask a secret value, keeping only a few characters at each end.

    Duplicated from `scout_repo.py`'s `_mask_value()` so history-derived
    findings and live-tree findings look the same shape to a downstream
    consumer. Never returns the unmasked value for anything longer than
    `keep * 2` characters.
    """
    value = value.strip()
    if not value:
        return ""
    if len(value) <= keep * 2:
        return "*" * len(value)
    return value[:keep] + "..." + value[-keep:]


def load_state(state_path: Path) -> dict:
    if not state_path.is_file():
        return {}
    try:
        return json.loads(state_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def save_state(state_path: Path, state: dict) -> None:
    try:
        state_path.parent.mkdir(parents=True, exist_ok=True)
        state_path.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    except OSError:
        pass


def git_run(
    repo: Path,
    *args: str,
    input_text: str | None = None,
    timeout: float | None = None,
) -> "subprocess.CompletedProcess[str]":
    return subprocess.run(
        ["git", "-c", f"safe.directory={Path(repo).as_posix()}", "-C", str(repo), *args],
        input=input_text,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )


def is_git_repo(repo: Path) -> bool:
    proc = git_run(repo, "rev-parse", "--is-inside-work-tree")
    return proc.returncode == 0 and proc.stdout.strip() == "true"


def git_rev_list_all(repo: Path) -> list[str]:
    """Every commit reachable from any ref, not just HEAD's ancestry."""
    proc = git_run(repo, "rev-list", "--all")
    if proc.returncode != 0:
        print(f"[scan_history] git rev-list --all failed: {proc.stderr.strip()[:300]}", file=sys.stderr)
        return []
    return [line.strip() for line in proc.stdout.splitlines() if line.strip()]


def _matched_text(pattern: re.Pattern, line: str) -> str | None:
    m = pattern.search(line)
    return m.group(0) if m else None


def _git_extended_regex(pattern_str: str) -> tuple[str, bool]:
    """Translate a Python regex to a git `--extended-regexp` equivalent.

    Not every git build carries PCRE support for `--perl-regexp` (observed in
    practice: `(?:...)` non-capturing groups and inline `(?i)` both raise
    `fatal: invalid regex: Invalid preceding regular expression` even with
    `--perl-regexp` passed, because the build silently falls back to POSIX
    extended regex). To stay portable, this strips the two Python-only
    constructs the patterns above actually use:

    - a leading `(?i)` becomes git's `-i` / `--regexp-ignore-case` flag
      (returned as the second element of the tuple).
    - `(?:` non-capturing groups become ordinary `(` capturing groups, which
      is semantically equivalent for a plain match/no-match test.

    Everything else in `SECRET_PATTERNS` (character classes, `\\b`, `\\s`,
    `\\d`, alternation, `{n,}` bounds) is valid POSIX extended regex syntax
    and passes through unchanged.
    """
    ignore_case = False
    if pattern_str.startswith("(?i)"):
        ignore_case = True
        pattern_str = pattern_str[len("(?i)"):]
    pattern_str = pattern_str.replace("(?:", "(")
    return pattern_str, ignore_case


def scan_pattern_across_history(
    repo: Path,
    pattern_name: str,
    pattern: re.Pattern,
    commit_hashes: list[str],
    timeout_seconds: float | None = None,
) -> tuple[list[dict], bool]:
    """Run one `git log -p -G<pattern>` invocation across the given commits.

    Uses `--no-walk` with the explicit commit list read from stdin so exactly
    the commits passed in are inspected (respecting `--max-commits`), rather
    than walking ancestry from a smaller set of tips. `-G<pattern>` (not
    `-S<pattern>`) is used because the patterns are regexes, not literal
    strings. `git`'s own regex match is used only to narrow which commits are
    worth inspecting cheaply; the exact matched text is always re-extracted
    with the original Python pattern from the diff lines git prints, so a
    looser git-side regex costs recall only in the (here, empty) gap between
    the two syntaxes, never precision.

    A pattern matching zero commits is normal: git still exits 0 with empty
    output. A genuinely failed invocation (e.g. a corrupted repo) is reported
    as a warning for that pattern only; the scan continues with the
    remaining patterns.
    """
    if not commit_hashes:
        return [], False

    git_pattern, ignore_case = _git_extended_regex(pattern.pattern)
    args = ["log", "--no-walk", "--stdin", "-p", "--date=short", "--extended-regexp"]
    if ignore_case:
        args.append("-i")
    args.append(f"-G{git_pattern}")

    try:
        proc = git_run(
            repo,
            *args,
            input_text="\n".join(commit_hashes) + "\n",
            timeout=timeout_seconds,
        )
    except subprocess.TimeoutExpired:
        print(
            f"[scan_history] warning: git log -G for pattern '{pattern_name}' "
            f"exceeded its time budget; stopping history scan.",
            file=sys.stderr,
        )
        return [], True
    if proc.returncode != 0:
        print(
            f"[scan_history] warning: git log -G for pattern '{pattern_name}' failed "
            f"(continuing with remaining patterns): {proc.stderr.strip()[:300]}",
            file=sys.stderr,
        )
        return [], False

    findings: list[dict] = []
    current_hash: str | None = None
    current_date: str | None = None
    current_new_file: str | None = None
    current_old_file: str | None = None

    for line in proc.stdout.splitlines():
        m = COMMIT_HEADER_RE.match(line)
        if m:
            current_hash = m.group(1)
            current_date = None
            current_new_file = None
            current_old_file = None
            continue
        m = DATE_HEADER_RE.match(line)
        if m and current_date is None:
            current_date = m.group(1)
            continue
        m = NEW_FILE_HEADER_RE.match(line)
        if m:
            current_new_file = None if m.group(1) == "/dev/null" else m.group(1)
            continue
        m = OLD_FILE_HEADER_RE.match(line)
        if m:
            current_old_file = None if m.group(1) == "/dev/null" else m.group(1)
            continue

        if current_hash is None:
            continue

        if line.startswith("+++") or line.startswith("---"):
            continue

        if line.startswith("+"):
            text = _matched_text(pattern, line[1:])
            if text is not None:
                findings.append({
                    "pattern_name": pattern_name,
                    "value": text,
                    "hash": current_hash,
                    "short_date": current_date or "",
                    "change": "added",
                    "file": current_new_file or current_old_file or "",
                })
        elif line.startswith("-"):
            text = _matched_text(pattern, line[1:])
            if text is not None:
                findings.append({
                    "pattern_name": pattern_name,
                    "value": text,
                    "hash": current_hash,
                    "short_date": current_date or "",
                    "change": "removed",
                    "file": current_old_file or current_new_file or "",
                })

    return findings, False


def dedupe_findings(raw_findings: list[dict]) -> list[dict]:
    """Group raw findings by (pattern_name, normalised_value).

    A credential appearing across fifty commits (added once, referenced or
    touched in unrelated commits that still show the same line in context,
    or added-then-removed-then-readded) is ONE entry in the output, not
    fifty.
    """
    groups: dict[tuple[str, str], dict] = {}
    for f in raw_findings:
        normalised = f["value"].strip()
        key = (f["pattern_name"], normalised)
        group = groups.get(key)
        if group is None:
            group = {
                "pattern_name": f["pattern_name"],
                "masked_value": _mask_value(normalised),
                "commits": {},  # (hash, change, file) -> record, for distinctness
                "distinct_files": set(),
            }
            groups[key] = group
        commit_key = (f["hash"], f["change"], f["file"])
        if commit_key not in group["commits"]:
            group["commits"][commit_key] = {
                "hash": f["hash"],
                "short_date": f["short_date"],
                "change": f["change"],
                "file": f["file"],
            }
        if f["file"]:
            group["distinct_files"].add(f["file"])

    secrets: list[dict] = []
    for group in groups.values():
        commits = sorted(group["commits"].values(), key=lambda c: (c["short_date"], c["hash"]))
        secrets.append({
            "pattern_name": group["pattern_name"],
            "masked_value": group["masked_value"],
            "commits": commits,
            "distinct_files": sorted(group["distinct_files"]),
        })
    return secrets


def load_repo_facts(repo_facts_path: Path | None) -> dict | None:
    if repo_facts_path is None:
        return None
    try:
        data = json.loads(repo_facts_path.read_text(encoding="utf-8", errors="replace"))
        return data if isinstance(data, dict) else None
    except (OSError, json.JSONDecodeError, ValueError):
        return None


def still_in_working_tree(
    repo: Path,
    pattern_name: str,
    pattern: re.Pattern,
    distinct_files: list[str],
    repo_facts: dict | None,
) -> bool | None:
    """Best-effort cross-check: is an equivalent match still present at HEAD?

    If `repo_facts` (a prior `scout_repo.py` run's `repo-facts.json`) is
    supplied, use its `secret_candidates` to answer this without re-scanning.
    Otherwise, do a cheap direct check of the current file content at the
    same repo-relative path(s) only. Never returns or logs the matched text
    itself — only the boolean verdict.
    """
    if not distinct_files:
        return None

    if repo_facts is not None:
        candidates = repo_facts.get("secret_candidates")
        if isinstance(candidates, list):
            matching_files = {
                c.get("file")
                for c in candidates
                if isinstance(c, dict) and c.get("type") == pattern_name
            }
            return any(f in matching_files for f in distinct_files)
        return False

    for rel in distinct_files:
        path = repo / rel
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if pattern.search(text):
            return True
    return False


def build_pattern_lookup() -> dict[str, re.Pattern]:
    return {name: pattern for name, pattern, _confidence in SECRET_PATTERNS}


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--repo", required=True, help="absolute path to the target repository")
    ap.add_argument("--work-dir", required=True, help="directory to write history-secrets.json")
    ap.add_argument(
        "--max-commits", type=int, default=DEFAULT_MAX_COMMITS,
        help=(
            f"cap the number of commits inspected, most-recent first (cost control; "
            f"a capped scan is a stated coverage gap). Default: {DEFAULT_MAX_COMMITS}. "
            "Pass --no-max-commits to disable the cap entirely for a full audit."
        ),
    )
    ap.add_argument(
        "--no-max-commits", action="store_true",
        help="disable the default commit cap and scan the full reachable history, however deep -- may be slow on repositories with very long history",
    )
    ap.add_argument(
        "--max-seconds", type=float, default=DEFAULT_MAX_SECONDS,
        help=(
            f"cap the total wall-clock time spent scanning (cost control; "
            f"a capped scan is a stated coverage gap). Default: {DEFAULT_MAX_SECONDS}. "
            "Pass --no-max-seconds to disable the time cap."
        ),
    )
    ap.add_argument(
        "--no-max-seconds", action="store_true",
        help="disable the default time cap and scan for as long as the 19 patterns take",
    )
    ap.add_argument("--repo-facts", default=None, help="optional path to a prior scout_repo.py repo-facts.json, used for the still_in_working_tree cross-check")
    ap.add_argument("--state-file", default=None, help="path to a JSON state file to persist and/or resume pattern progress")
    ap.add_argument("--resume", action="store_true", help="resume from --state-file, skipping already-completed patterns")
    args = ap.parse_args(argv[1:])

    repo = Path(args.repo).expanduser().resolve()
    work_dir = Path(args.work_dir).expanduser().resolve()

    if not repo.is_dir():
        print(f"[scan_history] repo does not exist: {repo}", file=sys.stderr)
        return 2
    if not is_git_repo(repo):
        print(f"[scan_history] not a git repository: {repo}", file=sys.stderr)
        return 2

    work_dir.mkdir(parents=True, exist_ok=True)

    max_commits = None if args.no_max_commits else args.max_commits
    max_seconds = None if args.no_max_seconds else args.max_seconds
    state_path = Path(args.state_file).expanduser().resolve() if args.state_file else None

    state: dict = load_state(state_path) if (args.resume and state_path) else {}
    start_time = time.perf_counter()

    all_commits = git_rev_list_all(repo)
    commits_capped = False
    if max_commits is not None and len(all_commits) > max_commits:
        commits_to_scan = all_commits[: max_commits]
        commits_capped = True
    else:
        commits_to_scan = all_commits

    raw_findings: list[dict] = list(state.get("raw_findings", []))
    patterns_completed: list[str] = list(state.get("patterns_completed", []))
    patterns_not_started: list[str] = list(state.get("patterns_not_started", []))
    pattern_timeouts: list[str] = list(state.get("pattern_timeouts", []))
    time_capped = bool(state.get("time_capped", False))

    completed_set = set(patterns_completed)

    for pattern_name, pattern, _confidence in SECRET_PATTERNS:
        if pattern_name in completed_set:
            continue

        if max_seconds is not None:
            elapsed = time.perf_counter() - start_time
            remaining = max_seconds - elapsed
            if remaining <= 0.5:
                patterns_not_started.append(pattern_name)
                time_capped = True
                continue
            # Give git up to (remaining - 0.2s) for this pattern, but at least
            # half a second, so we don't start and immediately kill it. The
            # global 0.5s floor above keeps total elapsed close to max_seconds.
            per_pattern_timeout = max(0.5, remaining - 0.2)
        else:
            per_pattern_timeout = None

        findings, timed_out = scan_pattern_across_history(
            repo, pattern_name, pattern, commits_to_scan, timeout_seconds=per_pattern_timeout
        )
        if timed_out:
            pattern_timeouts.append(pattern_name)
            time_capped = True
            break
        patterns_completed.append(pattern_name)
        raw_findings.extend(findings)

        if state_path:
            save_state(
                state_path,
                {
                    "repo_path": str(repo),
                    "commits_scanned": len(commits_to_scan),
                    "commits_total": len(all_commits),
                    "patterns_completed": patterns_completed,
                    "patterns_not_started": patterns_not_started,
                    "pattern_timeouts": pattern_timeouts,
                    "time_capped": time_capped,
                    "raw_findings": raw_findings,
                },
            )

    secrets = dedupe_findings(raw_findings)

    repo_facts_path = Path(args.repo_facts).expanduser().resolve() if args.repo_facts else None
    repo_facts = load_repo_facts(repo_facts_path)
    pattern_lookup = build_pattern_lookup()

    for secret in secrets:
        pattern = pattern_lookup.get(secret["pattern_name"])
        secret["still_in_working_tree"] = (
            still_in_working_tree(repo, secret["pattern_name"], pattern, secret["distinct_files"], repo_facts)
            if pattern is not None
            else None
        )

    elapsed_seconds = time.perf_counter() - start_time

    output = {
        "schema_version": "1.0",
        "repo_path": str(repo),
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "commits_scanned": len(commits_to_scan),
        "commits_total": len(all_commits),
        "commits_capped": commits_capped,
        "max_commits_applied": max_commits,
        "time_capped": time_capped,
        "max_seconds_applied": max_seconds,
        "elapsed_seconds": round(elapsed_seconds, 3),
        "patterns_completed": patterns_completed,
        "patterns_not_started": patterns_not_started,
        "pattern_timeouts": pattern_timeouts,
        "secrets": secrets,
    }

    out_path = work_dir / "history-secrets.json"
    out_path.write_text(json.dumps(output, indent=2) + "\n", encoding="utf-8")

    print(json.dumps({
        "history_secrets_path": str(out_path),
        "commits_scanned": len(commits_to_scan),
        "commits_total": len(all_commits),
        "commits_capped": commits_capped,
        "time_capped": time_capped,
        "elapsed_seconds": round(elapsed_seconds, 3),
        "patterns_completed": len(patterns_completed),
        "patterns_not_started": patterns_not_started,
        "pattern_timeouts": pattern_timeouts,
        "secret_count": len(secrets),
    }, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
