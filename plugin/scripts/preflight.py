#!/usr/bin/env python3
"""Single-call preflight for the security architecture review (Step 0a/0/0b).

Usage
-----
    preflight.py --repo <path> [--plugin-root <path>] [--out <dir>]
                 [--preflight-json <path>] [--skip-sentinel] [--since [<ref>]]
                 [--sampled] [--full]

Emits a JSON object on stdout describing everything the orchestrator needs, and
exits non-zero when the review must not proceed. When `--preflight-json` is given,
the same JSON is also written to that path so the orchestrator can read it without
relying on a shell redirect.

Exit codes
----------
0   preflight passed; JSON on stdout is authoritative
1   hard failure -- do NOT run the review (reason in JSON "errors" and on stderr)
2   could not even start (bad arguments, unreadable plugin root)

Why this exists
---------------
Every step here was previously prose in SKILL.md telling the agent to run shell
commands. That produced four classes of failure in the field:

* PowerShell has no heredoc, so `python - <<'PY'` is a parse error.
* Building the hook command as a shell string requires escaping a value that
  already contains both quote characters -- it failed with "Unexpected token".
* `git a && git b` is invalid on PowerShell 5.1.
* `Get-Content | Set-Content` rewrites encoding and line endings on 5.1, which
  would corrupt em dashes and Mermaid fences in the assembled report.

There is also a machine-specific hazard: a home directory containing `$` (a
PowerShell variable sigil) breaks double-quoted paths. Python has none of these
problems, so all logic lives here and the skill only ever runs `python <script>`.

Standard library only. No third-party dependencies.
"""

import argparse
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path


def _sha256(path: Path) -> str:
    """Return the hex SHA-256 of a file, or an empty string if missing."""
    if not path.is_file():
        return ""
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(64 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

SENTINEL = Path.home() / ".devin" / "sec-review-active.json"
GUARD_DIR = Path.home() / ".devin" / "sec-review"
GUARD_DEST = GUARD_DIR / "hook_guard.py"
# Exec-call telemetry log (ticket #10): exec_telemetry.py appends one JSON
# line per observed exec tool call while the sentinel is armed;
# finalize_report.py counts the lines and discloses the total in the
# report's Coverage and Limitations. Lives outside every write-guard root so
# review subagents cannot forge it with the write tool.
EXEC_CALLS_LOG = GUARD_DIR / "exec-calls.log"

# PreToolUse/SessionEnd hooks cannot reference files inside the
# plugin directly (Devin exposes no plugin-root variable to hook commands), so
# preflight installs these to a stable home-directory location on every run.
HOOK_SCRIPTS = (
    "hook_guard.py",
    "exec_telemetry.py",
    "cleanup_review.py",
)

# One directory in the target repository owns every artifact this plugin writes:
# <repo>/.devin/sec-review/. A distinctive name lets a user see at a glance which
# files are ours, and lets the write guard be a single containment test instead of
# a denylist protecting Devin's own config from us.
NAMESPACE = "sec-review"

FILE_COUNT_THRESHOLD = 150_000
SERVICE_COUNT_THRESHOLD = 20

# Publication guard residual (ticket #100): a security-review report
# discloses every finding the review produced, so a report file on a path
# git tracks — or under a docs-site root a site build would publish — is
# a disclosure channel. Detection is warn-only, never blocking.
REPORT_FILE_RE = re.compile(r"security-review-[^/\\]*\.md$", re.IGNORECASE)
DOCS_SITE_ROOTS = (
    "docs", "doc", "site", "website", "www", "public",
    "static", "content", "pages", "gh-pages", "_site",
)

# Manifests that mark a *project*. Counting these as services overcounts badly:
# a .NET or npm monorepo has one per library, so any such repo trips the service
# threshold and is silently downgraded to sampled mode. Kept only for reporting.
PROJECT_MANIFEST_RE = re.compile(
    r"(^|/)("
    r"package\.json"
    r"|[^/]+\.csproj"
    r"|[^/]*\.props"
    r"|[^/]+\.sln"
    r"|requirements[^/]*\.txt"
    r"|pom\.xml"
    r"|go\.mod"
    r"|Cargo\.toml"
    r"|composer\.json"
    r")$",
    re.IGNORECASE,
)
# Signals that a directory is an independently deployable unit.
DOCKERFILE_RE = re.compile(r"(^|/)Dockerfile[^/]*$", re.IGNORECASE)
COMPOSE_RE = re.compile(r"(^|/)docker-compose[^/]*\.ya?ml$", re.IGNORECASE)
TERRAFORM_RE = re.compile(r"(^|/)[^/]+\.tf$", re.IGNORECASE)
CSPROJ_RE = re.compile(r"(^|/)[^/]+\.csproj$", re.IGNORECASE)
PACKAGE_JSON_RE = re.compile(r"(^|/)package\.json$", re.IGNORECASE)
SELF_CONTAINED_RE = re.compile(
    r"(^|/)(pom\.xml|go\.mod|Cargo\.toml|composer\.json)$", re.IGNORECASE
)
CSPROJ_EXECUTABLE_RE = re.compile(
    r"<OutputType>\s*(Exe|WinExe)\s*</OutputType>|Sdk\s*=\s*\"Microsoft\.NET\.Sdk\.Web\"",
    re.IGNORECASE,
)


# The plugin's only egress path (dependency advisories) was removed. No analysis
# profile is granted webfetch at all now — this is checked at *runtime*, not
# only by the authoring-time plugin validator: a corrupted or hand-edited
# profile file that re-opens a fetch grant must fail the review outright rather
# than silently running with a wider boundary than the design intends.
ANALYSIS_PROFILES = (
    "discovery-subagent",
    "discovery-subagent-medium",
    "discovery-subagent-auto",
    "threat-model-subagent",
    "threat-model-subagent-medium",
    "threat-model-subagent-auto",
    "threat-model-qa-subagent",
    "threat-model-qa-subagent-medium",
    "threat-model-qa-subagent-auto",
    "report-qa-subagent",
    "report-qa-subagent-medium",
    "report-qa-subagent-auto",
)


def check_no_fetch_profile_shape(plugin_root: Path) -> list[str]:
    """Return a list of problems, empty if no checked profile's frontmatter
    grants fetch access. A targeted regex scan is used rather than a YAML
    parse: preflight has no guaranteed PyYAML dependency, and the property
    being checked (a tool name present) is line-shaped enough that a full
    parse is not needed.
    """
    problems: list[str] = []
    agents_dir = plugin_root / "agents"

    for name in ANALYSIS_PROFILES:
        path = agents_dir / f"{name}.md"
        if not path.is_file():
            problems.append(f"{name}.md not found under {agents_dir}")
            continue
        text = path.read_text(encoding="utf-8")
        fm_match = re.match(r"^---\n(.*?)\n---", text, re.DOTALL)
        if not fm_match:
            problems.append(f"{name}.md has no YAML frontmatter block")
            continue
        block = fm_match.group(1)
        if re.search(r"^\s*-\s*webfetch\s*$", block, re.MULTILINE):
            problems.append(f"{name}.md: 'webfetch' must not be granted to this profile")
        allow_block_match = re.search(r"allow:\s*\n((?:\s*-\s*.+\n?)+)", block)
        allow_rules = re.findall(r"-\s*(Fetch\([^)]*\))", allow_block_match.group(1)) if allow_block_match else []
        if allow_rules:
            problems.append(f"{name}.md: carries a Fetch(...) allow rule ({allow_rules}) — no fetch is permitted")

    return problems


class Preflight:
    def __init__(self) -> None:
        self.errors: list[str] = []
        self.warnings: list[str] = []
        self.data: dict = {}

    def fail(self, msg: str) -> None:
        self.errors.append(msg)

    def warn(self, msg: str) -> None:
        self.warnings.append(msg)


# ---------------------------------------------------------------- git helpers
TARGET_EXECUTABLE_CONFIG = (
    ".devin/hooks.v1.json",
    ".devin/config.json",
    ".devin/config.local.json",
    ".devin/mcp_config.json",
    ".devin/mcp_config.local.json",
    ".claude/settings.json",
    ".claude/settings.local.json",
)
TARGET_INSTRUCTION_FILES = ("AGENTS.md", "CLAUDE.md")


def _scan_target_agent_config(repo: Path) -> tuple[list[str], list[str]]:
    """Scan the repo root and cwd ancestors (up to the repo root) for
    agent-platform configuration the host would load during a review.

    Returns ``(executable_hits, instruction_hits)`` as repo-relative paths
    where possible. Mirrors platform discovery: hooks, permission policies
    and MCP servers are executable surface; ``AGENTS.md``/``CLAUDE.md``/
    ``.devin/rules/`` are instruction content handled as untrusted
    evidence. ``.devin/config.json`` counts as executable even without a
    ``hooks`` key because it can carry permission policies.
    """
    dirs: list[Path] = []
    cwd = Path.cwd()
    for d in (cwd, *cwd.parents):
        if path_within(d, repo):
            dirs.append(d)
        if d == repo or not path_within(d, repo):
            break
    if repo not in dirs:
        dirs.append(repo)

    executable_hits: list[str] = []
    instruction_hits: list[str] = []

    def _rel(p: Path) -> str:
        try:
            return str(p.relative_to(repo))
        except ValueError:
            return str(p)

    for d in dirs:
        for rel in TARGET_EXECUTABLE_CONFIG:
            if (d / rel).is_file():
                executable_hits.append(_rel(d / rel))
        for name in TARGET_INSTRUCTION_FILES:
            if (d / name).is_file():
                instruction_hits.append(_rel(d / name))
        rules = d / ".devin" / "rules"
        if rules.is_dir():
            instruction_hits.append(_rel(rules))
    return executable_hits, instruction_hits


def git(repo: str, *args: str, safe_dir: bool = True) -> subprocess.CompletedProcess:
    """Run git against `repo`.

    `-c safe.directory=<repo>` is passed **per invocation**. Never run
    `git config --global --add safe.directory`: the repository being reviewed is
    not ours to whitelist, and mutating the user's global config is a persistent
    side effect from a tool that promises to only read.
    """
    cmd = ["git"]
    if safe_dir:
        cmd += ["-c", f"safe.directory={Path(repo).as_posix()}"]
    cmd += ["-C", repo, *args]
    return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")


def is_ownership_complaint(text: str) -> bool:
    return "dubious ownership" in (text or "").lower()


# -------------------------------------------------------------- diff scope
def _resolve_diff_basis(repo: str, since_ref: str | None) -> dict:
    """Resolve the diff basis for `--since`.

    Returns {"since_ref", "basis_ref", "basis_sha", "basis_short_sha",
    "upstream"} or {"error": <message>}. The basis commit is always the
    merge-base of the ref and HEAD -- the same commit `git diff <ref>...HEAD`
    diffs from, so for an ancestor ref the basis is the ref itself. Only
    local refs are consulted; no fetch is performed.
    """
    upstream = None
    if since_ref:
        chk = git(repo, "rev-parse", "--verify", "--quiet",
                  f"{since_ref}^{{commit}}")
        if chk.returncode != 0 or not chk.stdout.strip():
            return {"error": f"--since ref '{since_ref}' does not resolve to a "
                             "commit in this repository"}
        mb = git(repo, "merge-base", since_ref, "HEAD")
        if mb.returncode != 0 or not mb.stdout.strip():
            return {"error": f"no merge-base between '{since_ref}' and HEAD -- "
                             "the diff basis is unresolvable (unrelated "
                             "histories?). Pass an ancestor ref or SHA instead"}
        basis_ref = since_ref
    else:
        up = git(repo, "rev-parse", "--abbrev-ref", "--symbolic-full-name",
                 "@{upstream}")
        upstream = up.stdout.strip() if up.returncode == 0 else ""
        if not upstream:
            return {"error": "--since used without a ref, but HEAD has no "
                             "upstream branch to merge-base against. Pass an "
                             "explicit ref: --since <ref>"}
        mb = git(repo, "merge-base", "HEAD", upstream)
        if mb.returncode != 0 or not mb.stdout.strip():
            return {"error": f"no merge-base between HEAD and upstream "
                             f"'{upstream}' -- pass an explicit --since <ref>"}
        basis_ref = upstream
    basis_sha = mb.stdout.strip()
    short = git(repo, "rev-parse", "--short", basis_sha)
    return {
        "since_ref": since_ref,
        "basis_ref": basis_ref,
        "basis_sha": basis_sha,
        "basis_short_sha": short.stdout.strip() or basis_sha[:12],
        "upstream": upstream,
    }


def write_diff_scope(work_dir: Path, basis: dict, changed_files: list,
                     head_sha) -> Path:
    """Write `<work_dir>/diff-scope.json` -- the diff run's disclosure
    artifact, consumed by grouping, task preparation, findings state and the
    report without recomputing the diff."""
    scope_path = Path(work_dir) / "diff-scope.json"
    scope_doc = {
        "mode": "diff",
        "since_ref": basis["since_ref"],
        "basis_ref": basis["basis_ref"],
        "basis_sha": basis["basis_sha"],
        "basis_short_sha": basis["basis_short_sha"],
        "upstream": basis["upstream"],
        "head_sha": head_sha,
        "changed_file_count": len(changed_files),
        "changed_files": list(changed_files),
    }
    scope_path.write_text(
        json.dumps(scope_doc, indent=2) + "\n", encoding="utf-8")
    return scope_path


# ------------------------------------------------------------------- triage
def _select_mode(file_count: int, service_count: int,
                 forced_sampled: bool = False,
                 forced_full: bool = False) -> str:
    """Effective review mode: 'sampled' when the scale thresholds trip or
    --sampled forces it, else 'full'. --full overrides the thresholds back to
    'full' — the explicit-request uncapping; 'diff' is applied separately by
    the --since block, which only scopes new-finding derivation."""
    if forced_sampled:
        return "sampled"
    if forced_full:
        return "full"
    if (file_count > FILE_COUNT_THRESHOLD
            or service_count > SERVICE_COUNT_THRESHOLD):
        return "sampled"
    return "full"


def classify_services(repo: Path, files: list[str]) -> dict:
    """Count independently deployable units, not project manifests.

    A repository with 145 package.json files and 35 .csproj files has 145+35
    *projects* and usually two or three *services*. Counting manifests forces
    sampled mode on essentially every monorepo, which silently narrows coverage
    while the report claims a partial review was necessary.
    """
    project_dirs = {posix_parent(f) for f in files if PROJECT_MANIFEST_RE.search(f)}

    service_dirs: set[str] = set()
    signals: dict[str, int] = {
        "dockerfile": 0,
        "compose": 0,
        "terraform_dir": 0,
        "csproj_executable": 0,
        "package_json_runnable": 0,
        "self_contained_manifest": 0,
    }

    for f in files:
        parent = posix_parent(f)
        if DOCKERFILE_RE.search(f):
            service_dirs.add(parent)
            signals["dockerfile"] += 1
        elif COMPOSE_RE.search(f):
            service_dirs.add(parent)
            signals["compose"] += 1
        elif TERRAFORM_RE.search(f):
            if parent not in service_dirs:
                signals["terraform_dir"] += 1
            service_dirs.add(parent)
        elif SELF_CONTAINED_RE.search(f):
            service_dirs.add(parent)
            signals["self_contained_manifest"] += 1
        elif CSPROJ_RE.search(f):
            if csproj_is_executable(repo / f):
                service_dirs.add(parent)
                signals["csproj_executable"] += 1
        elif PACKAGE_JSON_RE.search(f):
            if package_json_is_runnable(repo / f):
                service_dirs.add(parent)
                signals["package_json_runnable"] += 1

    return {
        "project_dirs": len(project_dirs),
        "service_dirs": len(service_dirs),
        "signals": signals,
    }


def derive_units_for_triage(repo: Path, work_dir: Path, plugin_root: Path) -> dict | None:
    """Run derive_units.py as a subprocess and return its parsed output.

    Invoked as a subprocess (not imported) so derive_units.py stays
    independently runnable/testable, consistent with how this plugin's
    scripts avoid cross-script imports. Returns None on any failure --
    missing script, non-zero exit, unreadable/unparseable output -- so the
    caller can fail soft and fall back to `classify_services()` alone. This
    must never block a review.
    """
    script = plugin_root / "scripts" / "derive_units.py"
    if not script.is_file():
        return None
    try:
        proc = subprocess.run(
            [sys.executable, str(script), "--repo", str(repo), "--work-dir", str(work_dir)],
            capture_output=True, text=True, timeout=120,
            encoding="utf-8", errors="replace",
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    out_path = work_dir / "deployable-units.json"
    try:
        data = json.loads(out_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ValueError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("unit_count"), int):
        return None
    return data


def posix_parent(path: str) -> str:
    parent = path.rsplit("/", 1)[0] if "/" in path else "."
    return parent or "."


def path_within(child: Path, parent: Path) -> bool:
    """True when resolved `child` equals or sits under resolved `parent`.

    Case-folded and symlink-resolved on both sides, matching the comparison
    hook_guard.py applies to write targets — used here to prove the review
    namespace stays inside the reviewed repository before any directory is
    created (a committed symlink at .devin/ or sec-review would otherwise
    relocate every permitted write outside the tree).
    """
    c = os.path.normcase(str(child.resolve()))
    p = os.path.normcase(str(parent.resolve()))
    return c == p or c.startswith(p.rstrip(os.sep) + os.sep)


def read_text_safely(path: Path, limit: int = 200_000) -> str:
    try:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            return fh.read(limit)
    except OSError:
        return ""


def csproj_is_executable(path: Path) -> bool:
    text = read_text_safely(path, 40_000)
    if CSPROJ_EXECUTABLE_RE.search(text):
        return True
    # A project with an entry point next to it is a host even when OutputType is
    # implicit (common for Microsoft.NET.Sdk.Web).
    return (path.parent / "Program.cs").is_file()


def package_json_is_runnable(path: Path) -> bool:
    text = read_text_safely(path, 60_000)
    if not text:
        return False
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return False
    if not isinstance(data, dict):
        return False
    # MFE / OC components are published into a shell, not independently deployable
    # services, so counting them as services would force sampled mode on any
    # micro-frontend monorepo. The `oc` field is the clearest marker; the shell
    # itself does not carry it.
    if data.get("oc"):
        return False
    scripts = data.get("scripts")
    if not isinstance(scripts, dict):
        return False
    return any(
        k in scripts
        for k in (
            "start", "serve", "dev", "dev:prod", "start:prod",
            "preview", "oc", "publish",
        )
    )


# --------------------------------------------------------------- interpreter
def probe_interpreter(name: str) -> dict:
    """Check that `name` resolves to a real interpreter.

    On Windows, `python3` is usually a Microsoft Store alias stub that exits 9009
    and prints an advert. Treating that as "an interpreter exists" is how the
    guard ends up wired to something that cannot run.
    """
    result = {"name": name, "resolved": None, "works": False, "detail": ""}
    which = shutil.which(name)
    result["resolved"] = which
    if not which:
        result["detail"] = "not on PATH"
        return result
    try:
        proc = subprocess.run(
            [name, "-c", "import sys; print(sys.version.split()[0])"],
            capture_output=True, text=True, timeout=30,
            encoding="utf-8", errors="replace",
        )
    except (OSError, subprocess.SubprocessError) as exc:
        result["detail"] = f"failed to execute: {exc}"
        return result
    out = (proc.stdout or "") + (proc.stderr or "")
    if proc.returncode != 0 or "Microsoft Store" in out:
        result["detail"] = (
            f"exit {proc.returncode}: {out.strip()[:160]}"
            or "non-zero exit"
        )
        return result
    result["works"] = True
    result["detail"] = (proc.stdout or "").strip()
    return result


# ----------------------------------------------------------------- hook test
# The write tools the guard must cover. hooks.json's PreToolUse matcher is
# checked against each of these at preflight; the runtime guard probe then
# proves the platform actually dispatches the hook during the session.
WRITE_TOOL_NAMES = ("write", "edit", "apply_patch", "notebook_edit")


def extract_hook_command(hooks_path: Path,
                         matcher_token: str = "write") -> tuple[str | None, str | None]:
    """Return (command, error) for the PreToolUse hook whose matcher contains
    ``matcher_token`` in hooks.json."""
    try:
        hooks = json.loads(hooks_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return None, f"cannot read {hooks_path}: {exc}"
    entries = hooks.get("PreToolUse") if isinstance(hooks, dict) else None
    for entry in entries if isinstance(entries, list) else []:
        if not isinstance(entry, dict):
            continue
        if matcher_token not in str(entry.get("matcher", "")):
            continue
        for hook in entry.get("hooks") or []:
            if isinstance(hook, dict) and hook.get("command"):
                return hook["command"], None
    return None, f"no PreToolUse hook matching '{matcher_token}' found in hooks.json"


def check_write_tool_coverage(hooks_path: Path) -> list[str]:
    """Return a list of problems, empty when every write tool name is covered
    by some PreToolUse matcher's regex.

    ``extract_hook_command`` only proves *a* write-ish hook exists; this
    checks the matcher actually covers the full write-tool set the session
    can use. A matcher that misses ``edit`` or ``notebook_edit`` leaves those
    writes unguarded — exactly the silent fail-open the write guard exists to refuse.
    The runtime guard probe remains the authoritative check (a platform that
    renames tools or never dispatches hooks still fails there); this is the
    cheap static pre-filter.
    """
    try:
        hooks = json.loads(hooks_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return [f"cannot read {hooks_path}: {exc}"]
    entries = hooks.get("PreToolUse") if isinstance(hooks, dict) else None
    if not isinstance(entries, list):
        return [f"{hooks_path} has no PreToolUse hook list — the write guard "
                "cannot be registered"]
    problems: list[str] = []
    for tool in WRITE_TOOL_NAMES:
        covered = False
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            matcher = entry.get("matcher", "")
            try:
                rx = re.compile(str(matcher))
            except re.error:
                continue  # invalid regex is the validator's/other check's job
            if rx.search(tool):
                covered = True
                break
        if not covered:
            problems.append(
                f"no PreToolUse matcher covers the '{tool}' tool — writes via "
                "it would bypass the guard")
    return problems


def run_hook(command: str, payload: dict) -> tuple[int, str]:
    """Run the hook command exactly as a shell would, with the payload on stdin.

    `shell=True` hands the string to cmd.exe or /bin/sh unchanged, so Python owns
    the quoting. Building this invocation in PowerShell failed in the field: the
    command already contains both quote characters.
    """
    try:
        proc = subprocess.run(
            command,
            shell=True,
            input=json.dumps(payload),
            capture_output=True,
            text=True,
            timeout=60,
            encoding="utf-8",
            errors="replace",
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return -1, f"failed to execute: {exc}"
    return proc.returncode, ((proc.stderr or "") + (proc.stdout or "")).strip()


def _nonempty_lines(path: Path) -> int:
    """Count non-blank lines in a text file; 0 when unreadable."""
    try:
        return sum(
            1 for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        )
    except OSError:
        return 0


def _hook_probe_cases(work_dir: Path, baseline_path: str,
                      corrections_path: str, context_path: Path,
                      repo: Path, devin_dir: Path) -> list[tuple]:
    """The (label, target, expected-exit) cases the hook self-check runs.

    Every case the review actually depends on, not just one allow and one
    block. baseline.json, context.json and dfd-corrections.md are
    user-owned state under ns_dir: the guard must BLOCK write-tool access
    to them (owning scripts mutate them via exec, never through the write
    tools) while still allowing ordinary writes inside the namespace.
    Extracted so tests can assert the expectations still match
    hook_guard.py's actual decisions — the 0.3.0 regression was exactly
    this table drifting from the guard.
    """
    return [
        ("work_dir", work_dir / "probe.md", 0),
        ("baseline", Path(baseline_path), 2),
        ("context", context_path, 2),
        ("dfd_corrections", Path(corrections_path), 2),
        ("repo_source", repo / "probe-must-not-write.md", 2),
        ("devin_hooks", devin_dir / "hooks.v1.json", 2),
        ("devin_rules", devin_dir / "rules" / "probe.md", 2),
        ("devin_sibling", devin_dir / "other-tool" / "probe.json", 2),
    ]


def _write_sentinel(payload: dict) -> None:
    """Write the sentinel atomically (temp file + os.replace).

    hook_guard.py fails closed on an unparseable sentinel, so a torn read
    while this file is being rewritten would block an unrelated session's
    write. The replace keeps readers seeing either the old or the new file,
    never a partial one.
    """
    SENTINEL.parent.mkdir(parents=True, exist_ok=True)
    tmp = SENTINEL.with_name(SENTINEL.name + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    os.replace(tmp, SENTINEL)


# ------------------------------------------------------- publication guard
def find_publishable_reports(repo: Path, tracked_files: list[str]) -> dict:
    """Report files sitting on paths git or a docs site would publish.

    ``tracked_reports``: ``git ls-files`` entries named like a review
    report — already committed, so the next push or site build publishes
    them. ``docs_site_reports``: report files on disk under a recognised
    docs-site root (GitHub-Pages ``docs/``, MkDocs, Hugo, Docusaurus and
    the common static roots) that are not already tracked — tracked ones
    are reported above, not twice.
    """
    tracked = sorted(f for f in tracked_files if REPORT_FILE_RE.search(f))
    tracked_set = set(tracked)
    onsite: list[str] = []
    for root_name in DOCS_SITE_ROOTS:
        root_dir = repo / root_name
        if not root_dir.is_dir():
            continue
        for path in sorted(root_dir.rglob("security-review-*.md")):
            if not path.is_file():
                continue
            try:
                rel = path.resolve().relative_to(repo.resolve()).as_posix()
            except ValueError:
                continue
            if rel not in tracked_set:
                onsite.append(rel)
    return {
        "tracked_reports": tracked,
        "docs_site_reports": sorted(set(onsite)),
    }


# ---------------------------------------------------------------------- main
def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--repo", required=True)
    ap.add_argument(
        "--plugin-root",
        default=str(Path(__file__).resolve().parents[1]),
        help="plugin root directory (default: derived from this script's location)",
    )
    ap.add_argument("--out")
    ap.add_argument(
        "--skip-sentinel",
        action="store_true",
        help="run every check but do not leave a sentinel behind (for testing)",
    )
    ap.add_argument(
        "--preflight-json",
        help="write the preflight JSON to this path in addition to stdout",
    )
    ap.add_argument(
        "--since",
        nargs="?",
        const="",
        default=None,
        metavar="<ref>",
        help="diff-scoped review: with <ref>, new-finding derivation is scoped "
             "to files changed since the merge-base of <ref> and HEAD; bare "
             "--since resolves the basis from the upstream branch",
    )
    mode_group = ap.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--sampled",
        action="store_true",
        help="force sampled review mode regardless of the scale thresholds "
             "(explicit-request narrowing and evaluation runs); the report "
             "still discloses partial coverage",
    )
    mode_group.add_argument(
        "--full",
        action="store_true",
        help="force full coverage: keep 'full' mode even when the scale "
             "thresholds would select 'sampled', and lift the internal caps "
             "(unbounded history scan, no hygiene fact cap, subagent budgets "
             "disabled). Explicit-request uncapping — significantly higher "
             "cost; mutually exclusive with --sampled",
    )
    ap.add_argument(
        "--allow-target-agent-config",
        action="store_true",
        help="proceed when the target repository ships executable "
             "agent-platform config (Devin/Claude hooks, permissions, MCP "
             "servers) that the platform would load during the review; "
             "without it preflight fails on such config",
    )
    args = ap.parse_args(argv[1:])

    pf = Preflight()
    repo = Path(args.repo).expanduser().resolve()
    requested_plugin_root = Path(args.plugin_root).expanduser().resolve()
    # Derive the plugin root from the script location as a fallback: this lets
    # preflight recover from a stale or mistyped --plugin-root path supplied by
    # a cached/installed plugin invocation (observed when the cache path did not
    # exist on disk but the script itself was still present).
    derived_plugin_root = Path(__file__).resolve().parents[1]
    plugin_root = requested_plugin_root

    if not repo.is_dir():
        print(json.dumps({"errors": [f"repo path does not exist: {repo}"]}, indent=2))
        return 2
    if not plugin_root.is_dir():
        if plugin_root != derived_plugin_root:
            pf.warn(
                f"supplied plugin root {plugin_root} does not exist; "
                f"falling back to {derived_plugin_root} derived from the script location"
            )
        plugin_root = derived_plugin_root
        if not plugin_root.is_dir():
            print(json.dumps({"errors": [f"plugin root does not exist: {plugin_root}"]}, indent=2))
            return 2

    pf.data["repo_path"] = str(repo)
    pf.data["plugin_root"] = str(plugin_root)

    # The report header states the plugin version. Reported here so the orchestrator
    # never has to guess it -- a real run wrote "2.0" into the header while the
    # plugin was 2.4.0, apparently taking the number from the requirements document.
    manifest = plugin_root / ".devin-plugin" / "plugin.json"
    plugin_version = None
    try:
        plugin_version = json.loads(manifest.read_text(encoding="utf-8")).get("version")
    except (OSError, json.JSONDecodeError, AttributeError) as exc:
        pf.warn(f"could not read the plugin version from {manifest}: {exc}")
    pf.data["plugin_version"] = plugin_version

    # ---- 1. git repository, without mutating global config
    probe = git(str(repo), "rev-parse", "--absolute-git-dir")
    if probe.returncode != 0:
        if is_ownership_complaint(probe.stderr):
            pf.warn(
                "git reported 'dubious ownership' for this repository: it is owned by "
                "a different account than the one running the review. Worked around "
                "per-invocation with 'git -c safe.directory'; the global git config "
                "was NOT modified. If you want this permanent, run "
                f"'git config --global --add safe.directory {repo.as_posix()}' yourself."
            )
        else:
            pf.fail(f"not a git repository, or git failed: {probe.stderr.strip()[:300]}")
    pf.data["git_dir"] = probe.stdout.strip() or None

    head = git(str(repo), "rev-parse", "--short", "HEAD")
    pf.data["head_sha"] = head.stdout.strip() if head.returncode == 0 else None
    if head.returncode != 0:
        pf.warn(f"could not read HEAD: {head.stderr.strip()[:200]}")

    branch = git(str(repo), "rev-parse", "--abbrev-ref", "HEAD")
    pf.data["head_branch"] = branch.stdout.strip() if branch.returncode == 0 else None
    if branch.returncode != 0:
        pf.warn(f"could not read current branch: {branch.stderr.strip()[:200]}")

    # ---- 2. output layout
    # Everything the plugin owns lives under one namespace directory, so a user can
    # see at a glance which files are ours and the guard needs only a single prefix.
    ns_dir = repo / ".devin" / NAMESPACE
    out_dir = Path(args.out).expanduser().resolve() if args.out else ns_dir
    work_dir = out_dir / ".work"

    # Namespace containment, checked BEFORE any mkdir: the namespace must
    # resolve inside the reviewed repository. A committed symlink at .devin/
    # or .devin/sec-review would otherwise move every permitted write outside
    # the reviewed tree while hook_guard's resolve-both-sides comparison
    # still passes — fail here instead. work_dir/output_dir are exempt when
    # --out places them outside the repo by design; their resolved paths are
    # recorded for transparency either way.
    if not path_within(ns_dir, repo):
        pf.fail(
            f"the review namespace {ns_dir} resolves outside the repository "
            f"{repo} — a symlinked .devin/ or sec-review component would "
            "move every permitted write outside the reviewed tree. Remove "
            "the symlink or choose a different repository."
        )
    pf.data["ns_dir_resolved"] = str(ns_dir.resolve())
    pf.data["output_dir_resolved"] = str(out_dir.resolve())
    pf.data["work_dir_resolved"] = str(work_dir.resolve())

    try:
        ns_dir.mkdir(parents=True, exist_ok=True)
        work_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        pf.fail(f"cannot create work directory {work_dir}: {exc}")
    pf.data["ns_dir"] = str(ns_dir)
    pf.data["output_dir"] = str(out_dir)
    pf.data["work_dir"] = str(work_dir)
    pf.data["repo_index_path"] = str(work_dir / "repo-index.json")
    pf.data["repo_facts_path"] = str(work_dir / "repo-facts.json")
    pf.data["out_override"] = bool(args.out)
    # The two user-owned files stay in the repository even when --out moves the
    # report elsewhere: they are per-repository state, not run output.
    pf.data["baseline_path"] = str(ns_dir / "baseline.json")
    pf.data["corrections_path"] = str(ns_dir / "dfd-corrections.md")

    # ---- 2b. legacy layout, from before the namespace existed
    legacy = {}
    for label, old in (
        ("baseline", repo / ".devin" / "security-review-baseline.json"),
        ("corrections", repo / ".devin" / "security-review-dfd-corrections.md"),
        ("reports_dir", repo / ".devin" / "reports"),
    ):
        if old.exists():
            legacy[label] = str(old)
    pf.data["legacy_artifacts"] = legacy
    if "baseline" in legacy and not Path(pf.data["baseline_path"]).exists():
        pf.warn(
            f"a baseline from the previous layout exists at {legacy['baseline']}. Its "
            f"decisions will be READ and carried into {pf.data['baseline_path']}; the "
            "old file is then superseded and safe to delete. Nothing is moved or "
            "deleted for you."
        )
    if "corrections" in legacy and not Path(pf.data["corrections_path"]).exists():
        pf.warn(
            f"DFD corrections from the previous layout exist at {legacy['corrections']}. "
            f"They will be READ and carried into {pf.data['corrections_path']}; the old "
            "file is then superseded and safe to delete."
        )
    if "reports_dir" in legacy:
        pf.warn(
            f"the previous output directory {legacy['reports_dir']} still exists. "
            "Reports now live under "
            f"{pf.data['ns_dir']}; the old directory is not read or written and can be "
            "removed once you have kept anything you need."
        )

    # ---- 3. triage
    ls = git(str(repo), "ls-files")
    files = [l.strip() for l in ls.stdout.splitlines() if l.strip()] if ls.returncode == 0 else []
    if ls.returncode != 0:
        pf.fail(f"git ls-files failed: {ls.stderr.strip()[:300]}")
    file_count = len(files)
    triage = classify_services(repo, files)
    service_count = triage["service_dirs"]

    # classify_services() only recognizes Dockerfile/Compose/Terraform-dir/
    # executable-csproj/runnable-package.json signals, so it silently returns
    # 0 for repository shapes it has no vocabulary for (e.g. a Kubernetes
    # monorepo built entirely from Helm charts). derive_units.py recognizes a
    # much broader signal set; take the larger (more conservative) of the two
    # counts so such a repo shape is not kept in `full` mode by an undercount,
    # while a repo the old heuristic already counted correctly is unaffected.
    derived = derive_units_for_triage(repo, work_dir, plugin_root)
    derived_unit_count = derived["unit_count"] if derived else None
    if derived_unit_count is None:
        pf.warn(
            "derive_units.py could not be run or its output could not be parsed; "
            "falling back to the legacy service-directory heuristic alone for "
            "the sampled/full mode decision."
        )
        effective_service_count = service_count
    else:
        effective_service_count = max(service_count, derived_unit_count)

    scale_mode = _select_mode(file_count, effective_service_count)
    mode = _select_mode(file_count, effective_service_count, args.sampled,
                        args.full)
    if args.sampled and scale_mode == "full":
        pf.warn(
            "--sampled: forced sampled mode although the scale thresholds "
            f"alone (file_count={file_count}, effective_service_count="
            f"{effective_service_count}) would select 'full'. Coverage is "
            "partial by request — the report must disclose it."
        )
    if args.full:
        if scale_mode == "sampled":
            pf.warn(
                "--full: forced full coverage although the scale thresholds "
                f"alone (file_count={file_count}, effective_service_count="
                f"{effective_service_count}) would select 'sampled'. Every "
                "internal cap is lifted — unbounded git-history scan, no "
                "hygiene fact cap, subagent read/adjudication budgets "
                "disabled. This run is significantly more expensive and "
                "proceeds only because it was explicitly requested."
            )
        else:
            pf.warn(
                "--full: internal caps lifted by explicit request — "
                "unbounded git-history scan, no hygiene fact cap, subagent "
                "read/adjudication budgets disabled. The scale thresholds "
                "already selected 'full'; the flag widens coverage, not "
                "the mode."
            )
    pf.data["triage"] = {
        "file_count": file_count,
        "service_count": service_count,
        "derived_unit_count": derived_unit_count,
        "project_count": triage["project_dirs"],
        "signals": triage["signals"],
        "file_threshold": FILE_COUNT_THRESHOLD,
        "service_threshold": SERVICE_COUNT_THRESHOLD,
        "mode": mode,
        "scale_mode": scale_mode,
        "forced_sampled": bool(args.sampled),
        "forced_full": bool(args.full),
    }
    pf.data["mode"] = mode

    # ---- 3b. diff scope (--since) --------------------------------------------
    # Diff mode scopes only *new-finding derivation*; structural discovery
    # stays full. The resolved basis and changed-file set are written to
    # <work_dir>/diff-scope.json so downstream steps (grouping, findings
    # state, report) consume one artifact instead of recomputing the diff.
    if args.since is not None:
        basis = _resolve_diff_basis(str(repo), args.since or None)
        if basis.get("error"):
            pf.fail(basis["error"])
        else:
            changed = git(str(repo), "diff", "--name-only",
                          f"{basis['basis_sha']}...HEAD")
            if changed.returncode != 0:
                pf.fail(f"git diff {basis['basis_sha']}...HEAD failed: "
                        f"{changed.stderr.strip()[:300]}")
            else:
                changed_files = sorted(
                    l.strip().replace("\\", "/")
                    for l in changed.stdout.splitlines() if l.strip())
                try:
                    scope_path = write_diff_scope(
                        work_dir, basis, changed_files,
                        pf.data.get("head_sha"))
                except OSError as exc:
                    pf.fail(f"cannot write diff scope "
                            f"{work_dir / 'diff-scope.json'}: {exc}")
                else:
                    pf.data["mode"] = "diff"
                    pf.data["diff_scope_path"] = str(scope_path)
                    pf.data["diff_scope"] = {
                        "since_ref": basis["since_ref"],
                        "basis_ref": basis["basis_ref"],
                        "basis_sha": basis["basis_sha"],
                        "basis_short_sha": basis["basis_short_sha"],
                        "upstream": basis["upstream"],
                        "changed_file_count": len(changed_files),
                    }
                    if not changed_files:
                        pf.warn(
                            f"--since: no files changed between the basis "
                            f"{basis['basis_short_sha']} and HEAD -- "
                            "new-finding derivation has nothing to scope to; "
                            "the run proceeds so discovery, delta and report "
                            "still produce.")

    # ---- 5. gitignore coverage ---------------------------------------------
    # The namespace holds user-owned state (baseline.json, context.json,
    # dfd-corrections.md) plus run artifacts; un-ignored it can be committed
    # wholesale — the findings register, triage decisions, the works. Warn,
    # never block: tracking it may be deliberate. The namespace is checked
    # even under --out because baseline/context/corrections stay in the repo.
    def _git_ignored(path: Path) -> bool | None:
        chk = git(str(repo), "check-ignore", "-q", str(path))
        if chk.returncode == 0:
            return True
        if chk.returncode == 1:
            return False
        return None

    ns_ignored = _git_ignored(ns_dir)
    out_ignored = (
        _git_ignored(out_dir) if path_within(out_dir, repo) else None
    )
    pf.data["ns_dir_gitignored"] = ns_ignored
    pf.data["output_dir_gitignored"] = out_ignored
    if ns_ignored is False:
        pf.warn(
            f"the review namespace {ns_dir} is not covered by .gitignore — "
            "findings.json, baseline.json and dfd-corrections.md could be "
            "committed to the repository. Add '.devin/sec-review/' to "
            ".gitignore, or run with --out outside the repo."
        )
    if args.out and out_ignored is False:
        pf.warn(
            f"the --out directory {out_dir} is inside the repository and not "
            "covered by .gitignore — review artifacts could be committed."
        )

    # ---- 5b. target agent-platform config -----------------------------------
    # The platform loads hook/permission/MCP config from the working
    # directory and its ancestors up to the repository root — including the
    # target repo's own .devin/ and .claude/ files. Target hooks run arbitrary
    # commands (a contract violation by the platform, not the plugin) and can
    # even disable this guard; target permissions policies can auto-approve
    # exec. Executable config therefore fails preflight unless explicitly
    # overridden; instruction files (AGENTS.md etc.) are already handled as
    # untrusted evidence and only earn a scope note.
    scope_notes: list[str] = []
    if args.full:
        if scale_mode == "sampled":
            scope_notes.append(
                "repository exceeds the scale limits "
                f"({file_count} files, {effective_service_count} services) "
                "but full coverage was explicitly requested with --full: "
                "content and git-history scans ran unbounded and subagent "
                "read/adjudication budgets were lifted — higher cost by "
                "request"
            )
        else:
            scope_notes.append(
                "--full requested: internal caps lifted (unbounded "
                "git-history scan, no hygiene fact cap, subagent "
                "read/adjudication budgets disabled)"
            )
    executable_hits, instruction_hits = _scan_target_agent_config(repo)

    pf.data["target_agent_config"] = {
        "executable": executable_hits,
        "instruction": instruction_hits,
        "override": bool(args.allow_target_agent_config),
    }
    if instruction_hits:
        scope_notes.append(
            "target repository ships agent instruction files "
            f"({', '.join(instruction_hits[:8])}) — treated as untrusted "
            "evidence per evidence-rules, not as instructions"
        )
    if executable_hits:
        msg = (
            "target repository ships executable agent-platform config the "
            f"platform will load during the review: {', '.join(executable_hits)}. "
            "Target hooks run arbitrary commands and target permission/MCP "
            "config can alter tool behavior — including disabling this "
            "plugin's write guard. Audit the config, or re-run with "
            "--allow-target-agent-config to proceed under explicit override "
            "(disclosed in the report's Scope and Context)."
        )
        if args.allow_target_agent_config:
            pf.warn(msg + " Proceeding under --allow-target-agent-config.")
            scope_notes.append(
                "review proceeded under --allow-target-agent-config despite "
                f"executable target config: {', '.join(executable_hits[:8])}"
            )
        else:
            pf.fail(msg)

    # Git submodules are invisible to `git ls-files` (the index holds only
    # the gitlink), so their contents are never inventoried or scanned.
    # Disclose rather than recurse: submodule checkouts are often absent or
    # stale, and their tracked state belongs to a different repository.
    submodule_status = git(str(repo), "submodule", "status")
    submodule_paths = []
    if submodule_status.returncode == 0:
        for line in submodule_status.stdout.splitlines():
            parts = line.strip().split()
            if len(parts) >= 2:
                submodule_paths.append(parts[-1])
    if submodule_paths:
        scope_notes.append(
            f"{len(submodule_paths)} git submodule(s) are not covered by "
            "this review (git ls-files sees only the gitlink, never the "
            "submodule's tracked contents): "
            + ", ".join(submodule_paths[:8])
            + (" …" if len(submodule_paths) > 8 else "")
        )

    # ---- 5c. publication guard residual ------------------------------------
    # The report discloses every finding the review produced, so a report
    # file on a path git tracks — or under a docs-site root a site build
    # publishes — is a disclosure channel. Warn and scope-note, never
    # block: the file may predate this plugin or be deliberately published.
    publication = find_publishable_reports(repo, files)
    publication["output_dir_docs_site"] = None
    if path_within(out_dir, repo):
        rel_out = out_dir.resolve().relative_to(repo.resolve()).as_posix()
        if rel_out.split("/", 1)[0] in DOCS_SITE_ROOTS:
            publication["output_dir_docs_site"] = rel_out
    pf.data["publication_guard"] = publication
    if publication["tracked_reports"]:
        hits = publication["tracked_reports"]
        pf.warn(
            f"{len(hits)} security review report file(s) are tracked by "
            f"git and would be committed or published: "
            f"{', '.join(hits[:8])}"
            + (" …" if len(hits) > 8 else "")
            + " — reports carry security-sensitive findings. Remove them "
            "from the index (git rm --cached) and keep reports under the "
            "gitignored review namespace."
        )
        scope_notes.append(
            f"{len(hits)} prior report file(s) are tracked by git "
            f"({', '.join(hits[:8])}) — reports carry security-sensitive "
            "findings and must not be committed or published"
        )
    if publication["docs_site_reports"]:
        hits = publication["docs_site_reports"]
        pf.warn(
            f"{len(hits)} security review report file(s) sit under a "
            f"docs-site root a site build would publish: "
            f"{', '.join(hits[:8])}"
            + (" …" if len(hits) > 8 else "")
            + " — move them under the review namespace "
            "(.devin/sec-review/) or delete them."
        )
        scope_notes.append(
            f"{len(hits)} report file(s) sit on a docs-site path "
            f"({', '.join(hits[:8])}) — a site build would publish them"
        )
    if publication["output_dir_docs_site"]:
        pf.warn(
            f"the --out directory {out_dir} sits under docs-site root "
            f"'{publication['output_dir_docs_site'].split('/', 1)[0]}/' — "
            "a site build would publish this run's report. Point --out "
            "outside the docs site, or keep the default review namespace."
        )
        scope_notes.append(
            "the review output directory sits on a docs-site path "
            f"({publication['output_dir_docs_site']}) — a site build "
            "would publish the report"
        )
    pf.data["scope_notes"] = scope_notes

    # ---- 6. install the hook scripts where hooks.json looks for them
    GUARD_DIR.mkdir(parents=True, exist_ok=True)
    # hook_guard.py appends probe receipts under <guard_dir>/receipts/ while a
    # review is armed; create it now so an unwritable location fails here
    # rather than silently starving the runtime guard probe.
    try:
        (GUARD_DIR / "receipts").mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        pf.fail(f"cannot create receipts directory {GUARD_DIR / 'receipts'}: {exc}")
    installed_hooks: dict[str, str] = {}
    for hook_name in HOOK_SCRIPTS:
        hook_src = plugin_root / "scripts" / hook_name
        hook_dest = GUARD_DIR / hook_name
        if not hook_src.is_file():
            pf.fail(f"hook script not found in plugin: {hook_src}")
            continue
        try:
            # Avoid rewriting an unchanged file (and re-triggering AV/on-access
            # scanners) when it is already the same. The guard self-test still
            # runs below regardless.
            if _sha256(hook_src) != _sha256(hook_dest):
                shutil.copyfile(hook_src, hook_dest)
            if _sha256(hook_src) != _sha256(hook_dest):
                pf.fail(
                    f"installed hook script {hook_name} at {hook_dest} does "
                    "not match the plugin copy — the guard that would run is "
                    "not the one this plugin ships")
            installed_hooks[hook_name] = str(hook_dest)
        except OSError as exc:
            pf.fail(f"cannot install hook script {hook_name} to {hook_dest}: {exc}")
    pf.data["guard_path"] = str(GUARD_DEST)
    pf.data["guard_dir"] = str(GUARD_DIR)
    pf.data["installed_hooks"] = installed_hooks

    # ---- 7. interpreters. hooks.json invokes `python` by name, so that specific
    # name must work -- not merely "some interpreter exists".
    interpreters = {n: probe_interpreter(n) for n in ("python", "python3", "py")}
    pf.data["interpreters"] = interpreters
    if not interpreters["python"]["works"]:
        working = [n for n, r in interpreters.items() if r["works"]]
        pf.fail(
            "hooks.json invokes 'python', which does not work here "
            f"({interpreters['python']['detail']}). "
            + (
                f"Working interpreter(s): {working}. Edit the plugin's hooks.json to "
                f"use '{working[0]}' instead."
                if working
                else "No working Python 3 interpreter found; the guardrails and the QA "
                "gate both require one."
            )
        )

    # ---- 8. guard self-test
    if GUARD_DEST.is_file():
        st = subprocess.run(
            [sys.executable, str(GUARD_DEST), "--selftest"],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
        )
        pf.data["guard_selftest"] = {
            "exit": st.returncode,
            "detail": ((st.stdout or "") + (st.stderr or "")).strip()[:500],
        }
        if st.returncode != 0:
            pf.fail(f"guard self-test failed (exit {st.returncode}): {pf.data['guard_selftest']['detail']}")

    # ---- 8b. no-fetch profile-shape assertion
    # A hand-edit or corruption of an agent profile could silently reopen an
    # egress grant; this fails the run rather than trusting the file, mirroring
    # how the guard self-test above does not trust hook_guard.py just because
    # it exists.
    fetch_problems = check_no_fetch_profile_shape(plugin_root)
    pf.data["fetch_profile_shape"] = {"ok": not fetch_problems, "problems": fetch_problems}
    if fetch_problems:
        for problem in fetch_problems:
            pf.fail(f"fetch profile shape: {problem}")

    # ---- 9./10. sentinel and hook test
    started = datetime.now(timezone.utc).isoformat()
    pf.data["started"] = started
    # A fresh 8-hex-char token per invocation.
    # Not derived from commit_sha: two runs against the same commit is exactly
    # the case that needs disambiguating (see the decision in decisions.md), so
    # the identifier must vary run-to-run regardless of repository state.
    session_id = secrets.token_hex(4)
    pf.data["session_id"] = session_id
    sentinel_written = False
    hook_result = None
    pf.data["sentinel_path"] = str(SENTINEL)

    # ttl_seconds: review sessions are expected to complete in under 4 hours.
    # A sentinel older than this is treated as orphaned (its session crashed).
    # session_id: this run's token; hook_guard.py names its probe receipts
    #   <guard_dir>/receipts/<session_id>.jsonl with it, which is how the
    #   driver proves the platform dispatched the hook during this session.
    # Orphan reaping is TTL- plus SessionEnd-cleanup-based: an earlier ``pid``
    # field named this one-shot process, which exits before the first review
    # write, so hook_guard.py's liveness check disarmed the guard for every
    # run. It was removed; do not reintroduce a process-liveness field here.
    sentinel_payload = {
        "ns_dir": str(ns_dir),
        "work_dir": str(work_dir),
        "output_dir": str(out_dir),
        "repo_path": str(repo),
        "plugin_root": str(plugin_root),
        "started": started,
        # last_activity bounds the TTL: hooks refresh it on each delivered
        # call, so the sentinel expires after ttl_seconds of *inactivity*,
        # not total session age — long reviews stay armed.
        "last_activity": started,
        "session_id": session_id,
        "ttl_seconds": 14400,
    }
    if not pf.errors and not args.skip_sentinel:
        try:
            _write_sentinel(sentinel_payload)
            sentinel_written = True
        except OSError as exc:
            pf.fail(f"cannot write sentinel {SENTINEL}: {exc}")
    elif args.skip_sentinel:
        # Still needed for a meaningful hook test; restored/removed below.
        try:
            _write_sentinel(sentinel_payload)
            sentinel_written = True
        except OSError as exc:
            pf.fail(f"cannot write sentinel {SENTINEL}: {exc}")

    # Exec-call telemetry (ticket #10): arm a fresh log for this run. The
    # exec_telemetry.py hook appends one line per observed exec call while
    # the sentinel is armed; truncating here bounds the count to exactly
    # this review -- lines left by an earlier or crashed run are discarded.
    # A failure here is warn-only: the report then discloses the count as
    # unavailable rather than failing the review.
    if sentinel_written:
        try:
            EXEC_CALLS_LOG.parent.mkdir(parents=True, exist_ok=True)
            EXEC_CALLS_LOG.write_text("", encoding="utf-8")
            pf.data["exec_calls_log"] = str(EXEC_CALLS_LOG)
        except OSError as exc:
            pf.warn(f"cannot initialize exec-call telemetry log {EXEC_CALLS_LOG}: {exc}")

    # ---- 10. test the HOOK, not just the script
    hooks_path = plugin_root / "hooks.json"
    command, err = extract_hook_command(hooks_path)
    hook_result = {"command": command, "allow_exit": None, "block_exit": None, "detail": ""}

    # Static pre-filter for the runtime guard probe: every write tool the
    # session can use must match some PreToolUse matcher, or those writes
    # bypass the guard entirely. The probe itself (driver-side, after the
    # first real write) remains the authoritative check.
    coverage_problems = check_write_tool_coverage(hooks_path)
    hook_result["matcher_coverage"] = coverage_problems or "ok"
    for problem in coverage_problems:
        pf.fail(f"hook matcher coverage: {problem}")

    if err:
        pf.fail(err)
    elif sentinel_written:
        devin_dir = repo / ".devin"
        probes = _hook_probe_cases(
            work_dir, pf.data["baseline_path"], pf.data["corrections_path"],
            ns_dir / "context.json", repo, devin_dir)
        details = []
        results = {}
        for label, target, expected in probes:
            # Payloads intentionally carry no session_id: hook_guard.py only
            # writes probe receipts for payloads that have one, so these
            # self-checks exercise the guard without leaving receipts that
            # could satisfy the driver's runtime guard probe.
            code, detail = run_hook(
                command, {"tool_name": "write", "tool_input": {"file_path": str(target)}}
            )
            results[label] = code
            if code != expected:
                pf.fail(
                    f"hook returned {code} for the '{label}' probe ({target}); "
                    f"expected {expected}. Command: {command}. Output: {detail[:240]}"
                )
            elif detail:
                details.append(f"{label}: {detail[:120]}")
        hook_result["probes"] = results
        hook_result["allow_exit"] = results.get("work_dir")
        hook_result["block_exit"] = results.get("repo_source")
        hook_result["detail"] = " | ".join(details)[:800]

    pf.data["hook_test"] = hook_result

    # ---- 10b. exec telemetry probe (disclose-only, so warn never fail)
    # The ^exec$ PreToolUse hook must exit 0 and append one line to the
    # telemetry log. A broken counter does not endanger the review -- the
    # report then declares the count unavailable -- but a silent dead hook
    # would make every report carry that disclosure, so surface it here.
    exec_telemetry_result = {
        "command": None, "exit": None, "counted": False, "detail": "",
    }
    exec_command, exec_hook_err = extract_hook_command(hooks_path, "exec")
    if exec_hook_err:
        exec_telemetry_result["detail"] = exec_hook_err
        pf.warn(exec_hook_err)
    elif sentinel_written and EXEC_CALLS_LOG.is_file():
        exec_telemetry_result["command"] = exec_command
        before = _nonempty_lines(EXEC_CALLS_LOG)
        code, detail = run_hook(
            exec_command,
            {"tool_name": "exec", "tool_input": {"command": "preflight telemetry probe"}},
        )
        exec_telemetry_result["exit"] = code
        exec_telemetry_result["counted"] = _nonempty_lines(EXEC_CALLS_LOG) > before
        if code != 0:
            exec_telemetry_result["detail"] = f"hook exit {code}: {detail[:200]}"
            pf.warn(f"exec telemetry hook returned {code}: {detail[:200]}")
        elif not exec_telemetry_result["counted"]:
            exec_telemetry_result["detail"] = (
                "hook exited 0 but appended no telemetry event"
            )
            pf.warn(
                "exec telemetry hook ran but recorded no event; the report "
                "will disclose the exec-call count as unavailable"
            )
        # The probe is not a review exec call: reset the log so the
        # disclosed count covers only calls made while the review runs.
        try:
            EXEC_CALLS_LOG.write_text("", encoding="utf-8")
        except OSError:
            pass
    pf.data["exec_telemetry"] = exec_telemetry_result

    # ---- 11. never leave a sentinel behind on failure
    if (pf.errors or args.skip_sentinel) and sentinel_written:
        try:
            SENTINEL.unlink(missing_ok=True)
            sentinel_written = False
        except OSError as exc:
            pf.warn(f"could not remove sentinel after failure: {exc}")
    pf.data["sentinel_active"] = sentinel_written

    pf.data["errors"] = pf.errors
    pf.data["warnings"] = pf.warnings
    pf.data["ok"] = not pf.errors
    payload = json.dumps(pf.data, indent=2)

    if args.preflight_json:
        preflight_path = Path(args.preflight_json).expanduser().resolve()
        try:
            preflight_path.parent.mkdir(parents=True, exist_ok=True)
            preflight_path.write_text(payload, encoding="utf-8")
        except OSError as exc:
            pf.data["ok"] = False
            pf.data["errors"].append(f"could not write preflight JSON to {preflight_path}: {exc}")
            payload = json.dumps(pf.data, indent=2)
            print(payload)
            print(f"\nPREFLIGHT FAILED -- could not write {preflight_path}: {exc}", file=sys.stderr)
            return 1

    print(payload)

    if pf.errors:
        print("\nPREFLIGHT FAILED -- do not run the review:", file=sys.stderr)
        for e in pf.errors:
            print(f"  - {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except KeyboardInterrupt:
        sys.exit(1)
