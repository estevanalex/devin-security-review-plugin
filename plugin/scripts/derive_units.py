#!/usr/bin/env python3
"""Derive independently deployable units from a repository.

Usage
-----
    derive_units.py --repo <path> --work-dir <path>

`preflight.py::classify_services()` only recognizes Dockerfile/Compose/
Terraform-dir/executable-csproj/runnable-package.json signals. That vocabulary
undercounts (or simply misses) Kubernetes manifests, Helm charts, serverless
configs (Serverless Framework / SAM / CDK / Azure Functions), ECS task
definitions, Lambda-in-IaC, Procfiles and systemd units. A Kubernetes
microservices monorepo with nine Helm charts and zero Dockerfiles is counted
as zero services by the old heuristic.

This script performs a broader, still-deterministic sweep of `git ls-files`
and writes `<work_dir>/deployable-units.json`: one entry per independently
deployable unit, each citing the file(s) that triggered its detection. Each
unit carries the compose default-deployment signals (`replicas`, `profiles`,
`default_deployed`) so renderers can flag optional/off-by-default services.
`scout_repo.py` wires each unit into `arch-graph.json` as a
`kind: "deployable"` node when this file exists in the work directory
(deployable nodes plus compose-projected runtime edges); this script does
not do that wiring itself. Output shape: `references/deployable-units-schema.json`.

Exit codes
----------
0   success; deployable-units.json written, summary JSON on stdout
2   hard failure (repo does not exist, git failed)

Standard library only. No third-party dependencies. Read-only: never executes
anything from the target repository.
"""

import argparse
import json
import posixpath
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

# ---------------------------------------------------------------------------
# git helpers (duplicated from scout_repo.py deliberately -- these scripts do
# not import each other so each stays independently testable/runnable).
# ---------------------------------------------------------------------------

def git_run(repo: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", "-c", f"safe.directory={Path(repo).as_posix()}",
         "-C", str(repo), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


def git_ls_files(repo: Path) -> list[str]:
    ls = git_run(repo, "ls-files")
    if ls.returncode != 0:
        print(f"[derive_units] git ls-files failed: {ls.stderr.strip()[:300]}", file=sys.stderr)
        sys.exit(2)
    return [l.strip() for l in ls.stdout.splitlines() if l.strip()]


# ---------------------------------------------------------------------------
# Small shared helpers
# ---------------------------------------------------------------------------

def posix_parent(path: str) -> str:
    parent = path.rsplit("/", 1)[0] if "/" in path else "."
    return parent or "."


def read_text_safe(path: Path, limit: int = 200_000) -> str:
    try:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            return fh.read(limit)
    except OSError:
        return ""


def read_json_safe(path: Path) -> dict | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        return data if isinstance(data, dict) else None
    except (OSError, json.JSONDecodeError, ValueError):
        return None


# ---------------------------------------------------------------------------
# Project-manifest counting (same semantics as preflight.classify_services,
# kept here so the summary is comparable without importing across scripts).
# ---------------------------------------------------------------------------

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

# ---------------------------------------------------------------------------
# Detector patterns
# ---------------------------------------------------------------------------

DOCKERFILE_RE = re.compile(r"(^|/)(Dockerfile|Containerfile)[^/]*$", re.IGNORECASE)
COMPOSE_RE = re.compile(r"(^|/)(docker-compose|compose)[^/]*\.ya?ml$", re.IGNORECASE)
CHART_YAML_RE = re.compile(r"(^|/)Chart\.ya?ml$", re.IGNORECASE)
YAML_RE = re.compile(r"\.ya?ml$", re.IGNORECASE)
JSON_FILE_RE = re.compile(r"\.json$", re.IGNORECASE)
TF_RE = re.compile(r"(^|/)[^/]+\.tf$", re.IGNORECASE)
CSPROJ_RE = re.compile(r"(^|/)[^/]+\.csproj$", re.IGNORECASE)
PACKAGE_JSON_RE = re.compile(r"(^|/)package\.json$", re.IGNORECASE)
PROCFILE_RE = re.compile(r"(^|/)Procfile$")
SYSTEMD_RE = re.compile(r"(^|/)[^/]+\.service$", re.IGNORECASE)
SERVERLESS_YML_RE = re.compile(r"(^|/)serverless\.ya?ml$", re.IGNORECASE)
SAM_TEMPLATE_RE = re.compile(r"(^|/)template\.ya?ml$", re.IGNORECASE)
CDK_JSON_RE = re.compile(r"(^|/)cdk\.json$", re.IGNORECASE)
HOST_JSON_RE = re.compile(r"(^|/)host\.json$", re.IGNORECASE)
FUNCTION_JSON_RE = re.compile(r"(^|/)function\.json$", re.IGNORECASE)

K8S_KIND_RE = re.compile(r"^kind:\s*(Deployment|StatefulSet|DaemonSet|CronJob|Job)\s*$", re.MULTILINE)
K8S_NAME_RE = re.compile(r"^\s*name:\s*(.+?)\s*$", re.MULTILINE)
INGRESS_KIND_RE = re.compile(r"^kind:\s*Ingress\s*$", re.MULTILINE)
LOAD_BALANCER_RE = re.compile(r"(?i)type:\s*LoadBalancer")

SAM_TRANSFORM_RE = re.compile(r"AWS::Serverless-2016-10-31|AWS::Serverless::Function")
ECS_TASK_JSON_RE = re.compile(r'"family"\s*:')
ECS_CONTAINER_DEFS_RE = re.compile(r'"containerDefinitions"')
ECS_TF_RESOURCE_RE = re.compile(r'resource\s+"aws_ecs_task_definition"')
ECS_CFN_TYPE_RE = re.compile(r'(?:"Type"\s*:\s*"AWS::ECS::TaskDefinition"|Type:\s*AWS::ECS::TaskDefinition)')
LAMBDA_TF_RESOURCE_RE = re.compile(r'resource\s+"aws_lambda_function"')
LAMBDA_CFN_TYPE_RE = re.compile(r'(?:"Type"\s*:\s*"AWS::Lambda::Function"|Type:\s*AWS::Lambda::Function)')
TF_BACKEND_RE = re.compile(r'^\s*backend\s+"', re.MULTILINE)

CSPROJ_EXECUTABLE_RE = re.compile(
    r"<OutputType>\s*(Exe|WinExe)\s*</OutputType>|Sdk\s*=\s*\"Microsoft\.NET\.Sdk\.Web\"",
    re.IGNORECASE,
)

COMPOSE_SERVICE_HEADER_RE = re.compile(r"^  (\w[\w-]*):\s*$")
COMPOSE_TOP_LEVEL_RE = re.compile(r"^\S")
PROCFILE_LINE_RE = re.compile(r"^(\w[\w-]*):\s*(.+)$")

# Priority order for de-duplicating units that would otherwise share an id.
# Lower number wins.
KIND_PRIORITY = {
    "k8s-manifest": 0,
    "helm-chart": 1,
    "serverless-function": 2,
    "ecs-task-definition": 3,
    "lambda-iac": 4,
    "terraform-root": 5,
    "dockerfile": 6,
    "compose-service": 6,
    "dotnet-executable": 7,
    "node-runnable": 7,
    "systemd-unit": 8,
    "procfile-process": 9,
}


# ---------------------------------------------------------------------------
# .NET / Node executable heuristics (duplicated from preflight.py; these
# scripts intentionally do not import each other).
# ---------------------------------------------------------------------------

def csproj_is_executable(path: Path) -> bool:
    try:
        text = read_text_safe(path, 40_000)
        if CSPROJ_EXECUTABLE_RE.search(text):
            return True
        return (path.parent / "Program.cs").is_file()
    except Exception:
        return False


def package_json_is_runnable(path: Path) -> bool:
    try:
        text = read_text_safe(path, 60_000)
        if not text:
            return False
        data = json.loads(text)
        if not isinstance(data, dict):
            return False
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
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Helm ancestor check (avoid double-counting rendered templates as raw k8s
# manifests).
# ---------------------------------------------------------------------------

def is_under_helm_chart(repo: Path, rel_path: str, chart_dirs: set[str]) -> bool:
    """True if `rel_path`'s directory has a Chart.yaml ancestor within 3 levels."""
    parts = rel_path.split("/")
    dir_parts = parts[:-1]
    # Walk up to 3 directory levels from the file's parent and check
    # membership in the known set of chart directories.
    cur = "/".join(dir_parts) if dir_parts else "."
    for _ in range(4):  # file's own dir counts as level 0
        if cur in chart_dirs:
            return True
        if cur == "." or "/" not in cur:
            break
        cur = cur.rsplit("/", 1)[0]
    return False


# ---------------------------------------------------------------------------
# CODEOWNERS
# ---------------------------------------------------------------------------

def load_codeowners(repo: Path) -> list[tuple[str, str]]:
    """Return ordered (pattern, owners) pairs from the first CODEOWNERS found."""
    candidates = [
        repo / ".github" / "CODEOWNERS",
        repo / "CODEOWNERS",
        repo / ".gitlab" / "CODEOWNERS",
    ]
    for path in candidates:
        if not path.is_file():
            continue
        try:
            text = read_text_safe(path, 200_000)
        except Exception:
            continue
        entries: list[tuple[str, str]] = []
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) < 2:
                continue
            pattern, owners = parts[0], " ".join(parts[1:])
            entries.append((pattern, owners))
        return entries
    return []


def _codeowners_pattern_matches(unit_id: str, pattern: str) -> bool:
    p = pattern.strip()
    if p in ("*", "/*", "/**", "**"):
        return True
    p = p.lstrip("/")
    p = p.rstrip("/*")
    if not p:
        return True
    return unit_id == p or unit_id.startswith(p + "/") or p.startswith(unit_id + "/")


def match_owner(unit_id: str, codeowners: list[tuple[str, str]]) -> str | None:
    """Last-match-wins, per CODEOWNERS semantics."""
    owner = None
    for pattern, owners in codeowners:
        try:
            if _codeowners_pattern_matches(unit_id, pattern):
                owner = owners
        except Exception:
            continue
    return owner


# ---------------------------------------------------------------------------
# Compose parsing (line-scan, not full YAML)
# ---------------------------------------------------------------------------

def parse_compose_services(text: str) -> dict[str, str]:
    """Return {service_name: block_text} for top-level services.

    Block text is everything from the service header line up to (but not
    including) the next 2-space-indent service header or a dedent back to
    column 0, used only for the internet-facing port heuristic below.
    """
    lines = text.splitlines()
    services: dict[str, str] = {}
    in_services = False
    current: str | None = None
    block: list[str] = []
    for line in lines:
        if re.match(r"^services:\s*$", line):
            in_services = True
            continue
        if not in_services:
            continue
        header = COMPOSE_SERVICE_HEADER_RE.match(line)
        if header:
            if current is not None:
                services[current] = "\n".join(block)
            current = header.group(1)
            block = []
            continue
        if COMPOSE_TOP_LEVEL_RE.match(line) and line.strip() and not line.startswith(" "):
            # Dedented back to column 0: services: block has ended.
            if current is not None:
                services[current] = "\n".join(block)
            current = None
            in_services = False
            continue
        if current is not None:
            block.append(line)
    if current is not None:
        services[current] = "\n".join(block)
    return services


WELL_KNOWN_PORTS = {"80", "443", "8080", "3000", "5000", "8000", "8443"}
PORT_MAPPING_RE = re.compile(r'["\']?(?:0\.0\.0\.0:)?(\d{2,5}):\d{2,5}["\']?')

# NOTE: the post-colon gap must be [ \t]* -- \s* would consume the newline
# and capture the first key of a block-form `build:`/`context:` as a path
# (`build:\n  context: ./x` -> "context: ./x").
BUILD_SCALAR_RE = re.compile(r'^\s*build:[ \t]*(\S.*)$', re.MULTILINE)
BUILD_BLOCK_RE = re.compile(r'^\s*build:\s*$', re.MULTILINE)
BUILD_CONTEXT_RE = re.compile(r'^\s*context:[ \t]*(\S.*)$', re.MULTILINE)


def compose_service_internet_facing(block_text: str) -> bool | None:
    if "0.0.0.0" in block_text:
        return True
    for m in PORT_MAPPING_RE.finditer(block_text):
        if m.group(1) in WELL_KNOWN_PORTS:
            return True
    return None


REPLICAS_RE = re.compile(r"^\s*replicas:\s*(\d+)\s*$", re.MULTILINE)
SCALE_RE = re.compile(r"^\s*scale:\s*(\d+)\s*$", re.MULTILINE)
PROFILES_LINE_RE = re.compile(r"^(\s*)profiles:\s*(.*)$")
PROFILE_ITEM_RE = re.compile(r"^\s*-\s*([A-Za-z0-9_.\-]+)\s*$")


def compose_service_deployment_signals(block_text: str) -> dict:
    """Capture the compose signals that say a service is not deployed by default.

    `replicas` is the integer from `deploy.replicas:` (or the short-form
    `scale:` service attribute); None when undeclared, since Compose runs one
    replica by default. `profiles` is the service's `profiles:` list -- a
    service that declares profiles only starts when a profile is enabled, so
    it is not deployed by default either.
    """
    replicas = None
    m = REPLICAS_RE.search(block_text) or SCALE_RE.search(block_text)
    if m is not None:
        replicas = int(m.group(1))

    profiles: list[str] = []
    lines = block_text.splitlines()
    for i, line in enumerate(lines):
        pm = PROFILES_LINE_RE.match(line)
        if not pm:
            continue
        indent = len(pm.group(1))
        inline = pm.group(2).strip()
        if inline:
            # `profiles: [a, b]` or the scalar form `profiles: a`.
            inner = inline.strip("[]")
            profiles = [p.strip().strip("'\"") for p in inner.split(",") if p.strip()]
        else:
            for follow in lines[i + 1:]:
                if not follow.strip() or follow.strip().startswith("#"):
                    continue
                f_indent = len(follow) - len(follow.lstrip(" "))
                if f_indent <= indent:
                    break
                im = PROFILE_ITEM_RE.match(follow)
                if not im:
                    break
                profiles.append(im.group(1))
        break
    return {"replicas": replicas, "profiles": profiles}


def compose_service_build_path(block_text: str) -> str | None:
    """Return the `build:`/`build.context:` path for a service block, if any.

    A service with no build context is a pre-built/third-party image (e.g. a
    managed database) rather than application code this repository owns and
    deploys -- it is not counted as a deployable unit.
    """
    m = BUILD_SCALAR_RE.search(block_text)
    if m:
        return m.group(1).strip().strip('"\'')
    if BUILD_BLOCK_RE.search(block_text):
        m2 = BUILD_CONTEXT_RE.search(block_text)
        if m2:
            return m2.group(1).strip().strip('"\'')
    return None


def resolve_compose_source_root(compose_dir: str, build_path: str) -> str:
    combined = build_path if compose_dir in (".", "") else f"{compose_dir}/{build_path}"
    normalized = posixpath.normpath(combined)
    return normalized or "."


# ---------------------------------------------------------------------------
# Main derivation
# ---------------------------------------------------------------------------

def derive_units(repo: Path, files: list[str]) -> dict:
    signals: dict[str, int] = {k: 0 for k in KIND_PRIORITY}
    candidates: dict[str, dict] = {}  # id -> unit dict (best priority so far)
    candidate_priority: dict[str, int] = {}

    def add_candidate(unit: dict) -> None:
        uid = unit["id"]
        prio = KIND_PRIORITY.get(unit["kind"], 99)
        signals[unit["kind"]] = signals.get(unit["kind"], 0) + 1
        existing_prio = candidate_priority.get(uid)
        if existing_prio is None or prio < existing_prio:
            candidates[uid] = unit
            candidate_priority[uid] = prio
        elif existing_prio == prio and uid in candidates:
            # Merge for same-priority hits on the same id (e.g. two
            # ECS-related files in the same directory, or a Dockerfile and a
            # compose service both pointing at the same source root). The
            # optional signals merge too so a bare Dockerfile hit does not
            # shadow a compose-service hit's deployment metadata just
            # because of git ls-files ordering.
            existing = candidates[uid]
            merged = list(dict.fromkeys(existing["entry_point_evidence"] + unit["entry_point_evidence"]))
            existing["entry_point_evidence"] = merged
            if unit.get("_internet_facing_hint"):
                existing["_internet_facing_hint"] = True
            new_dep = unit.get("_deployment")
            if new_dep:
                old_dep = existing.setdefault("_deployment", {"replicas": None, "profiles": []})
                if old_dep.get("replicas") is None:
                    old_dep["replicas"] = new_dep.get("replicas")
                old_dep["profiles"] = list(dict.fromkeys((old_dep.get("profiles") or []) + (new_dep.get("profiles") or [])))

    project_dirs: set[str] = set()

    # Track Helm chart directories up front so the k8s-manifest detector can
    # skip rendered templates.
    chart_dirs: set[str] = set()
    for f in files:
        try:
            if CHART_YAML_RE.search(f):
                chart_dirs.add(posix_parent(f))
        except Exception:
            continue

    # Group raw hits by directory for detectors that must dedupe per-directory
    # (k8s manifests, ECS task defs) before turning into a single candidate.
    k8s_dirs: dict[str, dict] = {}
    ecs_dirs: dict[str, list[str]] = {}
    lambda_dirs: dict[str, list[str]] = {}
    host_json_files: list[str] = []
    function_json_files: list[str] = []

    for f in files:
        try:
            if PROJECT_MANIFEST_RE.search(f):
                project_dirs.add(posix_parent(f))
        except Exception:
            pass

        parent = posix_parent(f)
        path = repo / f

        # ---- dockerfile
        try:
            if DOCKERFILE_RE.search(f):
                add_candidate({
                    "id": parent,
                    "name": Path(parent).name if parent != "." else repo.name,
                    "kind": "dockerfile",
                    "source_roots": [parent],
                    "entry_point_evidence": [f],
                })
        except Exception:
            pass

        # ---- compose-service
        try:
            if COMPOSE_RE.search(f):
                text = read_text_safe(path, 200_000)
                for svc_name, block in parse_compose_services(text).items():
                    build_path = compose_service_build_path(block)
                    if not build_path:
                        # No build context: a pre-built/third-party image (e.g. a
                        # managed database), not application code this repo owns
                        # and deploys. Not counted as a deployable unit.
                        continue
                    source_root = resolve_compose_source_root(parent, build_path)
                    candidate = {
                        "id": source_root,
                        "name": svc_name,
                        "kind": "compose-service",
                        "source_roots": [source_root],
                        "entry_point_evidence": [f],
                        "_deployment": compose_service_deployment_signals(block),
                    }
                    facing = compose_service_internet_facing(block)
                    if facing:
                        candidate["_internet_facing_hint"] = True
                    add_candidate(candidate)
        except Exception:
            pass

        # ---- helm-chart
        try:
            if CHART_YAML_RE.search(f):
                text = read_text_safe(path, 20_000)
                m = re.search(r"^name:\s*(.+?)\s*$", text, re.MULTILINE)
                name = m.group(1).strip('"\'') if m else (Path(parent).name if parent != "." else repo.name)
                add_candidate({
                    "id": parent,
                    "name": name,
                    "kind": "helm-chart",
                    "source_roots": [parent],
                    "entry_point_evidence": [f],
                })
        except Exception:
            pass

        # ---- k8s-manifest (raw, non-Helm-template)
        try:
            if YAML_RE.search(f) and not COMPOSE_RE.search(f) and not CHART_YAML_RE.search(f) \
                    and not SERVERLESS_YML_RE.search(f) and not SAM_TEMPLATE_RE.search(f):
                if not is_under_helm_chart(repo, f, chart_dirs):
                    text = read_text_safe(path, 200_000)
                    if K8S_KIND_RE.search(text):
                        entry = k8s_dirs.setdefault(parent, {"evidence": [], "name": None, "internet_facing": None})
                        entry["evidence"].append(f)
                        if entry["name"] is None:
                            nm = K8S_NAME_RE.search(text)
                            entry["name"] = nm.group(1).strip('"\'') if nm else Path(parent).name
                        if LOAD_BALANCER_RE.search(text):
                            entry["internet_facing"] = True
        except Exception:
            pass

        # ---- serverless-function
        try:
            if SERVERLESS_YML_RE.search(f):
                add_candidate({
                    "id": parent,
                    "name": Path(parent).name if parent != "." else repo.name,
                    "kind": "serverless-function",
                    "source_roots": [parent],
                    "entry_point_evidence": [f],
                })
            elif SAM_TEMPLATE_RE.search(f):
                text = read_text_safe(path, 200_000)
                if SAM_TRANSFORM_RE.search(text):
                    add_candidate({
                        "id": parent,
                        "name": Path(parent).name if parent != "." else repo.name,
                        "kind": "serverless-function",
                        "source_roots": [parent],
                        "entry_point_evidence": [f],
                    })
            elif CDK_JSON_RE.search(f):
                add_candidate({
                    "id": parent,
                    "name": Path(parent).name if parent != "." else repo.name,
                    "kind": "serverless-function",
                    "source_roots": [parent],
                    "entry_point_evidence": [f],
                })
            elif HOST_JSON_RE.search(f):
                host_json_files.append(f)
            elif FUNCTION_JSON_RE.search(f):
                function_json_files.append(f)
        except Exception:
            pass

        # ---- ecs-task-definition
        try:
            if JSON_FILE_RE.search(f):
                text = read_text_safe(path, 200_000)
                if ECS_TASK_JSON_RE.search(text) and ECS_CONTAINER_DEFS_RE.search(text):
                    ecs_dirs.setdefault(parent, []).append(f)
            elif TF_RE.search(f):
                text = read_text_safe(path, 200_000)
                if ECS_TF_RESOURCE_RE.search(text):
                    ecs_dirs.setdefault(parent, []).append(f)
            elif YAML_RE.search(f):
                text = read_text_safe(path, 200_000)
                if ECS_CFN_TYPE_RE.search(text):
                    ecs_dirs.setdefault(parent, []).append(f)
        except Exception:
            pass

        # ---- lambda-iac
        try:
            if TF_RE.search(f):
                text = read_text_safe(path, 200_000)
                if LAMBDA_TF_RESOURCE_RE.search(text):
                    lambda_dirs.setdefault(parent, []).append(f)
            elif YAML_RE.search(f) and not SAM_TEMPLATE_RE.search(f):
                text = read_text_safe(path, 200_000)
                if LAMBDA_CFN_TYPE_RE.search(text) and not SAM_TRANSFORM_RE.search(text):
                    lambda_dirs.setdefault(parent, []).append(f)
        except Exception:
            pass

        # ---- terraform-root
        try:
            if TF_RE.search(f):
                text = read_text_safe(path, 200_000)
                if TF_BACKEND_RE.search(text):
                    add_candidate({
                        "id": parent,
                        "name": Path(parent).name if parent != "." else repo.name,
                        "kind": "terraform-root",
                        "source_roots": [parent],
                        "entry_point_evidence": [f],
                    })
        except Exception:
            pass

        # ---- dotnet-executable
        try:
            if CSPROJ_RE.search(f) and csproj_is_executable(path):
                add_candidate({
                    "id": parent,
                    "name": Path(f).stem,
                    "kind": "dotnet-executable",
                    "source_roots": [parent],
                    "entry_point_evidence": [f],
                })
        except Exception:
            pass

        # ---- node-runnable
        try:
            if PACKAGE_JSON_RE.search(f) and package_json_is_runnable(path):
                data = read_json_safe(path) or {}
                name = data.get("name") if isinstance(data.get("name"), str) else None
                add_candidate({
                    "id": parent,
                    "name": name or (Path(parent).name if parent != "." else repo.name),
                    "kind": "node-runnable",
                    "source_roots": [parent],
                    "entry_point_evidence": [f],
                })
        except Exception:
            pass

        # ---- procfile-process
        try:
            if PROCFILE_RE.search(f):
                text = read_text_safe(path, 40_000)
                for line in text.splitlines():
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    m = PROCFILE_LINE_RE.match(line)
                    if m:
                        proc_type = m.group(1)
                        uid = f"{parent}/{proc_type}"
                        add_candidate({
                            "id": uid,
                            "name": proc_type,
                            "kind": "procfile-process",
                            "source_roots": [parent],
                            "entry_point_evidence": [f],
                        })
        except Exception:
            pass

        # ---- systemd-unit
        try:
            if SYSTEMD_RE.search(f):
                text = read_text_safe(path, 40_000)
                if re.search(r"^\[Service\]", text, re.MULTILINE) and re.search(r"^ExecStart=", text, re.MULTILINE):
                    stem = Path(f).stem
                    uid = f"{parent}/{stem}"
                    add_candidate({
                        "id": uid,
                        "name": stem,
                        "kind": "systemd-unit",
                        "source_roots": [parent],
                        "entry_point_evidence": [f],
                    })
        except Exception:
            pass

    # ---- finalize k8s-manifest candidates (deduped per directory already)
    for parent, entry in k8s_dirs.items():
        candidate = {
            "id": parent,
            "name": entry["name"] or (Path(parent).name if parent != "." else repo.name),
            "kind": "k8s-manifest",
            "source_roots": [parent],
            "entry_point_evidence": sorted(set(entry["evidence"])),
        }
        if entry["internet_facing"]:
            candidate["_internet_facing_hint"] = True
        else:
            # Check sibling directories for an Ingress resource referencing
            # this workload -- best-effort, not authoritative.
            grandparent = posix_parent(parent) if parent != "." else None
            if grandparent is not None:
                for f in files:
                    if posix_parent(f) == parent or (grandparent != "." and posix_parent(f).startswith(grandparent)):
                        if YAML_RE.search(f) and not is_under_helm_chart(repo, f, chart_dirs):
                            text = read_text_safe(repo / f, 50_000)
                            if INGRESS_KIND_RE.search(text):
                                candidate["_internet_facing_hint"] = True
                                break
        add_candidate(candidate)

    # ---- finalize ecs-task-definition candidates
    for parent, evidence in ecs_dirs.items():
        add_candidate({
            "id": parent,
            "name": Path(parent).name if parent != "." else repo.name,
            "kind": "ecs-task-definition",
            "source_roots": [parent],
            "entry_point_evidence": sorted(set(evidence)),
        })

    # ---- finalize lambda-iac candidates
    for parent, evidence in lambda_dirs.items():
        add_candidate({
            "id": parent,
            "name": Path(parent).name if parent != "." else repo.name,
            "kind": "lambda-iac",
            "source_roots": [parent],
            "entry_point_evidence": sorted(set(evidence)),
        })

    # ---- finalize Azure Functions (host.json + function.json co-located)
    for host_f in host_json_files:
        host_dir = posix_parent(host_f)
        related = [
            fj for fj in function_json_files
            if fj == host_f or posix_parent(fj) == host_dir or posix_parent(fj).startswith(host_dir + "/")
        ]
        if related:
            add_candidate({
                "id": host_dir,
                "name": Path(host_dir).name if host_dir != "." else repo.name,
                "kind": "serverless-function",
                "source_roots": [host_dir],
                "entry_point_evidence": sorted(set([host_f] + related)),
            })

    # ---- owner / trust-zone / internet-facing annotation
    codeowners = load_codeowners(repo)
    units = []
    for uid in sorted(candidates):
        unit = candidates[uid]
        internet_facing = unit.pop("_internet_facing_hint", None)
        internet_facing_hint = True if internet_facing else None
        trust_zone_hint = "public" if internet_facing_hint else "unknown"
        deployment = unit.pop("_deployment", None) or {}
        replicas = deployment.get("replicas")
        profiles = deployment.get("profiles") or []
        units.append({
            "id": unit["id"],
            "name": unit["name"],
            "kind": unit["kind"],
            "source_roots": unit["source_roots"],
            "entry_point_evidence": sorted(set(unit["entry_point_evidence"])),
            "trust_zone_hint": trust_zone_hint,
            "owner": match_owner(unit["id"], codeowners),
            "internet_facing_hint": internet_facing_hint,
            "replicas": replicas,
            "profiles": profiles,
            "default_deployed": not (replicas == 0 or profiles),
        })

    return {
        "units": units,
        "project_dirs_count": len(project_dirs),
        "unit_count": len(units),
        "signals": signals,
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--repo", required=True)
    ap.add_argument("--work-dir", required=True)
    args = ap.parse_args(argv[1:])

    repo = Path(args.repo).expanduser().resolve()
    work_dir = Path(args.work_dir).expanduser().resolve()

    if not repo.is_dir():
        print(json.dumps({"errors": [f"repo path does not exist: {repo}"]}, indent=2))
        return 2

    try:
        work_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        print(json.dumps({"errors": [f"cannot create work directory {work_dir}: {exc}"]}, indent=2))
        return 2

    files = git_ls_files(repo)

    result = derive_units(repo, files)

    output = {
        "schema_version": "1.0",
        "repo_path": str(repo),
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "units": result["units"],
        "project_dirs_count": result["project_dirs_count"],
        "unit_count": result["unit_count"],
        "signals": result["signals"],
    }

    out_path = work_dir / "deployable-units.json"
    try:
        out_path.write_text(json.dumps(output, indent=2), encoding="utf-8")
    except OSError as exc:
        print(json.dumps({"errors": [f"cannot write {out_path}: {exc}"]}, indent=2))
        return 2

    summary = {
        "ok": True,
        "output_path": str(out_path),
        "unit_count": output["unit_count"],
        "project_dirs_count": output["project_dirs_count"],
        "signals": output["signals"],
    }
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except KeyboardInterrupt:
        sys.exit(1)
