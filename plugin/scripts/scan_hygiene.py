#!/usr/bin/env python3
"""Deterministic deployment/config hygiene facts for review subagents.

Usage
-----
    scan_hygiene.py --repo <path> --work-dir <path>

`scout_repo.py` extracts security *facts* about code and dependencies;
this script extracts the complementary class of mechanically-checkable
*hygiene signals* about how the repository is built, deployed and
configured -- the layer a reasoning-driven deep sweep is worst at and a
deterministic scan is best at:

* CI/CD supply-chain posture: mutable action/image refs, missing
  workflow ``permissions:`` blocks, ``secrets: inherit``, privileged
  triggers, install commands without lockfile enforcement, audit
  commands present.
* Package-manager posture: manifests without lockfiles, ``onlyBuilt
  Dependencies``/``ignore-scripts``/``overrides`` controls.
* Env hygiene: secret-shaped variables in ``*.env.example``-style files
  carrying assignable literal defaults, insecure-mode defaults
  (``SSL_MODE=disable`` class), and variables declared but never
  referenced in code or deployment config (dead config).
* Framework hardening signals: websocket ``maxPayload``, body-parser
  limits, security headers, permissive CORS, rate limiting on
  auth-shaped routes.
* TLS-verification-disabled literals (``rejectUnauthorized: false``,
  ``verify=False``, ``NODE_TLS_REJECT_UNAUTHORIZED`` ...).
* Bounded-state heuristics: ``new Map()``/``new Set()`` in
  auth/session/state paths with no TTL/eviction/sweep keyword in the
  same file -- a *candidate* signal only, never a finding.

Output: ``<work_dir>/hygiene-facts.json`` plus a JSON summary on stdout.
Exit 0 on success, 2 on hard failure (missing repo/work-dir).

Honesty contract
----------------
Every fact is a *signal*, not a finding: ``polarity`` is ``"risk"``
(something looks wrong) or ``"control"`` (a mitigating control was
observed), and ``confidence`` is ``"observed"`` (mechanically verified
-- the cited line literally contains the pattern) or ``"candidate"``
(heuristic -- e.g. "no rate-limit keyword in this file" cannot see a
rate limiter registered in a sibling middleware file). Discovery turns
risk facts into ``security_finding_candidates`` after reading the cited
source; threat-model assigns defect_class, likelihood, impact and
mitigation. A control fact is coverage evidence, not a pass/fail gate.

Hard rules
----------
* Never reads real secret files: ``.env`` and ``.env.<suffix>`` files
  are skipped unless the suffix marks them as examples/templates;
  key/cert/keystore material, ``*.tfstate*``, ``*.tfvars``, ``.netrc``
  and friends are never opened.
* Never prints or writes an UNMASKED secret-looking value: env values
  and matched lines pass through ``secret_mask`` before reaching the
  JSON.
* Stdlib-only; reads files and runs ``git rev-parse`` -- never executes
  repository code.
"""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from secret_mask import mask_text, mask_value  # noqa: E402

SCHEMA_VERSION = "1.0"
DEFAULT_MAX_FILE_BYTES = 300_000
DEFAULT_MAX_FACTS = 800
_MAX_FACTS_PER_SIGNAL = 100
_MAX_DEAD_ENV_FACTS = 50

# Directories that are dependencies, build output or VCS internals --
# never descended into. ``env``/``venv``/``.venv`` cover virtualenvs.
_SKIP_DIRS = {
    ".git", "node_modules", "dist", "build", "out", ".next", ".nuxt",
    ".output", "coverage", "vendor", "__pycache__", ".venv", "venv",
    "env", ".tox", ".nox", ".mypy_cache", ".pytest_cache", ".ruff_cache",
    "target", ".gradle", ".idea", ".vs", "bin", "obj", ".terraform",
    ".serverless", ".aws-sam", "pkg", ".cache", "Pods", "DerivedData",
    "artifacts", ".yarn", ".pnpm-store",
}

# Basenames never opened for content: real dotenv files (non-example
# suffixes), private-key/cert material, state files that can embed
# secrets, and credential stores.
_NEVER_READ_RE = re.compile(
    r"(?i)(\.pem|\.key|\.p12|\.pfx|\.keystore|\.jks|\.ppk|\.kdbx|"
    r"\.netrc|_netrc|\.tfstate(\.|$)|\.tfvars(\.|$)|\.npmrc\.lock|"
    r"^id_(rsa|dsa|ecdsa|ed25519))")

_ENV_EXAMPLE_SUFFIXES = ("example", "sample", "template", "dist")


def _is_real_env_file(base: str) -> bool:
    """True for ``.env`` / ``.env.<suffix>`` files whose suffix is NOT an
    example/template marker -- these may hold live secrets and are never
    read. ``.env.example``, ``prod.env.sample`` etc. are safe."""
    if base == ".env":
        return True
    if not base.startswith(".env."):
        return False
    leaf = base[len(".env."):]
    return not any(
        leaf == s or leaf.startswith(s + ".") or leaf.endswith("." + s)
        for s in _ENV_EXAMPLE_SUFFIXES)


def _is_env_example(rel: str) -> bool:
    """Repo-relative path looks like a dotenv *example/template* file --
    the only dotenv files this script parses for hygiene facts."""
    base = rel.rsplit("/", 1)[-1].lower()
    if _is_real_env_file(base):
        return False
    return bool(re.search(
        r"(^|/)(\.env\.(example|sample|template|dist)(\.|$)"
        r"|env\.(example|sample|template|dist)(\.|$)"
        r"|[^/]*\.env\.(example|sample|template|dist)(\.|$))", rel))


# ---------------------------------------------------------------------------
# File classification
# ---------------------------------------------------------------------------

_CI_PATH_RE = re.compile(
    r"(?i)(^|/)(\.github/workflows/[^/]+\.ya?ml"
    r"|\.gitlab-ci\.ya?ml|gitlab-ci\.ya?ml"
    r"|azure-pipelines[^/]*\.ya?ml|azure-pipelines\.yml"
    r"|Jenkinsfile[^/]*|\.circleci/config\.ya?ml"
    r"|bitbucket-pipelines\.ya?ml|cloudbuild[^/]*\.ya?ml"
    r"|appveyor\.ya?ml|\.travis\.ya?ml|buildspec[^/]*\.ya?ml"
    r"|\.buildkite/[^/]+\.ya?ml|\.drone\.ya?ml)$")

_DOCKERFILE_RE = re.compile(
    r"(?i)(^|/)(Dockerfile[^/]*|[^/]*\.dockerfile|dockerfile[^/]*)$")

_COMPOSE_RE = re.compile(
    r"(?i)(^|/)(docker-compose[^/]*\.ya?ml|compose[^/]*\.ya?ml"
    r"|[^/]*compose[^/]*\.ya?ml)$")

_MANIFEST_LOCKFILES = {
    "package.json": ("node", ("package-lock.json", "pnpm-lock.yaml",
                              "yarn.lock", "bun.lock", "bun.lockb")),
    "requirements.txt": ("python", ("Pipfile.lock", "poetry.lock",
                                    "uv.lock", "requirements.lock")),
    "Pipfile": ("python", ("Pipfile.lock", "poetry.lock", "uv.lock")),
    "pyproject.toml": ("python", ("poetry.lock", "uv.lock", "Pipfile.lock")),
    "go.mod": ("go", ("go.sum",)),
    "Cargo.toml": ("rust", ("Cargo.lock",)),
    "Gemfile": ("ruby", ("Gemfile.lock",)),
    "composer.json": ("php", ("composer.lock",)),
}

# Env var names that frameworks/platforms consume implicitly -- never
# reported as dead config even with no literal code reference.
_PLATFORM_ENV_VARS = frozenset({
    "PATH", "HOME", "HOSTNAME", "PWD", "OLDPWD", "SHLVL", "_", "TERM",
    "SHELL", "USER", "LOGNAME", "TMPDIR", "TEMP", "TMP", "LANG",
    "LANGUAGE", "LC_ALL", "LC_CTYPE", "LC_MESSAGES", "TZ", "TZDIR",
    "NODE_ENV", "NODE_OPTIONS", "PORT", "HOST", "HOSTNAME_", "DEBUG",
    "CI", "CONTINUOUS_INTEGRATION", "GITHUB_ACTIONS", "RUNNER_OS",
    "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY", "FTP_PROXY",
    "http_proxy", "https_proxy", "no_proxy", "EMAIL", "MAIL_HOST",
    "NPM_CONFIG_USERCONFIG", "NPM_TOKEN", "PNPM_HOME", "COREPACK_ENABLE",
    "YARN_ENABLE_IMMUTABLE_INSTALLS", "GIT_AUTHOR_NAME", "GIT_COMMITTER_NAME",
    "DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME",
    "XDG_DATA_HOME", "XDG_CACHE_HOME", "DBUS_SESSION_BUS_ADDRESS",
    "SSH_AUTH_SOCK", "SSH_AGENT_PID", "GPG_TTY", "COLORTERM", "TERM_PROGRAM",
    "EDITOR", "VISUAL", "PAGER", "MANPAGER", "LESS", "LS_COLORS",
})

_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

_SECRET_NAME_RE = re.compile(
    r"(?i)(password|passwd|secret|token|api[_-]?key|apikey|private[_-]?key|"
    r"access[_-]?key|client[_-]?secret|credential|session[_-]?key|"
    r"signing[_-]?key|encryption[_-]?key|jwt[_-]?secret|"
    r"connection[_-]?string|database[_-]?url|db[_-]?password)")

_INSECURE_NAME_RE = re.compile(
    r"(?i)(ssl|tls|verify|verification|secure|security|encrypt|https|wss|"
    r"cors|csrf|hsts|certificate|cert|strict)")
_INSECURE_VALUE_RE = re.compile(r"(?i)^(disable[ds]?|disabled|false|none|"
                                r"off|0|insecure|permit|allow)$")
_INSECURE_NAME2_RE = re.compile(
    r"(?i)(^|_)(disable|no|skip|allow|insecure)[_-].*(auth|verify|tls|ssl|"
    r"secure|encrypt|https|permission|csrf|cert)")
_INSECURE_VALUE2_RE = re.compile(r"(?i)^(true|1|yes|on|enabled|allow)$")

# Env-var *reads* across ecosystems -- one pass collects the referenced
# set for dead-config detection.
_ENV_ACCESS_RES = (
    re.compile(r"\bprocess\.env\.([A-Z_][A-Z0-9_]*)"),
    re.compile(r"\bprocess\.env\[\s*['\"]([A-Z_][A-Z0-9_]*)['\"]"),
    re.compile(r"\bimport\.meta\.env\.([A-Z_][A-Z0-9_]*)"),
    re.compile(r"\bos\.environ\[\s*['\"]([A-Z_][A-Z0-9_]*)['\"]"),
    re.compile(r"\bos\.environ\.get\(\s*['\"]([A-Z_][A-Z0-9_]*)['\"]"),
    re.compile(r"\bos\.getenv\(\s*['\"]([A-Z_][A-Z0-9_]*)['\"]"),
    re.compile(r"\bos\.environ\.getenv\(\s*['\"]([A-Z_][A-Z0-9_]*)['\"]"),
    re.compile(r"\bos\.Getenv\(\s*\"([A-Z_][A-Z0-9_]*)\""),
    re.compile(r"\bos\.LookupEnv\(\s*\"([A-Z_][A-Z0-9_]*)\""),
    re.compile(r"\b(?:std::)?env::var(?:_os)?\(\s*\"([A-Z_][A-Z0-9_]*)\""),
    re.compile(r"\bGetEnvironmentVariable\(\s*\"([A-Z_][A-Z0-9_]*)\""),
)

_DOTENV_LINE_RE = re.compile(
    r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")

# TLS-verification-disabled literals. Each is a mechanically verifiable
# "verification switched off" signal; context judgment stays with the
# threat-model step.
_TLS_DISABLE_RES = (
    re.compile(r"rejectUnauthorized\s*[:=]\s*false\b"),
    re.compile(r"NODE_TLS_REJECT_UNAUTHORIZED"),
    re.compile(r"InsecureSkipVerify\s*[:=]\s*true\b"),
    re.compile(r"SkipTLSVerify\s*[:=]\s*true\b"),
    re.compile(r"\bverify\s*=\s*False\b"),
    re.compile(r"\bverify\s*:\s*false\b"),
    re.compile(r"ssl\._create_unverified_context"),
    re.compile(r"ssl\.CERT_NONE"),
    re.compile(r"check_hostname\s*=\s*False\b"),
    re.compile(r"checkServerIdentity\s*[:=]\s*(?:\(\s*\)\s*=>\s*true|"
               r"function[^}]*return\s+true)"),
)

# ---------------------------------------------------------------------------
# Per-file detector patterns
# ---------------------------------------------------------------------------

_USES_RE = re.compile(r"^\s*(?:-\s*)?uses\s*:\s*['\"]?([^\s'\"#]+)")
_SHA40_RE = re.compile(r"@[0-9a-f]{40}$")
_SHA256_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
_PERMISSIONS_RE = re.compile(r"^\s*permissions\s*:", re.M)
_JOBS_RE = re.compile(r"^\s*jobs\s*:", re.M)
_SECRETS_INHERIT_RE = re.compile(r"\bsecrets\s*:\s*inherit\b")
_PRIV_TRIGGER_RE = re.compile(
    r"^\s*(pull_request_target|workflow_run)\s*:", re.M)
_INSTALL_RE = re.compile(
    r"\b(npm|pnpm|yarn|bun)\s+(install|i|add|ci)\b|"
    r"\b(pip3?|uv\s+pip)\s+install\b|\b(poetry|uv)\s+add\b")
_FROZEN_FLAG_RE = re.compile(
    r"--frozen-lockfile|--immutable|--frozen\b|--require-hashes|--locked")
_R_FLAG_RE = re.compile(r"(?:^|\s)-r(?:\s|=|$)")
_AUDIT_RE = re.compile(
    r"\b(?:pnpm|npm|yarn|bun)\s+audit\b|\bpip-audit\b|"
    r"\bcomposer\s+audit\b|\bcargo\s+audit\b|\bgovulncheck\b|"
    r"\bosv-scanner\b|\bdep-scan\b|\bgrype\b|\btrivy\b|"
    r"\bbundler-audit\b|\bbundle\s+audit\b|\bcdxgen\b")

_FROM_RE = re.compile(
    r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)", re.M)
_DOCKER_USER_RE = re.compile(r"^\s*USER\s+(\S+)", re.M)
_DOCKER_ENV_RE = re.compile(
    r"^\s*(?:ENV|ARG)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=?\s*(.*)$", re.M)
_DOCKER_SECRET_COPY_RE = re.compile(
    r"^\s*(?:COPY|ADD)\s+(.*\.(?:env|pem|key|p12|pfx|keystore|jks|kdbx|"
    r"netrc|tfvars|tfstate)\b)", re.I | re.M)

_COMPOSE_ENV_FILE_RE = re.compile(r"^\s*env_file\s*:", re.M)
_COMPOSE_ENV_LINE_RE = re.compile(
    r"^\s*(?:-\s*)?([A-Z_][A-Z0-9_]*)\s*[:=]\s*(.*?)\s*$")
_K8S_ENV_NAME_RE = re.compile(
    r"^\s*-\s*name\s*:\s*([A-Z_][A-Z0-9_]*)\s*$", re.M)

_WS_RE = re.compile(
    r"@fastify/websocket|new\s+WebSocket\.Server|"
    r"[\"']ws[\"']|\.upgrade\s*\(")
_MAXPAYLOAD_RE = re.compile(r"maxPayload", re.I)
_BODY_LIMIT_RE = re.compile(r"bodyLimit|\blimit\s*:")
_BODY_PARSER_RE = re.compile(
    r"body-?parser|express\.json\s*\(|express\.urlencoded|express\.raw|"
    r"express\.text\s*\(|app\.use\s*\(\s*express")
_HEADERS_RE = re.compile(
    r"helmet|content-security-policy|Content-Security-Policy|"
    r"x-frame-options|X-Frame-Options|frame-ancestors|"
    r"strict-transport-security|Strict-Transport-Security|"
    r"x-content-type-options|X-Content-Type-Options|permissions-policy")
_CORS_RE = re.compile(
    r"\bcors\s*\(|@fastify/cors|Access-Control-Allow-Origin|enableCors")
_CORS_RISK_RE = re.compile(
    r"origin\s*:\s*true\b|origin\s*:\s*['\"]\*['\"]|"
    r"Access-Control-Allow-Origin['\"]?\s*[:,]\s*['\"]?\*|"
    r"origin\s*:\s*\(\s*\)\s*=>\s*true")
_AUTH_PATH_RE = re.compile(
    r"(?i)(auth|login|signin|sign-in|register|signup|token|password|"
    r"session|oauth|oidc|credential|secret)")
# Auth-shaped route literals -- catches routes registered in centrally
# named files (app.ts/server.ts) whose paths carry no auth keyword.
_AUTH_ROUTE_LITERAL_RE = re.compile(
    r"(?i)['\"`/](?:login|signin|sign-in|signup|register|auth|token|"
    r"password|session|oauth|oidc|logout|callback|reset|verify|"
    r"authenticate|authorize)(?=[^a-zA-Z0-9]|$)")
_ROUTE_RE = re.compile(
    r"\.(?:get|post|put|delete|patch|all|route)\s*\(|"
    r"@(Get|Post|Put|Delete|Patch|Controller)\b|"
    r"(?:app|router|fastify|server)\.(?:get|post|put|delete|patch|use)\s*\(|"
    r"addRoute|registerRoute")
_RATE_LIMIT_RE = re.compile(
    r"rate-?limit|rateLimit|throttle|slow-?down|"
    r"@fastify/rate-limit|express-rate-limit|rateLimiter", re.I)
_SERVER_HINT_RE = re.compile(
    r"\bexpress\b|\bfastify\b|@fastify|\bkoa\b|\bhapi\b|\bpolka\b|"
    r"\bhono\b|\brestify\b|createServer\s*\(|\.listen\s*\(")
_STATE_PATH_RE = re.compile(
    r"(?i)(auth|session|token|oidc|oauth|state|cache|login|signin|"
    r"credential|secret|csrf|nonce|pending|flow|ticket|reset)")
_STATE_WORD_RE = re.compile(
    r"(?i)(session|token|state|nonce|csrf|pending|flow|ticket|cache|"
    r"store|attempt|challenge)")
_STATE_STORE_RE = re.compile(r"\bnew\s+(?:Map|Set)\b")
_STATE_LIFECYCLE_RE = re.compile(
    r"setTimeout|setInterval|\.ttl\b|ttl\s*:|expires|expir|evict|"
    r"max(?:Size|Entries|Keys|Age)|sweep|cleanup|prune|dispose|"
    r"\blru\b|\bTTL\b|Date\.now\(\)\s*-", re.I)


def _is_binary(path: Path) -> bool:
    try:
        with open(path, "rb") as fh:
            return b"\x00" in fh.read(8192)
    except OSError:
        return True


def _read_text(path: Path, max_bytes: int) -> str | None:
    if path.is_symlink() or _is_binary(path):
        return None
    try:
        raw = path.read_bytes()[:max_bytes]
        return raw.decode("utf-8", errors="replace")
    except OSError:
        return None


def _iter_repo_files(repo: Path):
    for root, dirs, files in os.walk(repo):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
        for name in sorted(files):
            yield Path(root) / name


def _git_head(repo: Path) -> str | None:
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo), "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=15)
        if proc.returncode == 0:
            return proc.stdout.strip() or None
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def _fact_id(category: str, signal: str, path: str, line: int,
             detail: str) -> str:
    digest = hashlib.sha1(
        f"{category}|{signal}|{path}|{line}|{detail}".encode("utf-8")
    ).hexdigest()[:10]
    return f"HF-{digest}"


class _Facts:
    """Bounded, deduplicated fact collector. ``max_facts=None`` unbounds it
    (--no-max-facts under a --full run); the per-signal dedup bound always
    applies."""

    def __init__(self, max_facts: int | None):
        self.items: list[dict] = []
        self.max_facts = max_facts
        self.seen: set[str] = set()
        self.per_detector: dict[str, dict] = {}
        self._signal_counts: dict[tuple[str, str], int] = {}

    def add(self, detector: str, category: str, signal: str,
            polarity: str, confidence: str, path: str, line: int,
            detail: str, match: str = "") -> bool:
        if self.max_facts is not None and len(self.items) >= self.max_facts:
            return False
        key = (detector, signal)
        if self._signal_counts.get(key, 0) >= _MAX_FACTS_PER_SIGNAL:
            d = self.per_detector.setdefault(
                detector, {"files": 0, "facts": 0, "truncated": False})
            d["truncated"] = True
            return False
        fid = _fact_id(category, signal, path, line, detail)
        if fid in self.seen:
            return True
        self.seen.add(fid)
        snippet = mask_text(match.strip())[:200] if match else ""
        self.items.append({
            "id": fid,
            "category": category,
            "signal": signal,
            "polarity": polarity,
            "confidence": confidence,
            "path": path,
            "line": line,
            "detail": detail,
            "match": snippet,
        })
        d = self.per_detector.setdefault(
            detector, {"files": 0, "facts": 0, "truncated": False})
        d["facts"] += 1
        self._signal_counts[key] = self._signal_counts.get(key, 0) + 1
        return True

    def note_file(self, detector: str) -> None:
        d = self.per_detector.setdefault(
            detector, {"files": 0, "facts": 0, "truncated": False})
        d["files"] += 1


# ---------------------------------------------------------------------------
# Detectors -- each appends facts; none raises (best-effort per file)
# ---------------------------------------------------------------------------

def _det_ci_cd(rel: str, lines: list[str], text: str, facts: _Facts) -> None:
    det = "ci_supply_chain"
    facts.note_file(det)
    is_github = "/.github/workflows/" in f"/{rel}"

    mutable = pinned = 0
    for idx, line in enumerate(lines, start=1):
        m = _USES_RE.match(line)
        if not m:
            continue
        ref = m.group(1)
        if ref.startswith("./") or ref.startswith("../"):
            continue
        if ref.startswith("docker://"):
            pinned_ref = bool(_SHA256_RE.search(ref))
        else:
            pinned_ref = bool(_SHA40_RE.search(ref))
        if pinned_ref:
            pinned += 1
        else:
            mutable += 1
            facts.add(det, "ci_supply_chain", "mutable-action-ref",
                      "risk", "observed", rel, idx,
                      "CI action/image reference is not pinned to an "
                      "immutable digest -- a moved tag changes what runs "
                      "in the pipeline.", line.strip())

    has_permissions = bool(_PERMISSIONS_RE.search(text))
    has_jobs = bool(_JOBS_RE.search(text))
    if has_jobs and not has_permissions:
        line_no = next((i for i, l in enumerate(lines, start=1)
                        if _JOBS_RE.match(l)), 1)
        facts.add(det, "ci_supply_chain", "missing-workflow-permissions",
                  "risk", "observed", rel, line_no,
                  "Workflow defines jobs but no top-level 'permissions:' "
                  "block -- the GITHUB_TOKEN gets the repository default "
                  "scope for every job.", "")
    elif has_permissions:
        facts.add(det, "ci_supply_chain", "workflow-permissions-block",
                  "control", "observed", rel, 1,
                  "Workflow declares an explicit 'permissions:' block.",
                  "")

    if is_github and mutable == 0 and pinned > 0:
        facts.add(det, "ci_supply_chain", "actions-sha-pinned",
                  "control", "observed", rel, 1,
                  "Every 'uses:' reference in this workflow is pinned to "
                  "an immutable SHA.", "")

    for idx, line in enumerate(lines, start=1):
        if _SECRETS_INHERIT_RE.search(line):
            facts.add(det, "ci_supply_chain", "secrets-inherit",
                      "risk", "observed", rel, idx,
                      "'secrets: inherit' forwards every caller secret to "
                      "a reusable workflow -- scope is whatever the "
                      "caller holds.", line.strip())
        pm = _PRIV_TRIGGER_RE.search(line)
        if pm:
            facts.add(det, "ci_supply_chain", "privileged-trigger",
                      "risk", "observed", rel, idx,
                      f"Trigger '{pm.group(1)}' runs workflow code with "
                      "elevated trust on externally-influenced events.",
                      line.strip())
        im = _INSTALL_RE.search(line)
        if im:
            if "npm ci" in line or "pnpm install --frozen-lockfile" in line:
                continue
            if _FROZEN_FLAG_RE.search(line) or (
                    im.group(3) and _R_FLAG_RE.search(line)):
                continue
            facts.add(det, "ci_supply_chain", "unpinned-install-command",
                      "risk", "observed", rel, idx,
                      "Package install/add in CI without a lockfile "
                      "enforcement flag (--frozen-lockfile/--immutable/"
                      "--require-hashes) -- resolved versions are not "
                      "constrained by the lockfile.", line.strip())
        if _AUDIT_RE.search(line):
            facts.add(det, "ci_supply_chain", "audit-command-in-ci",
                      "control", "observed", rel, idx,
                      "Dependency-audit command observed in CI config.",
                      line.strip())
            break  # one control fact per file is enough


def _det_dockerfile(rel: str, lines: list[str], text: str,
                    facts: _Facts) -> None:
    det = "container_build"
    facts.note_file(det)
    user_lines = _DOCKER_USER_RE.findall(text)
    for um in _DOCKER_USER_RE.finditer(text):
        idx = text[:um.start()].count("\n") + 1
        value = um.group(1)
        if value in ("root", "0"):
            facts.add(det, "container_build", "container-user-root",
                      "risk", "observed", rel, idx,
                      f"Container explicitly runs as USER {value} -- the "
                      "process holds root inside the container.",
                      um.group(0).strip())
        else:
            facts.add(det, "container_build", "non-root-container-user",
                      "control", "observed", rel, idx,
                      f"Container drops to USER {value}.", um.group(0).strip())

    for fm in _FROM_RE.finditer(text):
        idx = text[:fm.start()].count("\n") + 1
        image = fm.group(1)
        if "$" in image or "{" in image or image == "scratch":
            continue
        if "@sha256:" in image:
            continue
        facts.add(det, "container_build", "mutable-base-image",
                  "risk", "observed", rel, idx,
                  f"Base image '{image}' is tag-pinned, not digest-pinned "
                  "-- the tag can be repointed upstream.", fm.group(0).strip())

    for em in _DOCKER_ENV_RE.finditer(text):
        idx = text[:em.start()].count("\n") + 1
        name, value = em.group(1), em.group(2).strip()
        if not _SECRET_NAME_RE.search(name):
            continue
        if not value or _is_template_value(value):
            continue
        facts.add(det, "container_build", "secret-in-image-env",
                  "risk", "observed", rel, idx,
                  f"Secret-shaped variable {name} carries a literal "
                  "default baked into the image.",
                  f"{name}={mask_value(value)}")

    for cm in _DOCKER_SECRET_COPY_RE.finditer(text):
        idx = text[:cm.start()].count("\n") + 1
        facts.add(det, "container_build", "secret-file-copied-into-image",
                  "risk", "observed", rel, idx,
                  "COPY/ADD pulls a secret-shaped file into the image "
                  "layer -- visible to anyone who can pull it.",
                  cm.group(0).strip())


def _det_compose(rel: str, lines: list[str], text: str,
                 facts: _Facts) -> None:
    det = "compose_config"
    facts.note_file(det)
    for fm in _COMPOSE_ENV_FILE_RE.finditer(text):
        idx = text[:fm.start()].count("\n") + 1
        facts.add(det, "compose_config", "compose-env-file",
                  "risk", "candidate", rel, idx,
                  "env_file injects every variable in the referenced "
                  "file into the container environment -- if that file "
                  "is a real .env it may carry live secrets into a "
                  "broader blast radius than intended.", fm.group(0).strip())

    for idx, line in enumerate(lines, start=1):
        m = _COMPOSE_ENV_LINE_RE.match(line)
        if not m:
            continue
        name, value = m.group(1), m.group(2).strip().strip("'\"")
        if not _SECRET_NAME_RE.search(name):
            continue
        if not value or _is_template_value(value):
            continue
        facts.add(det, "compose_config", "compose-secret-env-value",
                  "risk", "observed", rel, idx,
                  f"Secret-shaped variable {name} has a literal value in "
                  "compose config -- deployed credentials in plaintext "
                  "manifest.", f"{name}={mask_value(value)}")


def _det_package_manager(repo: Path, rel: str, text: str,
                         facts: _Facts) -> None:
    base = rel.rsplit("/", 1)[-1]
    det = "package_manager"
    facts.note_file(det)

    # Lockfile presence for every recognized manifest.
    manifests = [p for p in _MANIFEST_LOCKFILES if (repo / p).is_file()]
    # Only count manifests at repo root or one level deep (workspace
    # member manifests are covered by their own lockfile anyway).
    if base in _MANIFEST_LOCKFILES and rel.count("/") <= 1:
        eco, lockfiles = _MANIFEST_LOCKFILES[base]
        if not any((repo / lf).is_file() for lf in lockfiles):
            facts.add(det, "package_manager", "manifest-without-lockfile",
                      "risk", "observed", rel, 1,
                      f"{base} present but none of {', '.join(lockfiles)} "
                      "found -- dependency versions are not pinned to a "
                      "resolved lockfile.", "")
    for lock in ("package-lock.json", "pnpm-lock.yaml", "yarn.lock",
                 "bun.lock", "bun.lockb", "go.sum", "Cargo.lock",
                 "Gemfile.lock", "composer.lock", "Pipfile.lock",
                 "poetry.lock", "uv.lock"):
        if rel == lock:
            facts.add(det, "package_manager", "lockfile-present",
                      "control", "observed", rel, 1,
                      "Lockfile present -- resolved dependency versions "
                      "are pinned.", "")

    # pnpm/npm script-execution controls.
    if base == "package.json":
        if '"onlyBuiltDependencies"' in text or "'onlyBuiltDependencies'" in text:
            facts.add(det, "package_manager", "only-built-dependencies",
                      "control", "observed", rel, 1,
                      "onlyBuiltDependencies restricts which "
                      "dependencies may run install scripts.", "")
        if '"overrides"' in text or '"resolutions"' in text:
            facts.add(det, "package_manager", "dependency-overrides",
                      "control", "observed", rel, 1,
                      "Dependency overrides/resolutions pin transitive "
                      "versions explicitly.", "")
    if base == ".npmrc":
        if re.search(r"(?im)^\s*ignore-scripts\s*=\s*true", text):
            facts.add(det, "package_manager", "npmrc-ignore-scripts",
                      "control", "observed", rel, 1,
                      ".npmrc sets ignore-scripts -- dependency "
                      "lifecycle scripts are disabled.", "")
    if base in ("pnpm-workspace.yaml", "pnpm-workspace.yml"):
        if re.search(r"(?im)^\s*onlyBuiltDependencies\s*:", text):
            facts.add(det, "package_manager", "only-built-dependencies",
                      "control", "observed", rel, 1,
                      "pnpm-workspace.yaml restricts install-script "
                      "execution via onlyBuiltDependencies.", "")
        if re.search(r"(?im)^\s*overrides\s*:", text):
            facts.add(det, "package_manager", "dependency-overrides",
                      "control", "observed", rel, 1,
                      "pnpm-workspace.yaml carries dependency overrides.",
                      "")
    if base == "Cargo.toml" and re.search(r"(?m)^\s*\[patch", text):
        facts.add(det, "package_manager", "dependency-overrides",
                  "control", "observed", rel, 1,
                  "Cargo.toml [patch] section overrides dependency "
                  "sources explicitly.", "")


def _is_template_value(value: str) -> bool:
    """True when an env value is a documentation placeholder rather than
    an assignable literal: empty, ``<...>``, ``${...}``, ``your-*``,
    ``xxx``, mask chars, or an explicit 'change me' instruction."""
    s = value.strip().strip("'\"").strip()
    if not s:
        return True
    if s.startswith("<") and s.endswith(">"):
        return True
    if "${" in s or "$(" in s:
        return True
    if re.match(r"(?i)^(your|insert|enter|replace|put|add|example|sample|"
                r"placeholder|dummy|fake|redacted|todo|fixme|"
                r"changeme[-_ ]?here|change[-_ ]?me[-_ ]?in[-_ ]?production)",
                s):
        return True
    if re.fullmatch(r"[xX*#.\-\s]+", s):
        return True
    return False


def _det_env_example(rel: str, lines: list[str], facts: _Facts,
                     declared: dict) -> None:
    det = "env_hygiene"
    facts.note_file(det)
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        m = _DOTENV_LINE_RE.match(line)
        if not m:
            continue
        name, raw_value = m.group(1), m.group(2)
        if not _ENV_NAME_RE.match(name):
            continue
        value = raw_value.strip().strip("'\"").strip()
        declared[name] = (rel, idx, value)
        if not value or _is_template_value(value):
            continue
        if _SECRET_NAME_RE.search(name):
            facts.add(det, "env_hygiene", "weak-default-secret",
                      "risk", "observed", rel, idx,
                      f"Secret-shaped variable {name} carries an assignable "
                      "literal default -- if this file is copied to a real "
                      ".env the credential ships as-is.",
                      f"{name}={mask_value(value)}")
        if ((_INSECURE_NAME_RE.search(name)
                and _INSECURE_VALUE_RE.match(value))
                or (_INSECURE_NAME2_RE.search(name)
                    and _INSECURE_VALUE2_RE.match(value))):
            facts.add(det, "env_hygiene", "insecure-mode-default",
                      "risk", "observed", rel, idx,
                      f"{name}={value} disables or weakens a security "
                      "control by default.", f"{name}={value}")


def _det_source(rel: str, lines: list[str], text: str,
                facts: _Facts) -> None:
    """Cross-cutting source detectors: TLS-disable literals,
    framework hardening signals, bounded-state heuristics."""
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith(("//", "/*", "*", "#")):
            continue
        for rx in _TLS_DISABLE_RES:
            if rx.search(line):
                facts.add("tls_config", "data_protection",
                          "tls-verification-disabled", "risk", "observed",
                          rel, idx,
                          "TLS/certificate verification is explicitly "
                          "disabled at this site.", line.strip()[:200])
                break

    det = "framework_hardening"
    is_server = bool(_SERVER_HINT_RE.search(text))
    auth_path = bool(_AUTH_PATH_RE.search(rel))
    if is_server:
        facts.note_file(det)
        if _WS_RE.search(text):
            if _MAXPAYLOAD_RE.search(text):
                facts.add(det, "framework_hardening",
                          "websocket-maxpayload-configured", "control",
                          "observed", rel, 1,
                          "maxPayload configured for the websocket "
                          "endpoint.", "")
            else:
                ws_line = next(
                    (i for i, l in enumerate(lines, start=1)
                     if _WS_RE.search(l)), 1)
                facts.add(det, "framework_hardening",
                          "websocket-without-maxpayload", "risk",
                          "candidate", rel, ws_line,
                          "Websocket endpoint registered with no "
                          "maxPayload option in this file -- the "
                          "transport default (ws: 100 MiB/frame) "
                          "applies unless set elsewhere.", "")
        if _BODY_PARSER_RE.search(text):
            if _BODY_LIMIT_RE.search(text):
                facts.add(det, "framework_hardening",
                          "body-limit-configured", "control", "observed",
                          rel, 1, "A body-size limit option is present.",
                          "")
            else:
                facts.add(det, "framework_hardening",
                          "body-parser-without-limit", "risk",
                          "candidate", rel, 1,
                          "Body parser registered with no explicit size "
                          "limit in this file -- framework defaults "
                          "apply (often ~100kb-1mb, verify).", "")
        if _HEADERS_RE.search(text):
            facts.add(det, "framework_hardening",
                      "security-headers-observed", "control", "observed",
                      rel, 1,
                      "Security-header mechanism (helmet/CSP/frame/"
                      "transport headers) referenced in this file.", "")
        else:
            facts.add(det, "framework_hardening",
                      "security-headers-not-observed", "risk",
                      "candidate", rel, 1,
                      "No helmet/CSP/security-header reference in this "
                      "server file -- headers may be set in middleware "
                      "or edge layer instead; verify before treating "
                      "as a gap.", "")
        if _CORS_RE.search(text):
            for idx, line in enumerate(lines, start=1):
                if _CORS_RISK_RE.search(line):
                    facts.add(det, "framework_hardening",
                              "permissive-cors", "risk", "observed",
                              rel, idx,
                              "CORS configured to reflect any origin or "
                              "wildcard -- combined with credentials "
                              "this enables cross-site reads.",
                              line.strip()[:200])
                    break
    if _ROUTE_RE.search(text) and (
            auth_path or _AUTH_ROUTE_LITERAL_RE.search(text)):
        facts.note_file("auth_route_limits")
        if _RATE_LIMIT_RE.search(text):
            facts.add("auth_route_limits", "framework_hardening",
                      "rate-limit-on-auth-route", "control", "observed",
                      rel, 1,
                      "Rate-limit/throttle mechanism referenced in an "
                      "auth-shaped route file.", "")
        else:
            facts.add("auth_route_limits", "framework_hardening",
                      "auth-route-without-rate-limit", "risk",
                      "candidate", rel, 1,
                      "Auth-shaped route file shows no rate-limit/"
                      "throttle reference -- the limiter may live in "
                      "shared middleware; verify the chain before "
                      "treating as a gap.", "")

    det = "bounded_state"
    if (_STATE_PATH_RE.search(rel) and _STATE_WORD_RE.search(text)
            and _STATE_STORE_RE.search(text)
            and not _STATE_LIFECYCLE_RE.search(text)):
        facts.note_file(det)
        sm = _STATE_STORE_RE.search(text)
        line_no = text[:sm.start()].count("\n") + 1 if sm else 1
        facts.add(det, "bounded_state", "unbounded-state-store",
                  "risk", "candidate", rel, line_no,
                  "In-memory Map/Set in an auth/session/state path with "
                  "no TTL/eviction/sweep keyword in the same file -- "
                  "entries may accumulate for the process lifetime "
                  "(stateStore-no-expiry class).", "")


# ---------------------------------------------------------------------------
# Driver
# ---------------------------------------------------------------------------

def _dead_env_facts(declared: dict, referenced: set, assigned: set,
                    facts: _Facts) -> None:
    """Env-example vars with no code or deployment-config reference."""
    det = "env_hygiene"
    emitted = 0
    for name in sorted(declared):
        if emitted >= _MAX_DEAD_ENV_FACTS:
            break
        if name in referenced or name in assigned:
            continue
        if name in _PLATFORM_ENV_VARS:
            continue
        rel, line, _value = declared[name]
        if facts.add(det, "env_hygiene", "dead-env-var", "risk",
                     "candidate", rel, line,
                     f"{name} is declared in an env example but no "
                     "env-access pattern, compose environment entry, "
                     "Dockerfile ENV/ARG or k8s env name references it "
                     "-- possibly dead config, possibly consumed "
                     "implicitly by a framework; verify before "
                     "removing.", ""):
            emitted += 1


def _collect_env_references(rel: str, text: str,
                            referenced: set, assigned: set) -> None:
    for rx in _ENV_ACCESS_RES:
        for m in rx.finditer(text):
            name = m.group(1)
            if name and name not in _PLATFORM_ENV_VARS:
                referenced.add(name)
    # Compose environment keys, Dockerfile ENV/ARG, k8s env names count
    # as deployment-side references.
    if _COMPOSE_RE.search(rel) or _DOCKERFILE_RE.search(rel) \
            or rel.endswith((".yaml", ".yml")):
        for m in _COMPOSE_ENV_LINE_RE.finditer(text):
            name = m.group(1)
            if name:
                assigned.add(name)
        for m in _K8S_ENV_NAME_RE.finditer(text):
            if m.group(1):
                assigned.add(m.group(1))
    if _DOCKERFILE_RE.search(rel):
        for m in re.finditer(r"(?m)^\s*(?:ENV|ARG)\s+([A-Z_][A-Z0-9_]*)",
                             text):
            assigned.add(m.group(1))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--repo", required=True)
    ap.add_argument("--work-dir", required=True)
    ap.add_argument("--max-file-bytes", type=int,
                    default=DEFAULT_MAX_FILE_BYTES)
    ap.add_argument("--max-facts", type=int, default=DEFAULT_MAX_FACTS)
    ap.add_argument("--no-max-facts", action="store_true",
                    help="emit every fact found (the driver's --full run "
                         "passes this); --max-file-bytes and the per-signal "
                         "dedup bound still apply")
    args = ap.parse_args(argv)

    repo = Path(args.repo).expanduser().resolve()
    work_dir = Path(args.work_dir).expanduser().resolve()
    if not repo.is_dir():
        print(f"scan_hygiene.py: repo not found: {repo}", file=sys.stderr)
        return 2
    work_dir.mkdir(parents=True, exist_ok=True)

    max_facts = None if args.no_max_facts else args.max_facts
    facts = _Facts(max_facts)
    declared_env: dict[str, tuple[str, int, str]] = {}
    referenced_env: set[str] = set()
    assigned_env: set[str] = set()
    files_considered = files_scanned = files_skipped = 0

    repo_files = sorted(_iter_repo_files(repo),
                        key=lambda p: str(p.relative_to(repo)).replace(
                            os.sep, "/"))
    present_names = {p.name for p in repo_files}

    for path in repo_files:
        rel = str(path.relative_to(repo)).replace(os.sep, "/")
        base = rel.rsplit("/", 1)[-1]
        files_considered += 1
        if _NEVER_READ_RE.search(base) or _is_real_env_file(base):
            files_skipped += 1
            continue
        text = _read_text(path, args.max_file_bytes)
        if text is None:
            files_skipped += 1
            continue
        files_scanned += 1
        lines = text.splitlines()

        # Env-reference collection runs on every readable file.
        _collect_env_references(rel, text, referenced_env, assigned_env)

        try:
            if _is_env_example(rel):
                _det_env_example(rel, lines, facts, declared_env)
            else:
                if _CI_PATH_RE.search(rel):
                    _det_ci_cd(rel, lines, text, facts)
                if _DOCKERFILE_RE.search(rel):
                    _det_dockerfile(rel, lines, text, facts)
                if _COMPOSE_RE.search(rel):
                    _det_compose(rel, lines, text, facts)
                if base in _MANIFEST_LOCKFILES or base in (
                        "package.json", ".npmrc", "pnpm-workspace.yaml",
                        "pnpm-workspace.yml", "Cargo.toml"):
                    _det_package_manager(repo, rel, text, facts)
                _det_source(rel, lines, text, facts)
        except Exception:
            # A detector bug must never abort the scan -- the file is
            # simply absent from this detector's coverage.
            continue

    _dead_env_facts(declared_env, referenced_env, assigned_env, facts)

    facts.items.sort(key=lambda f: (
        f["category"], f["signal"], f["path"], f["line"], f["detail"]))

    output = {
        "schema_version": SCHEMA_VERSION,
        "repo_path": str(repo),
        "generated_at": datetime.now(timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"),
        "commit_sha": _git_head(repo),
        "facts": facts.items,
        "coverage": {
            "files_considered": files_considered,
            "files_scanned": files_scanned,
            "files_skipped_unreadable_or_sensitive": files_skipped,
            "facts_total": len(facts.items),
            "facts_truncated": (
                max_facts is not None and len(facts.items) >= max_facts),
            "max_facts": max_facts,
            "per_detector": facts.per_detector,
            "env_example_vars_declared": len(declared_env),
            "env_vars_referenced": len(referenced_env),
            "env_vars_assigned": len(assigned_env),
            "notes": [
                "Facts are signals, not findings -- discovery confirms "
                "risk facts against source and threat-model assigns "
                "defect_class/ratings.",
                "confidence='candidate' means the check is heuristic "
                "(e.g. rate limit may live in shared middleware).",
                "Real .env files, key/cert material and tfstate are "
                "never read; only *.env.example-style templates are "
                "parsed.",
            ],
        },
    }

    out_path = work_dir / "hygiene-facts.json"
    out_path.write_text(json.dumps(output, indent=2) + "\n",
                        encoding="utf-8")
    by_polarity = {"risk": 0, "control": 0}
    for f in facts.items:
        by_polarity[f["polarity"]] = by_polarity.get(f["polarity"], 0) + 1
    print(json.dumps({
        "hygiene_facts_path": str(out_path),
        "facts_total": len(facts.items),
        "risk_facts": by_polarity.get("risk", 0),
        "control_facts": by_polarity.get("control", 0),
        "files_scanned": files_scanned,
        "files_skipped": files_skipped,
    }, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
