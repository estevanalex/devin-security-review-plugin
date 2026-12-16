#!/usr/bin/env python3
"""Deterministic repo index and security fact extraction for review subagents.

Usage
-----
    scout_repo.py --repo <path> --work-dir <path>
                  [--mode full|sampled] [--max-content-scan-files <n>]

Exit codes
----------
0   succeeded; repo-index.json, repo-facts.json, arch-graph.json written.
    On a re-run against a work_dir that already has an arch-graph.json from
    a previous invocation, that prior file is preserved as
    arch-graph-previous.json before being overwritten -- see
    scripts/diff_graph.py, which compares the two to report architecture
    drift across runs.
2   hard failure -- repo does not exist, or a required git invocation failed
    (not a git repository, git not installed, permission error). Every
    failure path returns 2 through main(); no helper exits the process
    directly, so a caller can rely on this code consistently.

`--mode` (default `full`) controls ONLY the two expensive all-file content
scans (secret candidates, high-risk code patterns) -- see `build_index()`'s
docstring for the full rationale. `full` never narrows anything, matching
this script's behavior before `--mode` existed. `sampled` bounds those two
scans to `--max-content-scan-files` (default 20000) tracked files, selected
deterministically (changed files, then security-relevant categories, then
alphabetical) when the repository exceeds that count; `repo-facts.json`
records the bound applied and its selection basis in `content_scan_coverage`
so a reader can see exactly what was and was not scanned, never silently.
Categorization (`counts`, `categories`) and architecture-graph seeding are
never bounded by `--mode` -- only content-scanning is.

Runs `git ls-files` against the repository and:

1. Categorizes every tracked path into stack-agnostic buckets. The resulting
   `<work_dir>/repo-index.json` is the single source of truth for the discovery,
   DFD and threat-model subagents, so they do not have to discover the repository
   layout through ad-hoc glob/grep passes.

2. Performs a deterministic, read-only sweep over the repository content and
   writes `<work_dir>/repo-facts.json`. This contains the security-relevant
   facts the subagents should reason about (secret candidates, package-source
   credentials, unpinned dependencies, IaC exposure keys, MFE boundaries,
   runtime security settings, API contracts, large/binary files, etc.).

Categories are intentionally coarse-grained and detection is conservative:
if a path could belong to more than one bucket, it is placed in the most
specific one. Every path appears in the `files` list; category lists contain
only the subset that matched. The `counts` object gives the size of each
category, and `truncated` flags any category that was sampled to keep the
JSON compact.

All content extraction is stdlib-only, read-only, and does not execute any
code from the target repository or access the network.
"""

import argparse
import base64
import binascii
import json
import math
import os
import posixpath
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path


# ---------------------------------------------------------------------------
# File categories
# ---------------------------------------------------------------------------

# Categories are ordered so a more specific pattern wins over a generic one.
CATEGORY_PATTERNS: dict[str, list[str]] = {
    # Container and deployment artifacts
    "container_files": [
        r"(^|/)Dockerfile[^/]*$",
        r"(^|/)Containerfile[^/]*$",
    ],
    "compose_files": [
        r"(^|/)docker-compose[^/]*\.ya?ml$",
        r"(^|/)compose[^/]*\.ya?ml$",
    ],
    "ci_cd_files": [
        r"(^|/)\.github/workflows/",
        r"(^|/)azure-pipelines[^/]*\.ya?ml$",
        r"(^|/)\.gitlab-ci\.yml$",
        r"(^|/)Jenkinsfile[^/]*$",
        r"(^|/)\.travis\.yml$",
        r"(^|/)appveyor\.yml$",
        r"(^|/)cloudbuild\.ya?ml$",
    ],
    "iac_files": [
        r"(^|/)[^/]+\.tf$",
        r"(^|/)[^/]+\.tfvars$",
        r"(^|/)[^/]+\.bicep$",
        r"(^|/)Pulumi\.ya?ml$",
        r"(^|/)azuredeploy[^/]*\.json$",
        r"(^|/)[^/]*template[^/]*\.json$",
    ],
    # Package and dependency manifests
    "dotnet_solutions": [
        r"(^|/)[^/]+\.sln$",
    ],
    "dotnet_projects": [
        r"(^|/)[^/]+\.csproj$",
        r"(^|/)[^/]+\.vbproj$",
        r"(^|/)[^/]+\.fsproj$",
    ],
    "build_property_files": [
        r"(^|/)[^/]*\.Build\.props$",
        r"(^|/)Directory\.Packages\.props$",
        r"(^|/)[^/]*\.targets$",
    ],
    "package_source_credentials": [
        r"(^|/)NuGet\.config$",
        r"(^|/)packages\.config$",
        r"(^|/)\.npmrc$",
        r"(^|/)pip\.conf$",
        r"(^|/)settings\.xml$",
        r"(^|/)\.pypirc$",
    ],
    "lockfiles": [
        r"(^|/)package-lock\.json$",
        r"(^|/)yarn\.lock$",
        r"(^|/)pnpm-lock\.yaml$",
        r"(^|/)go\.sum$",
        r"(^|/)Cargo\.lock$",
        r"(^|/)Pipfile\.lock$",
        r"(^|/)poetry\.lock$",
        r"(^|/)packages\.lock\.json$",
        r"(^|/)uv\.lock$",
        r"(^|/)gradle\.lockfile$",
        r"(^|/)composer\.lock$",
        r"(^|/)Gemfile\.lock$",
    ],
    "node_package_manifests": [
        r"(^|/)package\.json$",
    ],
    "python_requirements": [
        r"(^|/)requirements[^/]*\.txt$",
        r"(^|/)Pipfile$",
        r"(^|/)pyproject\.toml$",
        r"(^|/)setup\.py$",
    ],
    "java_maven": [
        r"(^|/)pom\.xml$",
    ],
    "go_mod": [
        r"(^|/)go\.mod$",
    ],
    "rust_cargo": [
        r"(^|/)Cargo\.toml$",
    ],
    "php_composer": [
        r"(^|/)composer\.json$",
    ],
    "ruby_gem": [
        r"(^|/)Gemfile$",
    ],
    # Configuration and environment
    "env_files": [
        r"(^|/)\.env[^/]*$",
    ],
    "app_config_files": [
        r"(^|/)appsettings[^/]*\.json$",
        r"(^|/)application[^/]*\.ya?ml$",
        r"(^|/)web\.config$",
        r"(^|/)app\.config$",
    ],
    "config_directories": [
        r"(^|/)config/[^/]+\.(json|ya?ml)$",
    ],
    # Schema and data
    "schemas": [
        r"(^|/)schemas/",
        r"(^|/)migrations/[^/]+\.sql$",
        r"(^|/)[^/]*schema[^/]*\.sql$",
        r"\.sql$",
    ],
    # Test projects and files
    "test_projects": [
        r"(^|/)[^/]*[Tt]ests?[^/]*\.csproj$",
        r"(^|/)test(s)?/[^/]+\.csproj$",
        r"(^|/)[^/]+\.test\.[^/]+$",
        r"(^|/)[^/]+\.spec\.[^/]+$",
        r"(^|/)__tests__/",
        r"(^|/)test(s)?/[^/]+\.(cs|ts|js|tsx|jsx|py)$",
    ],
    # Documentation and runbooks (declared-exposure docs are a subset)
    "docs_and_runbooks": [
        r"(^|/)README[^/]*\.md$",
        r"(^|/)docs/.+\.md$",
        r"(^|/)runbook[^/]*$",
        r"(^|/)adr/.+\.md$",
        r"(^|/)MFE_INTEGRATION[^/]*\.md$",
        r"(^|/)DESIGN[^/]*\.md$",
        r"(^|/)ARCHITECTURE[^/]*\.md$",
    ],
    "security_notes": [
        r"(^|/)SECURITY[^/]*\.md$",
        r"(^|/)AGENTS[^/]*\.md$",
        r"(^|/)SECURITY_FIXES[^/]*\.md$",
    ],
    # Scripts (deployment, build, operational)
    "scripts": [
        r"(^|/)[^/]+\.(sh|ps1|bat|cmd)$",
        r"(^|/)scripts/[^/]+\.(sh|ps1|bat|cmd)$",
        r"(^|/)deploy/[^/]+\.(sh|ps1|bat|cmd)$",
    ],
    # Security-relevant material by name/path
    "sensitive_material_files": [
        r"(^|/)\.env[^/]*$",
        r"(^|/)\.env\.[^/]+$",
        r"(^|/)\.htpasswd$",
        r"(^|/)\.netrc$",
        r"(^|/)\.pgpass$",
        r"(^|/)id_rsa[^/]*$",
        r"(^|/)id_ed25519[^/]*$",
        r"(^|/)id_ecdsa[^/]*$",
        r"(^|/)\.aws/credentials$",
        r"(^|/)\.azure/credentials$",
        r"(^|/)\.kube/config$",
        r"(^|/)credentials\.json$",
        r"(^|/)service-account[^/]*\.json$",
        r"(^|/)[^/]*\.(pem|key|pfx|p12|jks|keystore|mobileprovision|provisionprofile)$",
        r"(^|/)[^/]*\.tfstate(\.backup)?$",
        r"(^|/)[^/]*\.tfvars$",
    ],
    # Route and handler files - entry points for DFD tracing
    "route_and_handler_files": [
        r"(^|/)[^/]*[Cc]ontroller[^/]*\.(cs|java|kt|ts|js)$",
        r"(^|/)routes?/[^/]+$",
        r"(^|/)handlers?/[^/]+$",
        r"(^|/)pages/api/[^/]+$",
        r"(^|/)api/[^/]+$",
        r"(^|/)src/app/[^/]+/[^/]+/(page|layout|route|api)/[^/]+$",
        r"(^|/)src/app/[^/]+/route\.(ts|js|tsx|jsx)$",
    ],
    # Auth and middleware files
    "auth_and_middleware_files": [
        r"(^|/)[^/]*[Aa]uth[^/]*\.(cs|ts|js|java|kt|py|go)$",
        r"(^|/)[^/]*[Mm]iddleware[^/]*\.(cs|ts|js|java|kt|py|go)$",
        r"(^|/)[^/]*[Gg]uard[^/]*\.(cs|ts|js|java|kt|py|go)$",
        r"(^|/)[^/]*[Pp]olicy[^/]*\.(cs|ts|js|java|kt|py|go)$",
        r"(^|/)middleware/[^/]+$",
        r"(^|/)auth/[^/]+$",
        r"(^|/)security/[^/]+$",
    ],
    # Runtime and framework configuration with security implications
    "runtime_config_files": [
        r"(^|/)next\.config\.[^/]+$",
        r"(^|/)vite\.config\.[^/]+$",
        r"(^|/)webpack\.config\.[^/]+$",
        r"(^|/)rspack\.config\.[^/]+$",
        r"(^|/)nuxt\.config\.[^/]+$",
        r"(^|/)remix\.config\.[^/]+$",
        r"(^|/)astro\.config\.[^/]+$",
        r"(^|/)svelte\.config\.[^/]+$",
        r"(^|/)tsconfig\.[^/]+$",
        r"(^|/)jsconfig\.[^/]+$",
        r"(^|/)nginx\.conf$",
        r"(^|/)[Cc]addyfile$",
        r"(^|/)[^/]*vite\.[cm]?js$",
        r"(^|/)[^/]*webpack\.[cm]?js$",
    ],
    # API contracts
    "api_contract_files": [
        r"(^|/)[^/]*\.proto$",
        r"(^|/)[^/]*\.graphql$",
        r"(^|/)schema\.graphql$",
        r"(^|/)openapi[^/]*\.json$",
        r"(^|/)swagger[^/]*\.json$",
        r"(^|/)[^/]*\.wsdl$",
        r"(^|/)[^/]*\.thrift$",
        r"(^|/)[^/]*\.avsc$",
        r"(^|/)[^/]*\.avdl$",
    ],
    # Tests, mocks and fixtures - can carry hardcoded tokens and PII
    "test_and_fixture_files": [
        r"(^|/)[^/]*\.(test|spec)\.(cs|ts|js|tsx|jsx|py|go|rs|java|kt)$",
        r"(^|/)__tests__/[^/]+$",
        r"(^|/)tests?/[^/]+$",
        r"(^|/)fixtures?/[^/]+$",
        r"(^|/)mocks?/[^/]+$",
        r"(^|/)[^/]*\.mock\.[^/]+$",
        r"(^|/)[^/]*\.fixture\.[^/]+$",
    ],
    # HTTP/REST test collections
    "rest_and_http_test_files": [
        r"(^|/)[^/]*\.http$",
        r"(^|/)[^/]*\.rest$",
        r"(^|/)[^/]*\.postman_collection\.json$",
        r"(^|/)[^/]*\.bruno$",
    ],
    # Generated and build output - can leak source, maps, secrets
    "generated_and_build_output": [
        r"(^|/)dist/[^/]+$",
        r"(^|/)build/[^/]+$",
        r"(^|/)out/[^/]+$",
        r"(^|/)\.next/[^/]+$",
        r"(^|/)bin/[^/]+$",
        r"(^|/)obj/[^/]+$",
        r"(^|/)[^/]*\.min\.js$",
        r"(^|/)[^/]*\.bundle\.js$",
        r"(^|/)coverage/[^/]+$",
        r"(^|/)generated/[^/]+$",
        r"(^|/)\.svelte-kit/[^/]+$",
    ],
}

# Directories that usually host micro-frontend / module-federation modules.
MFE_PARENT_HINTS = {"mfe", "mfes", "micro-frontends", "packages", "modules", "apps", "clients"}

# File classes we never scan for secrets / high-risk patterns (they produce
# nothing but false positives or are not source code).
SKIP_CONTENT_SCAN_CATEGORIES = {
    "lockfiles",
    "generated_and_build_output",
    "rest_and_http_test_files",
    "schemas",
}

# ---------------------------------------------------------------------------
# Extraction patterns
# ---------------------------------------------------------------------------

# Canonical secret vocabulary lives in secret_mask.py — the single source
# shared with scan_history.py and the output-masking pass, so "what we
# detect" and "what we scrub" can never drift apart.
from secret_mask import SECRET_PATTERNS, mask_value as _mask_value  # noqa: E402

REFERENCE_SIGNALS = re.compile(
    r"(?i)("
    r"os\.environ|"
    r"process\.env|"
    r"Environment\.GetEnvironmentVariable|"
    r"secrets\.\w+|"
    r"\$\{\w+\}|"
    r"\{\{\s*secrets\.\w+\s*\}\}|"
    r"@Microsoft\.KeyVault|"
    r"#SECRET\{|"
    r"KeyVault|"
    r"vault|"
    r"arn:aws:secretsmanager"
    r")"
)

IAC_EXPOSURE_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("public_access", re.compile(r"(?i)(public_access|public_access_enabled|publicNetworkAccess|publicly_accessible|public_ip|publish|publicRead)\s*[:=]\s*[^\n#]{0,40}")),
    ("allow_insecure", re.compile(r"(?i)(allow_insecure|allow_plaintext|disable_ssl|tls_disabled|https_only\s*=\s*false|ssl_enforcement\s*=\s*false|enable_https_traffic_only\s*=\s*false|min_tls_version\s*=\s*['\"]?(1\.0|1\.1))")),
    ("anonymous_auth", re.compile(r"(?i)(anonymous[_\-]?auth|allow_anonymous|anonymousAuthenticationEnabled)\s*[:=]\s*[^\n#]{0,40}")),
    ("ingress", re.compile(r"(?i)(ingress\s*\{|ingress\s*=|ingress\s*:\s*[^\n#]{0,80})")),
    ("cors_wide", re.compile(r"(?i)(cors\s*\{|allowed_origins\s*[:=]\s*\[?\s*['\"]\*['\"])")),
    ("network_open", re.compile(r"(?i)(0\.0\.0\.0/0|internet|['\"]?any['\"]?\s*#\s*any)")),
]

RUNTIME_SECURITY_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("headers", re.compile(r"(?i)(headers\s*[:=]|securityHeaders|helmet|contentSecurityPolicy|X-Frame-Options|X-Content-Type-Options|Strict-Transport-Security)")),
    ("cors", re.compile(r"(?i)(cors\s*[:=]|Access-Control-Allow-Origin\s*:\s*\*|withCredentials)")),
    ("https_tls", re.compile(r"(?i)(https\s*[:=]|rejectUnauthorized\s*[:=]\s*false|InsecureSkipVerify|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*0|minVersion\s*[:=]\s*['\"]?(TLSv1\.0|TLSv1\.1))")),
    ("proxy", re.compile(r"(?i)(proxy\s*[:=]|proxyTable|rewrites?|assetPrefix|publicPath)")),
    ("dev_server", re.compile(r"(?i)(devServer|allowedHosts\s*[:=]\s*['\"]all|host\s*[:=]\s*['\"]0\.0\.0\.0|strictPort)")),
    ("dangerous_defaults", re.compile(r"(?i)(dangerouslyAllowSVG|dangerouslySetInnerHTML|__html|allowScripts|allowSameOrigin)")),
]

HIGH_RISK_CODE_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("eval_exec", re.compile(r"(?i)(\beval\s*\(|\bexec\s*\(|new\s+Function\s*\()")),
    ("type_from_input", re.compile(r"(?i)(Type\.GetType|JObject\.ToObject|ObjectMapper\.readValue|JsonConvert\.DeserializeObject\s*\(.*Type)")),
    ("insecure_deserialisation", re.compile(r"(?i)(ObjectInputStream|pickle\.loads|yaml\.load\s*\(|UnsafeDeserialize|BinaryFormatter)")),
    ("disabled_validation", re.compile(r"(?i)(ValidateAudience\s*=\s*false|InsecureSkipVerify|rejectUnauthorized\s*:\s*false|verify\s*=\s*False|Verify\s*=\s*false|requireSSL\s*=\s*false)")),
    ("sql_concat", re.compile(r"(?i)(\$\s*['\"].*SELECT|\.format\(.*SELECT|sql\s*\+\s*[^\n]{0,80}request|\+\s*['\"].*FROM)")),
]

# Container build-stage parsing for extract_dockerfiles_missing_user().
# Dockerfile instructions are case-insensitive; stage boundaries and USER
# directives are line-anchored so `# USER app` comments never count.
_DOCKERFILE_STAGE_BOUNDARY_RE = re.compile(r"^\s*FROM\s+\S", re.M | re.I)
_DOCKERFILE_USER_RE = re.compile(r"^\s*USER\s+\S", re.M | re.I)

# Proxy-header / proxy-trust presence signals for extract_proxy_headers().
# `forwarded` deliberately requires 'Forwarded' NOT preceded by '-' or a word
# char so `X-Forwarded-For` does not double-count under two keys; it still
# catches the RFC 7239 `Forwarded:` header and Traefik's forwardedHeaders /
# forwardedAllowIps camelCase options.
PROXY_HEADER_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("x_forwarded_for", re.compile(r"(?i)x[-_]forwarded[-_]for|\bforwardfor\b")),
    ("x_real_ip", re.compile(r"(?i)x[-_]real[-_]ip")),
    ("forwarded", re.compile(r"(?i)(?<![-\w])forwarded")),
    ("trusted_proxies", re.compile(r"(?i)trusted[_-]?prox(y|ies)\b|trusted[_-]?ips?\b")),
    ("proxy_protocol", re.compile(r"(?i)proxy[\s_-]*protocol|send[-_]?proxy\b|accept[-_]?proxy\b")),
]

# Bounded file set for extract_proxy_headers(): config-shaped categories
# plus the code categories where proxy-header trust is typically wired
# (auth/middleware, route handlers). Everything else is reached through the
# filename hint below -- the extractor never does an all-file content scan.
PROXY_HEADER_SCAN_CATEGORIES: tuple[str, ...] = (
    "runtime_config_files", "app_config_files", "config_directories",
    "container_files", "compose_files", "iac_files", "ci_cd_files",
    "auth_and_middleware_files", "route_and_handler_files",
)

# Line-level defect patterns for extract_defect_patterns(): one `pattern`
# discriminator per regex, emitted as {file, line, pattern, context}. These
# are the cheap line-scoped signatures; file-level absence checks (a call
# site whose *file* never names a compensating bound) live in
# DEFECT_FILE_PATTERNS below.
DEFECT_LINE_PATTERNS: list[tuple[str, re.Pattern]] = [
    # Security checks applied to the raw, unnormalized request URL rather
    # than a resolved route object (prefix-match bypass class).
    ("raw-url-check", re.compile(
        r"\b(req|request|ctx)\.raw\.(url|querystring)\b|\brawUrl\b|\boriginalUrl\b")),
    # URL/host derived from the request's Host header or declared protocol
    # instead of a configured public base URL (Host-header poisoning class).
    ("host-header-derivation", re.compile(
        r"\b(req|request|ctx)\s*\.\s*(protocol|hostname)\b"
        r"|\b(req|request|ctx)\s*\.\s*headers\s*\.\s*(host|\[['\"]host['\"]\])"
        r"|\bx-forwarded-(host|proto)\b")),
    # Secret resolution that falls back to an arbitrary positional value of
    # an object/map -- the first value may not be the intended credential.
    ("arbitrary-secret-fallback", re.compile(
        r"(\?\?|\|\|)\s*Object\.values|Object\.values\s*\([^)]*\)\s*\[\s*0\s*\]"
        r"|\blist\s*\(\s*\w+\.values\s*\(\s*\)\s*\)\s*\[\s*0\s*\]")),
]

# `env_file:` is a YAML-shaped signature (compose files), not a code
# signature -- it is checked separately, only against .yml/.yaml paths.
_ENV_INHERITANCE_RE = re.compile(r"^\s*env_file\s*:")

# Code-file extensions the line/file defect patterns run against. Docs,
# specs, and markdown are excluded -- a `resp.json()` inside a skills
# README or a plan document is prose, not a defect, and it flooded the
# ledger in testing (hundreds of rows).
_DEFECT_CODE_RE = re.compile(
    r"\.(ts|tsx|js|jsx|mjs|cjs|mts|cts|py|go|rs|java|kt|kts|rb|php|cs|"
    r"sh|bash|zsh|ps1|pl|c|cc|cpp|h|hpp|swift|scala|lua|dart|ex|exs|erl|"
    r"hrl|vue|svelte)$", re.IGNORECASE)

# Test/fixture/mock paths are excluded from defect-pattern scanning: a
# `setTimeout` or `resp.json()` in a spec or mock server is harness
# mechanics, not a production defect -- scanning them buried the signal
# (unclamped-remote-knob was 10 real rows under 60 test rows).
_DEFECT_TEST_PATH_RE = re.compile(
    r"(?i)(^|/)(test|tests|__tests__|e2e|spec|fixtures?|mocks?|testdata)(/|$)"
    r"|\.(test|spec)\.[a-z0-9]+$")

# File-level absence patterns: (key, site_regex, bound_regex). Every line
# matching site_regex is flagged when the FILE contains no bound_regex hit
# -- the site is there but no compensating bound exists anywhere in it.
DEFECT_FILE_PATTERNS: list[tuple[str, re.Pattern, re.Pattern]] = [
    # fetch/exec/http calls in a file with no timeout/abort mechanism at all.
    ("missing-timeout",
     re.compile(r"\b(fetch|axios\.(get|post|put|delete|patch|request)|execFile?|spawn|spawnSync|http\.(get|post|request)|requests\.(get|post|put|delete|head|request)|subprocess\.(run|call|Popen|check_output)|urlopen)\s*\("),
     re.compile(r"(?i)(AbortSignal|AbortController|signal\s*[:=]|timeout|deadline|killSignal|connectTimeout|requestTimeout|maxBuffer|ctx\.WithTimeout|context\.WithTimeout)")),
    # Reading a response body into memory in a file with no size bound:
    # resp.json()/.text()/.arrayBuffer()/.blob(), requests' .content/.text,
    # Go's io.ReadAll on an http response. Deliberately NOT `res.`/`r.` --
    # `res.json(payload)` in Express/Fastify *sends* a response, it does
    # not buffer a remote body. The bound is size-specific on purpose: a
    # file carrying only a timeout still buffers the whole remote body.
    ("unbounded-io",
     re.compile(
         r"\b(resp|response|stream)\s*\.\s*(json|text|arrayBuffer|blob|content|body|read)\s*\("
         r"|\bio\.ReadAll\s*\(|\bioutil\.ReadAll\s*\("
         r"|\b(resp|response)\s*\.\s*(content|text|data)\b"),
     re.compile(r"(?i)(bodyLimit|payloadLimit|maxPayload|maxBody|"
                r"maxBuffer|maxBytes|maxSize|sizeLimit|maxContentLength|"
                r"content-length|contentLength|content_length)")),
    # WebSocket accept/connect code with no frame/payload bound.
    ("ws-unbounded-frame",
     re.compile(r"(?i)(new\s+(WebSocket|WS)\s*\(|websocket\.(register|upgrade|listen)|WebSocketServer|fastify-websocket|@fastify/websocket|websockets\.serve)"),
     re.compile(r"(?i)(maxPayload|max_payload|maxFrame|frame.{0,12}(limit|cap|size)|payload.{0,12}(limit|cap|size)|maxMessage|message.{0,12}(size|limit))")),
    # Route registrations in a file with no rate-limiting marker at all.
    # Files that brake only SOME routes are handled procedurally below
    # (a per-registration window check), not by this file-level rule.
    ("unbraked-route",
     re.compile(r"\b(server|app|fastify|router|route|self)\s*\.\s*(get|post|put|patch|delete|all|route)\s*\(\s*['\"`]"),
     re.compile(r"(?i)(rateLimit|rate_limit|rate-limit|throttle|Limiter|bucket|requestsPerMinute|windowMs|max.{0,10}requests|limiter)")),
    # Timer cadences set in a file with no clamp at all: a peer-supplied
    # interval (e.g. a hub-advertised heartbeatIntervalMs) or a config
    # delay adopted verbatim is an unclamped remote knob -- the delay can
    # sit several lines from the call, so a same-line check misses it.
    ("unclamped-remote-knob",
     re.compile(r"\bset(Interval|Timeout)\s*\("),
     re.compile(r"(?i)(Math\.(min|max)\s*\(|clamp)")),
    # URL parsing/validation code that never inspects userinfo fields --
    # a validator accepting `user:pass@host` URLs silently embeds creds.
    # Only actual parse sites count -- a file that merely *mentions* a
    # URL validator isn't a parsing boundary.
    ("url-userinfo-unchecked",
     re.compile(r"\bnew URL\s*\(|url\.parse\s*\(|urlparse|urllib\.parse"),
     re.compile(r"(?i)(\.username\b|\.password\b|userinfo|user_info|user:pass)")),
]

# Directories whose contents are served/published rather than just stored:
# a binary here (screenshots, PDFs, archives) renders or downloads to
# readers, so PII or credential hints inside it cross a display boundary.
_PUBLISHED_BINARY_DIR_RE = re.compile(
    r"(?i)(^|/)(docs?|docs-site|documentation|website|site|public|static|assets|resources|screenshots?|images?|img|media)(/|$)")

# A package.json without a `lint` script inside a repo that has lint
# configuration: any glob-scoped lint gate silently skips the package --
# the dead-gate shape (a declared control with no enforcement path).
def _lint_config_present(files: list[str]) -> bool:
    for rel in files:
        name = Path(rel).name.lower()
        if name.startswith((".eslintrc", "eslint.config", "biome.json",
                            "biome.jsonc", "tslint.json", ".pylintrc",
                            "ruff.toml", ".rubocop")):
            return True
    return False


def extract_defect_patterns(repo: Path, files: list[str], scan_files: list[str],
                            categories: dict[str, list[str]],
                            category_map: dict[str, str],
                            large_or_binary_files: list[dict] | None = None) -> list[dict]:
    """Emit `defect_patterns` -- the recall-gap signal class.

    One signal class, one shape ({file, line, pattern, context}), with the
    `pattern` field discriminating which defect signature matched -- the
    schema stays identical to the other file:line categories, so signal_key
    and partitioning machinery need nothing new. The class exists because
    these defects are mechanically detectable (missing timeouts, unbounded
    body reads, unbraked routes, env-file inheritance, binaries sitting in
    published directories) yet kept slipping through when detection was left
    to per-group diligence: a deterministic signal plus a mandatory
    disposition row makes the miss visible rather than silent.

    Two emit styles share the class: line-level DEFECT_LINE_PATTERNS fire on
    a single line, and file-level DEFECT_FILE_PATTERNS fire on each site
    line only when the whole file lacks the pattern's compensating bound
    (the absence *is* the defect -- a file with a timeout marker somewhere
    is suppressed wholesale, which keeps this cheap rather than precise;
    the subagent adjudicates the row either way).

    Three structured checks don't fit the regex style and are emitted by
    hand: package.json files without a `lint` script while lint config
    exists in the repo (`dead-lint-script`), workflow jobs without
    `timeout-minutes` (`job-no-timeout`), and binaries under a published
    directory (`published-binary` -- this is why the screenshots-PII
    finding disappeared in one run: nothing forced an image in a served
    docs directory to be looked at).
    """
    findings: list[dict] = []

    for rel in scan_files:
        if should_skip_content_scan(rel, category_map.get(rel)):
            continue
        if _DEFECT_TEST_PATH_RE.search(rel):
            continue
        is_code = bool(_DEFECT_CODE_RE.search(rel))
        is_yaml = rel.lower().endswith((".yml", ".yaml"))
        if not (is_code or is_yaml):
            continue
        lines = read_text_lines(repo / rel, max_bytes=300_000)
        if lines is None:
            continue
        if is_yaml:
            for i, line in enumerate(lines, start=1):
                if _ENV_INHERITANCE_RE.search(line):
                    findings.append({
                        "file": rel, "line": i, "pattern": "env-inheritance",
                        "signal_key": f"env-inheritance@{rel}:{i}",
                        "context": line.strip()[:200],
                    })
        if not is_code:
            continue
        for i, line in enumerate(lines, start=1):
            for key, pattern in DEFECT_LINE_PATTERNS:
                if pattern.search(line):
                    findings.append({
                        "file": rel, "line": i, "pattern": key,
                        "signal_key": f"{key}@{rel}:{i}",
                        "context": line.strip()[:200],
                    })
        text = "\n".join(lines)
        for key, site, bound in DEFECT_FILE_PATTERNS:
            # One row per (file, pattern): the defect shape is "this file has
            # call sites and no compensating bound" -- a per-file judgment,
            # so per-site rows would only multiply ledger volume.
            unbounded_site_rows: list[tuple[int, str]] = []
            if key == "unbraked-route":
                # A file that brakes some routes still leaves the rest
                # exposed: flag each registration whose own options object
                # carries no rate-limit marker. The window runs from the
                # registration line until its parens balance (an adjacent
                # braked route must not mask an unbraked one), capped at a
                # few lines for registrations that never close cleanly.
                for i, line in enumerate(lines, start=1):
                    if not site.search(line):
                        continue
                    window_lines = [line]
                    depth = line.count("(") - line.count(")")
                    j = i
                    while depth > 0 and j < len(lines) and j < i + 8:
                        window_lines.append(lines[j])
                        depth += lines[j].count("(") - lines[j].count(")")
                        j += 1
                    if not bound.search("\n".join(window_lines)):
                        unbounded_site_rows.append((i, line))
            elif bound.search(text):
                continue
            else:
                for i, line in enumerate(lines, start=1):
                    if site.search(line):
                        unbounded_site_rows.append((i, line))
            if unbounded_site_rows:
                first_line, first_src = unbounded_site_rows[0]
                findings.append({
                    "file": rel, "line": first_line, "pattern": key,
                    "signal_key": f"{key}@{rel}",
                    "context": (
                        f"{len(unbounded_site_rows)} site(s) without a bound "
                        f"in this file; first: {first_src.strip()[:150]}"),
                })

    # Structured check: package.json files lacking a `lint` script while
    # lint configuration exists in the repo. A glob-scoped gate (eslint
    # flat config `files:` patterns, turbo `run lint`) silently skips these
    # packages -- the control is declared but never reaches them.
    if _lint_config_present(files):
        for rel in categories.get("node_package_manifests", []):
            if Path(rel).name != "package.json":
                continue
            data = read_json_safe(repo / rel)
            if not isinstance(data, dict):
                continue
            scripts = data.get("scripts")
            script_names = set(scripts) if isinstance(scripts, dict) else set()
            if not any(s == "lint" or s.startswith("lint:") for s in script_names):
                findings.append({
                    "file": rel, "line": None,
                    "pattern": "dead-lint-script",
                    "signal_key": f"dead-lint-script@{rel}",
                    "context": "package.json has no 'lint' script while lint "
                               "configuration exists in the repo -- any "
                               "glob-scoped lint gate silently skips it",
                })

    # Structured check: CI/workflow YAML files whose jobs lack
    # `timeout-minutes`. A runaway job without a wall-clock bound can burn
    # the runner pool or hold credentials checked out in memory.
    for rel in categories.get("ci_cd_files", []):
        if not rel.lower().endswith((".yml", ".yaml")):
            continue
        lines = read_text_lines(repo / rel, max_bytes=300_000)
        if lines is None:
            continue
        in_jobs = False
        job_indent = None
        job_name = None
        job_line = 0
        job_has_timeout = False
        def _flush():
            nonlocal job_has_timeout
            if job_name is not None and not job_has_timeout:
                findings.append({
                    "file": rel, "line": job_line,
                    "pattern": "job-no-timeout",
                    "signal_key": f"job-no-timeout@{rel}:{job_line}",
                    "context": f"job '{job_name}' has no timeout-minutes",
                })
        for i, line in enumerate(lines, start=1):
            stripped = line.strip()
            indent = len(line) - len(line.lstrip())
            if not stripped or stripped.startswith("#"):
                continue
            if indent == 0:
                in_jobs = stripped.rstrip(":") == "jobs"
                if not in_jobs and job_name is not None:
                    _flush()
                    job_name = None
                continue
            if not in_jobs:
                continue
            if job_indent is None and stripped.endswith(":"):
                job_indent = indent
            if indent == job_indent and stripped.endswith(":"):
                _flush()
                job_name = stripped[:-1]
                job_line = i
                job_has_timeout = False
                continue
            if job_name is not None and stripped.startswith("timeout-minutes"):
                job_has_timeout = True
        _flush()

    # Structured check: binaries under a published directory. Anything
    # rendered or downloadable by docs/site output crosses a display
    # boundary -- an unreviewed screenshot can ship live PII or credential
    # hints with zero code changes required.
    for item in large_or_binary_files or []:
        if not isinstance(item, dict):
            continue
        f = str(item.get("file") or item.get("path") or "")
        if f and _PUBLISHED_BINARY_DIR_RE.search(f):
            findings.append({
                "file": f, "line": None,
                "pattern": "published-binary",
                "signal_key": f"published-binary@{f}",
                "context": "binary file under a published directory -- "
                           "verify it carries no live PII, credential "
                           "hints, or internal data",
            })
    return findings


# Filename hints for files that carry proxy-header/proxy-trust config but
# land in no category: proxy-server configs (nginx conf.d snippets,
# haproxy/envoy/traefik/apache configs) and the common application entry
# points where forwarded-header trust is set (settings.py, config/*,
# server/app/main/startup/program/wsgi/asgi).
_PROXY_HEADER_NAME_HINT_RE = re.compile(
    r"(?i)(^|/)[^/]+\.(conf|cfg|cnf|inc|vcl)$"
    r"|(^|/)[^/]*(nginx|haproxy|envoy|traefik|httpd|apache|caddy|varnish)[^/]*$"
    r"|(^|/)(local_)?settings\.py$"
    r"|(^|/)config/[^/]+\.(py|js|jsx|ts|tsx|cs|go|java|kt|rb|php|rs)$"
    r"|(^|/)(server|app|main|startup|program|wsgi|asgi)\.(py|js|jsx|ts|tsx|cs|go|java|kt|rb|php|rs)$"
)

UNPINNED_LOCKFILE_MAP: dict[str, list[str]] = {
    "package.json": ["package-lock.json", "yarn.lock", "pnpm-lock.yaml"],
    "requirements.txt": ["uv.lock", "poetry.lock", "Pipfile.lock"],
    "pyproject.toml": ["uv.lock", "poetry.lock", "Pipfile.lock"],
    "Pipfile": ["Pipfile.lock"],
    "setup.py": ["uv.lock", "poetry.lock", "Pipfile.lock"],
    "*.csproj": ["packages.lock.json"],
    "go.mod": ["go.sum"],
    "Cargo.toml": ["Cargo.lock"],
    "composer.json": ["composer.lock"],
    "Gemfile": ["Gemfile.lock"],
    "pom.xml": ["gradle.lockfile"],  # Maven has no standard lock; gradle does
}

# AI/ML and agentic framework signals. This is the deterministic counterpart
# to the "AI/ML and agentic" fingerprint table in
# references/discovery/technology-fingerprints.md: Discovery already knows
# this vocabulary in prose, this makes scout_repo.py detect the same signals
# without depending on a model noticing them. Package names are normalized
# (lower-cased, `_` -> `-`) before comparison so `llama_index`/`llama-index`
# and similar spelling variants match a single set entry.
AI_AGENTIC_PY_PACKAGES: set[str] = {
    "langchain", "langgraph", "llama-index", "openai", "anthropic", "mcp",
    "chromadb", "pinecone-client", "weaviate-client", "qdrant-client",
    "transformers", "sentence-transformers", "autogen", "crewai",
    "semantic-kernel", "guidance",
}

# Ecosystems that ship provider-suffixed integration packages (e.g.
# `langchain-openai`, `langchain-community`, `llama-index-llms-openai`) --
# matched by prefix rather than exact name so those variants are still
# caught, since they are as strong an AI/agentic signal as the base package.
AI_AGENTIC_PY_PREFIX_PACKAGES: tuple[str, ...] = ("langchain", "llama-index")


def _match_ai_agentic_py_package(pkg: str) -> str | None:
    """Return the matched AI/agentic package family name, or None."""
    if pkg in AI_AGENTIC_PY_PACKAGES:
        return pkg
    for prefix in AI_AGENTIC_PY_PREFIX_PACKAGES:
        if pkg.startswith(prefix + "-"):
            return prefix
    return None

# Node/TS dependency names are case-sensitive by convention; compared as-is
# and lower-cased as a fallback.
AI_AGENTIC_NODE_PACKAGES: set[str] = {
    "langchain", "@langchain/core", "@langchain/langgraph", "openai",
    "@anthropic-ai/sdk", "@modelcontextprotocol/sdk", "llamaindex",
    "@pinecone-database/pinecone", "chromadb",
}

# Secondary, corroborating signal: source-level import statements. Manifest
# dependencies above are the primary, cheap signal; this is only run over a
# bounded sample of source files (see `_AI_AGENTIC_IMPORT_SAMPLE_LIMIT`)
# because exhaustive import scanning is expensive on a large repository.
AI_AGENTIC_IMPORT_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("langchain", re.compile(r"(?:from\s+langchain\b|import\s+langchain\b|from\s+['\"]langchain)")),
    ("langgraph", re.compile(r"(?:from\s+langgraph\b|import\s+langgraph\b)")),
    ("openai", re.compile(r"(?:from\s+openai\b|import\s+openai\b|from\s+['\"]openai)")),
    ("mcp", re.compile(r"from\s+mcp\s+import")),
    ("@langchain", re.compile(r"from\s+['\"]@langchain")),
]

_AI_AGENTIC_IMPORT_SAMPLE_LIMIT = 300

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def compile_patterns() -> dict[str, list[re.Pattern]]:
    compiled: dict[str, list[re.Pattern]] = {}
    for cat, patterns in CATEGORY_PATTERNS.items():
        compiled[cat] = [re.compile(p, re.IGNORECASE) for p in patterns]
    return compiled


class GitError(Exception):
    """Raised when a required git invocation fails. Caught by main() and
    converted to exit code 2, so every hard-failure path in this script goes
    through the same, documented exit-code contract rather than a helper
    calling sys.exit() directly and bypassing it."""


def git_run(repo: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", "-c", f"safe.directory={Path(repo).as_posix()}", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


def git_ls_files(repo: Path) -> list[str]:
    """Return all tracked files.

    Raises GitError on failure -- callers must not treat this function as one
    that can fail silently or exit the process itself.
    """
    ls = git_run(repo, "ls-files")
    if ls.returncode != 0:
        raise GitError(f"git ls-files failed: {ls.stderr.strip()[:300]}")
    return [l.strip() for l in ls.stdout.splitlines() if l.strip()]


def git_tracked_symlinks(repo: Path) -> list[str]:
    """Return tracked symlink paths (git index mode 120000).

    The index mode is authoritative and platform-independent: on
    filesystems that materialise symlinks, ``Path.is_symlink()`` catches
    them too, but platforms that check symlinks out as plain text files
    (e.g. Windows without symlink support) still declare them here. A
    symlink's blob content is the target path text, never file content —
    and following a real link would read outside the repository.
    """
    ls = git_run(repo, "ls-files", "-s")
    if ls.returncode != 0:
        raise GitError(f"git ls-files -s failed: {ls.stderr.strip()[:300]}")
    links: list[str] = []
    for line in ls.stdout.splitlines():
        if not line.strip():
            continue
        meta, sep, path = line.partition("\t")
        if sep and meta.split(None, 1)[0] == "120000":
            links.append(path.strip())
    return links


def _symlink_target(repo: Path, rel: str) -> str | None:
    """The link target as declared by the repo, capped for facts output.

    ``os.readlink`` for real symlinks; file text for platforms that check
    symlinks out as plain files (the blob *is* the target path). The value
    is repository-declared data — it is never dereferenced.
    """
    path = repo / rel
    try:
        if path.is_symlink():
            return os.readlink(path)[:500]
        text = path.read_text(encoding="utf-8", errors="replace").strip()
        return text[:500] or None
    except OSError:
        return None


def git_head_sha(repo: Path) -> str | None:
    """Return the current HEAD commit SHA, or None if it cannot be determined."""
    proc = git_run(repo, "rev-parse", "HEAD")
    if proc.returncode != 0:
        return None
    sha = proc.stdout.strip()
    return sha or None


def classify_path(path: str, compiled: dict[str, list[re.Pattern]]) -> str | None:
    """Return the first matching category, or None if no pattern matched."""
    for cat, patterns in compiled.items():
        for pat in patterns:
            if pat.search(path):
                return cat
    return None


def is_binary(path: Path, sample: int = 8192) -> bool:
    # A symlink is never opened: following it would read outside the
    # reviewed tree. Treated as unclassifiable (binary) so every caller
    # skips it.
    if path.is_symlink():
        return True
    try:
        with path.open("rb") as f:
            chunk = f.read(sample)
    except OSError:
        return True
    if not chunk:
        return False
    if b"\x00" in chunk:
        return True
    # High ratio of non-text bytes
    text_chars = bytearray({7, 8, 9, 10, 12, 13, 27} | set(range(0x20, 0x100)) - {0x7F})
    non_text = sum(1 for b in chunk if b not in text_chars)
    return non_text / len(chunk) > 0.30


def read_text_lines(path: Path, max_bytes: int = 200_000) -> list[str] | None:
    """Return text lines or None if the file is binary/unreadable."""
    if path.is_symlink():
        return None  # never follow a link outside the reviewed tree
    try:
        if is_binary(path):
            return None
        text = path.read_text(encoding="utf-8", errors="replace")
        if len(text) > max_bytes:
            text = text[:max_bytes]
        return text.splitlines()
    except (OSError, UnicodeDecodeError):
        return None


def read_json_safe(path: Path) -> dict | None:
    if path.is_symlink():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        return data if isinstance(data, dict) else None
    except (OSError, json.JSONDecodeError, ValueError):
        return None


def is_lockfile(name: str) -> bool:
    lowered = name.lower()
    return lowered in {
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "go.sum",
        "cargo.lock",
        "pipfile.lock",
        "poetry.lock",
        "packages.lock.json",
        "uv.lock",
        "gradle.lockfile",
        "composer.lock",
        "gemfile.lock",
    } or lowered.endswith(".lock")


def should_skip_content_scan(path: str, category: str | None) -> bool:
    """Avoid scanning lockfiles, generated build output, and large binaries."""
    if category in SKIP_CONTENT_SCAN_CATEGORIES:
        return True
    if is_lockfile(Path(path).name):
        return True
    return False


def _normalize_pkg_name(name: str) -> str:
    """Normalize a Python package name for AI/agentic dependency matching."""
    return name.strip().lower().replace("_", "-")


# ---------------------------------------------------------------------------
# Package.json helpers
# ---------------------------------------------------------------------------

def _package_json_scripts(data: dict) -> dict:
    scripts = data.get("scripts") or {}
    return scripts if isinstance(scripts, dict) else {}


def has_mfe_signals(repo: Path, rel_pkg: str, data: dict) -> bool:
    """Detect MFE / OC / module-federation signals in a package.json."""
    if isinstance(data.get("oc"), (dict, list, str)):
        return True
    scripts = _package_json_scripts(data)
    if scripts and bool({"oc", "oc:publish", "publish:oc", "build:oc", "mfe", "build:mfe", "build:micro-frontend"} & set(scripts.keys())):
        return True
    deps = data.get("dependencies") or {}
    dev = data.get("devDependencies") or {}
    if not isinstance(deps, dict):
        deps = {}
    if not isinstance(dev, dict):
        dev = {}
    for dep in {*deps.keys(), *dev.keys()}:
        low = dep.lower()
        if "module-federation" in low or "mfe" == low or low.endswith("/mfe"):
            return True
    pkg_dir = repo / Path(rel_pkg).parent
    for config_name in ("vite.config", "webpack.config", "rspack.config"):
        for ext in ("ts", "js", "mjs", "cjs", "json"):
            cfg = pkg_dir / f"{config_name}.{ext}"
            if cfg.is_file() and not cfg.is_symlink():
                text = cfg.read_text(encoding="utf-8", errors="replace")[:50_000]
                low = text.lower()
                if "module-federation" in low or "mferesolve" in low or "federation" in low:
                    return True
    return False


def is_shared_frontend_runtime(repo: Path, rel_pkg: str, data: dict) -> bool:
    """Detect a shared frontend runtime / common library package."""
    parent_name = Path(rel_pkg).parent.name.lower()
    if parent_name in {"_shared", "shared", "common", "core", "lib", "libs"}:
        pkg_dir = repo / Path(rel_pkg).parent
        for hint in ("api.ts", "api.js", "index.ts", "index.js", "index.tsx"):
            if (pkg_dir / "lib" / hint).is_file() or (pkg_dir / hint).is_file():
                return True
    return False


def extract_mfe_package_details(repo: Path, rel_pkg: str, data: dict) -> dict:
    """Return a structured description of an MFE/OC/shared-runtime package."""
    result: dict = {
        "path": rel_pkg,
        "name": data.get("name", ""),
        "oc": None,
        "module_federation": None,
        "scripts": list(_package_json_scripts(data).keys()),
        "shared_runtime": is_shared_frontend_runtime(repo, rel_pkg, data),
    }
    oc = data.get("oc")
    if isinstance(oc, dict):
        result["oc"] = {k: oc.get(k) for k in ("version", "repository", "entryFile", "public") if k in oc}
    elif isinstance(oc, str):
        result["oc"] = {"version": oc}
    # Lightweight module-federation signal extraction from adjacent config files.
    pkg_dir = repo / Path(rel_pkg).parent
    for config_name in ("vite.config", "webpack.config", "rspack.config"):
        for ext in ("ts", "js", "mjs", "cjs", "json"):
            cfg = pkg_dir / f"{config_name}.{ext}"
            if cfg.is_file() and not cfg.is_symlink():
                text = cfg.read_text(encoding="utf-8", errors="replace")[:50_000]
                low = text.lower()
                if "module-federation" in low or "mferesolve" in low or "federation" in low or "remotes" in low:
                    result["module_federation"] = {
                        "config_file": str(cfg.relative_to(repo)).replace(os.sep, "/"),
                        "signals": [s for s in ("module-federation", "mfeResolve", "federation", "remotes", "shared") if s in low],
                    }
                    break
        if result["module_federation"]:
            break
    return result


# ---------------------------------------------------------------------------
# Fact extractors
# ---------------------------------------------------------------------------

def extract_secret_candidates(repo: Path, files: list[str], category_map: dict[str, str]) -> list[dict]:
    """Scan text files for high- and medium-confidence secret/credential patterns."""
    candidates: list[dict] = []
    for rel in files:
        cat = category_map.get(rel)
        if should_skip_content_scan(rel, cat):
            continue
        path = repo / rel
        lines = read_text_lines(path, max_bytes=400_000)
        if lines is None:
            continue
        for line_no, line in enumerate(lines, start=1):
            for ptype, pattern, confidence in SECRET_PATTERNS:
                if pattern.search(line):
                    likely_reference = bool(REFERENCE_SIGNALS.search(line))
                    snippet = line.strip()[:200]
                    candidates.append({
                        "file": rel,
                        "line": line_no,
                        "type": ptype,
                        "confidence": confidence,
                        "likely_reference": likely_reference,
                        "snippet": snippet,
                    })
    return candidates


def extract_package_source_credentials(repo: Path, files: list[str], categories: dict[str, list[str]]) -> list[dict]:
    """Extract declared package/source feed credentials and URLs."""
    candidates: list[dict] = []
    credential_files = set(categories.get("package_source_credentials", []))
    # Also scan adjacent manifests if they declare repositories / publish_to.
    credential_files.update(categories.get("node_package_manifests", []))
    credential_files.update(categories.get("php_composer", []))

    for rel in sorted(credential_files):
        path = repo / rel
        name = path.name.lower()
        if path.is_symlink():
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        lines = text.splitlines()

        if name == "nuget.config":
            in_creds = False
            current_key = None
            for i, line in enumerate(lines, start=1):
                low = line.lower()
                if "<packagesourcecredentials>" in low:
                    in_creds = True
                elif "</packagesourcecredentials>" in low:
                    in_creds = False
                    current_key = None
                elif in_creds:
                    m = re.search(r'<add\s+key="([^"]+)"\s*(?:value="([^"]+)")?', line, re.IGNORECASE)
                    if m:
                        key = m.group(1)
                        value = m.group(2) or ""
                        if key.lower() in ("username", "user"):
                            current_key = "username"
                        elif key.lower() in ("cleartextpassword", "password"):
                            kind = "clearTextPassword" if "cleartextpassword" in key.lower() else "password"
                            candidates.append({
                                "file": rel,
                                "line": i,
                                "source": "NuGet packageSourceCredentials",
                                "credential_kind": kind,
                                "value_preview": _mask_value(value),
                            })
                        elif value and "password" in key.lower():
                            candidates.append({
                                "file": rel,
                                "line": i,
                                "source": "NuGet packageSourceCredentials",
                                "credential_kind": key,
                                "value_preview": _mask_value(value),
                            })

        elif name == ".npmrc":
            for i, line in enumerate(lines, start=1):
                m = re.match(r"\s*([^=]+)=(.*)", line)
                if not m:
                    continue
                key = m.group(1).strip()
                value = m.group(2).strip()
                if key in ("_auth", "_authToken", "_password", "username", "password") or key.startswith(("//", "@")):
                    kind = key
                    preview = _mask_value(value)
                    # URLs with embedded credentials
                    url_m = re.search(r"https?://[^:]+:[^@]+@", value)
                    if url_m:
                        preview = _mask_value(url_m.group(0))
                    candidates.append({
                        "file": rel,
                        "line": i,
                        "source": "npmrc registry config",
                        "credential_kind": kind,
                        "value_preview": preview,
                    })

        elif name == "pip.conf":
            section = None
            for i, line in enumerate(lines, start=1):
                if line.strip().startswith("["):
                    section = line.strip()[1:-1].lower()
                m = re.match(r"\s*(index-url|extra-index-url|trusted-host)\s*=\s*(.+)", line, re.IGNORECASE)
                if m:
                    url = m.group(2).strip()
                    cred_m = re.search(r"https?://([^:@]+):([^@]+)@", url)
                    candidates.append({
                        "file": rel,
                        "line": i,
                        "source": f"pip.conf {m.group(1)}",
                        "credential_kind": "url_with_credentials" if cred_m else "index_url",
                        "value_preview": _mask_value(url) if cred_m else url[:120],
                    })

        elif name == ".pypirc":
            for i, line in enumerate(lines, start=1):
                m = re.match(r"\s*(username|password)\s*=\s*(.+)", line, re.IGNORECASE)
                if m:
                    candidates.append({
                        "file": rel,
                        "line": i,
                        "source": ".pypirc",
                        "credential_kind": m.group(1).lower(),
                        "value_preview": _mask_value(m.group(2)),
                    })

        elif name == "settings.xml":
            in_server = False
            server_id = None
            for i, line in enumerate(lines, start=1):
                if "<server>" in line:
                    in_server = True
                    server_id = None
                elif "</server>" in line:
                    in_server = False
                    server_id = None
                m_id = re.search(r"<id>([^<]+)</id>", line)
                if m_id:
                    server_id = m_id.group(1)
                m_user = re.search(r"<username>([^<]+)</username>", line)
                m_pass = re.search(r"<password>([^<]+)</password>", line)
                if (m_user or m_pass) and server_id:
                    candidates.append({
                        "file": rel,
                        "line": i,
                        "source": f"Maven settings.xml server {server_id}",
                        "credential_kind": "username" if m_user else "password",
                        "value_preview": _mask_value(m_user.group(1) if m_user else m_pass.group(1)),
                    })

        elif name == "composer.json":
            data = read_json_safe(path)
            if not isinstance(data, dict):
                continue
            repositories = data.get("repositories")
            if isinstance(repositories, list):
                for i, repo_entry in enumerate(repositories, start=1):
                    if isinstance(repo_entry, dict):
                        url = repo_entry.get("url", "")
                        if re.search(r"https?://[^:]+:[^@]+@", url):
                            candidates.append({
                                "file": rel,
                                "line": i,
                                "source": "composer.json repository",
                                "credential_kind": "url_with_credentials",
                                "value_preview": _mask_value(url),
                            })
            http_basic = data.get("config", {}).get("http-basic") if isinstance(data.get("config"), dict) else None
            if isinstance(http_basic, dict):
                for host, creds in http_basic.items():
                    if isinstance(creds, dict):
                        candidates.append({
                            "file": rel,
                            "line": 0,
                            "source": f"composer.json http-basic {host}",
                            "credential_kind": "username/password",
                            "value_preview": f"username={creds.get('username', '')}",
                        })

        elif name == "package.json":
            for i, line in enumerate(lines, start=1):
                if re.search(r"publishConfig.*registry|publish_to|npmAuthToken|publishConfig", line, re.IGNORECASE):
                    m = re.search(r'"(registry|publishConfig|npmAuthToken)"\s*:\s*"([^"]+)"', line)
                    if m:
                        val = m.group(2)
                        cred_m = re.search(r"https?://[^:]+:[^@]+@", val)
                        candidates.append({
                            "file": rel,
                            "line": i,
                            "source": "package.json publish/registry",
                            "credential_kind": "url_with_credentials" if cred_m else "registry_url",
                            "value_preview": _mask_value(val) if cred_m else val[:120],
                        })

    return candidates


# ---------------------------------------------------------------------------
# Workspace membership: ancestor lockfiles cover declared member manifests
# ---------------------------------------------------------------------------
# A monorepo keeps one lockfile at the workspace root; member package
# manifests (pnpm/npm/yarn workspaces, uv/rye, Cargo, go.work) have no
# sibling lockfile yet are still pinned. The parsers below are shared with
# the arch-graph workspace detectors so "what counts as a member" cannot
# drift between the two passes.


def _pnpm_workspace_globs(text: str) -> list[str]:
    """Parse the `packages:` glob list out of `pnpm-workspace.yaml` text."""
    globs: list[str] = []
    in_packages = False
    for line in text.splitlines():
        stripped = line.strip()
        if re.match(r"^packages\s*:\s*$", stripped):
            in_packages = True
            continue
        if in_packages:
            if stripped.startswith("-"):
                m = re.match(r"-\s*['\"]?([^'\"#]+)['\"]?", stripped)
                if m:
                    globs.append(m.group(1).strip())
                continue
            if stripped:
                in_packages = False
    return globs


def _npm_workspace_globs(data: dict | None) -> list[str]:
    """`workspaces` globs from a parsed package.json (list or {packages})."""
    ws = (data or {}).get("workspaces")
    if isinstance(ws, list):
        globs = ws
    elif isinstance(ws, dict) and isinstance(ws.get("packages"), list):
        globs = ws["packages"]
    else:
        return []
    return [g for g in globs if isinstance(g, str)]


_PY_WORKSPACE_SECTION_RE = re.compile(
    r"\[tool\.(uv|rye)\.workspace\](.*?)(?=\n\s*\[|\Z)", re.DOTALL)


def _py_workspace_member_globs(text: str) -> tuple[str | None, list[str]]:
    """(tool, member globs) from a `[tool.uv/rye.workspace]` section."""
    section_m = _PY_WORKSPACE_SECTION_RE.search(text)
    if not section_m:
        return None, []
    m = re.search(r"(?:members|packages)\s*=\s*\[([^\]]*)\]",
                  section_m.group(2), re.DOTALL)
    globs = re.findall(r"['\"]([^'\"]+)['\"]", m.group(1)) if m else []
    return section_m.group(1), globs


def _cargo_workspace_member_globs(text: str) -> list[str]:
    """`members` globs from a root Cargo.toml `[workspace]` table."""
    if "[workspace]" not in text:
        return []
    m = re.search(r"members\s*=\s*\[([^\]]*)\]", text, re.DOTALL)
    return re.findall(r"['\"]([^'\"]+)['\"]", m.group(1)) if m else []


def _go_work_use_dirs(text: str) -> list[str]:
    """Directories named by `go.work` `use` directives (block and single)."""
    dirs: list[str] = []
    block_m = re.search(r"use\s*\(([^)]*)\)", text, re.DOTALL)
    if block_m:
        for line in block_m.group(1).splitlines():
            d = line.strip()
            if d:
                dirs.append(d)
    for m in re.finditer(r"^\s*use\s+(\.[^\s()]*)\s*$", text, re.MULTILINE):
        dirs.append(m.group(1).strip())
    return dirs


def _parent_dir(rel: str) -> str:
    """Repo-relative parent dir of a rel path; '' for the repo root."""
    d = str(Path(rel).parent).replace("\\", "/")
    return "" if d == "." else d


def _workspace_member_dirs(repo: Path, files: list[str]) -> list[tuple[str, frozenset[str]]]:
    """Workspace roots and the member directories they declare.

    Returns ``[(root_dir, member_dirs)]`` where ``root_dir`` is a
    repo-relative dir ("" for the repo root) holding the workspace
    declaration and ``member_dirs`` are the repo-relative directories the
    declaration claims (pnpm/npm/yarn workspaces, uv/rye, Cargo, go.work).
    Negative globs (``!dir``) subtract members. A manifest living in or
    beneath a member dir is pinned by that root's lockfile.
    """
    roots: list[tuple[str, frozenset[str]]] = []
    for rel in files:
        rel_n = rel.replace("\\", "/")
        name = Path(rel_n).name
        root_dir = _parent_dir(rel_n)
        member_dirs: set[str] = set()

        def _add_globbed(manifest_name: str, globs: list[str]) -> None:
            for g in globs:
                g = g.strip()
                if not g:
                    continue
                matched = {
                    _parent_dir(m) for m in _match_manifest_glob(
                        files, g.lstrip("!"), manifest_name, base_dir=root_dir)
                }
                if g.startswith("!"):
                    member_dirs.difference_update(matched)
                else:
                    member_dirs.update(matched)

        if name == "pnpm-workspace.yaml":
            text = _read_text_safe(repo, rel_n)
            if text:
                _add_globbed("package.json", _pnpm_workspace_globs(text))
        elif name == "package.json":
            _add_globbed("package.json",
                         _npm_workspace_globs(read_json_safe(repo / rel_n)))
        elif name == "pyproject.toml":
            text = _read_text_safe(repo, rel_n)
            if text:
                _, globs = _py_workspace_member_globs(text)
                _add_globbed("pyproject.toml", globs)
        elif name == "Cargo.toml":
            text = _read_text_safe(repo, rel_n)
            if text:
                _add_globbed("Cargo.toml", _cargo_workspace_member_globs(text))
        elif name == "go.work":
            text = _read_text_safe(repo, rel_n)
            if text:
                for d in _go_work_use_dirs(text):
                    norm = os.path.normpath(
                        str(Path(rel_n).parent / d)).replace("\\", "/")
                    member_dirs.add("" if norm == "." else norm)
        if member_dirs:
            roots.append((root_dir, frozenset(member_dirs)))
    return roots


def _workspace_lockfile_covers(
        repo: Path, rel: str, lock_names: list[str],
        workspace_roots: list[tuple[str, frozenset[str]]]) -> str | None:
    """Reason string when a workspace root declares `rel`'s directory a
    member and holds one of `lock_names`; else None."""
    manifest_dir = _parent_dir(rel)
    names = list(lock_names)
    if Path(rel).name == "go.mod":
        # In a go.work workspace the sums live in the root's go.work.sum.
        names.append("go.work.sum")
    for root_dir, member_dirs in workspace_roots:
        if root_dir and manifest_dir != root_dir \
                and not manifest_dir.startswith(root_dir + "/"):
            continue
        if not any(manifest_dir == md or manifest_dir.startswith(md + "/")
                   for md in member_dirs):
            continue
        for lock in names:
            if (repo / root_dir / lock).is_file():
                return f"workspace-root {lock}"
    return None


def _manifest_is_unpinned(repo: Path, rel: str, text: str | None,
                          workspace_roots: list[tuple[str, frozenset[str]]] = ()) -> tuple[bool, str]:
    """Return (is_unpinned, reason)."""
    path = repo / rel
    name = path.name
    parent = path.parent

    # requirements.txt pinning via hashes
    if name.lower().startswith("requirements") and name.lower().endswith(".txt"):
        if text and "--hash" in text:
            return False, "hashes present"
        req_locks = ["uv.lock", "poetry.lock", "Pipfile.lock"]
        for lock in req_locks:
            if (parent / lock).is_file():
                return False, lock
        covered = _workspace_lockfile_covers(repo, rel, req_locks, workspace_roots)
        if covered:
            return False, covered
        return True, "no lockfile and no hashes"

    lockfiles = UNPINNED_LOCKFILE_MAP.get(name)
    if not lockfiles:
        return False, ""
    for lock in lockfiles:
        if (parent / lock).is_file():
            return False, lock
    covered = _workspace_lockfile_covers(repo, rel, lockfiles, workspace_roots)
    if covered:
        return False, covered
    # .csproj central package management may pin centrally
    if name.endswith(".csproj") and (parent / "Directory.Packages.props").is_file():
        return False, "central package management"
    return True, f"expected one of {lockfiles}"


def extract_unpinned_dependency_manifests(repo: Path, files: list[str], categories: dict[str, list[str]]) -> list[dict]:
    """List manifest files that lack a corresponding lockfile or hashes."""
    unpinned: list[dict] = []
    manifest_categories = {
        "node_package_manifests": "package.json",
        "python_requirements": "requirements.txt",
        "dotnet_projects": "*.csproj",
        "go_mod": "go.mod",
        "rust_cargo": "Cargo.toml",
        "php_composer": "composer.json",
        "ruby_gem": "Gemfile",
        "java_maven": "pom.xml",
    }
    seen: set[str] = set()
    # Computed once: workspace roots whose lockfiles cover their declared
    # member manifests (monorepos keep one lockfile at the root).
    workspace_roots = _workspace_member_dirs(repo, files)
    for cat, default_name in manifest_categories.items():
        for rel in categories.get(cat, []):
            if rel in seen:
                continue
            seen.add(rel)
            text = None
            if cat == "python_requirements":
                text = read_text_lines(repo / rel)
                text = "\n".join(text) if text else None
            is_unpinned, reason = _manifest_is_unpinned(repo, rel, text, workspace_roots)
            if is_unpinned:
                unpinned.append({
                    "file": rel,
                    "ecosystem": default_name,
                    "reason": reason,
                })
    return unpinned


def extract_iac_exposure_keys(repo: Path, files: list[str], categories: dict[str, list[str]]) -> list[dict]:
    """Find IaC declarations that are commonly misconfigured for public exposure."""
    findings: list[dict] = []
    iac_files = set(categories.get("iac_files", [])) | set(categories.get("ci_cd_files", []))
    for rel in iac_files:
        path = repo / rel
        lines = read_text_lines(path, max_bytes=500_000)
        if lines is None:
            continue
        for i, line in enumerate(lines, start=1):
            for key, pattern in IAC_EXPOSURE_PATTERNS:
                if pattern.search(line):
                    findings.append({
                        "file": rel,
                        "line": i,
                        "pattern": key,
                        "context": line.strip()[:200],
                    })
    return findings


def extract_runtime_security_settings(repo: Path, files: list[str], categories: dict[str, list[str]]) -> list[dict]:
    """Extract security-relevant runtime/framework config lines."""
    findings: list[dict] = []
    for rel in categories.get("runtime_config_files", []):
        path = repo / rel
        lines = read_text_lines(path, max_bytes=300_000)
        if lines is None:
            continue
        for i, line in enumerate(lines, start=1):
            for key, pattern in RUNTIME_SECURITY_PATTERNS:
                if pattern.search(line):
                    findings.append({
                        "file": rel,
                        "line": i,
                        "setting": key,
                        "value_preview": line.strip()[:200],
                    })
    return findings


def extract_dockerfiles_missing_user(repo: Path, files: list[str], categories: dict[str, list[str]]) -> list[dict]:
    """Signal container files whose FINAL build stage has no USER directive.

    One entry per Dockerfile*/Containerfile* (the `container_files`
    category) whose last `FROM` stage carries no `USER` line -- the image
    then runs as the base image's default user, which is root for most
    bases. Only the final stage counts: Docker treats `USER` as
    per-stage state, so a `USER` in a builder stage does not set the
    runtime user (`user_in_non_final_stage` records exactly that shape,
    which a naive whole-file grep would miss). Explicit `USER root` is a
    different, observed signal owned by scan_hygiene.py's
    `container-user-root` fact and is deliberately not duplicated here --
    this category reports *absence* only, keyed by `file`.
    """
    missing: list[dict] = []
    for rel in categories.get("container_files", []):
        lines = read_text_lines(repo / rel, max_bytes=200_000)
        if lines is None:
            continue
        text = "\n".join(lines)
        stage_starts = [m.start() for m in _DOCKERFILE_STAGE_BOUNDARY_RE.finditer(text)]
        final_stage = text[stage_starts[-1]:] if stage_starts else text
        if _DOCKERFILE_USER_RE.search(final_stage):
            continue
        missing.append({
            "file": rel,
            "stage_count": len(stage_starts),
            "user_in_non_final_stage": bool(
                len(stage_starts) > 1
                and _DOCKERFILE_USER_RE.search(text[:stage_starts[-1]])
            ),
            "final_from_line": (
                text[:stage_starts[-1]].count("\n") + 1 if stage_starts else 0
            ),
        })
    return missing


def extract_proxy_headers(repo: Path, files: list[str], categories: dict[str, list[str]], category_map: dict[str, str]) -> list[dict]:
    """Detect proxy-header / proxy-trust signals in config and code files.

    One entry per (file, line, matched marker) for the five marker
    families in PROXY_HEADER_PATTERNS: `x_forwarded_for` (incl. HAProxy
    `option forwardfor`), `x_real_ip`, `forwarded` (RFC 7239 `Forwarded`
    plus Traefik forwardedHeaders/forwardedAllowIps), `trusted_proxies`
    (trustedProxies/trustedIPs-style declarations) and `proxy_protocol`
    (incl. haproxy `accept-proxy`/`send-proxy`).

    The scanned file set is bounded, never an all-file scan: the
    PROXY_HEADER_SCAN_CATEGORIES categories plus a filename hint
    (_PROXY_HEADER_NAME_HINT_RE) for uncategorized proxy configs and
    common app entry points. Presence is a positive signal only --
    absence means "not observed in the scanned set", not proof of
    non-use; a repo could declare proxy trust in an oddly named file.
    """
    findings: list[dict] = []
    targets: list[str] = []
    seen: set[str] = set()
    for cat in PROXY_HEADER_SCAN_CATEGORIES:
        for rel in categories.get(cat, []):
            if rel not in seen:
                seen.add(rel)
                targets.append(rel)
    for rel in files:
        if rel not in seen and _PROXY_HEADER_NAME_HINT_RE.search(rel):
            seen.add(rel)
            targets.append(rel)
    for rel in targets:
        if should_skip_content_scan(rel, category_map.get(rel)):
            continue
        lines = read_text_lines(repo / rel, max_bytes=300_000)
        if lines is None:
            continue
        for i, line in enumerate(lines, start=1):
            for key, pattern in PROXY_HEADER_PATTERNS:
                if pattern.search(line):
                    findings.append({
                        "file": rel,
                        "line": i,
                        "signal": key,
                        "context": line.strip()[:200],
                    })
    return findings


def extract_high_risk_code_patterns(repo: Path, files: list[str], category_map: dict[str, str]) -> list[dict]:
    """Find high-risk code anti-patterns across source files."""
    findings: list[dict] = []
    source_extensions = {
        ".cs", ".ts", ".js", ".tsx", ".jsx", ".py", ".go", ".java", ".kt", ".rs",
    }
    for rel in files:
        if Path(rel).suffix.lower() not in source_extensions:
            continue
        if should_skip_content_scan(rel, category_map.get(rel)):
            continue
        lines = read_text_lines(repo / rel, max_bytes=300_000)
        if lines is None:
            continue
        for i, line in enumerate(lines, start=1):
            for key, pattern in HIGH_RISK_CODE_PATTERNS:
                if pattern.search(line):
                    findings.append({
                        "file": rel,
                        "line": i,
                        "pattern": key,
                        "context": line.strip()[:200],
                    })
    return findings


def extract_ai_agentic_signals(repo: Path, files: list[str], categories: dict[str, list[str]]) -> list[dict]:
    """Detect deterministic AI/agentic framework, dependency and MCP signals.

    This is the layer-1 counterpart to Discovery's prose "AI/ML and agentic"
    fingerprint vocabulary (`references/discovery/technology-fingerprints.md`):
    if Discovery's own sweep misses a LangChain/LangGraph/MCP dependency,
    this deterministic signal is still available. Manifest dependencies are
    the primary, cheap signal; a bounded sample of source-level import
    statements is a secondary, corroborating one; MCP server configuration
    is matched by a literal, specific string. Every per-file check is
    wrapped so a single malformed manifest never aborts the sweep.
    """
    signals: list[dict] = []

    # --- Python manifests: requirements*.txt, pyproject.toml, Pipfile -------
    for rel in categories.get("python_requirements", []):
        try:
            name = Path(rel).name.lower()
            path = repo / rel
            if name.startswith("requirements") and name.endswith(".txt"):
                for line in read_text_lines(path, max_bytes=200_000) or []:
                    stripped = line.strip()
                    if not stripped or stripped.startswith(("#", "-")):
                        continue
                    m = re.match(r"^([A-Za-z0-9_.\-]+)", stripped)
                    if not m:
                        continue
                    pkg = _normalize_pkg_name(m.group(1))
                    matched = _match_ai_agentic_py_package(pkg)
                    if matched:
                        signals.append({"signal_type": "python-dependency", "value": matched, "evidence": rel})
            elif name == "pyproject.toml":
                text = "\n".join(read_text_lines(path, max_bytes=200_000) or [])
                for dep_block in re.findall(r"dependencies\s*=\s*\[([^\]]*)\]", text, re.DOTALL):
                    for entry in re.findall(r"['\"]([^'\"]+)['\"]", dep_block):
                        m = re.match(r"^([A-Za-z0-9_.\-]+)", entry.strip())
                        if not m:
                            continue
                        pkg = _normalize_pkg_name(m.group(1))
                        matched = _match_ai_agentic_py_package(pkg)
                        if matched:
                            signals.append({"signal_type": "python-dependency", "value": matched, "evidence": rel})
            elif name == "pipfile":
                for line in read_text_lines(path, max_bytes=200_000) or []:
                    m = re.match(r'^\s*"?([A-Za-z0-9_.\-]+)"?\s*=', line.strip())
                    if not m:
                        continue
                    pkg = _normalize_pkg_name(m.group(1))
                    matched = _match_ai_agentic_py_package(pkg)
                    if matched:
                        signals.append({"signal_type": "python-dependency", "value": matched, "evidence": rel})
        except Exception:
            continue

    # --- Node/TS manifests: package.json dependencies/devDependencies ------
    for rel in categories.get("node_package_manifests", []):
        try:
            data = read_json_safe(repo / rel)
            if not isinstance(data, dict):
                continue
            all_deps: dict = {}
            for key in ("dependencies", "devDependencies"):
                block = data.get(key)
                if isinstance(block, dict):
                    all_deps.update(block)
            for dep_name in all_deps.keys():
                if dep_name in AI_AGENTIC_NODE_PACKAGES or str(dep_name).lower() in AI_AGENTIC_NODE_PACKAGES:
                    signals.append({"signal_type": "node-dependency", "value": dep_name, "evidence": rel})
        except Exception:
            continue

    # --- Source-level imports: secondary signal, bounded sample -------------
    # Reuses this file's route/handler and auth/middleware categories (the
    # same "interesting source" convention as extract_high_risk_code_patterns'
    # target set), topped up with a capped sample of other source files
    # rather than scanning the whole repository.
    sample_paths: list[str] = []
    seen_sample: set[str] = set()
    for rel in [*categories.get("route_and_handler_files", []), *categories.get("auth_and_middleware_files", [])]:
        if rel not in seen_sample:
            seen_sample.add(rel)
            sample_paths.append(rel)
    if len(sample_paths) < _AI_AGENTIC_IMPORT_SAMPLE_LIMIT:
        source_exts = {".py", ".ts", ".js", ".tsx", ".jsx"}
        for rel in files:
            if len(sample_paths) >= _AI_AGENTIC_IMPORT_SAMPLE_LIMIT:
                break
            if rel in seen_sample or Path(rel).suffix.lower() not in source_exts:
                continue
            seen_sample.add(rel)
            sample_paths.append(rel)

    for rel in sample_paths:
        try:
            lines = read_text_lines(repo / rel, max_bytes=100_000)
            if not lines:
                continue
            for line in lines:
                for label, pattern in AI_AGENTIC_IMPORT_PATTERNS:
                    if pattern.search(line):
                        signals.append({"signal_type": "source-import", "value": label, "evidence": rel})
        except Exception:
            continue

    # --- MCP server configuration files -------------------------------------
    # Cheap, specific literal check: any tracked JSON file declaring an
    # `mcpServers` key (mcp.json, .mcp.json, claude_desktop_config.json-style
    # configs, etc.) is a strong, low-false-positive signal on its own.
    for rel in files:
        try:
            if Path(rel).suffix.lower() != ".json":
                continue
            path = repo / rel
            if not path.is_file():
                continue
            lines = read_text_lines(path, max_bytes=100_000)
            if not lines:
                continue
            if '"mcpServers"' in "\n".join(lines):
                signals.append({"signal_type": "mcp-config", "value": "mcpServers", "evidence": rel})
        except Exception:
            continue

    return signals


def extract_mfe_boundaries(repo: Path, files: list[str], categories: dict[str, list[str]]) -> dict:
    """Return MFE/OC modules and shared frontend runtimes with structured details."""
    mfe_modules: list[dict] = []
    shared_runtimes: list[dict] = []
    for rel in categories.get("node_package_manifests", []):
        data = read_json_safe(repo / rel)
        if not data:
            continue
        detail = extract_mfe_package_details(repo, rel, data)
        if detail["oc"] or detail["module_federation"]:
            mfe_modules.append(detail)
        if detail["shared_runtime"]:
            shared_runtimes.append(detail)
    # Detect MFE modules without explicit package.json signal but under a known parent.
    for rel in files:
        parts = Path(rel).parts
        if parts and parts[0].lower() in MFE_PARENT_HINTS:
            if Path(rel).name.lower() == "package.json":
                continue  # already handled
            if Path(rel).parent.name.lower() in {"_shared", "shared", "common", "core", "lib", "libs"}:
                continue
            if re.search(r"(^|/)vite\.config\.[^/]+$", rel, re.IGNORECASE):
                pkg = repo / Path(rel).parent / "package.json"
                if pkg.is_file() and str(pkg.relative_to(repo)).replace(os.sep, "/") not in {m["path"] for m in mfe_modules}:
                    data = read_json_safe(pkg)
                    if data:
                        detail = extract_mfe_package_details(repo, str(pkg.relative_to(repo)).replace(os.sep, "/"), data)
                        detail.setdefault("detected_by", rel)
                        mfe_modules.append(detail)
    return {"mfe_modules": mfe_modules, "shared_frontend_runtimes": shared_runtimes}


def extract_api_contracts(repo: Path, categories: dict[str, list[str]]) -> list[dict]:
    """List API contract files and, for OpenAPI, rough surface counts."""
    contracts: list[dict] = []
    for rel in categories.get("api_contract_files", []):
        path = repo / rel
        kind = "unknown"
        if rel.endswith(".proto"):
            kind = "protobuf"
        elif rel.endswith((".graphql", ".gql")) or Path(rel).name == "schema.graphql":
            kind = "graphql"
        elif rel.endswith((".json")) and ("openapi" in rel.lower() or "swagger" in rel.lower()):
            kind = "openapi"
        elif rel.endswith(".wsdl"):
            kind = "wsdl"
        elif rel.endswith((".thrift", ".avsc", ".avdl")):
            kind = "avro/thrift"
        surface_count: int | None = None
        if kind == "openapi" and path.is_file():
            text = read_text_lines(path, max_bytes=200_000)
            if text:
                # Very rough count of top-level path keys in "paths"
                try:
                    data = json.loads("\n".join(text))
                    if isinstance(data, dict) and isinstance(data.get("paths"), dict):
                        surface_count = len(data["paths"])
                except (json.JSONDecodeError, ValueError):
                    pass
        contracts.append({"file": rel, "kind": kind, "surface_count": surface_count})
    return contracts


def extract_large_and_binary_files(repo: Path, files: list[str], size_threshold: int = 1_000_000) -> list[dict]:
    """List files that are binary or exceed the size threshold."""
    results: list[dict] = []
    for rel in files:
        path = repo / rel
        if path.is_symlink():
            continue  # never stat/follow a link outside the reviewed tree
        try:
            size = path.stat().st_size
        except OSError:
            continue
        if size > size_threshold or is_binary(path):
            results.append({"file": rel, "size_bytes": size, "binary": is_binary(path)})
    return results


def extract_gitignored_but_tracked(repo: Path, files: list[str], sensitive_files: list[str]) -> list[str]:
    """Find tracked files that match .gitignore patterns (commonly committed secrets)."""
    if not sensitive_files:
        return []
    try:
        proc = subprocess.run(
            ["git", "-c", f"safe.directory={Path(repo).as_posix()}",
             "-C", str(repo), "check-ignore", "--stdin"],
            input="\n".join(sensitive_files),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
    except (OSError, subprocess.SubprocessError):
        return []
    if proc.returncode not in (0, 1):
        return []
    # git check-ignore returns matching paths on stdout; one per line.
    return [line.strip() for line in proc.stdout.splitlines() if line.strip()]


# ---------------------------------------------------------------------------
# Architecture graph builder (arch-graph.json)
#
# Best-effort, stdlib-only seeding of nodes/edges for workspace/monorepo
# membership (1.2.1), lockfile dependency graphs (1.2.2), and data-store
# nodes (1.2.3). This is deliberately conservative: missing a node is a
# Discovery-subagent gap to fill later, a wrong node pollutes the graph.
# Every detector is wrapped in try/except at the call site in
# `build_arch_graph` so a malformed manifest never aborts the whole script.
# ---------------------------------------------------------------------------

def _glob_to_regex(pattern: str) -> str:
    """Translate a simple shell glob (`*`, `**`, `?`) into an anchored regex."""
    parts: list[str] = []
    i = 0
    while i < len(pattern):
        c = pattern[i]
        if c == "*":
            if pattern[i:i + 2] == "**":
                parts.append(".*")
                i += 2
                continue
            parts.append("[^/]*")
        elif c == "?":
            parts.append(".")
        else:
            parts.append(re.escape(c))
        i += 1
    return "^" + "".join(parts) + "$"


def _match_manifest_glob(files: list[str], pattern: str, manifest_name: str, base_dir: str = "") -> list[str]:
    """Match a workspace glob (e.g. `packages/*`) against tracked files.

    Returns the repo-relative paths of `manifest_name` files whose directory
    matches the glob, resolved relative to `base_dir` (the workspace root's
    own directory). Negative globs (leading `!`) are not supported by the
    caller and should be filtered out before calling this.
    """
    pattern = pattern.strip().strip("'\"").replace("\\", "/")
    if base_dir:
        pattern = base_dir.rstrip("/") + "/" + pattern
    if pattern.endswith("/" + manifest_name):
        dir_pattern = pattern[: -(len(manifest_name) + 1)]
    elif pattern == manifest_name:
        dir_pattern = ""
    else:
        dir_pattern = pattern.rstrip("/")
    try:
        regex = re.compile(_glob_to_regex(dir_pattern))
    except re.error:
        return []
    matches: list[str] = []
    suffix = "/" + manifest_name
    for f in files:
        fp = f.replace("\\", "/")
        if fp == manifest_name:
            d = ""
        elif fp.endswith(suffix):
            d = fp[: -len(suffix)]
        else:
            continue
        if regex.fullmatch(d):
            matches.append(fp)
    return matches


def _read_text_safe(repo: Path, rel: str, max_bytes: int = 500_000) -> str | None:
    path = repo / rel
    if path.is_symlink():
        return None
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    return text[:max_bytes]


def _detect_npm_pnpm_workspaces(repo: Path, files: list[str], files_set: set[str], add_node, add_edge) -> None:
    """Detect npm/yarn `"workspaces"` and pnpm `pnpm-workspace.yaml` members."""
    for rel in files:
        if Path(rel).name != "package.json":
            continue
        data = read_json_safe(repo / rel)
        if not data:
            continue
        globs = _npm_workspace_globs(data)
        if not globs:
            continue
        root_dir = str(Path(rel).parent).replace("\\", "/")
        root_dir = "" if root_dir == "." else root_dir
        root_id = rel
        root_name = data.get("name") or (root_dir or repo.name)
        add_node(root_id, "component", root_name, [rel])
        for g in globs:
            if g.startswith("!"):
                continue
            for mrel in _match_manifest_glob(files, g, "package.json", base_dir=root_dir):
                if mrel == rel:
                    continue
                mdata = read_json_safe(repo / mrel)
                mname = (mdata or {}).get("name") or str(Path(mrel).parent)
                add_node(mrel, "component", mname, [mrel], deployable_unit=root_id)
                add_edge(root_id, mrel, "project_ref", [rel, mrel])

    for rel in files:
        if Path(rel).name != "pnpm-workspace.yaml":
            continue
        text = _read_text_safe(repo, rel)
        if text is None:
            continue
        globs = _pnpm_workspace_globs(text)
        if not globs:
            continue
        root_dir = str(Path(rel).parent).replace("\\", "/")
        root_dir = "" if root_dir == "." else root_dir
        root_pkg = f"{root_dir}/package.json" if root_dir else "package.json"
        root_id = root_pkg if root_pkg in files_set else rel
        root_data = read_json_safe(repo / root_pkg) if root_pkg in files_set else None
        root_name = (root_data or {}).get("name") or (root_dir or repo.name)
        add_node(root_id, "component", root_name, [rel])
        for g in globs:
            if g.startswith("!"):
                continue
            for mrel in _match_manifest_glob(files, g, "package.json", base_dir=root_dir):
                if mrel == root_id:
                    continue
                mdata = read_json_safe(repo / mrel)
                mname = (mdata or {}).get("name") or str(Path(mrel).parent)
                add_node(mrel, "component", mname, [mrel], deployable_unit=root_id)
                add_edge(root_id, mrel, "project_ref", [rel, mrel])


def _detect_dotnet_solutions(repo: Path, categories: dict[str, list[str]], add_node, add_edge) -> None:
    """Parse `.sln` `Project(...)` lines into project_ref edges."""
    proj_re = re.compile(
        r'Project\("\{[0-9A-Fa-f-]+\}"\)\s*=\s*"([^"]+)"\s*,\s*"([^"]+)"\s*,\s*"\{[0-9A-Fa-f-]+\}"'
    )
    for rel in categories.get("dotnet_solutions", []):
        text = _read_text_safe(repo, rel)
        if text is None:
            continue
        sln_dir = Path(rel).parent
        root_id = rel
        add_node(root_id, "component", Path(rel).stem, [rel])
        for m in proj_re.finditer(text):
            name, relpath = m.group(1), m.group(2)
            if not relpath.lower().endswith((".csproj", ".vbproj", ".fsproj")):
                continue
            norm = os.path.normpath(str(sln_dir / relpath.replace("\\", "/"))).replace("\\", "/")
            add_node(norm, "component", name, [rel], deployable_unit=root_id)
            add_edge(root_id, norm, "project_ref", [rel])


def _detect_go_work(repo: Path, files: list[str], files_set: set[str], add_node, add_edge) -> None:
    """Parse `go.work` `use` directives into project_ref edges."""
    for rel in files:
        if Path(rel).name != "go.work":
            continue
        text = _read_text_safe(repo, rel)
        if text is None:
            continue
        base_dir = Path(rel).parent
        dirs = _go_work_use_dirs(text)
        if not dirs:
            continue
        root_id = rel
        add_node(root_id, "component", "go-workspace", [rel])
        for d in dirs:
            norm = os.path.normpath(str(base_dir / d)).replace("\\", "/")
            gomod = f"{norm}/go.mod" if norm != "." else "go.mod"
            if gomod in files_set:
                add_node(gomod, "component", norm, [rel, gomod], deployable_unit=root_id)
                add_edge(root_id, gomod, "project_ref", [rel])
            else:
                add_node(norm, "component", norm, [rel], deployable_unit=root_id)
                add_edge(root_id, norm, "project_ref", [rel])


def _detect_gradle_settings(repo: Path, files: list[str], add_node, add_edge) -> None:
    """Parse Gradle `settings.gradle[.kts]` `include(...)` statements."""
    for rel in files:
        if Path(rel).name not in ("settings.gradle", "settings.gradle.kts"):
            continue
        text = _read_text_safe(repo, rel)
        if text is None:
            continue
        modules: list[str] = []
        for m in re.finditer(r"include\s*[\(\s]([^\n]+)", text):
            modules.extend(re.findall(r"['\"]([^'\"]+)['\"]", m.group(1)))
        if not modules:
            continue
        root_id = rel
        add_node(root_id, "component", "gradle-settings", [rel])
        base_dir = Path(rel).parent
        base_dir_s = "" if str(base_dir) == "." else str(base_dir).replace("\\", "/")
        for mod in modules:
            path_part = mod.lstrip(":").replace(":", "/")
            full = f"{base_dir_s}/{path_part}" if base_dir_s else path_part
            add_node(full, "component", mod, [rel], deployable_unit=root_id)
            add_edge(root_id, full, "project_ref", [rel])


def _detect_maven_modules(repo: Path, categories: dict[str, list[str]], files_set: set[str], add_node, add_edge) -> None:
    """Parse a root `pom.xml`'s `<modules>` block into project_ref edges."""
    for rel in categories.get("java_maven", []):
        text = _read_text_safe(repo, rel)
        if text is None:
            continue
        mm = re.search(r"<modules>(.*?)</modules>", text, re.DOTALL)
        if not mm:
            continue
        modules = re.findall(r"<module>\s*([^<\s]+)\s*</module>", mm.group(1))
        if not modules:
            continue
        root_id = rel
        add_node(root_id, "component", "maven-root", [rel])
        base_dir = Path(rel).parent
        base_dir_s = "" if str(base_dir) == "." else str(base_dir).replace("\\", "/")
        for mod in modules:
            mod_dir = f"{base_dir_s}/{mod}" if base_dir_s else mod
            mod_pom = f"{mod_dir}/pom.xml"
            if mod_pom in files_set:
                add_node(mod_pom, "component", mod, [rel, mod_pom], deployable_unit=root_id)
                add_edge(root_id, mod_pom, "project_ref", [rel])
            else:
                add_node(mod_dir, "component", mod, [rel], deployable_unit=root_id)
                add_edge(root_id, mod_dir, "project_ref", [rel])


def _detect_cargo_workspace(repo: Path, files: list[str], categories: dict[str, list[str]], add_node, add_edge) -> None:
    """Parse a root `Cargo.toml` `[workspace]` `members` glob list."""
    for rel in categories.get("rust_cargo", []):
        text = _read_text_safe(repo, rel)
        if text is None:
            continue
        globs = _cargo_workspace_member_globs(text)
        if not globs:
            continue
        root_dir = str(Path(rel).parent).replace("\\", "/")
        root_dir = "" if root_dir == "." else root_dir
        root_id = rel
        add_node(root_id, "component", "cargo-workspace", [rel])
        for g in globs:
            for mrel in _match_manifest_glob(files, g, "Cargo.toml", base_dir=root_dir):
                if mrel == rel:
                    continue
                mtext = _read_text_safe(repo, mrel)
                mname = None
                if mtext:
                    nm = re.search(r'(?m)^name\s*=\s*"([^"]+)"', mtext)
                    if nm:
                        mname = nm.group(1)
                mname = mname or str(Path(mrel).parent)
                add_node(mrel, "component", mname, [mrel], deployable_unit=root_id)
                add_edge(root_id, mrel, "project_ref", [rel, mrel])


def _detect_python_workspace(repo: Path, files: list[str], categories: dict[str, list[str]], add_node, add_edge) -> None:
    """Parse `pyproject.toml` `[tool.uv.workspace]` / `[tool.rye.workspace]` members."""
    for rel in categories.get("python_requirements", []):
        if Path(rel).name != "pyproject.toml":
            continue
        text = _read_text_safe(repo, rel)
        if text is None:
            continue
        tool, globs = _py_workspace_member_globs(text)
        if not tool or not globs:
            continue
        root_dir = str(Path(rel).parent).replace("\\", "/")
        root_dir = "" if root_dir == "." else root_dir
        root_id = rel
        add_node(root_id, "component", f"{tool}-workspace", [rel])
        for g in globs:
            for mrel in _match_manifest_glob(files, g, "pyproject.toml", base_dir=root_dir):
                if mrel == rel:
                    continue
                mtext = _read_text_safe(repo, mrel)
                mname = None
                if mtext:
                    nm = re.search(r'(?m)^name\s*=\s*"([^"]+)"', mtext)
                    if nm:
                        mname = nm.group(1)
                mname = mname or str(Path(mrel).parent)
                add_node(mrel, "component", mname, [mrel], deployable_unit=root_id)
                add_edge(root_id, mrel, "project_ref", [rel, mrel])


# ---------------------------------------------------------------------------
# package_coordinates helpers (dep_kind / hashes)
# ---------------------------------------------------------------------------

# dep_kind precedence when several manifests declare the same package:
# a runtime declaration outranks an optional one, which outranks a
# build/test-only one. "transitive" is never declared, so it never enters
# the manifest-derived map -- callers emit it explicitly for undeclared
# packages. Absent dep_kind means "the format cannot determine it".
_DEP_KIND_PRECEDENCE = {"prod": 3, "optional": 2, "dev": 1}


def _merge_dep_kind(current: str | None, new: str) -> str:
    if current is None:
        return new
    if _DEP_KIND_PRECEDENCE.get(new, 0) > _DEP_KIND_PRECEDENCE.get(current, 0):
        return new
    return current


# SRI algorithm prefix -> CycloneDX hashAlgorithm name. package_coordinates
# .hashes entries use the CycloneDX hash-object shape {"alg", "content"}
# (hex-encoded content) so export_sbom.py can pass them through unchanged.
_SRI_ALG_MAP = {
    "sha512": "SHA-512",
    "sha384": "SHA-384",
    "sha256": "SHA-256",
    "sha1": "SHA-1",
}


def _sri_hash(integrity: object) -> dict | None:
    """Convert an SRI integrity string (``sha512-<base64>``) into a
    CycloneDX-shaped ``{"alg", "content"}`` hash, or None when the value is
    absent or unparseable. Never emits a malformed hash."""
    if not isinstance(integrity, str):
        return None
    token = integrity.strip().split()
    if not token:
        return None
    alg, sep, b64 = token[0].partition("-")
    cdx_alg = _SRI_ALG_MAP.get(alg.lower())
    if not sep or cdx_alg is None or not b64:
        return None
    try:
        content = base64.b64decode(b64, validate=True).hex()
    except (binascii.Error, ValueError):
        return None
    return {"alg": cdx_alg, "content": content}


# npm dependency blocks -> dep_kind. peerDependencies count as prod: they
# are runtime-relevant declarations (the repo states a runtime requirement
# its consumer must satisfy), not build/test-only deps.
_NPM_DEP_BLOCKS = {
    "dependencies": "prod",
    "devDependencies": "dev",
    "optionalDependencies": "optional",
    "peerDependencies": "prod",
}


def _merge_pkg_dep_blocks(kinds: dict[str, str], data: dict) -> None:
    for block, kind in _NPM_DEP_BLOCKS.items():
        deps = data.get(block)
        if not isinstance(deps, dict):
            continue
        for name in deps:
            if isinstance(name, str) and name:
                kinds[name] = _merge_dep_kind(kinds.get(name), kind)


def _merge_manifest_dep_kinds(kinds: dict[str, str], repo: Path,
                              manifests: list[str]) -> None:
    """Merge dep_kind declarations from every package.json manifest."""
    for rel in manifests:
        data = read_json_safe(repo / rel)
        if data:
            _merge_pkg_dep_blocks(kinds, data)


def _merge_lockfile_project_dep_kinds(kinds: dict[str, str],
                                      packages: dict) -> None:
    """Merge dep_kind declarations from a package-lock.json's project
    entries -- the ``""`` root and workspace-member directory keys carry
    their own dependencies/devDependencies blocks, so member manifests'
    declarations are visible even without reading each package.json."""
    for key, entry in packages.items():
        if not isinstance(entry, dict):
            continue
        if key and "node_modules/" in key:
            continue  # installed package entry, not a project declaration
        _merge_pkg_dep_blocks(kinds, entry)


def _split_node_modules_key(key: str) -> tuple[str, str, list[str]] | None:
    """Split a package-lock ``packages`` key into ``(owner_dir, name,
    ancestors)``.

    Handles top-level ``node_modules/...`` keys and workspace-nested
    ``<dir>/node_modules/...`` keys alike: ``owner_dir`` is the path
    preceding the first ``node_modules/`` segment (``""`` for top-level),
    ``name`` is the final package name (``@scope/name`` stays intact), and
    ``ancestors`` are the enclosing package names for nested installs.
    Returns None when the key carries no ``node_modules/`` segment.
    """
    m = re.search(r"(?:^|/)node_modules/", key)
    if not m:
        return None
    owner = key[: m.start()].strip("/")
    rest = key[m.end():]
    if not rest:
        return None
    parts = rest.split("/node_modules/")
    return owner, parts[-1], parts[:-1]


def _npm_resolved_via(owner: str, ancestors: list[str],
                      packages: dict) -> list[str]:
    """Reconstruct the ``name@version`` ancestor chain for a nested
    package-lock key, generalizing the original top-level-only logic to
    workspace-prefixed keys."""
    resolved_via: list[str] = []
    prefix = f"{owner}/" if owner else ""
    for index, anc in enumerate(ancestors):
        anc_key = (prefix + "node_modules/"
                   + "/node_modules/".join(ancestors[: index + 1]))
        anc_entry = packages.get(anc_key)
        anc_version = (anc_entry.get("version")
                       if isinstance(anc_entry, dict) else None)
        resolved_via.append(f"{anc}@{anc_version}" if anc_version else anc)
    return resolved_via


_PNPM_DEP_GROUPS = ("dependencies", "devDependencies", "optionalDependencies")


def _pnpm_dep_kind(dep_group: str | None) -> str:
    return {"dependencies": "prod", "devDependencies": "dev",
            "optionalDependencies": "optional"}.get(dep_group or "", "prod")


_CARGO_DEP_HEADER_RE = re.compile(r"^\[([^\]]+)\]")
# Matches the dep-name suffix of a sub-table header: "dependencies.foo",
# "dev-dependencies.foo", "target.<t>.dependencies.foo" -- the captured
# header text never contains the surrounding brackets.
_CARGO_SUB_TABLE_RE = re.compile(
    r"(?:^|[.\-])dependencies\.([A-Za-z0-9_\-]+)$")
_CARGO_DEP_LINE_RE = re.compile(
    r"^\s*([A-Za-z0-9_\-]+)\s*(?:\.\s*version)?\s*=")
# Keys that may appear inside a dependency specification but are never a
# dependency name themselves.
_CARGO_SPEC_KEYS = {
    "version", "optional", "package", "path", "git", "features",
    "default-features", "workspace", "registry", "artifact", "lib",
    "branch", "tag", "rev",
}


def _cargo_manifest_dep_kinds(repo: Path, manifests: list[str]) -> dict[str, str]:
    """Map Cargo dependency name -> dep_kind across every Cargo.toml.

    Line-scans ``[dependencies]``-family sections (``[dev-dependencies]``
    and ``[build-dependencies]`` map to ``dev``; ``[workspace.dependencies]``
    and ``[target.*.dependencies]`` map to ``prod``). ``optional = true``
    inside a prod declaration yields ``optional``. ``package = "real"``
    renames resolve to the real crate name, matching Cargo.lock entries.
    """
    kinds: dict[str, str] = {}
    for rel in manifests:
        text = _read_text_safe(repo, rel, max_bytes=300_000)
        if text is None:
            continue
        kind: str | None = None
        stmt_name: str | None = None
        stmt_lines: list[str] = []

        def flush() -> None:
            nonlocal stmt_name, stmt_lines
            if stmt_name is not None and kind is not None:
                body = "\n".join(stmt_lines)
                real = stmt_name
                pm = re.search(r'package\s*=\s*"([^"]+)"', body)
                if pm:
                    real = pm.group(1)
                if kind == "prod" and re.search(
                        r"optional\s*=\s*true", body, re.IGNORECASE):
                    eff = "optional"
                else:
                    eff = kind
                kinds[real] = _merge_dep_kind(kinds.get(real), eff)
            stmt_name = None
            stmt_lines = []

        for raw in text.splitlines():
            line = raw.strip()
            hm = _CARGO_DEP_HEADER_RE.match(line)
            if hm:
                flush()
                header = hm.group(1)
                low = header.lower()
                if "dependencies" not in low:
                    kind = None
                elif "dev-dependencies" in low or "build-dependencies" in low:
                    kind = "dev"
                else:
                    kind = "prod"
                stm = _CARGO_SUB_TABLE_RE.search(header)
                if stm and kind is not None:
                    # [dependencies.foo] / [target.*.dev-dependencies.foo]
                    # sub-table form: the dep name lives in the header.
                    stmt_name = stm.group(1)
                    stmt_lines = []
                continue
            if kind is None:
                continue
            dm = _CARGO_DEP_LINE_RE.match(raw)
            if dm and dm.group(1) not in _CARGO_SPEC_KEYS:
                flush()
                stmt_name = dm.group(1)
                stmt_lines = [raw]
            elif stmt_name is not None:
                stmt_lines.append(raw)
        flush()
    return kinds


def _detect_npm_lockfile_deps(repo: Path, categories: dict[str, list[str]], add_node, add_edge) -> None:
    """Seed `package` nodes and `depends_on` edges from `package-lock.json` (v2/v3).

    Best-effort: `resolved_via` is derived from the nested `node_modules/`
    key structure where present; flat v3 layouts without nesting leave it
    empty rather than attempting an expensive full dependency-graph resolve.
    Workspace-nested keys (``<dir>/node_modules/...``) are covered: the
    package is recorded with dep_kind resolved against every manifest's
    declaration blocks, repo-wide.
    """
    for rel in categories.get("lockfiles", []):
        if Path(rel).name != "package-lock.json":
            continue
        data = read_json_safe(repo / rel)
        if not data:
            continue
        packages = data.get("packages")
        if not isinstance(packages, dict):
            continue

        root_dir = str(Path(rel).parent).replace("\\", "/")
        root_dir = "" if root_dir == "." else root_dir
        root_pkg_path = f"{root_dir}/package.json" if root_dir else "package.json"
        root_data = read_json_safe(repo / root_pkg_path) or {}
        root_id = root_pkg_path if (repo / root_pkg_path).is_file() else rel

        # Ensure a node exists for root_id before adding any edge from it.
        # This function runs unconditionally on every package-lock.json,
        # independent of npm/pnpm workspace membership -- _detect_npm_pnpm_workspaces()
        # only creates a node for a package.json that declares "workspaces" or is a
        # workspace member, so a standalone package (its own package-lock.json, not
        # linked into any workspace) never gets a node from that function. Without
        # this add_node() call, every depends_on edge below is dangling by
        # construction -- exactly the bug a real run surfaced (100k+ dangling-edge
        # errors from one large, unlinked package.json). add_node() merges evidence
        # into an existing node of the same id rather than duplicating or
        # overwriting it, so this is a no-op beyond an evidence merge when the
        # workspace-detection function already created this node.
        root_name = root_data.get("name") or (root_dir or repo.name)
        add_node(root_id, "component", root_name, [rel])

        # dep_kind is resolved repo-wide: every package.json manifest plus
        # every project entry in this lockfile ("" root and workspace-member
        # directory keys carry their own dependency blocks) contributes its
        # declarations. A package declared anywhere is `direct`; undeclared
        # packages are `transitive`.
        dep_kinds: dict[str, str] = {}
        _merge_manifest_dep_kinds(
            dep_kinds, repo, categories.get("node_package_manifests", []))
        _merge_lockfile_project_dep_kinds(dep_kinds, packages)

        parsed = []
        for key, entry in packages.items():
            if key == "" or not isinstance(entry, dict):
                continue
            split = _split_node_modules_key(key)
            if split is None:
                continue
            owner, name, ancestors = split
            if not name:
                continue
            parsed.append((owner, name, ancestors, entry))
        # Shallow entries first (stable sort keeps lockfile order within a
        # depth): when the same pkg_id appears both at top level and nested,
        # the direct coordinates are written before the transitive ones so
        # add_node's first-writer merge keeps the accurate flags.
        parsed.sort(key=lambda item: len(item[2]))

        for owner, name, ancestors, entry in parsed:
            version = entry.get("version")
            if not version:
                continue
            resolved_via = _npm_resolved_via(owner, ancestors, packages)
            kind = dep_kinds.get(name)
            # A nested install is never the manifest-declared resolution --
            # npm nests precisely when the required version differs from
            # the hoisted one -- so ancestor-carrying entries are transitive
            # even when the bare name is declared somewhere.
            is_declared = kind is not None and not ancestors
            direct = is_declared
            dep_kind = kind if is_declared else "transitive"
            coords = {
                "ecosystem": "npm", "name": name, "version": version,
                "direct": direct, "dep_kind": dep_kind,
                "resolved_via": resolved_via,
            }
            integrity_hash = _sri_hash(entry.get("integrity"))
            if integrity_hash:
                coords["hashes"] = [integrity_hash]
            pkg_id = f"pkg:npm:{name}@{version}"
            add_node(
                pkg_id, "package", name, [rel],
                package_coordinates=coords,
            )
            add_edge(root_id, pkg_id, "depends_on", [rel])

    # TODO: yarn.lock/go.sum/Pipfile.lock/poetry.lock/
    # packages.lock.json/uv.lock/gradle.lockfile/composer.lock/Gemfile.lock
    # dependency-graph parsing deferred -- these require a real YAML/lock
    # parser to do safely and are out of scope for this pass.


def _pnpm_resolved_packages(text: str) -> dict[str, dict]:
    """Collect ``packages:``/``snapshots:`` entries into
    ``{pkg_id: {name, version, integrity?}}``.

    Runs as a pre-pass so importer-declared deps (emitted during the main
    scan, before these sections are reached) can still pick up
    ``resolution.integrity`` hashes. ``packages:`` precedes ``snapshots:``
    in the file, so the first writer (carrying the integrity) wins. Keys
    are ``name@version`` (v6+, peer-suffixed) or ``/name/version`` /
    ``/@scope/name/version`` (v5); non-registry specs are skipped by
    ``_pnpm_pkg_id``.
    """
    resolved: dict[str, dict] = {}
    section = None
    cur_pkg_id = None
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip())
        stripped = raw.strip()
        if indent == 0:
            key = stripped.rstrip(":").strip("'\"")
            section = key if key in ("packages", "snapshots") else None
            cur_pkg_id = None
            continue
        if section not in ("packages", "snapshots"):
            continue
        if indent <= 2:
            cur_pkg_id = None
            key = stripped.split(":")[0].strip().strip("'\"").lstrip("/")
            key = key.split("(", 1)[0]
            if "@" in key:
                name, _, version = key.rpartition("@")
            else:
                # v5 layout: /name/version or /@scope/name/version.
                segs = [s for s in key.split("/") if s]
                if len(segs) < 2:
                    continue
                name, version = "/".join(segs[:-1]), segs[-1]
                version = version.split("_", 1)[0]  # v5 peer suffix
            if not name or not version:
                continue
            pkg_id = _pnpm_pkg_id(name, version)
            if pkg_id and pkg_id not in resolved:
                resolved[pkg_id] = {"name": name, "version": version}
                cur_pkg_id = pkg_id
        elif cur_pkg_id is not None:
            im = re.search(
                r"\bintegrity\s*:\s*[\"']?([^\"'\s,}]+)", stripped)
            if im and "integrity" not in resolved[cur_pkg_id]:
                resolved[cur_pkg_id]["integrity"] = im.group(1)
    return resolved


def _pnpm_pkg_id(name: str, version: str) -> str | None:
    """Normalize a pnpm dep name+version into a package node id, or None for
    non-registry specs (workspace `link:`/`file:`/`workspace:` entries are
    sibling manifests, not packages)."""
    if not name or not version:
        return None
    version = version.split("(", 1)[0].strip()  # peer-suffix "ver(peer@x)"
    if not version or version.startswith(("link:", "file:", "workspace:", "npm:")):
        return None
    return f"pkg:npm:{name}@{version}"


def _detect_pnpm_lockfile_deps(repo: Path, categories: dict[str, list[str]],
                               files_set: set, add_node, add_edge) -> None:
    """Seed `package` nodes/`depends_on` edges from `pnpm-lock.yaml` (v5-v9).

    Line-scan, stdlib-only -- no YAML parser. Three shapes are handled:

    * ``importers:`` -- each workspace member's ``dependencies:`` /
      ``devDependencies:`` / ``optionalDependencies:`` carry
      ``specifier:``+``version:`` pairs (v6+) or an inline ``name: version``
      (v5). These are *direct* deps and get a ``depends_on`` edge from the
      member's package.json.
    * top-level ``dependencies:``/``devDependencies:``/``optionalDependencies:``
      (v5 lockfiles, which have no ``importers:`` section) -- same treatment
      against the root manifest.
    * ``packages:`` / ``snapshots:`` -- flat resolved-package keys collected
      and emitted after the scan so importer-declared nodes always win the
      merge. These get ``dep_kind: "transitive"`` and no edge: pnpm's
      content-addressed store records no per-importer parent information
      that a line scan can reconstruct honestly, and a false edge is worse
      than none. ``resolution.integrity`` values become ``hashes``.

    Key format for both sections is ``name@version`` (optionally ``/name@ver``
    in v6, quoted, and peer-suffixed ``(peer@x)`` in v9+).
    """
    for rel in categories.get("lockfiles", []):
        if Path(rel).name != "pnpm-lock.yaml":
            continue
        text = _read_text_safe(repo, rel, max_bytes=10_000_000)
        if not text:
            continue
        root_dir = str(Path(rel).parent).replace("\\", "/")
        root_dir = "" if root_dir == "." else root_dir

        # Pre-pass: packages:/snapshots: resolved entries with their
        # integrity hashes, so importer-declared deps emitted during the
        # scan below can carry hashes too (add_node keeps first-writer
        # coordinates, and importers: precedes packages: in the file).
        resolved = _pnpm_resolved_packages(text)

        section = None        # importers | v5deps | None (packages/snapshots
                              # are handled by the pre-pass above)
        importer = None       # current importer dir under importers:
        dep_group = None      # dependencies | devDependencies | optionalDependencies
        pending_dep = None    # dep name awaiting its version: line
        for raw in text.splitlines():
            if not raw.strip() or raw.lstrip().startswith("#"):
                continue
            indent = len(raw) - len(raw.lstrip())
            stripped = raw.strip()

            if indent == 0:
                key = stripped.rstrip(":").strip("'\"")
                if key == "importers":
                    section = key
                    dep_group = None
                elif key in _PNPM_DEP_GROUPS:
                    # pnpm-lock v5: top-level dep sections, no importers:.
                    section = "v5deps"
                    dep_group = key
                else:
                    section = None
                    dep_group = None
                importer = pending_dep = None
                continue

            if section == "importers":
                if indent == 2 and stripped.endswith(":"):
                    importer = stripped[:-1].strip("'\"")
                    dep_group = pending_dep = None
                elif indent == 4 and stripped.endswith(":"):
                    dep_group = stripped[:-1]
                    pending_dep = None
                elif indent == 6 and dep_group in _PNPM_DEP_GROUPS:
                    if stripped.endswith(":"):
                        pending_dep = stripped[:-1].strip("'\"")
                    elif ":" in stripped:
                        # v5 inline form: `name: version`
                        name, _, version = stripped.partition(":")
                        pkg_id = _pnpm_pkg_id(name.strip("'\""), version.strip().strip("'\""))
                        if pkg_id:
                            _pnpm_link_dep(repo, rel, root_dir, importer,
                                           dep_group, pkg_id, name.strip("'\""),
                                           version, resolved, files_set,
                                           add_node, add_edge)
                elif indent == 8 and pending_dep:
                    if stripped.startswith("version:"):
                        version = stripped.split(":", 1)[1].strip().strip("'\"")
                        pkg_id = _pnpm_pkg_id(pending_dep, version)
                        if pkg_id:
                            _pnpm_link_dep(repo, rel, root_dir, importer,
                                           dep_group, pkg_id, pending_dep,
                                           version, resolved, files_set,
                                           add_node, add_edge)
                        pending_dep = None
                    elif not stripped.startswith("specifier:"):
                        # specifier: precedes version: in the lockfile; any
                        # other key means the dep entry ended without one.
                        pending_dep = None

            elif section == "v5deps":
                if indent == 2 and stripped.endswith(":"):
                    pending_dep = stripped[:-1].strip("'\"")
                elif indent == 4 and pending_dep:
                    if stripped.startswith("version:"):
                        version = stripped.split(":", 1)[1].strip().strip("'\"")
                        pkg_id = _pnpm_pkg_id(pending_dep, version)
                        if pkg_id:
                            _pnpm_link_dep(repo, rel, root_dir, None,
                                           dep_group, pkg_id, pending_dep,
                                           version, resolved, files_set,
                                           add_node, add_edge)
                        pending_dep = None
                    elif not stripped.startswith("specifier:"):
                        pending_dep = None

        # Emit resolved packages only after the whole file is scanned, so
        # importer-declared nodes (written during the scan above) always win
        # the add_node merge for packages that are both direct and resolved.
        for pkg_id, entry in resolved.items():
            coords = {
                "ecosystem": "npm", "name": entry["name"],
                "version": entry["version"], "direct": False,
                "dep_kind": "transitive", "resolved_via": []}
            integrity_hash = _sri_hash(entry.get("integrity"))
            if integrity_hash:
                coords["hashes"] = [integrity_hash]
            add_node(pkg_id, "package", entry["name"], [rel],
                     package_coordinates=coords)


def _pnpm_link_dep(repo: Path, rel: str, root_dir: str, importer: str | None,
                   dep_group: str, pkg_id: str, name: str, version: str,
                   resolved: dict, files_set: set, add_node, add_edge) -> None:
    """Add a direct-dependency package node plus a depends_on edge from the
    importing workspace member's manifest (only when that manifest is a
    tracked file -- a phantom source would be a dangling edge)."""
    version = version.split("(", 1)[0].strip()
    coords = {
        "ecosystem": "npm", "name": name, "version": version,
        "direct": True, "dep_kind": _pnpm_dep_kind(dep_group),
        "resolved_via": []}
    entry = resolved.get(pkg_id)
    integrity_hash = _sri_hash(entry.get("integrity") if entry else None)
    if integrity_hash:
        coords["hashes"] = [integrity_hash]
    add_node(pkg_id, "package", name, [rel],
             package_coordinates=coords)
    member_dir = (
        f"{root_dir}/{importer}" if root_dir else importer
    ) if importer and importer != "." else root_dir
    manifest = f"{member_dir}/package.json" if member_dir else "package.json"
    if manifest in files_set:
        add_node(manifest, "component", member_dir or repo.name, [rel])
        add_edge(manifest, pkg_id, "depends_on", [rel])


def _detect_cargo_lockfile_deps(repo: Path, categories: dict[str, list[str]], add_node, add_edge) -> None:
    """Seed `package` nodes and `depends_on` edges from `Cargo.lock` (TOML) via a line scan."""
    for rel in categories.get("lockfiles", []):
        if Path(rel).name != "Cargo.lock":
            continue
        text = _read_text_safe(repo, rel)
        if text is None:
            continue
        packages: list[dict] = []
        current: dict | None = None
        in_deps = False
        for line in text.splitlines():
            stripped = line.strip()
            if stripped == "[[package]]":
                if current:
                    packages.append(current)
                current = {"name": None, "version": None, "dependencies": []}
                in_deps = False
                continue
            if current is None:
                continue
            m = re.match(r'name\s*=\s*"([^"]+)"', stripped)
            if m:
                current["name"] = m.group(1)
                in_deps = False
                continue
            m = re.match(r'version\s*=\s*"([^"]+)"', stripped)
            if m:
                current["version"] = m.group(1)
                in_deps = False
                continue
            if stripped.startswith("dependencies"):
                m_inline = re.match(r"dependencies\s*=\s*\[(.*)\]\s*$", stripped)
                if m_inline:
                    current["dependencies"].extend(re.findall(r'"([^"]+)"', m_inline.group(1)))
                    in_deps = False
                else:
                    in_deps = True
                continue
            if in_deps:
                if stripped == "]":
                    in_deps = False
                    continue
                m_item = re.match(r'"([^"]+)"', stripped)
                if m_item:
                    current["dependencies"].append(m_item.group(1))
        if current:
            packages.append(current)
        if not packages:
            continue

        by_name: dict[str, list[dict]] = {}
        for p in packages:
            if p["name"]:
                by_name.setdefault(p["name"], []).append(p)

        root_dir = str(Path(rel).parent).replace("\\", "/")
        root_dir = "" if root_dir == "." else root_dir
        root_toml = f"{root_dir}/Cargo.toml" if root_dir else "Cargo.toml"
        root_id = root_toml if (repo / root_toml).is_file() else rel

        # dep_kind is resolved repo-wide across every Cargo.toml: prod/dev/
        # build declarations, workspace.dependencies, target-specific tables,
        # optional = true and `package = "real"` renames are all honored.
        dep_kinds = _cargo_manifest_dep_kinds(
            repo, categories.get("rust_cargo", []))

        def pkg_id(name: str, version: str) -> str:
            return f"pkg:crates.io:{name}@{version}"

        for p in packages:
            if not p["name"] or not p["version"]:
                continue
            nid = pkg_id(p["name"], p["version"])
            kind = dep_kinds.get(p["name"])
            direct = kind is not None
            dep_kind = kind if kind else "transitive"
            add_node(
                nid, "package", p["name"], [rel],
                package_coordinates={
                    "ecosystem": "crates.io", "name": p["name"], "version": p["version"],
                    "direct": direct, "dep_kind": dep_kind, "resolved_via": [],
                },
            )
            if direct:
                add_edge(root_id, nid, "depends_on", [rel])
            for dep_raw in p["dependencies"]:
                dep_parts = dep_raw.split()
                dep_name = dep_parts[0]
                dep_version = dep_parts[1] if len(dep_parts) > 1 else None
                candidates = by_name.get(dep_name, [])
                target = None
                if dep_version:
                    target = next((c for c in candidates if c["version"] == dep_version), None)
                elif len(candidates) == 1:
                    target = candidates[0]
                if target is None:
                    continue
                add_edge(nid, pkg_id(target["name"], target["version"]), "depends_on", [rel])


# ---------------------------------------------------------------------------
# Package usage scan -- static import sites + binding references
# ---------------------------------------------------------------------------

_JS_SPEC_RES = (
    re.compile(r"\bfrom\s*['\"]([^'\"]+)['\"]"),
    re.compile(r"\bimport\s*['\"]([^'\"]+)['\"]"),
    re.compile(r"\bimport\s*\(\s*['\"]([^'\"]+)['\"]"),
    re.compile(r"\brequire\s*\(\s*['\"]([^'\"]+)['\"]"),
)
_JS_USAGE_EXTS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts"}
_RUST_USE_RE = re.compile(r"^\s*use\s+([A-Za-z_][A-Za-z0-9_]*)")
_RUST_EXTERN_RE = re.compile(r"^\s*extern\s+crate\s+([A-Za-z_][A-Za-z0-9_]*)")
_RUST_PATH_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)::")
_RUST_SKIP_IDENTS = {"crate", "self", "super"}
_RUST_IMPORT_LINE_RE = re.compile(r"^\s*(pub\s+)?(use|extern\s+crate)\b")
_JS_IDENT = r"[A-Za-z_$][\w$]*"
_JS_IMPORT_CLAUSE_RE = re.compile(
    r"\bimport\s+(?:type\s+)?(.+?)\s+from\s*['\"]([^'\"]+)['\"]")
_JS_REQUIRE_RE = re.compile(
    r"\b(?:const|let|var)\s+(.+?)\s*=\s*require\s*\(\s*['\"]([^'\"]+)['\"]")
_JS_BRACE_RE = re.compile(r"\{([^}]*)\}")
# Path conventions mirroring the test_and_fixture_files taxonomy plus
# common per-language test naming (test_foo.py, foo_test.go).
_TEST_PATH_RE = re.compile(
    r"(?i)(^|/)(tests?|__tests__|spec|e2e|fixtures?|mocks?)(/|$)"
    r"|\.(test|spec|mock|fixture)\.[^/]+$"
    r"|(^|/)test_[^/]*\.[^/]+$"
    r"|_test\.[^/]+$")
_USAGE_MAX_CITATIONS = 50
_USAGE_MAX_BINDINGS = 300


def _npm_spec_root(spec: str) -> str | None:
    """Root package name for an npm import/require specifier, or None for
    relative, internal-alias or otherwise non-registry specifiers."""
    if not spec or spec[0] in "./#":
        return None
    parts = spec.split("/")
    if spec.startswith("@"):
        # Scoped name is the first TWO segments; '@/'-style path aliases
        # and bare '@scope' fragments are not registry packages.
        if len(parts) < 2 or len(parts[0]) <= 1 or not parts[1]:
            return None
        return f"{parts[0]}/{parts[1]}"
    return parts[0] or None


def _is_test_path(rel: str) -> bool:
    """True when a repo-relative path looks like test/spec code by
    directory or filename convention. Convention-based only -- a
    production file under a test-looking directory is misclassified, and
    inline test modules (e.g. Rust ``#[cfg(test)]``) are not detected."""
    return bool(_TEST_PATH_RE.search(rel))


def _js_clause_bindings(clause: str) -> list[str]:
    """Local binding names introduced by an ES import clause body or a
    ``require()`` destructuring pattern.

    Handles ``NAME``, ``NAME, { a, b as c }``, ``* as ns``, ``{ a, b: c }``
    and skips ``type``-only specifiers. Named-import collisions with
    unrelated same-named identifiers are an accepted best-effort limit.
    """
    names: list[str] = []
    clause = clause.strip()
    if clause.startswith("type "):
        clause = clause[5:].lstrip()
    head = ""
    if not clause.startswith(("{", "*")):
        m = re.match(rf"({_JS_IDENT})", clause)
        if m:
            head = m.group(1)
            rest = clause[m.end():].lstrip()
            clause = rest[1:].lstrip() if rest.startswith(",") else ""
    m = re.match(rf"\*\s+as\s+({_JS_IDENT})", clause)
    if m:
        names.append(m.group(1))
        clause = ""
    bm = _JS_BRACE_RE.search(clause)
    if bm:
        for item in bm.group(1).split(","):
            item = item.strip()
            if not item or item.startswith("type "):
                continue
            local = item.rsplit(" as ", 1)[-1] if " as " in item else item
            if ":" in local:
                local = local.rsplit(":", 1)[-1]
            nm = re.match(rf"({_JS_IDENT})", local.strip())
            if nm:
                names.append(nm.group(1))
    if head:
        names.append(head)
    return names


def _js_file_bindings(line: str) -> list[tuple[str, str]]:
    """(local_binding, specifier) pairs declared by one source line:
    ES ``import`` clauses and ``const/let/var ... = require()`` forms."""
    out: list[tuple[str, str]] = []
    for m in _JS_IMPORT_CLAUSE_RE.finditer(line):
        for binding in _js_clause_bindings(m.group(1)):
            out.append((binding, m.group(2)))
    for m in _JS_REQUIRE_RE.finditer(line):
        lhs = m.group(1).strip()
        bm = _JS_BRACE_RE.search(lhs)
        bindings = (_js_clause_bindings(lhs) if bm
                    else [m2.group(1) for m2 in
                          [re.match(rf"({_JS_IDENT})", lhs)] if m2])
        for binding in bindings:
            out.append((binding, m.group(2)))
    return out


def _binding_ref_res(names: list[str]) -> tuple[re.Pattern, re.Pattern]:
    """Compiled reference detectors for a file's local bindings.

    ``call_rx`` matches a binding followed by ``.``, ``(`` or ``[`` --
    member access, calls, indexing, and ``<Name`` JSX handled by
    ``jsx_rx``. String literals and comments may still produce a rare
    false reference; that is an accepted best-effort limit.
    """
    alt = "|".join(sorted((re.escape(n) for n in names),
                         key=len, reverse=True))
    call_rx = re.compile(rf"(?<![.\w$])({alt})\s*[.(\[]")
    jsx_rx = re.compile(rf"(?<=<)\s*({alt})(?=[\s/>.])")
    return call_rx, jsx_rx


def _annotate_package_usage(repo: Path, files: list[str],
                            category_map: dict[str, str],
                            nodes: dict[str, dict]) -> None:
    """Record observed package usage on package nodes' coordinates.

    Populates ``package_coordinates.usage`` with two evidence tiers for
    ecosystems with deterministic import syntax -- npm-family JS/TS
    specifiers and Cargo ``use``/``extern crate``:

    - ``imports``: lines declaring an import/require of the package
      name, split into ``prod``/``test`` citation buckets by path
      convention.
    - ``refs``: lines referencing an import *binding* beyond its
      declaration (JS default/namespace/named imports and ``require()``
      bindings followed by ``.``, ``(``, ``[`` or JSX ``<Name``; Rust
      ``crate_name::`` qualified paths). This is a stronger "the code
      actually touches this package" signal than a bare import, but it
      is still name-level and cannot prove execution -- true
      call-graph reachability stays with downstream slicers.

    Each bucket carries bounded sorted ``path:line`` ``sites`` plus a
    ``total`` count. This is *observed* usage evidence for downstream
    SBOM prioritization: it credits every installed version of an
    imported name, is blind to dynamic/string-based loading, misses
    Rust trait-method calls (``x.serialize()`` carries no crate marker)
    and JS bare-value passing, and is absent entirely for ecosystems
    without a lockfile parser -- so missing usage never proves
    non-use. Best-effort: any failure leaves coordinates untouched.
    """
    try:
        pkg_nodes = [
            n for n in nodes.values()
            if n.get("kind") == "package"
            and isinstance(n.get("package_coordinates"), dict)
        ]
        if not pkg_nodes:
            return
        # ecosystem -> {lookup_name(lower): [node_ids]}
        indexes: dict[str, dict[str, list[str]]] = {}
        for node in pkg_nodes:
            coords = node["package_coordinates"]
            eco = str(coords.get("ecosystem") or "").strip().lower()
            name = coords.get("name")
            if not eco or not isinstance(name, str) or not name:
                continue
            idx = indexes.setdefault(eco, {})
            idx.setdefault(name.lower(), []).append(node["id"])
            if eco in ("crates.io", "cargo", "crates"):
                # Rust `use` paths spell hyphens as underscores.
                idx.setdefault(
                    name.lower().replace("-", "_"), []).append(node["id"])

        js_index = indexes.get("npm", {})
        rust_index: dict[str, list[str]] = {}
        for eco in ("crates.io", "cargo", "crates"):
            for key, ids in indexes.get(eco, {}).items():
                rust_index.setdefault(key, []).extend(ids)
        need_js, need_rust = bool(js_index), bool(rust_index)
        if not (need_js or need_rust):
            return

        # usage[nid][kind][bucket] = {"sites": [...], "total": int}
        usage: dict[str, dict[str, dict[str, dict]]] = {}
        seen: set[tuple[str, str, str, str]] = set()

        def record(node_ids: list[str], kind: str, bucket: str,
                   rel: str, lineno: int) -> None:
            cite = f"{rel}:{lineno}"
            for nid in node_ids:
                key = (nid, kind, bucket, cite)
                if key in seen:
                    continue
                seen.add(key)
                slot = usage.setdefault(nid, {}).setdefault(
                    kind, {}).setdefault(
                    bucket, {"sites": [], "total": 0})
                slot["total"] += 1
                if len(slot["sites"]) < _USAGE_MAX_CITATIONS:
                    slot["sites"].append(cite)

        for rel in files:
            suffix = Path(rel).suffix.lower()
            if need_js and suffix in _JS_USAGE_EXTS:
                mode = "js"
            elif need_rust and suffix == ".rs":
                mode = "rust"
            else:
                continue
            if should_skip_content_scan(rel, category_map.get(rel)):
                continue
            lines = read_text_lines(repo / rel, max_bytes=300_000)
            if not lines:
                continue
            bucket = "test" if _is_test_path(rel) else "prod"

            if mode == "js":
                # Pass 1: bindings declared anywhere in the file are
                # visible file-wide, so collect before scanning refs.
                file_bindings: dict[str, str] = {}
                for line in lines:
                    for binding, spec in _js_file_bindings(line):
                        root = _npm_spec_root(spec)
                        if root and len(file_bindings) < _USAGE_MAX_BINDINGS:
                            file_bindings[binding] = root
                call_rx = jsx_rx = None
                if file_bindings:
                    call_rx, jsx_rx = _binding_ref_res(
                        list(file_bindings))
                for lineno, line in enumerate(lines, start=1):
                    stripped = line.strip()
                    if stripped.startswith(("//", "/*", "*")):
                        continue  # full-line comments can't hold live code
                    for rx in _JS_SPEC_RES:
                        for m in rx.finditer(line):
                            root = _npm_spec_root(m.group(1))
                            if root:
                                record(js_index.get(root.lower(), ()),
                                       "imports", bucket, rel, lineno)
                    if call_rx is None:
                        continue
                    for m in call_rx.finditer(line):
                        root = file_bindings.get(m.group(1))
                        if root:
                            record(js_index.get(root.lower(), ()),
                                   "refs", bucket, rel, lineno)
                    for m in jsx_rx.finditer(line):
                        root = file_bindings.get(m.group(1))
                        if root:
                            record(js_index.get(root.lower(), ()),
                                   "refs", bucket, rel, lineno)
            else:
                for lineno, line in enumerate(lines, start=1):
                    stripped = line.strip()
                    if stripped.startswith(("//", "/*", "*")):
                        continue  # comments can't hold live code
                    # A `use`/`extern crate` line's own qualified path is
                    # the import itself, not a beyond-import reference.
                    if not _RUST_IMPORT_LINE_RE.match(line):
                        for m in _RUST_PATH_RE.finditer(line):
                            ident = m.group(1)
                            if ident in _RUST_SKIP_IDENTS:
                                continue
                            record(rust_index.get(ident, ()),
                                   "refs", bucket, rel, lineno)
                    for rx in (_RUST_USE_RE, _RUST_EXTERN_RE):
                        m = rx.match(line)
                        if m and m.group(1) not in _RUST_SKIP_IDENTS:
                            record(rust_index.get(m.group(1), ()),
                                   "imports", bucket, rel, lineno)
                            break

        for node in pkg_nodes:
            nid = node["id"]
            node_usage = usage.get(nid)
            if not node_usage:
                continue
            obj: dict[str, dict] = {}
            for kind in ("imports", "refs"):
                kind_buckets = node_usage.get(kind)
                if not kind_buckets:
                    continue
                kind_obj: dict[str, dict] = {}
                kind_total = 0
                for b in ("prod", "test"):
                    slot = kind_buckets.get(b)
                    if not slot:
                        continue
                    kind_obj[b] = {
                        "sites": sorted(slot["sites"]),
                        "total": slot["total"],
                    }
                    kind_total += slot["total"]
                if kind_total:
                    kind_obj["total"] = kind_total
                    obj[kind] = kind_obj
            if obj:
                node["package_coordinates"]["usage"] = obj
    except Exception:
        # Usage annotation is evidence enrichment, not a control: a
        # malformed file must never abort the graph build.
        return


DATASTORE_ENV_PATTERN = re.compile(
    r"(?i)\b(DATABASE_URL|DB_CONNECTION|MONGO_URI|REDIS_URL|POSTGRES_URL|MYSQL_URL|CONNECTION_STRING)\b"
)

DATASTORE_IMAGE_PATTERN = re.compile(
    r"(?i)(postgres|mysql|mariadb|mongo|redis|elasticsearch|cassandra|dynamodb-local|sqlserver|mssql)"
)


def _detect_datastore_env_vars(repo: Path, files: list[str], category_map: dict[str, str], add_node, add_edge) -> None:
    """Detect connection-string-shaped env var identifiers in config files.

    Deduplicated by identifier name across the repository: a `DATABASE_URL`
    referenced in three files is one node with three evidence entries.
    """
    relevant_cats = {"env_files", "app_config_files", "config_directories", "compose_files"}
    grouped: dict[str, set[str]] = {}
    for rel in files:
        cat = category_map.get(rel)
        name = Path(rel).name
        is_relevant = (
            cat in relevant_cats
            or name.startswith(".env")
            or re.search(r"appsettings[^/]*\.json$", name, re.IGNORECASE)
            or re.search(r"application[^/]*\.(ya?ml|yml|properties)$", name, re.IGNORECASE)
            or name.endswith((".yaml", ".yml"))
        )
        if not is_relevant:
            continue
        lines = read_text_lines(repo / rel, max_bytes=200_000)
        if not lines:
            continue
        for i, line in enumerate(lines, start=1):
            for m in DATASTORE_ENV_PATTERN.finditer(line):
                var_name = m.group(1).upper()
                grouped.setdefault(var_name, set()).add(f"{rel}:{i}")
    for var_name, evidence in grouped.items():
        add_node(
            f"datastore:env:{var_name}", "data_store", var_name, sorted(evidence),
            confidence="inferred", trust_zone="data",
        )


def _detect_datastore_compose_services(repo: Path, categories: dict[str, list[str]], add_node, add_edge) -> None:
    """Detect data-store services in `docker-compose*.yml` via a line-scan for known DB images."""
    for rel in categories.get("compose_files", []):
        lines = read_text_lines(repo / rel, max_bytes=200_000)
        if not lines:
            continue
        current_service: str | None = None
        for i, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            indent = len(line) - len(line.lstrip(" "))
            if re.match(r"^services\s*:\s*$", stripped):
                continue
            m_svc = re.match(r"^([A-Za-z0-9_.\-]+):\s*$", stripped)
            if m_svc and indent in (2, 4) and not stripped.startswith("-"):
                current_service = m_svc.group(1)
                continue
            m_image = re.match(r"^image:\s*['\"]?([^'\"\n#]+)", stripped)
            if m_image and current_service:
                image = m_image.group(1).strip()
                if DATASTORE_IMAGE_PATTERN.search(image):
                    node_id = f"datastore:compose:{rel}:{current_service}"
                    add_node(
                        node_id, "data_store", current_service, [f"{rel}:{i}"],
                        confidence="inferred", trust_zone="data",
                    )


# ---------------------------------------------------------------------------
# Compose runtime projection (deployable-units wiring)
# ---------------------------------------------------------------------------
#
# When `deployable-units.json` (derive_units.py) exists, compose files become
# the deterministic source for runtime edges too: `depends_on:`/`links:` and
# connection-string env URIs are projected onto the graph as depends_on /
# http / rpc / queue / read / write edges between the services' graph nodes.
# This is layer 1 wiring -- declared topology only, resolved statically with
# no runtime inspection; agents enrich it later with semantic edge data.

COMPOSE_SVC_HEADER_RE = re.compile(r"^  ([A-Za-z0-9_.\-]+):\s*$")
COMPOSE_BUILD_SCALAR_RE = re.compile(r'^\s*build:[ \t]*(\S.*)$', re.MULTILINE)
COMPOSE_BUILD_BLOCK_RE = re.compile(r'^\s*build:\s*$', re.MULTILINE)
COMPOSE_BUILD_CONTEXT_RE = re.compile(r'^\s*context:[ \t]*(\S.*)$', re.MULTILINE)
COMPOSE_IMAGE_RE = re.compile(r'^\s*image:\s*[\'\"]?([^\'\"\n#]+)', re.MULTILINE)
COMPOSE_URI_RE = re.compile(
    r"\b([A-Za-z][A-Za-z0-9+.-]*)://(?:[^@/\s'\"]+@)?([A-Za-z0-9_.\-]+)")
COMPOSE_HOST_KEY_ENV_RE = re.compile(
    r"^\s*-?\s*[A-Za-z_][A-Za-z0-9_]*"
    r"(?:_URL|_URI|_HOST|_HOSTNAME|_ENDPOINT|_ADDR|_SERVER|_DSN|_BROKER|_TARGET)"
    r"\s*=\s*[\"']?([A-Za-z0-9_.\-]+)[\"']?\s*$",
    re.IGNORECASE,
)

HTTP_URI_SCHEMES = {"http", "https", "ws", "wss"}
QUEUE_URI_SCHEMES = {"amqp", "amqps", "mqtt", "kafka", "nats"}
DATASTORE_URI_SCHEMES = {
    "postgres", "postgresql", "mysql", "mariadb", "mongodb", "mongodb+srv",
    "redis", "rediss", "elasticsearch", "cassandra", "mssql", "sqlserver",
    "dynamodb",
}
FILEISH_URI_SCHEMES = {"unix", "file", "sqlite", "sqlite3", "jar"}


def _is_local_host(host: str) -> bool:
    return host in ("localhost", "0.0.0.0", "::1") or host.startswith("127.")


def _compose_service_blocks(text: str) -> list[tuple[str, int, list[tuple[int, str]]]]:
    """Return [(service_name, header_line, [(line_no, line)])] for the
    `services:` section of a compose file -- a line-scan, not a YAML parse,
    consistent with derive_units.parse_compose_services."""
    out: list[tuple[str, int, list[tuple[int, str]]]] = []
    in_services = False
    current: str | None = None
    header_line = 0
    block: list[tuple[int, str]] = []
    for i, line in enumerate(text.splitlines(), start=1):
        if re.match(r"^services:\s*$", line):
            in_services = True
            continue
        if not in_services:
            continue
        header = COMPOSE_SVC_HEADER_RE.match(line)
        if header:
            if current is not None:
                out.append((current, header_line, block))
            current, header_line, block = header.group(1), i, []
            continue
        if line.strip() and re.match(r"^\S", line):
            # Dedented to column 0: the services: section has ended.
            if current is not None:
                out.append((current, header_line, block))
            current, in_services = None, False
            continue
        if current is not None:
            block.append((i, line))
    if current is not None:
        out.append((current, header_line, block))
    return out


def _compose_build_path(block_text: str) -> str | None:
    """`build:`/`build.context:` path for a service block (scalar or map form)."""
    m = COMPOSE_BUILD_SCALAR_RE.search(block_text)
    if m:
        return m.group(1).strip().strip('"\'')
    if COMPOSE_BUILD_BLOCK_RE.search(block_text):
        m2 = COMPOSE_BUILD_CONTEXT_RE.search(block_text)
        if m2:
            return m2.group(1).strip().strip('"\'')
    return None


def _compose_source_root(compose_dir: str, build_path: str) -> str:
    combined = build_path if compose_dir in (".", "") else f"{compose_dir}/{build_path}"
    return posixpath.normpath(combined) or "."


def _compose_dep_refs(block_lines: list[tuple[int, str]]) -> list[tuple[str, int]]:
    """Collect `depends_on:`/`links:` target service names with the line each
    came from. Handles the list form (`- svc`), the map form (`svc:`) and the
    inline form (`depends_on: [a, b]`)."""
    refs: list[tuple[str, int]] = []
    i = 0
    n = len(block_lines)
    while i < n:
        line_no, line = block_lines[i]
        stripped = line.strip()
        m = re.match(r"^(depends_on|links):\s*(.*)$", stripped)
        if not m:
            i += 1
            continue
        indent = len(line) - len(line.lstrip(" "))
        inline = m.group(2).strip()
        if inline:
            for part in inline.strip("[]").split(","):
                name = part.strip().strip("'\"")
                if name:
                    refs.append((name, line_no))
            i += 1
            continue
        j = i + 1
        while j < n:
            lno, follow = block_lines[j]
            fs = follow.strip()
            if not fs or fs.startswith("#"):
                j += 1
                continue
            f_indent = len(follow) - len(follow.lstrip(" "))
            if f_indent <= indent:
                break
            li = re.match(r"^-\s*([A-Za-z0-9_.\-]+)\s*$", fs)
            mk = re.match(r"^([A-Za-z0-9_.\-]+):\s*$", fs)
            if li:
                refs.append((li.group(1), lno))
            elif mk:
                refs.append((mk.group(1), lno))
            # Lines that are neither (e.g. `condition: service_healthy` under
            # a map entry) are skipped, not terminators.
            j += 1
        i = j
    return refs


def _emit_deployable_unit_nodes(deployable_units: dict | None, add_node) -> None:
    """Seed one `kind: "deployable"` node per derived deployable unit.

    `deployable-units.json` (derive_units.py) is the authoritative unit list;
    wiring it into the graph here is what lets downstream renderers project
    runtime edges onto deployables instead of manifest-shaped component
    nodes. This detector runs first so a directory-shaped id also claimed by
    a workspace/module detector (go.work use dir, Gradle module) keeps the
    deployable kind -- the unit's source root IS that directory. Carries the
    unit's internet-facing hint and default-deployment signals
    (`replicas: 0`/`profiles:` -> `default_deployed: false`) onto the node.
    """
    for unit in (deployable_units or {}).get("units") or []:
        if not isinstance(unit, dict):
            continue
        uid = unit.get("id")
        evidence = unit.get("entry_point_evidence") or []
        if not isinstance(uid, str) or not uid or not evidence:
            continue
        hint = unit.get("internet_facing_hint")
        add_node(
            uid, "deployable", str(unit.get("name") or uid),
            [str(e) for e in evidence],
            trust_zone="public" if hint else None,
            internet_facing=hint if isinstance(hint, bool) else None,
            owner=unit.get("owner") if isinstance(unit.get("owner"), str) else None,
            default_deployed=unit.get("default_deployed", True),
        )


def _project_compose_runtime(repo: Path, categories: dict[str, list[str]], deployable_units: dict | None, add_node, add_edge) -> None:
    """Project compose-declared runtime relationships onto the graph.

    For every compose file, services map onto graph nodes: a `build:` context
    that resolves to a derived unit is that deployable node; an image-only
    service matching `DATASTORE_IMAGE_PATTERN` anchors on the existing
    `datastore:compose:` node; any other image-only service becomes a
    `compose:`-prefixed `component` node. Edges:

    - `depends_on:`/`links:` and host-key env values naming another service
      (`DB_HOST=db`) project as `depends_on` edges -- declared service
      dependencies.
    - `scheme://service` URIs project as `http`/`rpc`/`queue` edges by scheme
      family, or `read`+`write` for a datastore URI; `protocol` records the
      observed scheme.
    - `scheme://host` URIs naming no service in the file project as an
      `external_service` node plus a boundary-crossing edge -- declared
      egress.

    Only runs when deployable units exist: without `deployable-units.json`
    the graph keeps the shape the other detectors produced.
    """
    unit_ids = {
        u.get("id") for u in (deployable_units or {}).get("units") or []
        if isinstance(u, dict) and isinstance(u.get("id"), str)
    }
    if not unit_ids:
        return
    for rel in categories.get("compose_files", []):
        lines = read_text_lines(repo / rel, max_bytes=200_000)
        if not lines:
            continue
        services = _compose_service_blocks("\n".join(lines))
        if not services:
            continue
        compose_dir = rel.rsplit("/", 1)[0] if "/" in rel else "."
        service_names = {name for name, _, _ in services}
        blocks_by_name = {name: (hdr, blk) for name, hdr, blk in services}

        def node_for(name: str) -> str:
            hdr, blk = blocks_by_name[name]
            block_text = "\n".join(l for _, l in blk)
            build = _compose_build_path(block_text)
            if build is not None:
                source_root = _compose_source_root(compose_dir, build)
                if source_root in unit_ids:
                    return source_root
                # A build service the units file did not count (e.g. produced
                # from a different revision): still repo-owned runtime code.
            m_img = COMPOSE_IMAGE_RE.search(block_text)
            if m_img and DATASTORE_IMAGE_PATTERN.search(m_img.group(1)):
                node_id = f"datastore:compose:{rel}:{name}"
                add_node(
                    node_id, "data_store", name, [f"{rel}:{hdr}"],
                    confidence="inferred", trust_zone="data",
                )
                return node_id
            node_id = f"compose:{rel}:{name}"
            add_node(node_id, "component", name, [f"{rel}:{hdr}"], confidence="inferred")
            return node_id

        for name, _hdr, blk in services:
            src_id = node_for(name)
            # Structural service dependencies.
            for target, ev_line in _compose_dep_refs(blk):
                if target == name or target not in service_names:
                    continue
                add_edge(src_id, node_for(target), "depends_on", [f"{rel}:{ev_line}"])
            # Env values: host-key vars naming a service (`DB_HOST=db`), and
            # scheme://host URIs (`DB_URL=postgres://x@db:5432/app`).
            for lno, line in blk:
                for hm in COMPOSE_HOST_KEY_ENV_RE.finditer(line):
                    host = hm.group(1)
                    if host != name and host in service_names:
                        add_edge(src_id, node_for(host), "depends_on", [f"{rel}:{lno}"])
                for um in COMPOSE_URI_RE.finditer(line):
                    scheme, host = um.group(1).lower(), um.group(2)
                    if scheme in FILEISH_URI_SCHEMES or _is_local_host(host):
                        continue
                    if host in service_names and host != name:
                        dst_id = node_for(host)
                        if scheme in DATASTORE_URI_SCHEMES:
                            for kind in ("write", "read"):
                                add_edge(src_id, dst_id, kind, [f"{rel}:{lno}"], protocol=scheme)
                        elif scheme in QUEUE_URI_SCHEMES:
                            add_edge(src_id, dst_id, "queue", [f"{rel}:{lno}"], protocol=scheme)
                        elif scheme in HTTP_URI_SCHEMES:
                            add_edge(src_id, dst_id, "http", [f"{rel}:{lno}"], protocol=scheme)
                        else:
                            add_edge(src_id, dst_id, "rpc", [f"{rel}:{lno}"], protocol=scheme)
                    else:
                        # Egress: a URI naming a host outside this compose
                        # model is declared external connectivity.
                        dst_id = f"external:{host}"
                        add_node(
                            dst_id, "external_service", host, [f"{rel}:{lno}"],
                            confidence="inferred",
                        )
                        kind = "http" if scheme in HTTP_URI_SCHEMES else "rpc"
                        add_edge(
                            src_id, dst_id, kind, [f"{rel}:{lno}"],
                            protocol=scheme, crosses_boundary=True,
                        )


def _assign_component_deployable_units(nodes: dict[str, dict], deployable_units: dict | None) -> None:
    """Point `component` nodes at the deployable node whose `source_roots`
    contain their path id (longest prefix wins), so renderers can collapse
    project-shaped nodes into their deployable unit. Deployable nodes and
    non-component kinds are untouched; workspace-assigned `deployable_unit`
    values pointing at a workspace root are repointed at the unit root,
    which is the node renderers actually collapse onto."""
    prefixes: list[tuple[str, str]] = []  # (normalized source-root, unit id)
    for unit in (deployable_units or {}).get("units") or []:
        if not isinstance(unit, dict):
            continue
        uid = unit.get("id")
        if not isinstance(uid, str) or uid not in nodes:
            continue
        for root in unit.get("source_roots") or []:
            if isinstance(root, str) and root:
                prefixes.append((posixpath.normpath(root), uid))
    if not prefixes:
        return
    prefixes.sort(key=lambda t: len(t[0]), reverse=True)
    for node in nodes.values():
        if node.get("kind") != "component":
            continue
        nid = node.get("id") or ""
        if ":" in nid:
            # Prefixed synthetic ids (datastore:..., compose:...) are not
            # repo paths.
            continue
        for prefix, uid in prefixes:
            if nid == prefix or nid.startswith(prefix + "/"):
                node["deployable_unit"] = uid
                break


def build_arch_graph(repo: Path, files: list[str], category_map: dict[str, str], index: dict, facts: dict, categories: dict[str, list[str]] | None = None, deployable_units: dict | None = None) -> dict:
    """Seed `arch-graph.json` with structural nodes/edges.

    Emits `project_ref` edges for workspace/monorepo membership (npm/yarn/pnpm,
    .NET `.sln`, `go.work`, Gradle, Maven, Cargo, uv/rye pyproject workspaces),
    `depends_on` edges and `package` nodes from the subset of lockfiles this
    script can parse safely (`package-lock.json`, `Cargo.lock`), and
    conservative `data_store` nodes from connection-string-shaped env vars and
    docker-compose database images. `assets`, `actors` and `controls` are left
    empty -- they are populated by later Discovery/DFD/Threat-model phases.
    Every detector is best-effort and failure-isolated: a malformed or
    unusually-shaped manifest is skipped, never allowed to abort the script.

    When `deployable_units` (derive_units.py's `deployable-units.json`) is
    supplied, each unit also becomes a `kind: "deployable"` node -- carrying
    the unit's `internet_facing_hint` and default-deployment signals -- and
    docker-compose files project runtime edges onto the deployable/datastore
    nodes: `depends_on:`/`links:` and service-naming env values as
    `depends_on` edges, `scheme://` URIs as `http`/`rpc`/`queue`/`read`/`write`
    edges by scheme family, and URIs naming a host outside the compose model
    as `external_service` egress nodes with `crosses_boundary: true`. With no
    units file the projection is skipped entirely and the graph keeps the
    shape the other detectors produced.

    Every workspace/solution/module member node produced by the detectors
    above also carries `deployable_unit`, pointing at its workspace root's
    node id -- this lets `render_dfd.py` collapse a monorepo's individual
    projects into one node per deployable by default, instead of rendering
    every `.csproj`/`package.json` member as a separate box. Root nodes
    themselves carry no `deployable_unit` (null), so they remain the
    collapse target.

    `trust_zone` is seeded deterministically wherever the evidence supports
    it without guessing: `data_store` nodes get `"data"`, and every
    `component`/`deployable` node with no `trust_zone` already assigned
    (from a more specific detector) defaults to `"application"`. This is a
    coarse, evidence-conservative split -- it does not attempt to
    distinguish public-internet-facing components from internal ones, which
    requires the semantic judgment Discovery/DFD apply, not a mechanical
    pass -- but it replaces the single undifferentiated "Ungrouped" zone
    every node previously fell into when `render_dfd.py` grouped by
    `trust_zone`. Discovery and DFD may still refine or override any zone
    with their own evidence; this default is a floor, not the final word.
    """
    if categories is None:
        # Fall back to the (possibly sampled) categories in `index`, if this
        # is ever called from outside `build_index`.
        categories = index.get("categories", {})
    files_set = set(files)

    nodes: dict[str, dict] = {}
    edges: dict[tuple[str, str, str], dict] = {}

    def add_node(node_id: str, kind: str, name: str, evidence: list[str], confidence: str = "confirmed", **extra) -> None:
        if node_id in nodes:
            merged = sorted(set(nodes[node_id]["evidence"]) | set(evidence))
            nodes[node_id]["evidence"] = merged
            return
        node = {"id": node_id, "kind": kind, "name": name, "evidence": sorted(set(evidence)), "confidence": confidence}
        node.update(extra)
        nodes[node_id] = node

    def add_edge(from_id: str, to_id: str, kind: str, evidence: list[str], **extra) -> None:
        key = (from_id, to_id, kind)
        if key in edges:
            edges[key]["evidence"] = sorted(set(edges[key]["evidence"]) | set(evidence))
            return
        edge = {"from": from_id, "to": to_id, "kind": kind, "evidence": sorted(set(evidence))}
        edge.update(extra)
        edges[key] = edge

    detectors = [
        lambda: _emit_deployable_unit_nodes(deployable_units, add_node),
        lambda: _detect_npm_pnpm_workspaces(repo, files, files_set, add_node, add_edge),
        lambda: _detect_dotnet_solutions(repo, categories, add_node, add_edge),
        lambda: _detect_go_work(repo, files, files_set, add_node, add_edge),
        lambda: _detect_gradle_settings(repo, files, add_node, add_edge),
        lambda: _detect_maven_modules(repo, categories, files_set, add_node, add_edge),
        lambda: _detect_cargo_workspace(repo, files, categories, add_node, add_edge),
        lambda: _detect_python_workspace(repo, files, categories, add_node, add_edge),
        lambda: _detect_npm_lockfile_deps(repo, categories, add_node, add_edge),
        lambda: _detect_pnpm_lockfile_deps(repo, categories, files_set, add_node, add_edge),
        lambda: _detect_cargo_lockfile_deps(repo, categories, add_node, add_edge),
        lambda: _detect_datastore_env_vars(repo, files, category_map, add_node, add_edge),
        lambda: _detect_datastore_compose_services(repo, categories, add_node, add_edge),
        lambda: _project_compose_runtime(repo, categories, deployable_units, add_node, add_edge),
    ]
    for detector in detectors:
        try:
            detector()
        except Exception:
            # Best-effort seeding, not a security control: never let one
            # malformed manifest abort the rest of scout_repo.py.
            continue

    # After all package nodes exist: annotate observed import/require
    # usage onto their coordinates for the SBOM's reachability signal.
    _annotate_package_usage(repo, files, category_map, nodes)

    # Point component nodes under a unit's source roots at their deployable
    # node, so renderers can collapse monorepo projects onto the deployable.
    _assign_component_deployable_units(nodes, deployable_units)

    # Default `trust_zone` for any component/deployable a detector above did
    # not already place in one -- see the "trust_zone is seeded
    # deterministically" note in this function's docstring. Left as `None`
    # for every other kind (package, secret, external_service, ...): those
    # either get their own default elsewhere (data_store, above) or are not
    # yet detected by this deterministic pass at all (external_service,
    # queue), and guessing a zone for them without evidence would be worse
    # than leaving the gap visible.
    for node in nodes.values():
        if node.get("kind") in ("component", "deployable") and not node.get("trust_zone"):
            node["trust_zone"] = "application"

    return {
        "schema_version": "1.0",
        "repo_path": str(repo),
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "commit_sha": git_head_sha(repo),
        "nodes": list(nodes.values()),
        "edges": list(edges.values()),
        "assets": [],
        "actors": [],
        "controls": [],
    }


# ---------------------------------------------------------------------------
# Candidate ranking
# ---------------------------------------------------------------------------

# Duplicated (not imported) from group_components.py's `_TEST_MARKERS` /
# `_has_test_marker`, per this file's convention of standalone, dependency-free
# scripts, with a few extra directory-shaped markers for path-based matching.
_TEST_PATH_MARKERS = (
    "__tests__",
    ".test.",
    "_test_",
    ".spec.",
    "_spec_",
    "integration-test",
    "integration_test",
    "unit-test",
    "unit_test",
    "e2e",
    "/test/",
    "/tests/",
    "fixtures/",
    "mocks/",
)


def _has_test_marker(path: str) -> bool:
    """Return True if `path` looks like a test/fixture/mock path."""
    if not path:
        return False
    lower = path.replace("\\", "/").lower()
    if not lower.startswith("/"):
        lower = "/" + lower  # so a leading `test/...`/`tests/...` matches `/test(s)/`
    return any(marker in lower for marker in _TEST_PATH_MARKERS)


def _shannon_entropy(text: str) -> float:
    """Return the Shannon entropy of `text` in bits/char (0.0 for empty input)."""
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(text)
    return -sum((n / length) * math.log2(n / length) for n in counts.values())


def _norm_root_prefix(value: str) -> str:
    """Normalize a source-root/evidence path fragment for prefix comparison."""
    norm = str(value).replace("\\", "/").strip()
    if norm in ("", "."):
        return ""
    return norm.rstrip("/")


def _path_under_any(path: str, prefixes: set[str]) -> bool:
    """Return True if `path` is under (or equal to) any non-empty prefix.

    An empty prefix (repository root, e.g. `source_roots: ["."]`) is
    deliberately never treated as matching everything here -- for a layer-1,
    cheap heuristic that would make the internet-facing/in-scope boosts fire
    unconditionally for any monorepo-root unit, which is not useful signal.
    """
    norm = path.replace("\\", "/")
    for prefix in prefixes:
        if not prefix:
            continue
        if norm == prefix or norm.startswith(prefix + "/"):
            return True
    return False


# Candidate categories that are lists of dict candidates carrying an
# evidence file path (`"file"`).
#
# NOTE on the field name: this annotation is deliberately `rank_source`, not
# `source`. `extract_package_source_credentials()` (above) already gives its
# own candidates a `source` field with real information -- which config
# mechanism the credential came from ("npmrc registry config", "NuGet
# packageSourceCredentials", "pip.conf ...", etc.). An earlier version of
# this ranking pass used the same key name and silently overwrote that
# provenance with the literal string "scout_repo" for every ranked
# candidate, destroying it. `rank_source` avoids the collision permanently:
# a category's own extractor is free to use `source` for whatever it means
# in that context, and the ranking annotation never competes for the name.
RANKED_CANDIDATE_CATEGORIES: tuple[str, ...] = (
    "secret_candidates",
    "unpinned_dependency_manifests",
    "iac_exposure_keys",
    "package_source_credentials",
    "high_risk_code_patterns",
    "defect_patterns",
    "runtime_security_settings",
)

_CONFIDENCE_BASE_SCORE = {"high": 0.7, "medium": 0.5, "low": 0.3}
_UNKNOWN_CONFIDENCE_BASE_SCORE = 0.4


def rank_candidates(repo: Path, facts: dict, arch_graph: dict | None, deployable_units: dict | None) -> dict:
    """Annotate ranked-candidate categories in `facts` with `confidence`/`source`/`rank_score`.

    This is layer 1's re-scoping of `repo-facts.json` from an unranked flat
    list per category into a ranked candidate set: a threat-model subagent working through a large repository
    needs a signal for which of many candidates deserves attention first.

    Ranking is deterministic, best-effort and cheap -- it owes recall, not
    precision. `arch_graph` and `deployable_units` are both optional and the
    function degrades gracefully when either is absent (their corresponding
    ranking factors are simply skipped, never penalised as if the candidate
    were confirmed low-priority).

    `build_index()` callers pass the contents of `deployable-units.json`
    (produced independently by `derive_units.py`, which runs before
    `scout_repo.py` in the sec_review orchestration order) when it exists in
    the work dir; absent or malformed input degrades to the same behavior as
    passing None.

    Ranking never drops or truncates a candidate -- lists are re-sorted by
    `rank_score` descending in place, not filtered.
    """
    internet_facing_prefixes: set[str] = set()
    if arch_graph:
        for node in arch_graph.get("nodes", []) or []:
            try:
                if not node.get("internet_facing"):
                    continue
                for value in (*(node.get("source_roots") or []), *(node.get("evidence") or [])):
                    prefix = _norm_root_prefix(value)
                    if prefix:
                        internet_facing_prefixes.add(prefix)
            except Exception:
                continue
    if deployable_units:
        try:
            for unit in deployable_units.get("units", []) or []:
                if not unit.get("internet_facing_hint"):
                    continue
                for value in unit.get("source_roots") or []:
                    prefix = _norm_root_prefix(value)
                    if prefix:
                        internet_facing_prefixes.add(prefix)
        except Exception:
            pass

    unit_source_root_prefixes: set[str] = set()
    if deployable_units:
        try:
            for unit in deployable_units.get("units", []) or []:
                for value in unit.get("source_roots") or []:
                    prefix = _norm_root_prefix(value)
                    if prefix:
                        unit_source_root_prefixes.add(prefix)
        except Exception:
            pass

    for category in RANKED_CANDIDATE_CATEGORIES:
        items = facts.get(category)
        if not isinstance(items, list):
            continue
        for candidate in items:
            try:
                if not isinstance(candidate, dict):
                    continue
                file_path = candidate.get("file") or candidate.get("path") or ""

                # An existing per-category confidence signal (e.g. the
                # high/medium tiers baked into SECRET_PATTERNS) drives the
                # base score; a category without one is scored as
                # unknown/absent (lower base) even though the `confidence`
                # *field* itself defaults to "medium" for a consumer that
                # just wants a tier label.
                existing = candidate.get("confidence")
                if existing in _CONFIDENCE_BASE_SCORE:
                    confidence = existing
                    score = _CONFIDENCE_BASE_SCORE[existing]
                else:
                    confidence = "medium"
                    score = _UNKNOWN_CONFIDENCE_BASE_SCORE

                if file_path and _has_test_marker(file_path):
                    score *= 0.3

                if file_path and internet_facing_prefixes and _path_under_any(file_path, internet_facing_prefixes):
                    score *= 1.3

                if deployable_units is not None and file_path and unit_source_root_prefixes:
                    if not _path_under_any(file_path, unit_source_root_prefixes):
                        score *= 0.6

                if category == "secret_candidates":
                    # `extract_secret_candidates` does not store a masked
                    # value (unlike the `value_preview` masking used by other
                    # categories in this file) -- its `snippet` field is the
                    # raw matched line, which is the only string available
                    # here. Scoring the whole line rather than isolating the
                    # matched secret substring (the regex match span is not
                    # retained) is an approximation adequate for a cheap
                    # layer-1 signal, not a precise measure.
                    snippet = candidate.get("snippet") or ""
                    if len(snippet) >= 12 and _shannon_entropy(snippet) > 3.5:
                        score += 0.15

                candidate["confidence"] = confidence
                candidate["rank_source"] = "scout_repo"
                candidate["rank_score"] = round(max(0.0, min(1.0, score)), 4)
            except Exception:
                # Ranking is best-effort context, not a security control: a
                # malformed candidate keeps its fields unranked rather than
                # aborting ranking for the rest of the category.
                continue

        try:
            items.sort(key=lambda c: c.get("rank_score", 0.0) if isinstance(c, dict) else 0.0, reverse=True)
        except Exception:
            pass

    return facts


# ---------------------------------------------------------------------------
# Main index builder
# ---------------------------------------------------------------------------

# Categories treated as security-relevant enough to prioritize for content
# scanning when a scan bound is in effect (sampled mode). Anything already
# classified into one of these buckets is more likely to contain a secret,
# credential, or high-risk pattern than an arbitrary source file, so it is
# scanned before generic source files are.
HIGH_SIGNAL_SCAN_CATEGORIES = frozenset({
    "sensitive_material_files", "package_source_credentials", "iac_files",
    "ci_cd_files", "container_files", "compose_files", "route_and_handler_files",
    "auth_and_middleware_files", "build_property_files",
})


def _prioritise_files_for_content_scan(
    files: list[str],
    category_map: dict[str, str],
    changed_files: list[str] | None,
    cap: int,
) -> tuple[list[str], bool, int]:
    """Return (bounded_files, truncated, total_count) for the two expensive
    all-file content scans (secret candidates, high-risk code patterns).

    Only called when the caller has already decided a bound applies (sampled
    mode with more tracked files than `cap`). Full mode never calls this --
    every file is always scanned there, so this function's selection policy
    can never itself be the cause of a full-mode coverage gap.

    Selection order, deterministic and reproducible so a re-run scans the
    same files given the same tree (per this plugin's "n of N, selection
    basis stated" coverage-honesty rules):

    1. Files already classified into a security-relevant category (secrets,
       credentials, IaC, CI/CD, containers, routes, auth, build properties)
       -- more likely to contain a real finding than generic source.
    2. Everything else, in sorted order, filling the remaining budget.

    If `cap` is not exceeded, returns (files, False, len(files)) unchanged --
    this function only narrows when narrowing is actually needed.
    """
    total = len(files)
    if total <= cap:
        return files, False, total

    selected: list[str] = []
    seen: set[str] = set()

    def _add(candidates: list[str]) -> None:
        for rel in candidates:
            if len(selected) >= cap:
                return
            if rel in seen:
                continue
            seen.add(rel)
            selected.append(rel)

    _add(sorted(f for f in files if category_map.get(f) in HIGH_SIGNAL_SCAN_CATEGORIES))
    _add(sorted(files))

    return selected, True, total


def build_index(
    repo: Path,
    files: list[str],
    changed_files: list[str] | None = None,
    deployable_units: dict | None = None,
    mode: str = "full",
    max_content_scan_files: int = 20_000,
) -> tuple[dict, dict, dict]:
    """Build (repo-index, repo-facts, arch-graph) for the given file list.

    `mode` and `max_content_scan_files` bound ONLY the two expensive all-file
    content scans (secret candidates, high-risk code patterns) and ONLY when
    `mode == "sampled"`. The filename-only categorization pass that produces
    `counts`/`categories` and seeds `arch-graph.json` always runs on every
    tracked file regardless of mode -- narrowing that would silently distort
    the structural facts every downstream step relies on, which is a
    different and unacceptable kind of coverage loss from narrowing which
    files get opened and regex-scanned for secrets.

    `mode="full"` (the default) never narrows anything on its own -- this
    function's `mode`-driven behavior is unchanged from before `mode`
    existed. Only a caller that explicitly passes `mode="sampled"` (expected
    to be preflight's own scale triage decision, propagated by the
    orchestrator) can trigger bounding via `mode`, and even then only when
    the repository actually exceeds `max_content_scan_files` tracked files.
    `mode` also changes how Discovery/DFD/Threat Model themselves read the
    repository (sampled mode tells subagents to sample source by directory
    rather than exhaustively grepping) -- a much broader behavior change
    than just this script's content scan.
    """
    compiled = compile_patterns()
    categories: dict[str, list[str]] = {cat: [] for cat in CATEGORY_PATTERNS}
    category_map: dict[str, str] = {}

    for rel in files:
        cat = classify_path(rel, compiled)
        if cat:
            categories[cat].append(rel)
            category_map[rel] = cat

    # Package.json second pass.
    package_json_details: dict[str, dict] = {}
    mfe_modules: list[str] = []
    shared_frontend_runtime: list[str] = []
    for rel in categories["node_package_manifests"]:
        data = read_json_safe(repo / rel)
        detail = {"mfe_or_oc": False, "shared_runtime": False, "runnable": False}
        if data:
            detail["mfe_or_oc"] = has_mfe_signals(repo, rel, data)
            scripts = _package_json_scripts(data)
            detail["runnable"] = any(
                k in scripts
                for k in ("start", "serve", "dev", "dev:prod", "start:prod", "preview", "oc", "publish")
            )
            detail["shared_runtime"] = is_shared_frontend_runtime(repo, rel, data)
        if any(detail.values()):
            package_json_details[rel] = detail
        if detail["shared_runtime"]:
            shared_frontend_runtime.append(rel)
        if detail["mfe_or_oc"] and not detail["shared_runtime"]:
            mfe_modules.append(rel)

    counts = {cat: len(items) for cat, items in categories.items()}
    counts["mfe_modules"] = len(mfe_modules)
    counts["shared_frontend_runtime"] = len(shared_frontend_runtime)

    # Trim category lists to a sample to keep the JSON compact; full lists are in
    # `files` and can be filtered by the subagent if needed. Mark truncation.
    SAMPLE_SIZE = 50
    sampled_categories: dict[str, list[str]] = {}
    truncated: dict[str, bool] = {}
    for cat, items in categories.items():
        sampled_categories[cat] = items[:SAMPLE_SIZE]
        truncated[cat] = len(items) > SAMPLE_SIZE

    index = {
        "repo_path": str(repo),
        "file_count": len(files),
        "changed_files": changed_files or [],
        "counts": counts,
        "truncated": truncated,
        "categories": sampled_categories,
        "files": files,
        "package_json_details": package_json_details,
    }

    # Bound the two expensive all-file content scans (secret candidates,
    # high-risk code patterns) when `mode == "sampled"`. Every other
    # extract_* function below is already bounded to a specific, much smaller
    # category (IaC files, manifests, etc.), so bounding them further is
    # unnecessary. The categorization pass above always ran on every file
    # regardless of mode -- only content-scanning is narrowed here, and only
    # when needed.
    if mode == "sampled":
        cap_source = "mode=sampled"
        cap_sources = ["mode=sampled"]
        scan_files, scan_truncated, scan_total = _prioritise_files_for_content_scan(
            files, category_map, changed_files, max_content_scan_files
        )
    else:
        cap_source, cap_sources = None, []
        scan_files, scan_truncated, scan_total = files, False, len(files)

    # Deterministic security fact extraction.
    facts = {
        "repo_path": str(repo),
        "file_count": len(files),
        "content_scan_coverage": {
            "mode": mode,
            "scanned_files": len(scan_files),
            "total_files": scan_total,
            "truncated": scan_truncated,
            "cap_sources_considered": cap_sources,
            "cap_source_applied": cap_source if scan_truncated else None,
            "selection_basis": (
                "security-relevant categories first (secrets, credentials, "
                "IaC, CI/CD, containers, routes, auth, build properties), "
                f"then alphabetical, up to the cap from {cap_source}"
                if scan_truncated else
                "every tracked file scanned; no bound applied"
            ),
        },
        "secret_candidates": extract_secret_candidates(repo, scan_files, category_map),
        "package_source_credentials": extract_package_source_credentials(repo, files, categories),
        "unpinned_dependency_manifests": extract_unpinned_dependency_manifests(repo, files, categories),
        "iac_exposure_keys": extract_iac_exposure_keys(repo, files, categories),
        "mfe_boundaries": extract_mfe_boundaries(repo, files, categories),
        "runtime_security_settings": extract_runtime_security_settings(repo, files, categories),
        "dockerfiles_missing_user": extract_dockerfiles_missing_user(repo, files, categories),
        "proxy_header_signals": extract_proxy_headers(repo, files, categories, category_map),
        "api_contracts": extract_api_contracts(repo, categories),
        "high_risk_code_patterns": extract_high_risk_code_patterns(repo, scan_files, category_map),
    }

    # Computed before `defect_patterns` so its `published-binary` check can
    # reuse the already-enumerated binary list instead of rescanning.
    facts["large_or_binary_files"] = extract_large_and_binary_files(repo, files)
    facts["defect_patterns"] = extract_defect_patterns(
        repo, files, scan_files, categories, category_map,
        large_or_binary_files=facts["large_or_binary_files"])
    facts.update({
        "sensitive_material_files": categories.get("sensitive_material_files", []),
        "route_and_handler_files": categories.get("route_and_handler_files", []),
        "auth_and_middleware_files": categories.get("auth_and_middleware_files", []),
        "test_and_fixture_files": categories.get("test_and_fixture_files", []),
        "rest_and_http_test_files": categories.get("rest_and_http_test_files", []),
        "generated_and_build_output": categories.get("generated_and_build_output", []),
    })

    sensitive_paths = [rel for rel in categories.get("sensitive_material_files", []) if rel not in SKIP_CONTENT_SCAN_CATEGORIES]
    facts["gitignored_but_tracked"] = extract_gitignored_but_tracked(repo, files, sensitive_paths)

    # AI/agentic detection: a deterministic layer-1 signal for whether the
    # OWASP LLM Top 10 / Agentic Top 10 framework families are applicable.
    # `ai_agentic_detected` is intended to be read by a later orchestrator
    # step (not implemented here) that forces those framework families into
    # `applicable_frameworks` rather than relying solely on Discovery's own
    # judgment, so a missed LangChain/LangGraph/MCP dependency during
    # Discovery's sweep does not silently skip the whole framework family.
    facts["ai_agentic_signals"] = extract_ai_agentic_signals(repo, files, categories)
    # One evidence file can carry many ai signals (e.g. a requirements.txt
    # with several AI deps): give each a `signal_key` so every signal needs
    # its own disposition row instead of collapsing onto the shared path.
    for _sig in facts["ai_agentic_signals"]:
        if isinstance(_sig, dict) and not _sig.get("signal_key"):
            _sig["signal_key"] = (
                f"{_sig.get('signal_type')}:{_sig.get('value')}"
                f"@{_sig.get('evidence')}")
    facts["ai_agentic_detected"] = bool(facts["ai_agentic_signals"])

    # Tracked symlinks: content scans never follow them (every reader
    # guards on is_symlink), so they are disclosed here rather than
    # silently scanned-or-missed. `target` is the repo-declared link text,
    # never dereferenced. A symlink escaping the repo is itself reviewable
    # evidence; an in-repo link is still skipped for uniformity.
    try:
        link_paths = git_tracked_symlinks(repo)
    except GitError:
        link_paths = []
    facts["symlinks_skipped"] = {
        "count": len(link_paths),
        "entries": [
            {"path": rel, "target": _symlink_target(repo, rel)}
            for rel in link_paths[:200]
        ],
    }

    # Architecture graph: uses the full (unsampled) `categories` dict so
    # workspace/lockfile detection is not limited by the SAMPLE_SIZE cap
    # applied to `index["categories"]` above.
    arch_graph = build_arch_graph(repo, files, category_map, index, facts, categories=categories, deployable_units=deployable_units)

    # Re-scope repo-facts.json's ranked-candidate categories into a ranked
    # candidate set. `deployable_units` is threaded through to both the graph
    # seeding (deployable nodes + compose runtime projection) and the ranking
    # (source-root boosts); it is simply absent on older work dirs.
    facts = rank_candidates(repo, facts, arch_graph, deployable_units)

    return index, facts, arch_graph


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--repo", required=True, help="absolute path to the target repository")
    ap.add_argument("--work-dir", required=True, help="directory to write repo-index.json and repo-facts.json")
    ap.add_argument(
        "--mode", choices=["full", "sampled"], default="full",
        help="'full' (default) never narrows content-scanning. 'sampled' bounds the two "
             "expensive all-file content scans (secret candidates, high-risk code "
             "patterns) to --max-content-scan-files when the repository exceeds it; "
             "categorization and arch-graph seeding are unaffected by mode. Callers "
             "should pass preflight's own full/sampled scale-triage decision here, "
             "never decide narrowing independently.",
    )
    ap.add_argument(
        "--max-content-scan-files", type=int, default=20_000,
        help="only enforced when --mode sampled; ignored in full mode (default: 20000)",
    )
    ap.add_argument(
        "--deployable-units",
        help="path to deployable-units.json (derive_units.py output); defaults to "
             "<work-dir>/deployable-units.json when present. Wires deployable "
             "nodes and compose-projected runtime edges into arch-graph.json; "
             "absent or unreadable means the graph keeps the shape the other "
             "detectors produce.",
    )
    args = ap.parse_args(argv[1:])

    repo = Path(args.repo).expanduser().resolve()
    work_dir = Path(args.work_dir).expanduser().resolve()
    if not repo.is_dir():
        print(f"[scout_repo] repo does not exist: {repo}", file=sys.stderr)
        return 2
    work_dir.mkdir(parents=True, exist_ok=True)

    try:
        files = git_ls_files(repo)
    except GitError as exc:
        print(f"[scout_repo] {exc}", file=sys.stderr)
        return 2

    # derive_units.py runs before this script in sec_review.py, so
    # deployable-units.json is already in the work dir when it exists; a
    # missing or malformed file is fail-soft -- the graph simply keeps the
    # shape the other detectors produce.
    units_path = Path(args.deployable_units).expanduser() if args.deployable_units else work_dir / "deployable-units.json"
    deployable_units = read_json_safe(units_path)

    index, facts, arch_graph = build_index(
        repo, files,
        mode=args.mode, max_content_scan_files=args.max_content_scan_files,
        deployable_units=deployable_units,
    )

    out_index = work_dir / "repo-index.json"
    out_facts = work_dir / "repo-facts.json"
    out_arch_graph = work_dir / "arch-graph.json"
    out_arch_graph_previous = work_dir / "arch-graph-previous.json"

    # Preserve the previous run's arch-graph.json, if one exists, before it
    # is overwritten below -- this is what lets scripts/diff_graph.py detect
    # architecture drift (controls removed, boundary regressions) across
    # runs. work_dir persists across runs (nothing else clears it, per
    # preflight.py's `mkdir(exist_ok=True)`), so on a re-run this file is
    # simply whatever the previous invocation of this script wrote; on a
    # first run it does not exist and there is nothing to preserve.
    had_previous_arch_graph = out_arch_graph.is_file()
    if had_previous_arch_graph:
        out_arch_graph_previous.write_text(
            out_arch_graph.read_text(encoding="utf-8"), encoding="utf-8",
        )

    out_index.write_text(json.dumps(index, indent=2) + "\n", encoding="utf-8")
    out_facts.write_text(json.dumps(facts, indent=2) + "\n", encoding="utf-8")
    out_arch_graph.write_text(json.dumps(arch_graph, indent=2) + "\n", encoding="utf-8")

    # Subagents discover the facts file via the index.
    index["repo_facts_path"] = str(out_facts)
    out_index.write_text(json.dumps(index, indent=2) + "\n", encoding="utf-8")

    print(json.dumps({
        "repo_index_path": str(out_index),
        "repo_facts_path": str(out_facts),
        "arch_graph_path": str(out_arch_graph),
        "arch_graph_previous_path": str(out_arch_graph_previous) if had_previous_arch_graph else None,
        "file_count": len(files),
    }, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
