#!/usr/bin/env python3
"""Canonical secret-detection patterns and masking helpers.

Single source of truth for "what looks like a secret", shared by the
live-tree scanner (``scout_repo.py``), the git-history scanner
(``scan_history.py``), and the output-masking pass applied by
``finalize_report.py`` / ``export_sarif.py`` / ``export_sbom.py``.

Why a shared module: the two scanners previously carried verbatim copies
of this list, which drifted the moment either was edited. Masking is a
security control — divergence between "what we detect" and "what we
scrub" is a leak path, so there is exactly one list.

Scripts import this module directly (``import secret_mask``); every
consumer lives in this same directory, which Python puts on ``sys.path``
when the script runs, and the test bootstrap does the same.

Usage notes:
- ``SECRET_PATTERNS`` entries are ``(kind, compiled-regex, confidence)``.
- ``mask_value`` keeps a few characters at each end for recognition.
- ``mask_text`` replaces every pattern match in a string with
  ``<redacted:kind>`` — used on prose and serialized output where the
  matched span *is* the sensitive material (a quoted assignment's whole
  match is safer redacted than partially preserved).
- ``mask_jsonable`` recursively applies ``mask_text`` to every string in
  a JSON-shaped structure — paths and keys are untouched unless they
  literally contain a secret-shaped substring.
"""

from __future__ import annotations

import re
from typing import Any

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
    # `` ` `` ``|`` ``<`` ``>`` are excluded from the value class: a value must
    # not eat a closing code-span backtick or a table/HTML delimiter, and
    # ``Password=<redacted:…>`` can then never re-arm the pattern (D1).
    ("ado_password", re.compile(r"(?i)(?:Password|Pwd)\s*=\s*[^;\"'\s`|<>]{3,}"), "medium"),
    ("azure_account_key", re.compile(r"(?i)AccountKey=[A-Za-z0-9+/=]{40,}"), "high"),
    ("shared_access_key", re.compile(r"(?i)SharedAccessKey="), "high"),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "medium"),
]

REDACTED = "<redacted:{}>"

# An already-masked span. ``mask_text`` never rewrites a match that overlaps
# one of these, so masking is a fixed point — safe to run over prose that was
# partially masked by an earlier pass (e.g. ``Password=<redacted:…>``).
_REDACTED_SPAN_RE = re.compile(r"<redacted:[^>]*>")


def mask_value(value: str, keep: int = 4) -> str:
    """Mask a secret value, keeping only a few characters at each end.

    Output shape is the long-standing ``_mask_value`` contract shared by
    the live-tree and history scanners: values at or under ``keep * 2``
    characters collapse to ``"*" * len(value)`` (length preserved, content
    not), longer values keep ``keep`` characters at each end joined by
    ``...``. Never returns the unmasked value.
    """
    value = value.strip()
    if not value:
        return ""
    if len(value) <= keep * 2:
        return "*" * len(value)
    return value[:keep] + "..." + value[-keep:]


def mask_text(text: str) -> str:
    """Replace every secret-pattern match in ``text`` with ``<redacted:kind>``.

    Applied to report prose, SARIF messages and SBOM descriptions — the
    surfaces a reproduced secret value could leak through. Ordering is the
    table order above; a match that overlaps an existing ``<redacted:*>``
    span is left untouched, so ``mask_text(mask_text(x)) == mask_text(x)``
    even for text a previous pass already masked (``Password=<redacted:…>``
    would otherwise re-arm the assignment patterns).
    """
    if not text:
        return text
    out = text
    for kind, pattern, _confidence in SECRET_PATTERNS:
        spans = [m.span() for m in _REDACTED_SPAN_RE.finditer(out)]
        if not spans:
            out = pattern.sub(REDACTED.format(kind), out)
            continue

        def _replace(m: re.Match, _kind: str = kind,
                     _spans: list = spans) -> str:
            start, end = m.span()
            for s, e in _spans:
                if start < e and s < end:
                    return m.group(0)
            return REDACTED.format(_kind)

        out = pattern.sub(_replace, out)
    return out


def mask_jsonable(obj: Any) -> Any:
    """Recursively mask every string inside a JSON-shaped structure.

    Dict keys are preserved verbatim — only values (and list items) are
    scrubbed. Numbers, booleans and null pass through untouched, so the
    structure and any stable identifiers derived from paths/anchors are
    unaffected.
    """
    if isinstance(obj, str):
        return mask_text(obj)
    if isinstance(obj, list):
        return [mask_jsonable(item) for item in obj]
    if isinstance(obj, dict):
        return {key: mask_jsonable(value) for key, value in obj.items()}
    return obj
