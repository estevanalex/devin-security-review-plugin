#!/usr/bin/env python3
"""test_scope.py — canonical test-only marker detection.

Library module, not a CLI: sibling scripts import it directly (``import
test_scope``), the same convention ``secret_mask.py`` established. It is the
single code-level enforcement point behind ``references/test-scope.md`` —
the prose contract names this file; the marker list and matching rules live
here only.

Two entry points:

- ``has_test_marker(text)`` — true when a name, path, or identifier carries a
  common test-only marker (``__tests__``, ``.test.``, ``_test_``, ``.spec.``,
  ``_spec_``, ``integration-test``, ``unit-test``, ``e2e``, or a
  ``tests``/``testing``/``specs``/``fixtures``/``mocks`` word after
  separator or camelCase normalization). Case-insensitive.
- ``is_test_component(component)`` — true when a discovery-manifest component
  dict is test-only: ``test_only``/``is_test`` flags, a ``service``/``type``
  of ``test``, or a test marker in its name or ``root_path``.

``render_dfd.py``, ``scout_repo.py`` and ``validate_report.py`` carry their
own path-tuned variants deliberately (their matching semantics differ — see
their comments); this module canonicalises the component/name-oriented rule.
"""

import re

TEST_MARKERS = (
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
)

# Boundary a PascalCase/camelCase identifier needs split at to expose an
# embedded word to the word-boundary regex in has_test_marker(): a
# lower-to-upper transition ("bankTest" -> "bank Test"), or an upper-run-to-
# Upper+lower transition for an acronym run followed by a capitalised word
# ("HTTPTestClient" -> "HTTP Test Client"). Without this, a name like
# `TestBankManager` -- one unbroken token with no `-`/`_`/`.` separator --
# never exposes "Test" as a word-bounded match.
_CAMEL_BOUNDARY_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")

_WORD_RE = re.compile(r"\b(tests?|testing|specs?|fixtures?|mocks?)\b")


def split_camel_case(text: str) -> str:
    return _CAMEL_BOUNDARY_RE.sub(" ", text)


def has_test_marker(text: str) -> bool:
    """Return True if `text` contains a common test-only marker."""
    if not text:
        return False
    lower = text.lower()
    for marker in TEST_MARKERS:
        if marker in lower:
            return True
    # Treat hyphens, underscores and dots as word separators so snake_case,
    # kebab-case and dotted test filenames are caught.
    normalized = re.sub(r"[-_.]+", " ", lower)
    if _WORD_RE.search(normalized):
        return True
    # camelCase/PascalCase pass -- see `_CAMEL_BOUNDARY_RE`'s comment.
    camel_normalized = re.sub(r"[-_.]+", " ", split_camel_case(text).lower())
    return bool(_WORD_RE.search(camel_normalized))


def is_test_component(c: dict) -> bool:
    """Return True if the component appears to be test-only."""
    if not isinstance(c, dict):
        return False
    if c.get("test_only") or c.get("is_test"):
        return True
    name = str(c.get("name") or c.get("component") or "").strip()
    if has_test_marker(name):
        return True
    for key in ("service", "type", "root_path"):
        if has_test_marker(str(c.get(key) or "").strip()):
            return True
    return False
