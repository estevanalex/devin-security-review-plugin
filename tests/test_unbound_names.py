#!/usr/bin/env python3
"""Regression tests for tools/unbound_names.py (ticket #80).

A `NameError` (`_split_row` referenced but never defined in
finalize_report.py) shipped green through the whole suite because no layer
detected function-scope names that resolve to global scope while bound
neither at module level nor in builtins. These tests pin the checker down:

1. The deleted-helper scenario is flagged.
2. Constructs that must NOT produce false positives — builtins, `global X`
   writes inside functions, conditional/try imports, `__future__`
   annotations, `TYPE_CHECKING`-only references, comprehension/walrus
   scoping, interpreter-injected dunders — all pass clean.
3. The real `plugin/scripts/` corpus produces no hits (or only the
   documented live defect, if one is present).

Run: python tests/test_unbound_names.py
"""

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOLS_DIR = REPO_ROOT / "tools"
PLUGIN_SCRIPTS = REPO_ROOT / "plugin" / "scripts"

sys.path.insert(0, str(TOOLS_DIR))

import unbound_names  # noqa: E402


def names(source: str) -> list[str]:
    return [h.name for h in unbound_names.find_unbound_globals(source, "fixture.py")]


def main() -> int:
    failures = []

    # --- the defect class: a referenced-but-deleted helper ---------------
    hits = names(
        "def render_register(rows):\n"
        "    cells = [_split_row(r) for r in rows]\n"
        "    return cells\n"
    )
    if hits != ["_split_row"]:
        failures.append(f"deleted-helper fixture: expected ['_split_row'], got {hits}")

    # A global read at module top level is flagged too (import-time crash).
    hits = names("config = load_missing()\n")
    if hits != ["load_missing"]:
        failures.append(f"module-level unbound read: expected ['load_missing'], got {hits}")

    # `global X` declared but only ever read still needs a binding elsewhere.
    hits = names("def read_cache():\n    global _cache\n    return _cache\n")
    if hits != ["_cache"]:
        failures.append(f"global-only-read fixture: expected ['_cache'], got {hits}")

    # Bare `x: T` annotations create no runtime binding (PEP 526).
    hits = names(
        "registry: dict\n"
        "def get_registry():\n    return registry\n"
    )
    if hits != ["registry"]:
        failures.append(f"bare-annotation fixture: expected ['registry'], got {hits}")

    # --- the clean corpus: every known false-positive shape ---------------
    clean = '''
from __future__ import annotations

import json
import os as operating_system
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Protocol
    DeadReference = unimported_type_hint

try:
    import tomllib
except ImportError:
    tomllib = None

_GLOBAL_CONST = {"a": 1}
registry: dict = {}
annotated_then_bound: int
annotated_then_bound = 3

def main() -> int:
    global _runtime_cache
    _runtime_cache = {}
    print(len(_GLOBAL_CONST), isinstance(registry, dict))
    data = [v := row for row in rows()]
    squares = [n * n for n in range(4)]
    return 0

def rows():
    return _runtime_cache

def outer():
    inner_value = 10
    def inner():
        return inner_value + 1
    return inner()

class Registry:
    kind = _GLOBAL_CONST
    def describe(self):
        return self.kind, str(annotated_then_bound)

def annotate(x: ForwardRefOnly) -> ForwardRefOnly | None:
    y: AlsoForward = x
    return x

def uses_builtins() -> None:
    open("f")
    raise ValueError(str(Exception("e")))

def via_lambda():
    fn = lambda: operating_system.getcwd()
    return fn()

if __name__ == "__main__":
    raise SystemExit(main())
'''
    hits = names(clean)
    if hits:
        failures.append(f"clean fixture: expected no hits, got {hits}")

    # --- real corpus: no hits beyond the defect class it exists to catch --
    corpus_hits = []
    for script in sorted(PLUGIN_SCRIPTS.glob("*.py")):
        for hit in unbound_names.find_unbound_globals(
            script.read_text(encoding="utf-8"), str(script)
        ):
            corpus_hits.append(f"{script.name}: {hit.name} ({'; '.join(hit.scopes)})")
    if corpus_hits:
        failures.append(
            "corpus produced unbound-global hit(s):\n  - " + "\n  - ".join(corpus_hits)
        )

    if failures:
        print("FAILURES:")
        for f in failures:
            print(f"  - {f}")
        return 1

    print("test_unbound_names.py: all assertions passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
