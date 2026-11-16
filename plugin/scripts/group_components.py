#!/usr/bin/env python3
"""Split the discovery manifest component inventory into modelling groups.

Usage
-----
    group_components.py --manifest <discovery-manifest.json> --out <groups.json>
                        [--diff-scope <diff-scope.json>]

Groups are formed by:
1. Dropping test-only components (see `_is_test_component`).
2. The `service` and `type` fields on each remaining component, if present.
3. The `service` field alone, if `type` is absent.
4. The `type` field alone, if `service` is absent.
5. A fallback "other" group, if the manifest has no structured `components` list.

Within a group, components stay in the order they appear in the manifest. Any
group larger than `--max-per-group` is split into numbered chunks. This keeps
related component types together (e.g., all application components, all data
stores) instead of falling back to an arbitrary sequential chunk.

Output is a JSON object:
    {
      "<group-name>": ["component-a", "component-b", ...],
      ...
    }

When `--diff-scope` names a `diff-scope.json` (a `--since` run), the output
becomes the *assessed* set rather than the full set: a group is excluded only
when every member component provably misses the changed-file set (a component
with no usable `root_path` keeps its group in scope — absence of proof is not
proof of exclusion). Excluded groups and per-group changed-component marks are
recorded back into `diff-scope.json` under `groups`, never silently dropped
(OUT-16).
"""

import argparse
import json
import math
import re
import sys
from pathlib import Path


_TEST_MARKERS = (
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
# embedded word to the `\btests?\b`-style regex below: a lower-to-upper
# transition ("bankTest" -> "bank Test"), or an upper-run-to-Upper+lower
# transition for an acronym run followed by a capitalised word
# ("HTTPTestClient" -> "HTTP Test Client"). Without this, a name like
# `TestBankManager` -- one unbroken token with no `-`/`_`/`.` separator --
# never exposes "Test" as a `\b`-bounded word. Kept in sync with
# `render_dfd.py`'s identical helper -- see that module's comment for why.
_CAMEL_BOUNDARY_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")


def _split_camel_case(text: str) -> str:
    return _CAMEL_BOUNDARY_RE.sub(" ", text)


def _has_test_marker(text: str) -> bool:
    """Return True if `text` contains a common test-only marker."""
    if not text:
        return False
    lower = text.lower()
    for marker in _TEST_MARKERS:
        if marker in lower:
            return True
    # Treat hyphens, underscores and dots as word separators so snake_case,
    # kebab-case and dotted test filenames are caught.
    normalized = re.sub(r"[-_.]+", " ", lower)
    if re.search(r"\b(tests?|testing|specs?|fixtures?|mocks?)\b", normalized):
        return True
    # camelCase/PascalCase pass -- see `_CAMEL_BOUNDARY_RE`'s comment.
    camel_normalized = re.sub(r"[-_.]+", " ", _split_camel_case(text).lower())
    return bool(re.search(r"\b(tests?|testing|specs?|fixtures?|mocks?)\b", camel_normalized))


def _is_test_component(c: dict) -> bool:
    """Return True if the component appears to be test-only."""
    if not isinstance(c, dict):
        return False
    if c.get("test_only") or c.get("is_test"):
        return True
    name = str(c.get("name") or c.get("component") or "").strip()
    if _has_test_marker(name):
        return True
    for key in ("service", "type", "root_path"):
        if _has_test_marker(str(c.get(key) or "").strip()):
            return True
    return False


def _slug(text: str) -> str:
    """Return a filesystem-friendly slug from a free-text label."""
    if not text:
        return ""
    s = re.sub(r"[^a-zA-Z0-9_-]+", "-", str(text).strip()).strip("-").lower()
    return s or "other"


def _group_key(c: dict) -> str:
    """Build a group key from service and type, preserving both if available.

    `service` is only useful as a grouping key when it names a bounded context
    or deployable unit.  If the subagent has set `service` to the component's
    own name, that creates a singleton group for every component.  In that
    case we ignore `service` and fall back to `type`.
    """
    name = _slug(_component_name(c) or "")
    svc = _slug(c.get("service") or "")
    if svc and svc == name:
        svc = ""
    typ = _slug(c.get("type") or "")
    parts = [p for p in (svc, typ) if p]
    if not parts:
        return "other"
    return "__".join(parts)


def _component_name(c):
    if not isinstance(c, dict):
        return None
    return c.get("name") or c.get("component")


def _component_diff_files(c: dict, changed: set) -> "list[str] | None":
    """Changed files intersecting this component's `root_path`.

    Returns None when the component carries no usable root_path -- it cannot
    be proven outside the diff, so it conservatively keeps its group in
    scope. An empty list means the component is provably outside the diff.
    """
    root = (
        str(c.get("root_path") or "").strip().replace("\\", "/").strip("/")
        if isinstance(c, dict) else ""
    )
    if not root or root == ".":
        return None
    return sorted(f for f in changed if f == root or f.startswith(root + "/"))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--manifest", required=True, help="discovery-manifest.json")
    ap.add_argument("--out", required=True, help="groups.json output path")
    ap.add_argument(
        "--max-per-group",
        type=int,
        default=10,
        help="maximum components in a group before it is split into chunks",
    )
    ap.add_argument(
        "--diff-scope",
        default=None,
        help="diff-scope.json from a --since run; groups whose components all "
             "miss the changed-file set are excluded and disclosed there",
    )
    args = ap.parse_args()

    mpath = Path(args.manifest)
    if not mpath.is_file():
        print(f"[group_components] manifest not found: {mpath}", file=sys.stderr)
        return 1
    try:
        data = json.loads(mpath.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        print(f"[group_components] cannot read {mpath}: {exc}", file=sys.stderr)
        return 1

    components = data.get("components") if isinstance(data, dict) else None
    if not isinstance(components, list):
        # Manifest has no structured components: one group with an empty list.
        groups = {"all": []}
    else:
        by_group: dict[str, list[str]] = {}
        for c in components:
            if _is_test_component(c):
                continue
            name = _component_name(c)
            if not name:
                continue
            if isinstance(c, dict):
                key = _group_key(c)
            else:
                key = "other"
            by_group.setdefault(key, []).append(str(name))

        groups: dict[str, list[str]] = {}
        # Type keys like "component" or "module" carry no information -- a
        # group literally named "component", or chunks named
        # "frontends__component-8", tell a reader nothing about what's inside.
        # When the key's last segment is generic, disambiguate with the first
        # member's slug ("component-pay-micropay-leave") instead of a bare
        # number; members are unique so the name stays unique.
        generic = {"component", "module", "package", "app", "application",
                   "misc", "other"}
        for key, names in by_group.items():
            key_is_generic = key.rsplit("__", 1)[-1] in generic
            if len(names) > args.max_per_group:
                chunk_count = math.ceil(len(names) / args.max_per_group)
                for i in range(chunk_count):
                    members = names[
                        i * args.max_per_group : (i + 1) * args.max_per_group
                    ]
                    if key == "other":
                        chunk_name = f"group-{i + 1}"
                    elif key_is_generic:
                        chunk_name = f"{key}-{_slug(members[0])}"
                    else:
                        chunk_name = f"{key}-{i + 1}"
                    groups[chunk_name] = members
            elif key_is_generic and names:
                groups[f"{key}-{_slug(names[0])}"] = names
            else:
                groups[key] = names

    diff_excluded: dict[str, list[str]] = {}
    excluded_component_count = 0
    if args.diff_scope:
        scope_path = Path(args.diff_scope)
        try:
            scope_doc = json.loads(scope_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"[group_components] cannot read diff scope {scope_path}: {exc}",
                  file=sys.stderr)
            return 1
        changed = {
            str(f).strip().replace("\\", "/")
            for f in scope_doc.get("changed_files") or []
            if str(f).strip()
        }
        by_name = {}
        if isinstance(components, list):
            for c in components:
                name = _component_name(c)
                if isinstance(c, dict) and name:
                    by_name[str(name)] = c
        detail: dict[str, dict] = {"in_scope": {}, "excluded": {}}
        kept: dict[str, list[str]] = {}
        for gname, names in groups.items():
            changed_components: list[str] = []
            unscoped: list[str] = []
            gfiles: set = set()
            for name in names:
                member_files = _component_diff_files(by_name.get(name), changed)
                if member_files is None:
                    unscoped.append(name)
                elif member_files:
                    changed_components.append(name)
                    gfiles.update(member_files)
            # A group is excluded only on positive proof of non-intersection:
            # every member resolves to a root_path disjoint from the diff.
            if changed_components or unscoped or not names:
                kept[gname] = names
                detail["in_scope"][gname] = {
                    "changed_components": changed_components,
                    "unscoped_components": unscoped,
                    "changed_files": sorted(gfiles),
                }
            else:
                diff_excluded[gname] = names
                detail["excluded"][gname] = {
                    "components": names,
                    "reason": "no component intersects the diff scope",
                }
        groups = kept
        excluded_components = sorted(
            n for names in diff_excluded.values() for n in names)
        excluded_component_count = len(excluded_components)
        scope_doc["groups"] = detail
        scope_doc["excluded_components"] = excluded_components
        scope_doc["excluded_component_count"] = excluded_component_count
        # Flat union of every component proven to intersect the diff, so
        # downstream consumers (findings_state) can widen diff-scope
        # membership to component level without re-deriving group detail.
        scope_doc["changed_components"] = sorted(
            {
                name
                for g in detail["in_scope"].values()
                for name in g["changed_components"]
            }
        )
        try:
            scope_path.write_text(
                json.dumps(scope_doc, indent=2) + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"[group_components] cannot update {scope_path}: {exc}",
                  file=sys.stderr)
            return 1

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(groups, indent=2) + "\n", encoding="utf-8")

    print(
        json.dumps(
            {
                "out": str(out_path),
                "group_count": len(groups),
                "components": sum(len(v) for v in groups.values()),
                "excluded_test_components": sum(
                    1 for c in components if isinstance(c, dict) and _is_test_component(c)
                ) if isinstance(components, list) else 0,
                "diff_excluded_groups": len(diff_excluded),
                "diff_excluded_components": excluded_component_count,
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
