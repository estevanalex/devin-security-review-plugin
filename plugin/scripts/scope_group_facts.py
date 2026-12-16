#!/usr/bin/env python3
"""Partition repo-facts.json's highest-volume ranked categories per component group.

Usage
-----
    scope_group_facts.py --repo-facts <repo-facts.json> \
        --discovery-manifest <discovery-manifest.json> \
        --component-groups <component-groups.json> \
        --work-dir <work_dir> \
        [--categories secret_candidates,high_risk_code_patterns]

Why this exists
--------------------------------------------------------------------
Every per-group `threat-model-subagent` invocation independently reads the
whole, repo-wide `repo-facts.json` -- the same file, in full, N times for N
component groups. This is a real, previously acknowledged cost
(called out during the plugin's design review as a possible false
economy), and it is worst exactly where it matters most: a monorepo
with many small component groups and a large `repo-facts.json`.

This script does NOT change what evidence a group is allowed to see -- it
mechanically partitions two of `repo-facts.json`'s highest-volume,
file/line-anchored ranked categories (`secret_candidates`,
`high_risk_code_patterns` -- the two categories `scout_repo.py`'s own
`--mode sampled`/`--content-scan-cap` already treat as the expensive ones)
by which modeled component's `root_path` contains the candidate's `file`.
Every other category in `repo-facts.json` is passed through to every group
unchanged (see "Why only two categories" below).

Every candidate ends up in exactly one of two places, never both and never
neither:

  - a group whose component's `root_path` is the longest matching prefix
    for that candidate's `file`, or
  - the `unassigned` bucket, delivered to EVERY group, when no modeled
    component's `root_path` matches at all (a repo-root script, a directory
    Discovery did not carve into its own component, or a component that
    `group_components.py` excluded as test-only and so appears in no group).

This is deliberately conservative: duplicating a rare orphan fact into every
group's file costs little, but assigning it to exactly one group on a weak
guess risks a silent coverage gap, which this plugin's own "never narrow
without saying so" coverage-honesty discipline treats
as worse than the duplication.

Why only two categories are partitioned by default
-----------------------------------------------------
`package_source_credentials`, `unpinned_dependency_manifests`,
`iac_exposure_keys`, `mfe_boundaries`, `ai_agentic_signals`, and
`ai_agentic_detected` are either root-level/cross-cutting by nature (a
`NuGet.config` or CI/CD file rarely belongs to one component) or feed a
repo-wide decision (`ai_agentic_detected` decides `applicable_frameworks`
for every group). Filtering them risks exactly the failure mode this script
is designed to avoid, for categories that are typically small anyway, so
they are always copied through to every group's scoped file untouched --
they are never accepted by `--categories`.

`EXTENDED_PARTITIONABLE_CATEGORIES` below lists ten further categories the
partitioning logic supports (three `[{"file": ...}]`-shaped, seven plain
path-list-shaped) but that `DEFAULT_PARTITIONED_CATEGORIES` deliberately
excludes: promoting them to the default is gated on running
`scripts/evaluate.py` against the `evaluation/` corpora (`polyglot-monorepo`
and `k8s-microservices` specifically exercise multi-component partitioning
with a true/false-positive pair in the same territory) to confirm no recall
regression -- see `decisions.md` for why that gate could not yet be
exercised (`evaluation/baseline.json` has no established baseline for any
corpus, for any version of this plugin, independent of this script). Passing
`--categories` explicitly with any of the extended set works today; it is
simply not the default until that evaluation has actually run.

Test-scope tagging
------------------
Candidates are never filtered out here -- the no-loss contract forbids it --
but each delivered item whose ``file`` carries a test-only marker
(``test_scope.has_test_marker``, the same rule ``group_components.py`` uses
for components; see ``references/test-scope.md``) is flagged
``"test_scoped": true`` in place, and ``scoping_coverage[<category>]
.test_scoped`` records the per-group count. The threat-model subagent uses
this to bulk-reject predictable fixture/placeholder classes in one
``rejected_candidates`` record instead of adjudicating hundreds of items
one by one; items that still look like real secrets in test config are
adjudicated individually per the test-scope exception rule.

No-loss self-check
-------------------
Before writing anything, this script verifies that partitioning did not lose
a candidate: for each partitioned category, the sum of every group's
in-scope count, plus the (undeduplicated, once-per-group) `unassigned`
count, must reconcile against the original candidate count. This is the same
discipline `verify_threat_groups.py`'s `verify_aggregation_no_loss()` already
applies to per-group findings; a mismatch here is a hard failure (exit 2),
not a warning, because a silent partitioning bug would be worse than not
partitioning at all.

Exit codes
----------
0   success
2   hard failure: missing/unreadable inputs, or the no-loss reconciliation
    failed
"""

import argparse
import json
import sys
from pathlib import Path

from test_scope import has_test_marker

# `defect_patterns` shares the {file, line, ...} shape of the original two:
# scout_repo.py added it in 0.12.0 as a new partitionable signal class --
# it is defaulted here (not gated on the extended-set evaluation) because
# it is a brand-new category with no prior passthrough behavior to regress.
DEFAULT_PARTITIONED_CATEGORIES = (
    "secret_candidates", "high_risk_code_patterns", "defect_patterns",
)

# Categories whose items are [{"file": ..., ...}, ...] -- the same shape as
# the two default categories. Supported by --categories today; not defaulted
# on pending the evaluation gate described in the module docstring.
EXTENDED_OBJECT_SHAPED_CATEGORIES = (
    "runtime_security_settings", "api_contracts", "large_or_binary_files",
    "iac_exposure_keys", "dockerfiles_missing_user", "proxy_header_signals",
    "package_source_credentials", "unpinned_dependency_manifests",
    "ai_agentic_signals",
)

# Categories whose items are plain path strings, ["path/a.ts", ...], not
# {"file": ...} objects. partition_category() below handles both shapes;
# these are listed separately from EXTENDED_OBJECT_SHAPED_CATEGORIES purely
# for documentation -- the code path is identical.
EXTENDED_STRING_SHAPED_CATEGORIES = (
    "sensitive_material_files", "route_and_handler_files",
    "auth_and_middleware_files", "test_and_fixture_files",
    "rest_and_http_test_files", "generated_and_build_output",
    "gitignored_but_tracked",
)

EXTENDED_PARTITIONABLE_CATEGORIES = EXTENDED_OBJECT_SHAPED_CATEGORIES + EXTENDED_STRING_SHAPED_CATEGORIES

KNOWN_PARTITIONABLE_CATEGORIES = DEFAULT_PARTITIONED_CATEGORIES + EXTENDED_PARTITIONABLE_CATEGORIES

# Every top-level repo-facts.json key this script understands and copies
# through unmodified to every group, in addition to whichever categories
# were selected via --categories. Kept as an explicit list (rather than
# "everything else") so a new repo-facts.json category added later is a
# visible, deliberate decision about whether it belongs in
# KNOWN_PARTITIONABLE_CATEGORIES too, not a silent pass-through. A category
# selected via --categories overwrites its passthrough copy below (see
# main()), so listing it in both places is intentional, not a bug.
PASSTHROUGH_KEYS = (
    "repo_path", "file_count", "content_scan_coverage",
    "package_source_credentials", "unpinned_dependency_manifests",
    "iac_exposure_keys", "mfe_boundaries", "runtime_security_settings",
    "dockerfiles_missing_user", "proxy_header_signals",
    "api_contracts", "large_or_binary_files", "sensitive_material_files",
    "route_and_handler_files", "auth_and_middleware_files",
    "test_and_fixture_files", "rest_and_http_test_files",
    "generated_and_build_output", "gitignored_but_tracked",
    "ai_agentic_signals", "ai_agentic_detected", "defect_patterns",
)


def _normalise(path: str) -> str:
    return str(path or "").strip().replace("\\", "/").strip("/").lower()


def load_json(label: str, path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        print(f"[scope_group_facts] cannot read {label} {path}: {exc}", file=sys.stderr)
        sys.exit(2)
    except json.JSONDecodeError as exc:
        print(f"[scope_group_facts] {label} {path} is not valid JSON: {exc}", file=sys.stderr)
        sys.exit(2)


def build_component_index(discovery_manifest: dict) -> list[dict]:
    """Return [{"name", "root_path"}] for every component with a usable root_path."""
    components = discovery_manifest.get("components")
    if not isinstance(components, list):
        return []
    index = []
    for c in components:
        if not isinstance(c, dict):
            continue
        name = c.get("name") or c.get("component")
        if not name:
            continue
        root = _normalise(c.get("root_path") or "")
        index.append({"name": str(name), "root_path": root})
    return index


def build_component_to_group(component_groups: dict) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for group_name, names in component_groups.items():
        if not isinstance(names, list):
            continue
        for name in names:
            mapping[str(name)] = group_name
    return mapping


def find_owning_component(file_path: str, components: list[dict]) -> dict | None:
    """Return the component whose root_path is the longest matching prefix of file_path.

    Components with an empty or "." root_path (effectively "the whole repo")
    are only used as a last-resort match, and only when there is exactly one
    such component -- two whole-repo components would make the match
    ambiguous, which is treated the same as no match (safe: goes to
    `unassigned`, not silently dropped).
    """
    target = _normalise(file_path)
    best = None
    best_len = -1
    whole_repo_components = []
    for c in components:
        root = c["root_path"]
        if root in ("", "."):
            whole_repo_components.append(c)
            continue
        if target == root or target.startswith(root + "/"):
            if len(root) > best_len:
                best = c
                best_len = len(root)
    if best is not None:
        return best
    if len(whole_repo_components) == 1:
        return whole_repo_components[0]
    return None


def partition_category(
    items: list,
    components: list[dict],
    component_to_group: dict[str, str],
    group_names: list[str],
) -> tuple[dict[str, list], list]:
    """Return (per_group_in_scope, unassigned) for one ranked category's items.

    Handles both item shapes found in repo-facts.json: an object carrying a
    "file" key (e.g. secret_candidates, runtime_security_settings), and a
    plain path string (e.g. sensitive_material_files, route_and_handler_files).
    Anything that is neither -- a malformed item -- is treated the same as
    "no file path found": it goes to `unassigned`, never dropped.
    """
    per_group: dict[str, list] = {g: [] for g in group_names}
    unassigned: list = []
    for item in items:
        if isinstance(item, str):
            file_path = item
        elif isinstance(item, dict):
            file_path = item.get("file") or item.get("evidence")
        else:
            file_path = None
        owning_component = find_owning_component(file_path, components) if file_path else None
        owning_group = component_to_group.get(owning_component["name"]) if owning_component else None
        if owning_group and owning_group in per_group:
            per_group[owning_group].append(item)
        else:
            unassigned.append(item)
    return per_group, unassigned


def _item_file(item) -> str | None:
    """Return the file path a partitioned item points at, or None."""
    if isinstance(item, str):
        return item
    if isinstance(item, dict):
        f = item.get("file") or item.get("evidence")
        return str(f) if f else None
    return None


def _count_test_scoped(items: list) -> int:
    """Flag test-scoped items in place and return how many matched.

    Test-marker detection is the canonical ``test_scope.has_test_marker``
    rule (see ``references/test-scope.md``). Items are NEVER dropped -- the
    no-loss contract above forbids it -- they stay in the candidate list;
    dict-shaped items additionally get ``"test_scoped": true`` so the
    threat-model subagent can bulk-reject predictable fixture/placeholder
    classes without re-deriving path markers per item. String-shaped items
    are counted but cannot carry the flag.
    """
    n = 0
    for item in items:
        fp = _item_file(item)
        if fp and has_test_marker(fp):
            n += 1
            if isinstance(item, dict):
                item["test_scoped"] = True
    return n


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--repo-facts", required=True, help="path to repo-facts.json")
    ap.add_argument("--discovery-manifest", required=True, help="path to discovery-manifest.json")
    ap.add_argument("--component-groups", required=True, help="path to component-groups.json")
    ap.add_argument("--work-dir", required=True, help="directory containing threat-groups/<name>/")
    ap.add_argument(
        "--categories",
        default=",".join(DEFAULT_PARTITIONED_CATEGORIES),
        help=(
            f"comma-separated repo-facts.json categories to partition "
            f"(default: {','.join(DEFAULT_PARTITIONED_CATEGORIES)}). The "
            f"extended set the code also supports but does not default to: "
            f"{','.join(EXTENDED_PARTITIONABLE_CATEGORIES)} -- see the module "
            f"docstring for why these are not yet the default."
        ),
    )
    args = ap.parse_args(argv[1:])

    repo_facts_path = Path(args.repo_facts).expanduser().resolve()
    discovery_manifest_path = Path(args.discovery_manifest).expanduser().resolve()
    component_groups_path = Path(args.component_groups).expanduser().resolve()
    work_dir = Path(args.work_dir).expanduser().resolve()

    if not repo_facts_path.is_file():
        print(f"[scope_group_facts] --repo-facts not found: {repo_facts_path}", file=sys.stderr)
        return 2
    if not discovery_manifest_path.is_file():
        print(f"[scope_group_facts] --discovery-manifest not found: {discovery_manifest_path}", file=sys.stderr)
        return 2
    if not component_groups_path.is_file():
        print(f"[scope_group_facts] --component-groups not found: {component_groups_path}", file=sys.stderr)
        return 2

    repo_facts = load_json("--repo-facts", repo_facts_path)
    discovery_manifest = load_json("--discovery-manifest", discovery_manifest_path)
    component_groups = load_json("--component-groups", component_groups_path)

    if not isinstance(component_groups, dict):
        print(f"[scope_group_facts] {component_groups_path} must be a JSON object of group -> [component names]", file=sys.stderr)
        return 2

    group_names = list(component_groups.keys())
    components = build_component_index(discovery_manifest)
    component_to_group = build_component_to_group(component_groups)
    categories = [c.strip() for c in args.categories.split(",") if c.strip()]

    for category in categories:
        if category not in KNOWN_PARTITIONABLE_CATEGORIES:
            print(
                f"[scope_group_facts] warning: '{category}' is not a known "
                f"partitionable category ({', '.join(KNOWN_PARTITIONABLE_CATEGORIES)}) "
                "-- likely a typo. It will produce an empty partition for "
                "every group rather than failing, so check --categories.",
                file=sys.stderr,
            )

    partitioned: dict[str, dict] = {}
    reconciliation: dict[str, dict] = {}
    errors: list[str] = []

    for category in categories:
        items = repo_facts.get(category)
        if not isinstance(items, list):
            # Category absent or not a list (e.g. mfe_boundaries is an object) --
            # nothing to partition; every group gets an empty list for it.
            partitioned[category] = {"per_group": {g: [] for g in group_names}, "unassigned": []}
            reconciliation[category] = {"original_total": 0, "assigned_total": 0, "unassigned_total": 0, "ok": True}
            continue

        per_group, unassigned = partition_category(items, components, component_to_group, group_names)
        partitioned[category] = {"per_group": per_group, "unassigned": unassigned}

        original_total = len(items)
        assigned_total = sum(len(v) for v in per_group.values())
        reconciled_total = assigned_total + len(unassigned)
        ok = reconciled_total == original_total
        reconciliation[category] = {
            "original_total": original_total,
            "assigned_total": assigned_total,
            "unassigned_total": len(unassigned),
            "ok": ok,
        }
        if not ok:
            errors.append(
                f"{category}: original_total={original_total} but assigned_total "
                f"({assigned_total}) + unassigned_total ({len(unassigned)}) = {reconciled_total} "
                "-- partitioning lost or duplicated a candidate"
            )

    if errors:
        for e in errors:
            print(f"[scope_group_facts] no-loss check failed: {e}", file=sys.stderr)
        return 2

    written: dict[str, str] = {}
    for group_name in group_names:
        group_dir = work_dir / "threat-groups" / group_name
        group_dir.mkdir(parents=True, exist_ok=True)

        scoped = {k: repo_facts.get(k) for k in PASSTHROUGH_KEYS if k in repo_facts}
        scoped["scoping_coverage"] = {
            "partitioned_categories": categories,
            "basis": (
                "each candidate's 'file' matched against the longest containing "
                "modeled component root_path, then that component's group; a "
                "candidate matching no modeled component is duplicated into "
                "every group's 'unassigned' bucket for this category rather than "
                "dropped"
            ),
        }
        for category in categories:
            in_scope = partitioned[category]["per_group"][group_name]
            unassigned = partitioned[category]["unassigned"]
            scoped[category] = in_scope + unassigned
            scoped["scoping_coverage"][category] = {
                "in_scope": len(in_scope),
                "unassigned": len(unassigned),
                "test_scoped": _count_test_scoped(scoped[category]),
                "total_in_repo": reconciliation[category]["original_total"],
            }

        out_path = group_dir / "repo-facts-scoped.json"
        out_path.write_text(json.dumps(scoped, indent=2) + "\n", encoding="utf-8")
        written[group_name] = str(out_path)

    print(json.dumps({
        "ok": True,
        "group_count": len(group_names),
        "written": written,
        "reconciliation": reconciliation,
    }, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
