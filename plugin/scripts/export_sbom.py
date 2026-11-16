#!/usr/bin/env python3
"""Export a review's arch-graph.json to a CycloneDX 1.5 SBOM.

Usage
-----
    export_sbom.py --graph <arch-graph.json> --out <sbom.json>

Why this exists
---------------
`arch-graph.json` already carries a third-party package inventory at SBOM
grade: `kind: "package"` nodes with `package_coordinates`
{ecosystem, name, version, direct, resolved_via} plus `depends_on` edges.
This is a pure, read-only transform of that graph -- it adds no fields
upstream and changes nothing (OUT-19: a downstream consumer, not a
pipeline stage; OUT-14: no network access, ever).

Scope
-----
Third-party packages ONLY. `package` nodes become CycloneDX `library`
components; every other node kind (deployables, components, data stores,
trust zones, ...) is first-party or structural and is deliberately out of
scope -- an SBOM consumer correlates *packages*, not the reviewed
architecture. A `package` node without `package_coordinates`, or with an
empty `name`, is skipped rather than emitted malformed.

Mapping
-------
* `ecosystem` -> purl type: npm->npm, PyPI->pypi (PEP 503-normalised
  name), Maven->maven (`group:artifact` -> namespace/artifact), NuGet->
  nuget, Go->golang (module path -> namespace/name), crates.io/crates/
  cargo->cargo, RubyGems/gem->gem, Packagist/composer->composer
  (`vendor/package` -> namespace/name). Matching is case-insensitive.
  Ecosystems outside the map still emit a component -- name, version and
  the raw `sec-review:ecosystem` property survive -- but no `purl`,
  because a wrongly-typed purl is worse than none for downstream
  correlation.
* `bom-ref` is the purl when one is derivable, else the arch-graph node
  id; collisions get a deterministic `~N` suffix.
* `direct` -> `sec-review:direct` property (`"true"`/`"false"`), so
  direct vs transitive stays visible to consumers exactly as the graph
  recorded it.
* `resolved_via` -> `sec-review:resolved-via` property (JSON array,
  verbatim) AND dependency edges: consecutive `name@version` entries
  become parent->child `dependsOn` links, and the last entry links to the
  package itself when it resolves to a different component. Entries are
  matched within the node's own ecosystem; unresolvable hops are skipped,
  never invented.
* `depends_on` edges where BOTH endpoints are package components become
  `dependsOn` links. Edges from first-party nodes (manifests, components)
  cannot be expressed -- their target is not a component -- so they are
  dropped; directness still rides on `sec-review:direct`.

Output shape
------------
CycloneDX 1.5 (`bomFormat`/`specVersion`/`version`), `metadata.component`
names the reviewed repository (directory basename; `commit_sha` as its
version when the graph carries one), `metadata.timestamp` copies the
graph's `generated_at`. `components[]` and `dependencies[]` are sorted by
`bom-ref`/`ref`, `dependsOn` lists are sorted, and every component bom-ref
appears exactly once in `dependencies[]` -- so two runs over the same
graph are byte-identical. The emitted profile is documented in
`references/sbom-schema.json`; conformance to the full spec is defined by
https://cyclonedx.org/schema/bom-1.5.schema.json (not vendored).

Exit codes: 0 success; 2 unreadable/invalid input or unwritable output.
A JSON summary is printed to stdout. Standard library only.
"""

import argparse
import json
import re
import sys
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from secret_mask import mask_jsonable  # noqa: E402

BOM_FORMAT = "CycloneDX"
SPEC_VERSION = "1.5"

# Canonical ecosystem spelling (lower-cased) -> CycloneDX/purl type.
# Aliases cover the spellings arch-graph-schema.json's ecosystem examples
# use plus the ones scout_repo.py emits today.
_ECOSYSTEM_PURL_TYPES = {
    "npm": "npm",
    "pypi": "pypi",
    "maven": "maven",
    "nuget": "nuget",
    "go": "golang",
    "golang": "golang",
    "crates.io": "cargo",
    "crates": "cargo",
    "cargo": "cargo",
    "rubygems": "gem",
    "gem": "gem",
    "packagist": "composer",
    "composer": "composer",
}

# purl segment-safe characters beyond the always-safe unreserved set
# (alphanumerics and ``-._~``). ``@`` is deliberately NOT safe: it is the
# purl version separator, so a literal ``@`` inside a namespace or name
# (e.g. an npm scope) must arrive percent-encoded.
_PURL_SAFE = "!$&'()*+,;=.-_~"

_PYPI_NORMALISE = re.compile(r"[-_.]+")


def die(msg: str) -> "None":
    print(f"[export_sbom] ERROR: {msg}", file=sys.stderr)
    sys.exit(2)


def load_json(path: Path, what: str) -> dict:
    if not path.is_file():
        die(f"{what} not found: {path}")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        die(f"{what} could not be parsed ({path}): {exc}")


def _purl_type(ecosystem: str) -> str | None:
    return _ECOSYSTEM_PURL_TYPES.get(ecosystem.strip().lower())


def _purl_enc(value: str) -> str:
    return urllib.parse.quote(str(value), safe=_PURL_SAFE)


def _purl_enc_path(value: str) -> str:
    """Encode a namespace that may itself contain '/' separators (Go module
    paths): each segment is encoded, the separators survive."""
    return "/".join(_purl_enc(seg) for seg in str(value).split("/"))


def _split_name(ptype: str, name: str) -> tuple:
    """Split an ecosystem-native package name into (namespace, name) purl
    segments. Returns (None, name) where the ecosystem has no namespace."""
    if ptype == "npm":
        # '@scope/name' -> namespace '@scope' (emitted %40-encoded),
        # name 'name'. Unscoped names carry no namespace.
        if name.startswith("@") and "/" in name:
            namespace, _, short = name.partition("/")
            return namespace, short
        return None, name
    if ptype == "pypi":
        # PEP 503 normalisation: lowercase, runs of -_. collapse to '-'.
        return None, _PYPI_NORMALISE.sub("-", name).lower()
    if ptype == "maven":
        # 'groupId:artifactId' -> namespace groupId, name artifactId.
        if ":" in name:
            group, _, artifact = name.partition(":")
            return group, artifact
        return None, name
    if ptype == "golang":
        # Module path 'host/path/to/mod' -> namespace 'host/path/to',
        # name 'mod'.
        if "/" in name:
            namespace, _, short = name.rpartition("/")
            return namespace, short
        return None, name
    if ptype == "composer":
        # 'vendor/package' -> namespace vendor, name package.
        if "/" in name:
            vendor, _, package = name.partition("/")
            return vendor, package
        return None, name
    # nuget, cargo, gem: flat names, no namespace.
    return None, name


def _build_purl(ptype: str, name: str, version: str) -> str:
    namespace, short = _split_name(ptype, name)
    purl = f"pkg:{ptype}/"
    if namespace:
        purl += _purl_enc_path(namespace) + "/"
    purl += _purl_enc(short)
    if version:
        purl += "@" + _purl_enc(version)
    return purl


def _collect_packages(graph: dict) -> list:
    """Package-node entries in deterministic (node-id) order."""
    entries = []
    for node in graph.get("nodes") or []:
        if not isinstance(node, dict) or node.get("kind") != "package":
            continue
        coords = node.get("package_coordinates")
        if not isinstance(coords, dict):
            continue
        name = str(coords.get("name") or node.get("name") or "").strip()
        if not name:
            continue
        resolved_via = coords.get("resolved_via")
        entries.append({
            "node_id": str(node.get("id") or ""),
            "ecosystem": str(coords.get("ecosystem") or ""),
            "name": name,
            "version": str(coords.get("version") or ""),
            "direct": coords.get("direct") if isinstance(
                coords.get("direct"), bool) else None,
            "resolved_via": [
                str(item) for item in resolved_via
                if isinstance(item, (str, int, float))
            ] if isinstance(resolved_via, list) else [],
            "evidence": [
                str(item) for item in (node.get("evidence") or [])
                if isinstance(item, (str, int, float))
            ],
        })
    entries.sort(key=lambda e: e["node_id"])
    return entries


def _repo_name(repo_path: str) -> str:
    name = str(repo_path or "").replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
    return name or "reviewed-repository"


def to_sbom(graph: dict) -> tuple:
    entries = _collect_packages(graph)

    # bom-ref: the purl when derivable, else the stable node id. Collision
    # suffixing is deterministic because entries are node-id sorted.
    used_refs: set = set()
    for entry in entries:
        ptype = _purl_type(entry["ecosystem"])
        entry["purl"] = (
            _build_purl(ptype, entry["name"], entry["version"])
            if ptype else None
        )
        candidate = entry["purl"] or entry["node_id"] or entry["name"]
        bom_ref, suffix = candidate, 2
        while bom_ref in used_refs:
            bom_ref = f"{candidate}~{suffix}"
            suffix += 1
        used_refs.add(bom_ref)
        entry["bom_ref"] = bom_ref
        # The key resolved_via entries are matched on: canonical purl type
        # when the ecosystem is mapped, else the raw (lower-cased) name.
        entry["eco_key"] = ptype or entry["ecosystem"].strip().lower()

    node_to_ref = {e["node_id"]: e["bom_ref"] for e in entries if e["node_id"]}

    def match_name(eco_key: str, name: str) -> str:
        normalised = name.lower()
        if eco_key == "pypi":
            # PEP 503: runs of -_. collapse to '-' (case folded above).
            normalised = _PYPI_NORMALISE.sub("-", normalised)
        return normalised

    # resolved_via 'name@version' entries resolve inside the node's own
    # ecosystem against (eco, normalised name, version). First writer
    # wins; entries arrive in node-id order so the winner is deterministic.
    ref_index: dict = {}
    for entry in entries:
        key = (entry["eco_key"], match_name(entry["eco_key"], entry["name"]),
               entry["version"])
        ref_index.setdefault(key, entry["bom_ref"])

    def resolve_via(raw: str, eco_key: str) -> str | None:
        name, sep, version = raw.rpartition("@")
        if not sep or not name:
            # No version segment ('express', or a bare '@scope/name' whose
            # leading @ is part of the name, not a separator).
            name, version = raw, ""
        return ref_index.get((eco_key, match_name(eco_key, name), version))

    dep_pairs: set = set()
    for edge in graph.get("edges") or []:
        if not isinstance(edge, dict) or edge.get("kind") != "depends_on":
            continue
        src = node_to_ref.get(str(edge.get("from") or ""))
        dst = node_to_ref.get(str(edge.get("to") or ""))
        if src and dst and src != dst:
            dep_pairs.add((src, dst))

    for entry in entries:
        chain = [resolve_via(raw, entry["eco_key"]) for raw in entry["resolved_via"]]
        for index in range(len(chain) - 1):
            parent, child = chain[index], chain[index + 1]
            if parent and child and parent != child:
                dep_pairs.add((parent, child))
        if chain and chain[-1] and chain[-1] != entry["bom_ref"]:
            # resolved_via names the ancestor chain *to* this package, so
            # its last hop is the immediate parent. When the chain already
            # ends at this component (self-inclusive spelling), the
            # consecutive-pair loop covered it -- never self-loop.
            dep_pairs.add((chain[-1], entry["bom_ref"]))

    depends_on: dict = {e["bom_ref"]: set() for e in entries}
    for parent, child in dep_pairs:
        if parent in depends_on and child in depends_on:
            depends_on[parent].add(child)

    components = []
    for entry in sorted(entries, key=lambda e: e["bom_ref"]):
        component = {
            "type": "library",
            "bom-ref": entry["bom_ref"],
            "name": entry["name"],
        }
        if entry["version"]:
            component["version"] = entry["version"]
        if entry["purl"]:
            component["purl"] = entry["purl"]
        properties = []
        if entry["ecosystem"]:
            properties.append({
                "name": "sec-review:ecosystem",
                "value": entry["ecosystem"],
            })
        if entry["direct"] is not None:
            properties.append({
                "name": "sec-review:direct",
                "value": "true" if entry["direct"] else "false",
            })
        if entry["resolved_via"]:
            properties.append({
                "name": "sec-review:resolved-via",
                "value": json.dumps(entry["resolved_via"]),
            })
        if entry["evidence"]:
            properties.append({
                "name": "sec-review:evidence",
                "value": json.dumps(entry["evidence"]),
            })
        if properties:
            component["properties"] = properties
        components.append(component)

    dependencies = [
        {"ref": ref, "dependsOn": sorted(depends_on[ref])}
        for ref in sorted(depends_on)
    ]

    metadata = {}
    generated_at = graph.get("generated_at")
    if isinstance(generated_at, str) and generated_at:
        metadata["timestamp"] = generated_at
    metadata["tools"] = {
        "components": [{
            "type": "application",
            "name": "export_sbom.py",
            "group": "security-architecture-review",
        }]
    }
    subject = {
        "type": "application",
        "name": _repo_name(str(graph.get("repo_path") or "")),
    }
    commit_sha = graph.get("commit_sha")
    if isinstance(commit_sha, str) and commit_sha:
        subject["version"] = commit_sha
    metadata["component"] = subject
    meta_properties = []
    schema_version = graph.get("schema_version")
    if schema_version not in (None, ""):
        meta_properties.append({
            "name": "sec-review:arch-graph-schema-version",
            "value": str(schema_version),
        })
    if commit_sha not in (None, ""):
        meta_properties.append({
            "name": "sec-review:commit-sha",
            "value": str(commit_sha),
        })
    if meta_properties:
        metadata["properties"] = meta_properties

    bom = {
        "bomFormat": BOM_FORMAT,
        "specVersion": SPEC_VERSION,
        "version": 1,
        "metadata": metadata,
        "components": components,
        "dependencies": dependencies,
    }

    summary = {
        "components": len(components),
        "with_purl": sum(1 for e in entries if e["purl"]),
        "without_purl": sum(1 for e in entries if not e["purl"]),
        "direct": sum(1 for e in entries if e["direct"] is True),
        "transitive": sum(1 for e in entries if e["direct"] is False),
        "ecosystems": sorted(
            {e["ecosystem"] for e in entries if e["ecosystem"]}
        ),
        "dependency_edges": len(dep_pairs),
    }
    return bom, summary


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--graph", required=True,
                    help="arch-graph.json produced by a review run "
                         "(<out>/.work/arch-graph.json)")
    ap.add_argument("--out", required=True,
                    help="path to write the CycloneDX 1.5 JSON document")
    args = ap.parse_args(argv)

    graph_path = Path(args.graph).expanduser()
    out_path = Path(args.out).expanduser()

    doc = load_json(graph_path, "arch-graph.json")
    if not isinstance(doc, dict) or not isinstance(doc.get("nodes"), list):
        die(f"{graph_path} must be a JSON object with a 'nodes' array")

    bom, summary = to_sbom(doc)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        # Public export: mask secret-shaped spans (e.g. resolved_via or
        # evidence text quoting a credential) before the BOM leaves.
        out_path.write_text(
            json.dumps(mask_jsonable(bom), indent=2) + "\n",
            encoding="utf-8")
    except OSError as exc:
        die(f"could not write {out_path}: {exc}")

    print(json.dumps({
        "output_path": str(out_path),
        **summary,
    }, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
