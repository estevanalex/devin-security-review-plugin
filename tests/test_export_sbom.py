#!/usr/bin/env python3
"""Regression test for export_sbom.py.

Builds a synthetic `arch-graph.json` and asserts:

1. The output is a CycloneDX 1.5 skeleton: `bomFormat`/`specVersion`/
   `version`, `metadata.component` naming the reviewed repository, and a
   `components[]` array of `library` entries -- one per `kind: "package"`
   node carrying `package_coordinates`. Non-package nodes and package
   nodes without coordinates never appear.
2. `package_coordinates.ecosystem` maps to the right purl type for every
   supported ecosystem (npm incl. scoped names, PyPI normalised, Maven
   group:artifact, NuGet, Go module paths, crates.io -> cargo, RubyGems
   -> gem, Packagist vendor/package); an unmapped ecosystem still emits a
   component but no `purl`.
3. `direct` vs transitive is preserved as a `sec-review:direct` property,
   and `resolved_via` plus `depends_on` package->package edges become the
   `dependencies[]` graph -- manifest->package edges stay out because the
   manifest is first-party and not a component.
4. Output is deterministic: two runs over the same graph are byte
   identical. Unreadable/malformed input exits 2.

Usage
-----
    python tests/test_export_sbom.py

Exit codes
----------
0   all assertions passed
1   an assertion or subprocess invocation failed
"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "plugin" / "scripts"
SCRIPT = SCRIPTS_DIR / "export_sbom.py"


def _pkg(node_id: str, name: str, coords: dict, evidence=None) -> dict:
    node = {
        "id": node_id,
        "kind": "package",
        "name": name,
        "evidence": evidence if evidence is not None else ["package-lock.json"],
        "confidence": "confirmed",
    }
    if coords is not None:
        node["package_coordinates"] = coords
    return node


def _coords(ecosystem: str, name: str, version: str, direct: bool,
            resolved_via=None) -> dict:
    return {
        "ecosystem": ecosystem,
        "name": name,
        "version": version,
        "direct": direct,
        "resolved_via": resolved_via if resolved_via is not None else [],
    }


def _graph() -> dict:
    nodes = [
        # First-party / structural nodes -- must never become components.
        {"id": "app", "kind": "component", "name": "API",
         "evidence": ["src/app.ts"], "confidence": "confirmed"},
        {"id": "db", "kind": "data_store", "name": "Postgres",
         "evidence": ["src/db.ts"], "confidence": "confirmed"},
        # npm chain: express (direct) -> body-parser -> qs (transitive).
        _pkg("pkg:npm:express@4.18.2", "express",
             _coords("npm", "express", "4.18.2", True)),
        _pkg("pkg:npm:@scope/tool@2.0.0", "@scope/tool",
             _coords("npm", "@scope/tool", "2.0.0", True)),
        _pkg("pkg:npm:body-parser@1.20.1", "body-parser",
             _coords("npm", "body-parser", "1.20.1", False,
                     ["express@4.18.2"])),
        _pkg("pkg:npm:qs@6.5.2", "qs",
             _coords("npm", "qs", "6.5.2", False,
                     ["express@4.18.2", "body-parser@1.20.1"])),
        # One package per remaining supported ecosystem.
        _pkg("pkg:pypi:django@4.2.0", "Django",
             _coords("PyPI", "Django", "4.2.0", True)),
        _pkg("pkg:maven:org.example:lib@1.0.0", "org.example:lib",
             _coords("Maven", "org.example:lib", "1.0.0", True)),
        _pkg("pkg:nuget:newtonsoft.json@13.0.1", "Newtonsoft.Json",
             _coords("NuGet", "Newtonsoft.Json", "13.0.1", True)),
        _pkg("pkg:go:github.com/foo/bar@v1.2.3", "github.com/foo/bar",
             _coords("Go", "github.com/foo/bar", "v1.2.3", True)),
        _pkg("pkg:crates.io:serde@1.0.0", "serde",
             _coords("crates.io", "serde", "1.0.0", True)),
        _pkg("pkg:crates.io:serde_json@1.0.0", "serde_json",
             _coords("crates.io", "serde_json", "1.0.0", False)),
        _pkg("pkg:rubygems:rake@13.0.6", "rake",
             _coords("RubyGems", "rake", "13.0.6", True)),
        _pkg("pkg:packagist:laravel/framework@10.0.0", "laravel/framework",
             _coords("Packagist", "laravel/framework", "10.0.0", True)),
        # Unmapped ecosystem: component without a purl.
        _pkg("pkg:conan:openssl@3.0.0", "openssl",
             _coords("conan", "openssl", "3.0.0", True)),
        # Malformed package node: no coordinates -> skipped.
        {"id": "pkg:orphan@0.0.1", "kind": "package", "name": "orphan",
         "evidence": ["mystery.lock"], "confidence": "inferred"},
    ]
    edges = [
        {"from": "app", "to": "db", "kind": "rpc",
         "evidence": ["src/app.ts:10"]},
        # Manifest -> package: first-party source, not a component -> the
        # edge cannot be expressed in the SBOM dependency graph.
        {"from": "package.json", "to": "pkg:npm:express@4.18.2",
         "kind": "depends_on", "evidence": ["package-lock.json"]},
        # Package -> package: expressible.
        {"from": "pkg:crates.io:serde@1.0.0",
         "to": "pkg:crates.io:serde_json@1.0.0",
         "kind": "depends_on", "evidence": ["Cargo.lock"]},
    ]
    return {
        "schema_version": "1.0",
        "repo_path": "/tmp/example-repo",
        "generated_at": "2026-10-06T12:00:00+00:00",
        "commit_sha": "deadbeef",
        "nodes": nodes,
        "edges": edges,
        "assets": [], "actors": [], "controls": [],
    }


def _run(graph: dict, tmp: Path, extra: list[str] | None = None,
         raw: str | None = None) -> tuple:
    graph_path = tmp / "arch-graph.json"
    out = tmp / "sbom" / "bom.cdx.json"
    graph_path.write_text(
        raw if raw is not None else json.dumps(graph), encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, str(SCRIPT), "--graph", str(graph_path),
         "--out", str(out), *(extra or [])],
        capture_output=True, text=True,
    )
    return proc, out


def _props(component: dict) -> dict:
    return {p["name"]: p["value"] for p in component.get("properties", [])}


def main() -> int:
    failures = []
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        proc, out = _run(_graph(), tmp)
        if proc.returncode != 0:
            failures.append(f"export_sbom.py failed: {proc.stderr}")
            return _report(failures)
        summary = json.loads(proc.stdout)
        bom = json.loads(out.read_text(encoding="utf-8"))
        bom_bytes = out.read_bytes()

        # --- skeleton ---
        if bom.get("bomFormat") != "CycloneDX":
            failures.append("missing bomFormat 'CycloneDX'")
        if bom.get("specVersion") != "1.5":
            failures.append(f"specVersion wrong: {bom.get('specVersion')}")
        if bom.get("version") != 1:
            failures.append("version is not 1")
        metadata = bom.get("metadata", {})
        subject = metadata.get("component", {})
        if subject.get("type") != "application":
            failures.append("metadata.component.type is not 'application'")
        if subject.get("name") != "example-repo":
            failures.append(
                f"metadata.component.name not the repo basename: "
                f"{subject.get('name')}")
        if subject.get("version") != "deadbeef":
            failures.append("metadata.component.version not the commit SHA")
        if metadata.get("timestamp") != "2026-10-06T12:00:00+00:00":
            failures.append("metadata.timestamp not the graph generated_at")

        # --- components ---
        components = bom.get("components", [])
        by_ref = {c.get("bom-ref"): c for c in components}
        expected_refs = {
            "pkg:npm/express@4.18.2",
            "pkg:npm/%40scope/tool@2.0.0",
            "pkg:npm/body-parser@1.20.1",
            "pkg:npm/qs@6.5.2",
            "pkg:pypi/django@4.2.0",
            "pkg:maven/org.example/lib@1.0.0",
            "pkg:nuget/Newtonsoft.Json@13.0.1",
            "pkg:golang/github.com/foo/bar@v1.2.3",
            "pkg:cargo/serde@1.0.0",
            "pkg:cargo/serde_json@1.0.0",
            "pkg:gem/rake@13.0.6",
            "pkg:composer/laravel/framework@10.0.0",
        }
        if len(components) != 13:
            failures.append(f"expected 13 components, got {len(components)}")
        if set(by_ref) != expected_refs | {"pkg:conan:openssl@3.0.0"}:
            failures.append(f"component bom-refs mismatch: {sorted(by_ref)}")
        for c in components:
            if c.get("type") != "library":
                failures.append(f"component {c.get('bom-ref')} type "
                                f"{c.get('type')} != library")
            if c.get("name") in ("API", "Postgres", "orphan"):
                failures.append(f"non-package node leaked: {c.get('name')}")
        if "pkg:orphan@0.0.1" in by_ref or any(
                c.get("bom-ref") == "pkg:orphan@0.0.1" for c in components):
            failures.append("package node without coordinates was exported")

        # purl spot checks beyond bom-ref equality (bom-ref == purl for
        # mapped ecosystems): the `purl` field itself must carry the value.
        purl_checks = {
            "pkg:npm/express@4.18.2": "pkg:npm/express@4.18.2",
            "pkg:npm/%40scope/tool@2.0.0": "pkg:npm/%40scope/tool@2.0.0",
            "pkg:pypi/django@4.2.0": "pkg:pypi/django@4.2.0",
            "pkg:maven/org.example/lib@1.0.0": "pkg:maven/org.example/lib@1.0.0",
            "pkg:nuget/Newtonsoft.Json@13.0.1":
                "pkg:nuget/Newtonsoft.Json@13.0.1",
            "pkg:golang/github.com/foo/bar@v1.2.3":
                "pkg:golang/github.com/foo/bar@v1.2.3",
            "pkg:cargo/serde@1.0.0": "pkg:cargo/serde@1.0.0",
            "pkg:gem/rake@13.0.6": "pkg:gem/rake@13.0.6",
            "pkg:composer/laravel/framework@10.0.0":
                "pkg:composer/laravel/framework@10.0.0",
        }
        for ref, expected_purl in purl_checks.items():
            got = by_ref.get(ref, {}).get("purl")
            if got != expected_purl:
                failures.append(f"{ref}: purl {got!r} != {expected_purl!r}")

        # Unmapped ecosystem: component present, no purl, ecosystem kept.
        conan = by_ref.get("pkg:conan:openssl@3.0.0", {})
        if "purl" in conan:
            failures.append("unmapped ecosystem emitted a purl")
        if _props(conan).get("sec-review:ecosystem") != "conan":
            failures.append("unmapped ecosystem lost its ecosystem property")
        if conan.get("name") != "openssl" or conan.get("version") != "3.0.0":
            failures.append("unmapped component lost name/version")

        # --- direct vs transitive ---
        direct_expected = {
            "pkg:npm/express@4.18.2": "true",
            "pkg:npm/%40scope/tool@2.0.0": "true",
            "pkg:npm/body-parser@1.20.1": "false",
            "pkg:npm/qs@6.5.2": "false",
            "pkg:cargo/serde@1.0.0": "true",
            "pkg:cargo/serde_json@1.0.0": "false",
        }
        for ref, expected in direct_expected.items():
            got = _props(by_ref[ref]).get("sec-review:direct")
            if got != expected:
                failures.append(f"{ref}: sec-review:direct {got!r} "
                                f"!= {expected!r}")
        qs_props = _props(by_ref["pkg:npm/qs@6.5.2"])
        if qs_props.get("sec-review:resolved-via") != json.dumps(
                ["express@4.18.2", "body-parser@1.20.1"]):
            failures.append("resolved_via not preserved as a property")

        # --- dependency graph ---
        deps = {d["ref"]: set(d.get("dependsOn", []))
                for d in bom.get("dependencies", [])}
        if set(deps) != set(by_ref):
            failures.append("dependencies[] does not cover every component")
        expected_deps = {
            "pkg:npm/express@4.18.2": {"pkg:npm/body-parser@1.20.1"},
            "pkg:npm/body-parser@1.20.1": {"pkg:npm/qs@6.5.2"},
            "pkg:cargo/serde@1.0.0": {"pkg:cargo/serde_json@1.0.0"},
        }
        for ref, expected in expected_deps.items():
            if deps.get(ref) != expected:
                failures.append(f"{ref} dependsOn {deps.get(ref)} "
                                f"!= {expected}")
        for ref, targets in deps.items():
            if ref in targets:
                failures.append(f"self-dependency on {ref}")
            for target in targets:
                if target not in by_ref:
                    failures.append(f"{ref} depends on unknown ref {target}")
        if "package.json" in deps or "app" in deps:
            failures.append("first-party node leaked into dependencies[]")

        # --- summary ---
        if summary.get("components") != 13:
            failures.append(f"summary components {summary.get('components')}")
        if summary.get("direct") != 10 or summary.get("transitive") != 3:
            failures.append(
                f"summary direct/transitive "
                f"{summary.get('direct')}/{summary.get('transitive')}")
        if summary.get("dependency_edges") != 3:
            failures.append(
                f"summary dependency_edges {summary.get('dependency_edges')}")
        if summary.get("with_purl") != 12 or summary.get("without_purl") != 1:
            failures.append("summary purl counts wrong")

        # --- determinism ---
        proc2, out2 = _run(_graph(), tmp)
        if proc2.returncode != 0:
            failures.append(f"second run failed: {proc2.stderr}")
        elif out2.read_bytes() != bom_bytes:
            failures.append("two runs over the same graph differ")

    # --- error paths ---
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "--graph", str(tmp / "nope.json"),
             "--out", str(tmp / "o.json")],
            capture_output=True, text=True,
        )
        if proc.returncode != 2:
            failures.append(
                f"missing graph should exit 2, got {proc.returncode}")
        proc, _ = _run(_graph(), tmp, raw="{not json")
        if proc.returncode != 2:
            failures.append(
                f"malformed graph should exit 2, got {proc.returncode}")
        proc, _ = _run(_graph(), tmp, raw='{"nodes": "nope"}')
        if proc.returncode != 2:
            failures.append(
                f"graph without a nodes array should exit 2, "
                f"got {proc.returncode}")

    return _report(failures)


def _report(failures: list) -> int:
    if failures:
        print("FAILURES:")
        for f in failures:
            print(f"  - {f}")
        return 1
    print("test_export_sbom.py: all assertions passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
