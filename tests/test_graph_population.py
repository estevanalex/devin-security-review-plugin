#!/usr/bin/env python3
"""Regression tests for graph population in Increment C.

Covers:
- scripts/scope_graph.py
- scripts/seed_controls_actors.py
- scripts/anchor_findings.py
- scripts/qa_consolidate_findings.py
- scripts/verify_graph.py
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "plugin" / "scripts"))

import scope_graph
import seed_controls_actors
import anchor_findings
import qa_consolidate_findings
import verify_graph


class TestScopeGraph(unittest.TestCase):
    def test_scope_from_seed(self):
        graph = {
            "schema_version": "1.0",
            "repo_path": "/repo",
            "nodes": [
                {"id": "app/A", "kind": "component", "name": "A", "evidence": ["app/A/A.csproj"], "trust_zone": "application"},
                {"id": "lib/B", "kind": "shared_library", "name": "B", "evidence": ["lib/B/B.csproj"], "trust_zone": "application"},
                {"id": "datastore:db", "kind": "data_store", "name": "DB", "evidence": ["docker-compose.yml"], "trust_zone": "data"},
                {"id": "pkg:X", "kind": "package", "name": "X", "evidence": ["package-lock.json"], "trust_zone": "dependency"},
            ],
            "edges": [
                {"from": "app/A", "to": "lib/B", "kind": "project_ref", "evidence": ["app/A/A.csproj"]},
                {"from": "lib/B", "to": "datastore:db", "kind": "write", "evidence": ["lib/B/Repo.cs"]},
            ],
            "assets": [
                {"id": "asset:db", "name": "DB", "data_classes": ["pii"], "worst_case": "leak", "stored_in": ["datastore:db"], "source": "inferred"},
            ],
            "controls": [],
            "actors": [],
        }
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            (work / "component-groups.json").write_text(json.dumps({"group-a": ["app/A"]}), encoding="utf-8")
            graph_path = work / "arch-graph.json"
            graph_path.write_text(json.dumps(graph), encoding="utf-8")
            out = work / "threat-groups" / "group-a" / "arch-graph-scoped.json"

            ret = scope_graph.main([
                "--arch-graph", str(graph_path),
                "--component-groups", str(work / "component-groups.json"),
                "--group", "group-a",
                "--out", str(out),
            ])
            self.assertEqual(ret, 0)

            scoped = json.loads(out.read_text(encoding="utf-8"))
            self.assertIn("app/A", {n["id"] for n in scoped["nodes"]})
            self.assertIn("lib/B", {n["id"] for n in scoped["nodes"]})
            self.assertIn("datastore:db", {n["id"] for n in scoped["nodes"]})
            self.assertEqual(len(scoped["assets"]), 1)


class TestSeedControlsActors(unittest.TestCase):
    def test_seed_from_dfd(self):
        graph = {
            "schema_version": "1.0",
            "repo_path": "/repo",
            "nodes": [
                {"id": "app/A", "kind": "component", "name": "A", "evidence": ["app/A/A.csproj"], "trust_zone": "application", "internet_facing": True},
                {"id": "datastore:db", "kind": "data_store", "name": "DB", "evidence": ["docker-compose.yml"], "trust_zone": "data"},
            ],
            "edges": [
                {"from": "app/A", "to": "datastore:db", "kind": "write", "evidence": ["app/A/Repo.cs"], "crosses_boundary": True, "boundary_class": "enforced", "control": {"name": "Tenant-scoped write", "evidence": ["app/A/Repo.cs:10-20"]}},
            ],
            "assets": [],
            "controls": [],
            "actors": [],
        }
        dfd = {
            "flows": [
                {
                    "flow_id": "F-1",
                    "category": "CRUD",
                    "name": "A writes to DB",
                    "source": "A",
                    "destination": "DB",
                    "boundaries": [
                        {"boundary": "A to DB", "class": "enforced", "control": "Tenant predicate", "evidence": ["app/A/Repo.cs:10-20"]},
                    ],
                }
            ]
        }
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            graph_path = work / "arch-graph.json"
            dfd_path = work / "discovery-manifest.json"
            graph_path.write_text(json.dumps(graph), encoding="utf-8")
            dfd_path.write_text(json.dumps(dfd), encoding="utf-8")
            ret = seed_controls_actors.main([
                "--arch-graph", str(graph_path),
                "--discovery-manifest", str(dfd_path),
                "--out", str(graph_path),
            ])
            self.assertEqual(ret, 0)
            out = json.loads(graph_path.read_text(encoding="utf-8"))
            self.assertTrue(len(out["controls"]) > 0)
            self.assertTrue(len(out["actors"]) > 0)


class TestAnchorFindings(unittest.TestCase):
    def test_anchor_by_evidence(self):
        graph = {
            "schema_version": "1.0",
            "repo_path": "/repo",
            "nodes": [
                {"id": "app/A/A.csproj", "kind": "component", "name": "A", "evidence": ["app/A/A.csproj"], "trust_zone": "application"},
                {"id": "datastore:db", "kind": "data_store", "name": "DB", "evidence": ["docker-compose.yml"], "trust_zone": "data"},
            ],
            "edges": [],
            "assets": [
                {"id": "asset:db", "name": "DB", "data_classes": ["pii"], "worst_case": "leak", "stored_in": ["datastore:db"], "source": "inferred"},
            ],
        }
        findings = {
            "findings": [
                {
                    "source_group": "group-a",
                    "finding": {
                        "id": "SR-PENDING-1",
                        "title": "No auth check",
                        "component": "app/A/A.csproj",
                        "components": ["app/A/A.csproj"],
                        "defect_class": "unauthenticated-entry-point",
                        "categories": [],
                        "description": "x",
                        "evidence": [{"reference": "app/A/Controller.cs:1-10", "data_class": "pii"}],
                        "reachable_by": ["anon_internet"],
                        "likelihood": "High",
                        "impact": "High",
                        "risk_rating": "Critical",
                        "rationale": {"likelihood": "x", "impact": "x", "asset_id": None},
                        "mitigation": {"recommendation": "y"},
                        "effort": "M",
                        "status": "New",
                    },
                }
            ]
        }
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            graph_path = work / "arch-graph.json"
            findings_path = work / "findings-aggregated.json"
            out = work / "findings-anchored.json"
            graph_path.write_text(json.dumps(graph), encoding="utf-8")
            findings_path.write_text(json.dumps(findings), encoding="utf-8")
            ret = anchor_findings.main([
                "--findings", str(findings_path),
                "--arch-graph", str(graph_path),
                "--out", str(out),
            ])
            self.assertEqual(ret, 0)
            out_doc = json.loads(out.read_text(encoding="utf-8"))
            f = out_doc["findings"][0]["finding"]
            self.assertEqual(f["rationale"]["graph_node"], "app/A/A.csproj")
            self.assertEqual(f["rationale"]["asset_id"], "asset:db")


class TestQAConsolidate(unittest.TestCase):
    def test_pass_through(self):
        graph = {
            "nodes": [
                {"id": "app/A", "kind": "component", "name": "A", "evidence": ["app/A"], "trust_zone": "application"},
            ],
            "assets": [
                {"id": "asset:db", "name": "DB", "data_classes": ["pii"], "worst_case": "leak", "stored_in": ["app/A"], "source": "inferred"},
            ],
        }
        findings = {
            "findings": [
                {
                    "source_group": "group-a",
                    "finding": {
                        "id": "SR-PENDING-1",
                        "title": "No auth check",
                        "component": "app/A",
                        "components": ["app/A"],
                        "defect_class": "unauthenticated-entry-point",
                        "categories": [{"framework": "STRIDE", "id": "S", "name": "Spoofing"}],
                        "description": "x",
                        "evidence": [{"reference": "app/A/Controller.cs:1-10"}],
                        "reachable_by": ["anon_internet"],
                        "likelihood": "High",
                        "impact": "High",
                        "risk_rating": "Critical",
                        "rationale": {"likelihood": "x", "impact": "x", "asset_id": None},
                        "mitigation": {"recommendation": "y"},
                        "effort": "M",
                        "status": "New",
                    },
                }
            ]
        }
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            (work / ".work").mkdir()
            graph_path = work / ".work" / "arch-graph.json"
            in_findings = work / ".work" / "findings-aggregated.json"
            out_findings = work / ".work" / "findings.json"
            out_summary = work / ".work" / "threat-model-summary.md"
            out_manifest = work / ".work" / "threat-model-manifest.json"
            graph_path.write_text(json.dumps(graph), encoding="utf-8")
            in_findings.write_text(json.dumps(findings), encoding="utf-8")
            ret = qa_consolidate_findings.main([
                "--findings-aggregated", str(in_findings),
                "--arch-graph", str(graph_path),
                "--work-dir", str(work / ".work"),
                "--out-findings", str(out_findings),
                "--out-summary", str(out_summary),
                "--out-manifest", str(out_manifest),
            ])
            self.assertEqual(ret, 0)
            out_doc = json.loads(out_findings.read_text(encoding="utf-8"))
            self.assertEqual(len(out_doc["findings"]), 1)
            self.assertEqual(out_doc["findings"][0]["rationale"]["asset_id"], "asset:db")

    def test_reject_rewrite_and_attack_paths(self):
        graph = {
            "nodes": [
                {"id": "app/A", "kind": "component", "name": "A", "evidence": ["app/A"], "trust_zone": "application"},
            ],
            "assets": [
                {"id": "asset:db", "name": "DB", "data_classes": ["pii"], "worst_case": "leak", "stored_in": ["app/A"], "source": "inferred"},
            ],
        }
        findings = {
            "findings": [
                {
                    "source_group": "group-a",
                    "finding": {
                        "id": "SR-PENDING-1",
                        "title": "No auth check",
                        "component": "app/A",
                        "components": ["app/A"],
                        "defect_class": "unauthenticated-entry-point",
                        "categories": [{"framework": "STRIDE", "id": "S", "name": "Spoofing"}],
                        "description": "x",
                        "evidence": [{"reference": "app/A/Controller.cs:1-10"}],
                        "reachable_by": ["anon_internet"],
                        "likelihood": "High",
                        "impact": "High",
                        "risk_rating": "Critical",
                        "rationale": {"likelihood": "x", "impact": "x", "asset_id": None},
                        "mitigation": {"recommendation": "y"},
                        "effort": "M",
                        "status": "New",
                    },
                },
                {
                    "source_group": "group-a",
                    "finding": {
                        "id": "SR-PENDING-2",
                        "title": "Plain log",
                        "component": "app/A",
                        "components": ["app/A"],
                        "defect_class": "logging-plain-secrets",
                        "categories": [{"framework": "STRIDE", "id": "I", "name": "Information Disclosure"}],
                        "description": "z",
                        "evidence": [{"reference": "app/A/Logger.cs:1-5"}],
                        "reachable_by": ["tenant_user"],
                        "likelihood": "Medium",
                        "impact": "Medium",
                        "risk_rating": "Medium",
                        "rationale": {"likelihood": "z", "impact": "z", "asset_id": None},
                        "mitigation": {"recommendation": "w"},
                        "effort": "S",
                        "status": "New",
                    },
                },
            ]
        }
        decisions = {
            "rejected_ids": ["SR-PENDING-2"],
            "rewrites": {
                "SR-PENDING-1": {
                    "title": "Unauthenticated entry point in Controller",
                    "risk_rating": "High",
                }
            },
            "attack_paths": [
                {
                    "id": "AP-PENDING-abc123",
                    "actor": "anon_internet",
                    "steps": [
                        {"finding_id": "SR-PENDING-1", "description": "Reach the unauthenticated endpoint."}
                    ],
                    "terminal_asset_id": "asset:db",
                    "terminal_data_class": None,
                    "blast_radius": {"description": "Any caller reaching the endpoint."},
                    "cheapest_break": {"step_finding_id": "SR-PENDING-1", "recommendation": "Add authentication."},
                    "confirmed": True,
                }
            ]
        }
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            (work / ".work").mkdir()
            graph_path = work / ".work" / "arch-graph.json"
            in_findings = work / ".work" / "findings-aggregated.json"
            in_decisions = work / ".work" / "qa-decisions.json"
            out_findings = work / ".work" / "findings.json"
            out_summary = work / ".work" / "threat-model-summary.md"
            out_manifest = work / ".work" / "threat-model-manifest.json"
            graph_path.write_text(json.dumps(graph), encoding="utf-8")
            in_findings.write_text(json.dumps(findings), encoding="utf-8")
            in_decisions.write_text(json.dumps(decisions), encoding="utf-8")
            ret = qa_consolidate_findings.main([
                "--findings-aggregated", str(in_findings),
                "--arch-graph", str(graph_path),
                "--work-dir", str(work / ".work"),
                "--qa-decisions", str(in_decisions),
                "--out-findings", str(out_findings),
                "--out-summary", str(out_summary),
                "--out-manifest", str(out_manifest),
            ])
            self.assertEqual(ret, 0)
            out_doc = json.loads(out_findings.read_text(encoding="utf-8"))
            self.assertEqual(out_doc["schema_version"], "3.0")
            self.assertEqual(len(out_doc["findings"]), 1)
            self.assertEqual(out_doc["findings"][0]["title"], "Unauthenticated entry point in Controller")
            self.assertEqual(out_doc["findings"][0]["risk_rating"], "High")
            self.assertEqual(out_doc["findings_total"], 1)
            self.assertEqual(len(out_doc["attack_paths"]), 1)
            # Attack-path finding_id should be remapped to the new pending id.
            new_fid = out_doc["findings"][0]["id"]
            self.assertEqual(out_doc["attack_paths"][0]["steps"][0]["finding_id"], new_fid)
            self.assertEqual(out_doc["attack_paths"][0]["cheapest_break"]["step_finding_id"], new_fid)

    def test_findings_only_output(self):
        findings = {
            "findings": [
                {
                    "source_group": "group-a",
                    "finding": {
                        "id": "SR-PENDING-1",
                        "title": "No auth check",
                        "component": "app/A",
                        "components": ["app/A"],
                        "defect_class": "unauthenticated-entry-point",
                        "categories": [],
                        "description": "x",
                        "evidence": [{"reference": "app/A/Controller.cs:1-10"}],
                        "reachable_by": ["anon_internet"],
                        "likelihood": "High",
                        "impact": "High",
                        "risk_rating": "Critical",
                        "rationale": {"likelihood": "x", "impact": "x", "asset_id": None},
                        "mitigation": {"recommendation": "y"},
                        "effort": "M",
                        "status": "New",
                    },
                }
            ]
        }
        graph = {"nodes": [{"id": "app/A", "evidence": ["app/A"]}], "assets": []}
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            (work / ".work").mkdir()
            graph_path = work / ".work" / "arch-graph.json"
            in_findings = work / ".work" / "findings-aggregated.json"
            out_findings = work / ".work" / "findings.json"
            graph_path.write_text(json.dumps(graph), encoding="utf-8")
            in_findings.write_text(json.dumps(findings), encoding="utf-8")
            ret = qa_consolidate_findings.main([
                "--findings-aggregated", str(in_findings),
                "--arch-graph", str(graph_path),
                "--work-dir", str(work / ".work"),
                "--out-findings", str(out_findings),
            ])
            self.assertEqual(ret, 0)
            out_doc = json.loads(out_findings.read_text(encoding="utf-8"))
            self.assertEqual(len(out_doc["findings"]), 1)

    def _write_minimal_consolidate_inputs(self, work: Path) -> tuple:
        """Write the smallest arch-graph/aggregated-findings pair
        qa_consolidate_findings.main accepts; returns (graph_path,
        in_findings)."""
        graph = {"nodes": [{"id": "app/A", "evidence": ["app/A"]}],
                 "assets": []}
        findings = {
            "findings": [
                {
                    "source_group": "group-a",
                    "finding": {
                        "id": "SR-PENDING-1",
                        "title": "No auth check",
                        "component": "app/A",
                        "components": ["app/A"],
                        "defect_class": "unauthenticated-entry-point",
                        "categories": [],
                        "description": "x",
                        "evidence": [{"reference": "app/A/Controller.cs:1-10"}],
                        "reachable_by": ["anon_internet"],
                        "likelihood": "High",
                        "impact": "High",
                        "risk_rating": "Critical",
                        "rationale": {"likelihood": "x", "impact": "x",
                                      "asset_id": None},
                        "mitigation": {"recommendation": "y"},
                        "effort": "M",
                        "status": "New",
                    },
                }
            ]
        }
        graph_path = work / "arch-graph.json"
        in_findings = work / "findings-aggregated.json"
        graph_path.write_text(json.dumps(graph), encoding="utf-8")
        in_findings.write_text(json.dumps(findings), encoding="utf-8")
        return graph_path, in_findings

    def test_multi_group_manifest_merge(self):
        """Multi-group runs merge flow_checks[]/sweep_disposition[] from
        threat-groups/*/threat-model-manifest.json into the consolidated
        manifest, canonicalizing flow_id (defects D2/D3/D10)."""
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp) / ".work"
            groups = work / "threat-groups"
            ga = groups / "group-a"
            gb = groups / "group-b"
            ga.mkdir(parents=True)
            gb.mkdir(parents=True)
            (ga / "threat-model-manifest.json").write_text(json.dumps({
                "flow_checks": [
                    {"flow_id": "F1-password-login",
                     "property": "secret-in-url",
                     "disposition": "violated",
                     "finding_id": "SR-PENDING-1"},
                    {"flow_id": "F1",
                     "property": "server-side-expiry",
                     "disposition": "verified"},
                ],
                "sweep_disposition": [
                    {"family": "toctou", "disposition": "hits",
                     "finding_ids": ["SR-PENDING-1"]},
                    {"family": "idor", "disposition": "not-swept",
                     "reason": "no scoped endpoints"},
                ],
            }), encoding="utf-8")
            (gb / "threat-model-manifest.json").write_text(json.dumps({
                "flow_checks": [
                    {"flow_id": "F-2",
                     "property": "secret-in-url",
                     "disposition": "not-checked",
                     "reason": "no route found"},
                    # Exact duplicate of group-a's second row -- deduped.
                    {"flow_id": "F1",
                     "property": "server-side-expiry",
                     "disposition": "verified"},
                ],
                "sweep_disposition": [
                    # group-b swept idor clean: the checked outcome outranks
                    # group-a's 'not-swept' for the same family.
                    {"family": "idor", "disposition": "none"},
                    {"family": "ssrf", "disposition": "not-applicable"},
                ],
            }), encoding="utf-8")

            graph_path, in_findings = self._write_minimal_consolidate_inputs(work)
            out_findings = work / "findings.json"
            out_manifest = work / "threat-model-manifest.json"
            ret = qa_consolidate_findings.main([
                "--findings-aggregated", str(in_findings),
                "--arch-graph", str(graph_path),
                "--work-dir", str(work),
                "--out-findings", str(out_findings),
                "--out-manifest", str(out_manifest),
            ])
            self.assertEqual(ret, 0)
            manifest = json.loads(out_manifest.read_text(encoding="utf-8"))

            checks = manifest["flow_checks"]
            self.assertEqual(len(checks), 3)
            # Aliased ids canonicalize to the rendered-inventory F<n> form.
            self.assertEqual(
                {(r["flow_id"], r["property"]) for r in checks},
                {("F1", "secret-in-url"), ("F1", "server-side-expiry"),
                 ("F2", "secret-in-url")})

            sweep = manifest["sweep_disposition"]
            idor = [r for r in sweep if r["family"] == "idor"]
            self.assertEqual([r["disposition"] for r in idor], ["none"])
            fams = {r["family"] for r in sweep}
            self.assertEqual(fams, {"toctou", "idor", "ssrf"})

    def test_multi_group_signal_disposition_merge(self):
        """signal_disposition[] is a MERGED_GROUP_LIST_KEYS member too
        (defect D13): multi-group runs union every group's rows keyed on
        (signal_class, signal_key), identical rows deduplicate, and an
        adjudicated outcome outranks 'deferred' while a defect-bearing
        'finding'/'candidate' row outranks a bare 'cleared' for the same
        signal."""
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp) / ".work"
            groups = work / "threat-groups"
            ga = groups / "group-a"
            gb = groups / "group-b"
            ga.mkdir(parents=True)
            gb.mkdir(parents=True)
            (ga / "threat-model-manifest.json").write_text(json.dumps({
                "signal_disposition": [
                    {"signal_class": "secret-candidate",
                     "signal_key": "app/.env.example:57",
                     "disposition": "deferred",
                     "reason": "budget"},
                    {"signal_class": "code-pattern",
                     "signal_key": "app/Svc.cs:42",
                     "disposition": "cleared",
                     "reason": "test fixture"},
                    {"signal_class": "runtime-setting",
                     "signal_key": "vite.config.ts:11",
                     "disposition": "cleared"},
                    {"signal_class": "iac-key",
                     "signal_key": "main.tf:8",
                     "disposition": "deferred",
                     "reason": "not reached"},
                ],
            }), encoding="utf-8")
            (gb / "threat-model-manifest.json").write_text(json.dumps({
                "signal_disposition": [
                    # Same key, stronger adjudication -- group-b found the
                    # defect; 'finding' outranks group-a's 'deferred'.
                    {"signal_class": "secret-candidate",
                     "signal_key": "app/.env.example:57",
                     "disposition": "finding",
                     "ref": "SR-PENDING-9"},
                    # Exact duplicate of group-a's cleared row -- deduped.
                    {"signal_class": "code-pattern",
                     "signal_key": "app/Svc.cs:42",
                     "disposition": "cleared",
                     "reason": "test fixture"},
                    # An open 'candidate' outranks a bare 'cleared' -- the
                    # unadjudicated suspicion survives consolidation.
                    {"signal_class": "runtime-setting",
                     "signal_key": "vite.config.ts:11",
                     "disposition": "candidate",
                     "ref": "DC-3"},
                ],
            }), encoding="utf-8")

            graph_path, in_findings = self._write_minimal_consolidate_inputs(work)
            out_findings = work / "findings.json"
            out_manifest = work / "threat-model-manifest.json"
            ret = qa_consolidate_findings.main([
                "--findings-aggregated", str(in_findings),
                "--arch-graph", str(graph_path),
                "--work-dir", str(work),
                "--out-findings", str(out_findings),
                "--out-manifest", str(out_manifest),
            ])
            self.assertEqual(ret, 0)
            manifest = json.loads(out_manifest.read_text(encoding="utf-8"))

            rows = manifest["signal_disposition"]
            # One row per (signal_class, signal_key) after dedup + precedence.
            self.assertEqual(
                {(r["signal_class"], r["signal_key"]) for r in rows},
                {("secret-candidate", "app/.env.example:57"),
                 ("code-pattern", "app/Svc.cs:42"),
                 ("runtime-setting", "vite.config.ts:11"),
                 ("iac-key", "main.tf:8")})
            by_key = {(r["signal_class"], r["signal_key"]): r for r in rows}
            self.assertEqual(
                by_key[("secret-candidate", "app/.env.example:57")]
                ["disposition"], "finding")
            self.assertEqual(
                by_key[("secret-candidate", "app/.env.example:57")]
                ["ref"], "SR-PENDING-9")
            self.assertEqual(
                by_key[("code-pattern", "app/Svc.cs:42")]
                ["disposition"], "cleared")
            self.assertEqual(
                by_key[("runtime-setting", "vite.config.ts:11")]
                ["disposition"], "candidate")
            self.assertEqual(
                by_key[("iac-key", "main.tf:8")]
                ["disposition"], "deferred")

    def test_single_group_manifest_inherits_canonicalized(self):
        """The --group-manifest fast path inherits flow_checks[]/
        sweep_disposition[] with flow_id canonicalized the same way."""
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp) / ".work"
            gdir = work / "threat-groups" / "group-a"
            gdir.mkdir(parents=True)
            group_manifest = gdir / "threat-model-manifest.json"
            group_manifest.write_text(json.dumps({
                "candidates_processed": 4,
                "flow_checks": [
                    {"flow_id": "F3-agent-enrollment",
                     "property": "sibling-revocation",
                     "disposition": "violated",
                     "finding_id": "SR-PENDING-1"},
                ],
                "sweep_disposition": [
                    {"family": "weak-crypto", "disposition": "none"},
                ],
                "signal_disposition": [
                    {"signal_class": "secret-candidate",
                     "signal_key": "app/.env:3",
                     "disposition": "finding",
                     "ref": "SR-PENDING-1"},
                ],
            }), encoding="utf-8")

            graph_path, in_findings = self._write_minimal_consolidate_inputs(work)
            out_findings = work / "findings.json"
            out_manifest = work / "threat-model-manifest.json"
            ret = qa_consolidate_findings.main([
                "--findings-aggregated", str(in_findings),
                "--arch-graph", str(graph_path),
                "--work-dir", str(work),
                "--group-manifest", str(group_manifest),
                "--out-findings", str(out_findings),
                "--out-manifest", str(out_manifest),
            ])
            self.assertEqual(ret, 0)
            manifest = json.loads(out_manifest.read_text(encoding="utf-8"))
            self.assertEqual(manifest["candidates_processed"], 4)
            self.assertEqual(manifest["flow_checks"][0]["flow_id"], "F3")
            self.assertEqual(manifest["sweep_disposition"],
                             [{"family": "weak-crypto",
                               "disposition": "none"}])
            self.assertEqual(manifest["signal_disposition"],
                             [{"signal_class": "secret-candidate",
                               "signal_key": "app/.env:3",
                               "disposition": "finding",
                               "ref": "SR-PENDING-1"}])


class TestVerifyGraph(unittest.TestCase):
    def test_pass(self):
        graph = {
            "schema_version": "1.0",
            "repo_path": "/repo",
            "nodes": [{"id": "n1"}, {"id": "n2"}],
            "edges": [{"from": "n1", "to": "n2", "kind": "http"}],
            "assets": [{"id": "a1"}],
            "controls": [{"id": "c1"}],
            "actors": [{"id": "anon_internet"}, {"id": "tenant_user"}],
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "arch-graph.json"
            path.write_text(json.dumps(graph), encoding="utf-8")
            ret = verify_graph.main(["--arch-graph", str(path)])
            self.assertEqual(ret, 0)


if __name__ == "__main__":
    unittest.main()
