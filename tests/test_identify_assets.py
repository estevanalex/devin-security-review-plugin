#!/usr/bin/env python3
"""Smoke tests for plugin/scripts/identify_assets.py."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "plugin" / "scripts"))

import identify_assets


class TestIdentifyAssets(unittest.TestCase):

    def test_data_store_from_edges(self):
        graph = {
            "nodes": [
                {"id": "datastore:compose:docker-compose.yml:postgres", "kind": "data_store", "name": "PostgreSQL orders"},
                {"id": "app/X", "kind": "component", "name": "X"},
            ],
            "edges": [
                {"from": "app/X", "to": "datastore:compose:docker-compose.yml:postgres", "kind": "write", "data_classes": ["pii", "financial"]},
            ],
        }
        assets, stats = identify_assets.identify_assets(graph, None, None)
        self.assertEqual(stats["created"], 1)
        self.assertEqual(assets[0]["id"], "asset:datastore:compose:docker-compose.yml:postgres:pii")
        self.assertEqual(assets[0]["data_classes"], ["pii", "financial"])
        self.assertEqual(assets[0]["stored_in"], ["datastore:compose:docker-compose.yml:postgres"])
        self.assertEqual(assets[0]["source"], "inferred")
        self.assertIn("personal information", assets[0]["worst_case"].lower())

    def test_secret_gets_credentials(self):
        graph = {
            "nodes": [{"id": "secret:ci-secrets", "kind": "secret", "name": "Jenkins and GitHub CI credentials"}],
            "edges": [],
        }
        assets, stats = identify_assets.identify_assets(graph, None, None)
        self.assertEqual(stats["created"], 1)
        self.assertEqual(assets[0]["data_classes"], ["credentials"])
        self.assertIn("credential", assets[0]["worst_case"].lower())

    def test_external_service_from_edges(self):
        graph = {
            "nodes": [{"id": "external_service:amazon-s3", "kind": "external_service", "name": "Amazon S3 import and claim-check objects"}],
            "edges": [
                {"from": "app/X", "to": "external_service:amazon-s3", "kind": "write", "data_classes": ["business-confidential"]},
            ],
        }
        assets, stats = identify_assets.identify_assets(graph, None, None)
        self.assertEqual(assets[0]["data_classes"], ["business-confidential"])
        self.assertEqual(assets[0]["regulated_by"], [])

    def test_context_confirms_data_classes(self):
        graph = {
            "nodes": [{"id": "datastore:env:DATABASE_URL", "kind": "data_store", "name": "PostgreSQL"}],
            "edges": [{"from": "app/X", "to": "datastore:env:DATABASE_URL", "kind": "write", "data_classes": ["pii"]}],
        }
        context = {"fields": {"data_classes": {"value": ["pii", "financial"], "source": "confirmed"}}}
        assets, stats = identify_assets.identify_assets(graph, None, context)
        self.assertEqual(assets[0]["source"], "confirmed_context")
        self.assertEqual(stats["confirmed_context"], 1)

    def test_discovery_store_match_fallback(self):
        graph = {
            "nodes": [{"id": "datastore_compose_docker_compose_yml_postgres", "kind": "data_store", "name": "postgres"}],
            "edges": [],
        }
        discovery = {"tenancy_negative_test": [{"data_store": "PostgreSQL orders", "unscoped_found": True, "evidence": []}]}
        context = {"fields": {"data_classes": {"value": ["pii", "financial"]}}}
        assets, stats = identify_assets.identify_assets(graph, discovery, context)
        self.assertEqual(stats["matched_discovery_stores"], 1)
        self.assertEqual(set(assets[0]["data_classes"]), {"financial", "pii"})

    def test_cli(self):
        graph = {
            "nodes": [{"id": "datastore:env:DATABASE_URL", "kind": "data_store", "name": "PostgreSQL"}],
            "edges": [{"from": "app/X", "to": "datastore:env:DATABASE_URL", "kind": "write", "data_classes": ["pii"]}],
        }
        with tempfile.TemporaryDirectory() as tmp:
            in_path = Path(tmp) / "arch-graph.json"
            out_path = Path(tmp) / "arch-graph-out.json"
            in_path.write_text(json.dumps(graph), encoding="utf-8")
            result = subprocess.run(
                [sys.executable, "identify_assets.py", "--arch-graph", str(in_path), "--out", str(out_path)],
                capture_output=True,
                text=True,
                cwd=str(PROJECT_ROOT / "plugin" / "scripts"),
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            out = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(len(out["assets"]), 1)
            self.assertEqual(out["assets"][0]["id"], "asset:datastore:env:DATABASE_URL:pii")

    def test_existing_asset_prevents_fallback(self):
        graph = {
            "nodes": [
                {"id": "datastore:env:DATABASE_URL", "kind": "data_store", "name": "PostgreSQL"},
            ],
            "assets": [
                {"id": "asset:contacts", "name": "Contacts (pii)", "data_classes": ["pii"],
                 "worst_case": "Exposure of personal information.", "stored_in": ["datastore:env:DATABASE_URL"], "source": "inferred"},
            ],
        }
        assets, stats = identify_assets.identify_assets(graph, None, None)
        self.assertEqual(len(assets), 1)
        self.assertEqual(stats["created"], 0)
        self.assertEqual(stats["skipped_existing"], 1)

    def test_discovery_asset_proposal(self):
        graph = {
            "nodes": [
                {"id": "datastore:env:DATABASE_URL", "kind": "data_store", "name": "PostgreSQL"},
            ],
            "edges": [],
        }
        discovery = {
            "assets": [{
                "id": "asset:contacts",
                "name": "Contacts",
                "data_classes": ["pii"],
                "worst_case": "Exposure of personal information for data subjects.",
                "stored_in": ["PostgreSQL"],
                "evidence": ["data/schema/contacts.sql:8-14"],
            }],
        }
        assets, stats = identify_assets.identify_assets(graph, discovery, None)
        self.assertEqual(len(assets), 1)
        self.assertEqual(assets[0]["id"], "asset:contacts")
        self.assertEqual(assets[0]["source"], "declared_only")
        self.assertEqual(stats["created"], 1)

    def test_data_store_asset_map_fallback(self):
        graph = {
            "nodes": [
                {"id": "datastore:env:DATABASE_URL", "kind": "data_store", "name": "PostgreSQL"},
            ],
            "edges": [],
        }
        discovery = {
            "data_store_asset_map": [
                {"data_store": "PostgreSQL", "data_classes": ["pii", "financial"]},
            ],
        }
        assets, stats = identify_assets.identify_assets(graph, discovery, None)
        self.assertEqual(len(assets), 1)
        self.assertEqual(set(assets[0]["data_classes"]), {"pii", "financial"})
        self.assertEqual(stats["created"], 1)

    def test_context_assets_confirmed(self):
        graph = {
            "nodes": [
                {"id": "datastore:env:DATABASE_URL", "kind": "data_store", "name": "PostgreSQL"},
            ],
            "edges": [],
        }
        context = {
            "fields": {
                "assets": {
                    "value": [{
                        "id": "asset:contacts",
                        "name": "Contacts",
                        "data_classes": ["pii"],
                        "worst_case": "Exposure of personal information.",
                        "stored_in": ["PostgreSQL"],
                    }],
                    "source": "confirmed",
                },
            },
        }
        assets, stats = identify_assets.identify_assets(graph, None, context)
        self.assertEqual(len(assets), 1)
        self.assertEqual(assets[0]["source"], "confirmed_context")
        self.assertEqual(stats["confirmed_context"], 1)
        self.assertNotIn("criticality", assets[0])

    def test_context_asset_criticality_propagates(self):
        """A valid declared criticality on a context.json asset is carried
        onto the arch-graph asset so threat-model/QA passes can see it."""
        graph = {
            "nodes": [
                {"id": "datastore:env:DATABASE_URL", "kind": "data_store", "name": "PostgreSQL"},
            ],
            "edges": [],
        }
        context = {
            "fields": {
                "assets": {
                    "value": [{
                        "id": "asset:orders",
                        "name": "Orders",
                        "data_classes": ["financial"],
                        "worst_case": "Exposure of financial tenant data.",
                        "stored_in": ["PostgreSQL"],
                        "criticality": "crown-jewel",
                    }],
                    "source": "confirmed",
                },
            },
        }
        assets, stats = identify_assets.identify_assets(graph, None, context)
        self.assertEqual(len(assets), 1)
        self.assertEqual(assets[0]["criticality"], "crown-jewel")
        self.assertEqual(assets[0]["source"], "confirmed_context")
        self.assertEqual(stats["criticality_propagated"], 1)
        self.assertEqual(stats["criticality_invalid"], [])

    def test_context_asset_invalid_criticality_not_propagated(self):
        """Values outside crown-jewel|standard|low — including the risk-rating
        words high/medium — are dropped and recorded, never propagated."""
        graph = {
            "nodes": [
                {"id": "datastore:env:DATABASE_URL", "kind": "data_store", "name": "PostgreSQL"},
            ],
            "edges": [],
        }
        for bad in ("high", "medium", "critical", "Crown-Jewel", 3, ["low"]):
            context = {
                "fields": {
                    "assets": {
                        "value": [{
                            "id": "asset:orders",
                            "name": "Orders",
                            "data_classes": ["financial"],
                            "worst_case": "Exposure of financial tenant data.",
                            "stored_in": ["PostgreSQL"],
                            "criticality": bad,
                        }],
                        "source": "confirmed",
                    },
                },
            }
            assets, stats = identify_assets.identify_assets(graph, None, context)
            self.assertEqual(len(assets), 1)
            self.assertNotIn("criticality", assets[0])
            self.assertEqual(stats["criticality_propagated"], 0)
            self.assertEqual(stats["criticality_invalid"], ["asset:orders"])

    def test_declared_asset_anchors_to_component_node(self):
        """A discovery-proposed asset for a public publishing surface (a
        docs/Pages component, not a data store) resolves its stored_in name
        against component/deployable nodes, not only store kinds."""
        graph = {
            "nodes": [
                {"id": "component:docs-site", "kind": "component", "name": "Docs site"},
            ],
            "edges": [],
        }
        discovery = {
            "assets": [{
                "id": "asset:docs-site-public-content",
                "name": "Docs site public content",
                "data_classes": ["public / non-sensitive"],
                "worst_case": "Tampering with published public content.",
                "stored_in": ["docs site"],
                "evidence": ["mkdocs.yml:1"],
            }],
        }
        assets, stats = identify_assets.identify_assets(graph, discovery, None)
        self.assertEqual(len(assets), 1)
        self.assertEqual(assets[0]["id"], "asset:docs-site-public-content")
        self.assertEqual(assets[0]["stored_in"], ["component:docs-site"])
        self.assertEqual(stats["created"], 1)

    def test_component_with_no_store_name_match_still_drops_asset(self):
        """Widened anchors must not invent matches -- a stored_in name that
        resolves to nothing still leaves the asset unanchored and dropped."""
        graph = {
            "nodes": [
                {"id": "component:web-api", "kind": "component", "name": "Web API"},
            ],
            "edges": [],
        }
        discovery = {
            "assets": [{
                "id": "asset:unanchored",
                "name": "Mystery asset",
                "data_classes": ["pii"],
                "stored_in": ["nonexistent store"],
            }],
        }
        assets, stats = identify_assets.identify_assets(graph, discovery, None)
        self.assertEqual(assets, [])

    def test_publishing_surface_fallback(self):
        """A component/deployable node that is the target of a deploy/write
        edge carrying public data is a publishing surface -- its published
        content gets a fallback asset so an attack path can bind a
        terminal_asset_id."""
        graph = {
            "nodes": [
                {"id": "component:docs-site", "kind": "component", "name": "Docs site"},
                {"id": "tool:ci", "kind": "tool", "name": "CI pipeline"},
            ],
            "edges": [
                {"from": "tool:ci", "to": "component:docs-site", "kind": "deploy",
                 "data_classes": ["public"]},
            ],
        }
        assets, stats = identify_assets.identify_assets(graph, None, None)
        self.assertEqual(len(assets), 1)
        self.assertEqual(assets[0]["data_classes"], ["public / non-sensitive"])
        self.assertEqual(assets[0]["stored_in"], ["component:docs-site"])
        self.assertEqual(assets[0]["source"], "inferred")
        self.assertEqual(stats["publishing_surface_assets"], 1)
        self.assertIn("tamper", assets[0]["worst_case"].lower())

    def test_component_without_publish_edge_gets_no_asset(self):
        """Component/deployable nodes are not asset anchors by default --
        only the public-publish edge signal promotes one."""
        graph = {
            "nodes": [
                {"id": "component:web-api", "kind": "component", "name": "Web API"},
                {"id": "component:worker", "kind": "deployable", "name": "Worker"},
            ],
            "edges": [
                {"from": "component:web-api", "to": "component:worker", "kind": "invoke"},
            ],
        }
        assets, stats = identify_assets.identify_assets(graph, None, None)
        self.assertEqual(assets, [])
        self.assertEqual(stats["publishing_surface_assets"], 0)

    def test_discovery_asset_cannot_self_declare_criticality(self):
        """Criticality is human-declared via context.json only; a
        discovery-proposed asset carrying the field does not propagate it."""
        graph = {
            "nodes": [
                {"id": "datastore:env:DATABASE_URL", "kind": "data_store", "name": "PostgreSQL"},
            ],
            "edges": [],
        }
        discovery = {
            "assets": [{
                "id": "asset:contacts",
                "name": "Contacts",
                "data_classes": ["pii"],
                "worst_case": "Exposure of personal information for data subjects.",
                "stored_in": ["PostgreSQL"],
                "evidence": ["data/schema/contacts.sql:8-14"],
                "criticality": "crown-jewel",
            }],
        }
        assets, stats = identify_assets.identify_assets(graph, discovery, None)
        self.assertEqual(len(assets), 1)
        self.assertNotIn("criticality", assets[0])
        self.assertEqual(stats["criticality_propagated"], 0)


if __name__ == "__main__":
    unittest.main()
