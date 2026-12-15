#!/usr/bin/env python3
"""Tests for verify_manifest.py's post-discovery contract checks (ticket #91).

Covers the early-detection gate added for run-b768cb84 defects D7, D9, D14
and D8: candidate-schema enforcement, required section headings, contract
table headers, mermaid ASCII repair, and signal-driven stub insertion.
"""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = PROJECT_ROOT / "plugin" / "scripts"
sys.path.insert(0, str(SCRIPTS))


DISCOVERY_SECTION = """## Architecture Discovery

### Component and Technology Inventory

| Component | Surface | Type and Technology | Evidence |
|---|---|---|---|
| Order API | public HTTP API | FastAPI / Python 3.12 | `src/api/main.py:10` |

### Secrets and Credentials

No secrets found.

### Deployment and Configuration Plane

No deployment artifacts.

### High-level Component and Trust-boundary Diagram

```mermaid
flowchart LR
    a["caller"] --> b["Order API"]
```

### Layered Technology and Dependency Architecture

| Layer | Components and Dependencies | Security Observation |
|---|---|---|
| Backend | FastAPI | none |

### Tenancy Model

| Data Store | Isolation Mechanism | Negative Test Result | Finding |
|---|---|---|---|
| PostgreSQL (`orders`) | `tenant_id` column | No unscoped access path identified. Checked `OrderRepository.cs:71`. | — |

### Data Classification and Handling

None.

### Evidence Log — Architecture Discovery

- `src/api/main.py:10`
"""

DFD_SECTION = """## Data Flow Diagrams

### Flow Inventory by Category

| Flow | Category |
|---|---|
| F1 | api consumption / crud |

### Authentication Flows

None found.

### Trust-boundary Assessment

No boundaries.

### Evidence Log — Data Flow Diagrams

- none
"""


def _run_script(*argv):
    return subprocess.run(
        [sys.executable, str(SCRIPTS / "verify_manifest.py"), *[str(a) for a in argv]],
        capture_output=True, text=True,
    )


class _WorkdirMixin:
    """Write the standard three discovery artifacts into a temp dir."""

    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)

    def tearDown(self):
        self._td.cleanup()

    def write(self, name, content):
        p = self.tmp / name
        if isinstance(content, (dict, list)):
            p.write_text(json.dumps(content), encoding="utf-8")
        else:
            p.write_text(content, encoding="utf-8")
        return p

    def make_handoff(self, manifest_extra=None, section=None, dfd=None):
        section_path = self.write(
            "discovery-summary.md",
            DISCOVERY_SECTION if section is None else section)
        dfd_path = self.write(
            "dfd-summary.md",
            DFD_SECTION if dfd is None else dfd)
        manifest = {
            "section_file": str(section_path),
            "manifest_file": str(self.tmp / "discovery-manifest.json"),
            "model_used": "swe-2-high",
        }
        if manifest_extra:
            manifest.update(manifest_extra)
        manifest_path = self.write("discovery-manifest.json", manifest)
        return section_path, dfd_path, manifest_path

    def run_verify(self, section_path, manifest_path, *extra):
        return _run_script(
            "--section", section_path, "--manifest", manifest_path, *extra)


class TestCandidateSchema(_WorkdirMixin, unittest.TestCase):

    def test_serialized_none_confidence_rejected(self):
        _, _, manifest = self.make_handoff({
            "security_finding_candidates": [
                {"candidate_id": "DC-1", "confidence": "None",
                 "question_to_verify": "q?"}],
        })
        proc = self.run_verify(manifest.parent / "discovery-summary.md", manifest)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        result = json.loads(proc.stdout)
        self.assertTrue(
            any("confidence" in e and "DC-1" in e for e in result["errors"]),
            result["errors"])

    def test_signal_label_confidence_rejected(self):
        """repo-facts signal labels ('candidate', 'high') are a different
        vocabulary -- they are invalid on security_finding_candidates."""
        _, _, manifest = self.make_handoff({
            "security_finding_candidates": [
                {"candidate_id": "DC-1", "confidence": "candidate",
                 "question_to_verify": "q?"},
                {"candidate_id": "DC-2", "confidence": "high",
                 "question_to_verify": "q?"},
                {"candidate_id": "DC-3",
                 "question_to_verify": "q?"},
            ],
        })
        proc = self.run_verify(manifest.parent / "discovery-summary.md", manifest)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        result = json.loads(proc.stdout)
        self.assertEqual(
            sum(1 for e in result["errors"] if "confidence" in e), 3,
            result["errors"])

    def test_valid_confidence_enum_accepted(self):
        _, _, manifest = self.make_handoff({
            "security_finding_candidates": [
                {"candidate_id": f"DC-{i}", "confidence": c,
                 "question_to_verify": "q?"}
                for i, c in enumerate(
                    ("confirmed", "inferred", "needs_verification"), 1)],
        })
        proc = self.run_verify(manifest.parent / "discovery-summary.md", manifest)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_question_to_verify_required_on_unpromoted(self):
        _, _, manifest = self.make_handoff({
            "security_finding_candidates": [
                {"candidate_id": "DC-1", "confidence": "needs_verification"},
            ],
        })
        proc = self.run_verify(manifest.parent / "discovery-summary.md", manifest)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        result = json.loads(proc.stdout)
        self.assertTrue(
            any("question_to_verify" in e for e in result["errors"]),
            result["errors"])

    def test_promoted_candidate_needs_no_question(self):
        _, _, manifest = self.make_handoff({
            "security_finding_candidates": [
                {"candidate_id": "DC-1", "confidence": "confirmed",
                 "promoted": True},
            ],
        })
        proc = self.run_verify(manifest.parent / "discovery-summary.md", manifest)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)


class TestSectionContracts(_WorkdirMixin, unittest.TestCase):

    def test_missing_required_heading_errors(self):
        bad = DISCOVERY_SECTION.replace("### Tenancy Model", "### Tenancy")
        section, _, manifest = self.make_handoff(section=bad)
        proc = self.run_verify(section, manifest)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        result = json.loads(proc.stdout)
        self.assertTrue(result["contract_failure"], result)
        self.assertTrue(
            any("Tenancy Model" in e for e in result["errors"]),
            result["errors"])

    def test_inventory_table_missing_surface_column(self):
        bad = DISCOVERY_SECTION.replace(
            "| Component | Surface | Type and Technology | Evidence |",
            "| Component | Type and Technology | Evidence |")
        section, _, manifest = self.make_handoff(section=bad)
        proc = self.run_verify(section, manifest)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        result = json.loads(proc.stdout)
        self.assertTrue(result["contract_failure"])
        self.assertTrue(
            any("Surface" in e for e in result["errors"]), result["errors"])

    def test_tenancy_table_stale_header(self):
        bad = DISCOVERY_SECTION.replace(
            "Negative Test Result", "Tenant Isolation Result")
        section, _, manifest = self.make_handoff(section=bad)
        proc = self.run_verify(section, manifest)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        result = json.loads(proc.stdout)
        self.assertTrue(
            any("negative test result" in e.lower() for e in result["errors"]),
            result["errors"])

    def test_missing_dfd_companion_errors(self):
        section, dfd, manifest = self.make_handoff()
        dfd.unlink()
        proc = self.run_verify(section, manifest)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        result = json.loads(proc.stdout)
        self.assertTrue(
            any("dfd-summary.md" in e for e in result["errors"]),
            result["errors"])

    def test_dfd_missing_required_heading_errors(self):
        bad = DFD_SECTION.replace(
            "### Trust-boundary Assessment", "### Trust Boundaries")
        _, _, manifest = self.make_handoff(dfd=bad)
        proc = self.run_verify(manifest.parent / "discovery-summary.md", manifest)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        result = json.loads(proc.stdout)
        self.assertTrue(
            any("Trust-boundary Assessment" in e for e in result["errors"]),
            result["errors"])

    def test_valid_handoff_passes(self):
        section, _, manifest = self.make_handoff()
        proc = self.run_verify(section, manifest, "--repair")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)


class TestMermaidAscii(_WorkdirMixin, unittest.TestCase):

    BAD_DFD = DFD_SECTION.replace(
        "### Authentication Flows\n\nNone found.",
        "### Authentication Flows\n\n"
        "```mermaid\n"
        'flowchart LR\n'
        '    a["migrate → keyring"] --> b["listen — port 80"]\n'
        "```\n"
        "\nNon-ASCII outside fences stays: café\n")

    def test_repair_rewrites_mermaid_only(self):
        _, dfd, manifest = self.make_handoff(dfd=self.BAD_DFD)
        proc = self.run_verify(
            manifest.parent / "discovery-summary.md", manifest, "--repair")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        text = dfd.read_text(encoding="utf-8")
        self.assertIn('a["migrate -> keyring"]', text)
        self.assertIn('b["listen - port 80"]', text)
        # Non-ASCII prose outside the fence is untouched.
        self.assertIn("café", text)

    def test_nonrepair_reports_error(self):
        _, _, manifest = self.make_handoff(dfd=self.BAD_DFD)
        proc = self.run_verify(manifest.parent / "discovery-summary.md", manifest)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        result = json.loads(proc.stdout)
        self.assertTrue(
            any("non-ASCII" in e for e in result["errors"]), result["errors"])

    def test_repair_is_idempotent(self):
        _, dfd, manifest = self.make_handoff(dfd=self.BAD_DFD)
        self.run_verify(
            manifest.parent / "discovery-summary.md", manifest, "--repair")
        once = dfd.read_text(encoding="utf-8")
        proc = self.run_verify(
            manifest.parent / "discovery-summary.md", manifest, "--repair")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(once, dfd.read_text(encoding="utf-8"))


class TestSignalStubInsertion(_WorkdirMixin, unittest.TestCase):

    def _facts(self, modules=None, runtimes=None):
        self.write("repo-facts.json", {
            "mfe_boundaries": {
                "mfe_modules": modules or [],
                "shared_frontend_runtimes": runtimes or [],
            }})

    def test_mfe_signal_inserts_stub(self):
        self._facts(modules=[{"path": "mfe/orders/package.json"}], runtimes=[])
        _, dfd, manifest = self.make_handoff()
        proc = self.run_verify(
            manifest.parent / "discovery-summary.md", manifest, "--repair")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        text = dfd.read_text(encoding="utf-8")
        self.assertIn("### Micro-Frontend / Shared Runtime Flows", text)
        # Canonical position: after API Consumption, before Realtime.
        self.assertLess(
            text.index("### Micro-Frontend / Shared Runtime Flows"),
            text.index("### Trust-boundary Assessment"))
        result = json.loads(proc.stdout)
        self.assertTrue(result["repaired"], result)

    def test_mfe_signal_without_repair_errors(self):
        self._facts(modules=[{"path": "mfe/orders/package.json"}])
        _, _, manifest = self.make_handoff()
        proc = self.run_verify(manifest.parent / "discovery-summary.md", manifest)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        result = json.loads(proc.stdout)
        self.assertTrue(
            any("Micro-Frontend" in e for e in result["errors"]),
            result["errors"])

    def test_no_signal_no_stub(self):
        self._facts()
        _, dfd, manifest = self.make_handoff()
        proc = self.run_verify(
            manifest.parent / "discovery-summary.md", manifest, "--repair")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertNotIn(
            "Micro-Frontend / Shared Runtime Flows",
            dfd.read_text(encoding="utf-8"))

    def test_mfe_alias_heading_satisfies_signal(self):
        self._facts(modules=[{"path": "mfe/orders/package.json"}])
        dfd = DFD_SECTION.replace(
            "### Trust-boundary Assessment",
            "### MFE / Shared Runtime Flows\n\nNone found.\n\n"
            "### Trust-boundary Assessment")
        _, _, manifest = self.make_handoff(dfd=dfd)
        proc = self.run_verify(
            manifest.parent / "discovery-summary.md", manifest, "--repair")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main()
