#!/usr/bin/env python3
"""Regression tests for the recall-regression fix set.

Covers the machinery added after the 0.11.1 recall regression on componode
(~15 confirmed missed findings vs 0.10.1):

- ``defect_patterns`` (scout_repo.extract_defect_patterns): one signal
  class with a ``pattern`` discriminator, emitting the shapes that were
  verified misses -- unbounded-io, missing-timeout, ws-unbounded-frame,
  unbraked-route, url-userinfo-unchecked, env-inheritance,
  published-binary, dead-lint-script, job-no-timeout,
  arbitrary-secret-fallback, host-header-derivation, raw-url-check,
  unclamped-remote-knob. File-level patterns emit one row per file;
  test/fixture/mock paths and non-code files are excluded.
- ``check_lapsed_adjudication.py``: hard gate -- every lapsed baseline
  finding needs one ``lapsed_adjudications[]`` row in qa-decisions.json.
- ``aggregate_threat_groups._collect_handoffs``: ``handoff_to``
  delegations reconciled against the named group's own ledger rows.
- ``findings_state.py``: deterministic collision re-salts via the
  secondary evidence anchor, ``id_reassigned`` flags, ``rating_changed``
  delta entries, and ``--lapsed-adjudications`` honoring ``fixed``.

Usage
-----
    python tests/test_recall_regressions.py

Exit codes
----------
0   all assertions passed
1   an assertion failed
"""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "plugin" / "scripts"))

import aggregate_threat_groups as agg
import findings_state
from scout_repo import build_index

CHECK_LAPSED = (
    PROJECT_ROOT / "plugin" / "scripts" / "check_lapsed_adjudication.py"
)


def _write(repo: Path, rel: str, content: str) -> None:
    path = repo / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _facts(repo: Path, files: list[str]) -> dict:
    _index, facts, _arch = build_index(repo, files)
    return facts


def _patterns(facts: dict) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for e in facts.get("defect_patterns") or []:
        out.setdefault(e["pattern"], []).append(e["file"])
    return out


class TestDefectPatterns(unittest.TestCase):
    def test_unbounded_io_flags_response_body_reads(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write(repo, "src/client.ts",
                   "export async function pull(url: string) {\n"
                   "  const resp = await fetch(url);\n"
                   "  return resp.json();\n"
                   "}\n")
            facts = _facts(repo, ["src/client.ts"])
            pats = _patterns(facts)
            self.assertIn("unbounded-io", pats)
            self.assertIn("src/client.ts", pats["unbounded-io"])
            # No timeout mechanism either -> missing-timeout also fires.
            self.assertIn("missing-timeout", pats)

    def test_unbounded_io_suppressed_by_size_bound(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write(repo, "src/client.ts",
                   "const maxBytes = 1 << 20;\n"
                   "export async function pull(url: string) {\n"
                   "  const resp = await fetch(url);\n"
                   "  return resp.json();\n"
                   "}\n")
            facts = _facts(repo, ["src/client.ts"])
            self.assertNotIn("unbounded-io", _patterns(facts))

    def test_unbounded_io_ignores_res_dot_json_response_builder(self):
        """Express/Fastify `res.json(payload)` *sends* a response -- it is
        not buffering a remote body and must not be flagged."""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write(repo, "src/routes.ts",
                   "app.get('/x', (req, res) => {\n"
                   "  res.json({ ok: true });\n"
                   "});\n")
            facts = _facts(repo, ["src/routes.ts"])
            self.assertNotIn("unbounded-io", _patterns(facts))

    def test_unbraked_route_flags_unbraked_registration(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write(repo, "src/auth.ts",
                   "app.post('/login', { config: { rateLimit: { max: 5 } } },\n"
                   "  loginHandler);\n"
                   "app.post('/oidc/login', oidcHandler);\n")
            facts = _facts(repo, ["src/auth.ts"])
            pats = _patterns(facts)
            self.assertIn("unbraked-route", pats)
            rows = [e for e in facts["defect_patterns"]
                    if e["pattern"] == "unbraked-route"]
            # One row per file; the context names the unbraked count.
            self.assertEqual(len(rows), 1)
            self.assertIn("1 site(s)", rows[0]["context"])

    def test_fully_braked_file_emits_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write(repo, "src/auth.ts",
                   "const rateLimit = { max: 5 };\n"
                   "app.post('/login', { config: { rateLimit } }, h);\n")
            facts = _facts(repo, ["src/auth.ts"])
            self.assertNotIn("unbraked-route", _patterns(facts))

    def test_ws_unbounded_frame(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write(repo, "src/app.ts",
                   "import websocket from '@fastify/websocket';\n"
                   "app.register(websocket);\n")
            facts = _facts(repo, ["src/app.ts"])
            self.assertIn("ws-unbounded-frame", _patterns(facts))

    def test_env_inheritance_yaml_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write(repo, "docker-compose.yml",
                   "services:\n  agent:\n    env_file:\n      - .env\n")
            _write(repo, "README.md",
                   "Set env_file: - .env in compose\n")
            facts = _facts(repo, ["docker-compose.yml", "README.md"])
            pats = _patterns(facts)
            self.assertEqual(pats.get("env-inheritance"),
                             ["docker-compose.yml"])
            # The .md mention must not fire.
            all_files = [f for v in pats.values() for f in v]
            self.assertNotIn("README.md", all_files)

    def test_published_binary_under_docs(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            png = repo / "docs" / "assets" / "users.png"
            png.parent.mkdir(parents=True, exist_ok=True)
            png.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 2048)
            facts = _facts(repo, ["docs/assets/users.png"])
            pats = _patterns(facts)
            self.assertIn("published-binary", pats)
            self.assertIn("docs/assets/users.png",
                          pats["published-binary"])

    def test_dead_lint_script(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write(repo, "eslint.config.js", "export default [];\n")
            _write(repo, "packages/one/package.json",
                   json.dumps({"name": "one",
                               "scripts": {"lint": "eslint ."}}))
            _write(repo, "packages/two/package.json",
                   json.dumps({"name": "two", "scripts": {"build": "tsc"}}))
            files = ["eslint.config.js", "packages/one/package.json",
                     "packages/two/package.json"]
            facts = _facts(repo, files)
            pats = _patterns(facts)
            self.assertEqual(pats.get("dead-lint-script"),
                             ["packages/two/package.json"])

    def test_job_no_timeout(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write(repo, ".github/workflows/ci.yml",
                   "name: ci\n"
                   "on: [push]\n"
                   "jobs:\n"
                   "  build:\n"
                   "    runs-on: ubuntu-latest\n"
                   "    timeout-minutes: 10\n"
                   "    steps: []\n"
                   "  deploy:\n"
                   "    runs-on: ubuntu-latest\n"
                   "    steps: []\n")
            facts = _facts(repo, [".github/workflows/ci.yml"])
            rows = [e for e in facts["defect_patterns"]
                    if e["pattern"] == "job-no-timeout"]
            self.assertEqual(len(rows), 1)
            self.assertIn("deploy", rows[0]["context"])

    def test_arbitrary_secret_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write(repo, "src/oidc.ts",
                   "const secret = payload.secret ?? Object.values(payload)[0];\n")
            facts = _facts(repo, ["src/oidc.ts"])
            self.assertIn("arbitrary-secret-fallback", _patterns(facts))

    def test_host_header_derivation(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write(repo, "src/auth.ts",
                   "const base = PUBLIC_URL ?? `${req.protocol}://${req.host}`;\n")
            facts = _facts(repo, ["src/auth.ts"])
            self.assertIn("host-header-derivation", _patterns(facts))

    def test_raw_url_check(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write(repo, "src/csrf.ts",
                   "if (req.raw.url.startsWith('/auth/')) return;\n")
            facts = _facts(repo, ["src/csrf.ts"])
            self.assertIn("raw-url-check", _patterns(facts))

    def test_unclamped_remote_knob_multiline(self):
        """The componode miss: setInterval's delay is a variable declared
        several lines from the call -- a same-line check cannot see it, so
        the pattern is file-level."""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write(repo, "src/client.ts",
                   "const cadence = deps.heartbeatMs ?? hubInterval;\n"
                   "const heartbeat = setInterval(() => {\n"
                   "  sendFrame('heartbeat');\n"
                   "}, cadence);\n")
            facts = _facts(repo, ["src/client.ts"])
            pats = _patterns(facts)
            self.assertIn("unclamped-remote-knob", pats)
            self.assertIn("src/client.ts",
                          pats["unclamped-remote-knob"])

    def test_clamped_timer_suppressed(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write(repo, "src/client.ts",
                   "const cadence = Math.min(60_000, hubInterval);\n"
                   "setInterval(() => tick(), cadence);\n")
            facts = _facts(repo, ["src/client.ts"])
            self.assertNotIn("unclamped-remote-knob", _patterns(facts))

    def test_test_and_markdown_files_excluded(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write(repo, "tests/x.test.ts",
                   "const resp = await fetch(u); resp.json();\n"
                   "setInterval(() => {}, ms);\n")
            _write(repo, "docs/guide.md",
                   "```ts\nconst resp = await fetch(u); resp.json();\n```\n")
            facts = _facts(repo, ["tests/x.test.ts", "docs/guide.md"])
            self.assertEqual(facts.get("defect_patterns"), [])


class TestLapsedGate(unittest.TestCase):
    def _run_gate(self, work_dir: Path) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(CHECK_LAPSED), "--work-dir", str(work_dir)],
            capture_output=True, text=True)

    def _setup(self, work_dir: Path, lapsed: list, decisions: dict) -> None:
        (work_dir / "lapsed_findings.json").write_text(json.dumps({
            "schema_version": "1.0-lapsed", "lapsed": lapsed,
        }), encoding="utf-8")
        (work_dir / "qa-decisions.json").write_text(
            json.dumps(decisions), encoding="utf-8")

    def test_no_lapsed_file_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            r = self._run_gate(Path(tmp))
            self.assertEqual(r.returncode, 0)

    def test_empty_lapsed_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._setup(Path(tmp), [], {})
            self.assertEqual(self._run_gate(Path(tmp)).returncode, 0)

    def test_unadjudicated_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._setup(Path(tmp),
                        [{"prior_id": "SR-aaaaaaaaaa", "title": "X"}],
                        {})
            r = self._run_gate(Path(tmp))
            self.assertEqual(r.returncode, 1)
            out = json.loads(r.stdout)
            self.assertEqual(out["unadjudicated"], 1)

    def test_fixed_with_reason_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._setup(
                Path(tmp),
                [{"prior_id": "SR-aaaaaaaaaa", "title": "X"}],
                {"lapsed_adjudications": [
                    {"prior_id": "SR-aaaaaaaaaa",
                     "adjudication": "fixed",
                     "reason": "commit abc removed the route"}]})
            self.assertEqual(self._run_gate(Path(tmp)).returncode, 0)

    def test_fixed_without_reason_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._setup(
                Path(tmp),
                [{"prior_id": "SR-aaaaaaaaaa", "title": "X"}],
                {"lapsed_adjudications": [
                    {"prior_id": "SR-aaaaaaaaaa", "adjudication": "fixed"}]})
            self.assertEqual(self._run_gate(Path(tmp)).returncode, 1)

    def test_still_present_requires_finding(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._setup(
                Path(tmp),
                [{"prior_id": "SR-aaaaaaaaaa", "title": "X"}],
                {"lapsed_adjudications": [
                    {"prior_id": "SR-aaaaaaaaaa",
                     "adjudication": "still-present"}]})
            r = self._run_gate(Path(tmp))
            self.assertEqual(r.returncode, 1)
            self._setup(
                Path(tmp),
                [{"prior_id": "SR-aaaaaaaaaa", "title": "X"}],
                {"lapsed_adjudications": [
                    {"prior_id": "SR-aaaaaaaaaa",
                     "adjudication": "still-present",
                     "finding": {"title": "X", "defect_class": "a01-other"}}]})
            self.assertEqual(self._run_gate(Path(tmp)).returncode, 0)

    def test_stale_adjudication_flagged(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._setup(
                Path(tmp),
                [{"prior_id": "SR-aaaaaaaaaa", "title": "X"}],
                {"lapsed_adjudications": [
                    {"prior_id": "SR-aaaaaaaaaa",
                     "adjudication": "not-observed", "reason": "x"},
                    {"prior_id": "SR-bbbbbbbbbb",
                     "adjudication": "not-observed", "reason": "stale"}]})
            self.assertEqual(self._run_gate(Path(tmp)).returncode, 1)


class TestHandoffReconciliation(unittest.TestCase):
    def test_covered_handoff_not_dropped(self):
        manifests = {
            "a": {"signal_disposition": [
                {"signal_class": "large-binary", "signal_key": "docs/x.png",
                 "disposition": "deferred", "handoff_to": "b"}]},
            "b": {"signal_disposition": [
                {"signal_class": "large-binary", "signal_key": "docs/x.png",
                 "disposition": "cleared", "reason": "generated asset"}]},
        }
        self.assertEqual(agg._collect_handoffs(manifests), [])

    def test_uncovered_handoff_dropped(self):
        manifests = {
            "a": {"signal_disposition": [
                {"signal_class": "large-binary", "signal_key": "docs/x.png",
                 "disposition": "deferred", "handoff_to": "b"}]},
            "b": {"signal_disposition": []},
        }
        dropped = agg._collect_handoffs(manifests)
        self.assertEqual(len(dropped), 1)
        self.assertEqual(dropped[0]["to_group"], "b")
        self.assertEqual(dropped[0]["kind"], "signal_disposition")

    def test_handoff_to_missing_group_dropped(self):
        manifests = {
            "a": {"sweep_disposition": [
                {"family": "raw-url-matching", "disposition": "not-swept",
                 "handoff_to": "ghost"}]},
        }
        dropped = agg._collect_handoffs(manifests)
        self.assertEqual(len(dropped), 1)
        self.assertEqual(dropped[0]["key"], "raw-url-matching")

    def test_re_deferred_handoff_dropped(self):
        """A target that only re-defers the row does not cover it."""
        manifests = {
            "a": {"flow_checks": [
                {"flow_id": "F1", "property": "p", "disposition":
                 "not-applicable", "handoff_to": "b"}]},
            "b": {"flow_checks": [
                {"flow_id": "F1", "property": "p",
                 "disposition": "not-checked", "reason": "x"}]},
        }
        dropped = agg._collect_handoffs(manifests)
        self.assertEqual(len(dropped), 1)


class TestFindingsStateDelta(unittest.TestCase):
    def _finding(self, **kw):
        f = {
            "id": "SR-PENDING-x",
            "title": kw.pop("title", "T"),
            "component": kw.pop("component", "C"),
            "defect_class": kw.pop("defect_class", "missing-timeout"),
            "risk_rating": kw.pop("risk_rating", "High"),
            "likelihood": kw.pop("likelihood", "High"),
            "impact": kw.pop("impact", "High"),
            "evidence": kw.pop(
                "evidence",
                [{"reference": "src/a.ts:1", "role": "affected"}]),
            "reachable_by": ["tenant_user"],
            "description": kw.pop("description", "d"),
            "mitigation": {"recommendation": "m"},
        }
        f.update(kw)
        return f

    def _run(self, findings: list, tmp: Path, **extra):
        cur = tmp / "findings.json"
        cur.write_text(json.dumps({"findings": findings}), encoding="utf-8")
        out = tmp / "delta.json"
        argv = [
            "--findings", str(cur), "--out", str(out),
            "--review-date", "2026-01-01",
        ]
        prev = extra.get("previous")
        if prev is not None:
            pp = tmp / "prev.json"
            pp.write_text(json.dumps({"findings": prev}), encoding="utf-8")
            argv += ["--previous", str(pp)]
        la = extra.get("lapsed_adjudications")
        if la is not None:
            lp = tmp / "lapsed-adjudications.json"
            lp.write_text(json.dumps({"adjudications": la}),
                          encoding="utf-8")
            argv += ["--lapsed-adjudications", str(lp)]
        old_argv = sys.argv
        try:
            sys.argv = ["findings_state.py"] + argv
            findings_state.main()
        finally:
            sys.argv = old_argv
        return json.loads(out.read_text(encoding="utf-8"))

    def test_rating_changed_recorded(self):
        with tempfile.TemporaryDirectory() as tmp:
            prev = [self._finding(
                id="SR-0000000000", risk_rating="High",
                likelihood="High", impact="High")]
            prev[0]["id"] = findings_state.compute_id(prev[0])
            cur = [self._finding(risk_rating="Medium", likelihood="Low",
                                 impact="High")]
            delta = self._run(cur, Path(tmp), previous=prev)
            rc = delta["delta_summary"]["rating_changed"]
            self.assertEqual(len(rc), 1)
            self.assertEqual(rc[0]["from"], "high")
            self.assertEqual(rc[0]["to"], "medium")

    def test_different_defect_same_id_flagged_reassigned(self):
        with tempfile.TemporaryDirectory() as tmp:
            prev = [self._finding(
                title="env inheritance", description="agent gets .env")]
            prev[0]["id"] = findings_state.compute_id(prev[0])
            cur = [self._finding(
                title="caddy volume exposure",
                description="a different defect at the same anchor")]
            delta = self._run(cur, Path(tmp), previous=prev)
            self.assertEqual(
                delta["delta_summary"]["id_reassigned"],
                [prev[0]["id"]])
            self.assertTrue(delta["findings"][0]["id_reassigned"])

    def test_same_defect_refinement_not_reassigned(self):
        with tempfile.TemporaryDirectory() as tmp:
            prev = [self._finding(title="same defect",
                                  description="d")]
            prev[0]["id"] = findings_state.compute_id(prev[0])
            cur = [self._finding(title="same defect",
                                 description="d (wording refined)")]
            delta = self._run(cur, Path(tmp), previous=prev)
            self.assertEqual(delta["delta_summary"]["id_reassigned"], [])
            self.assertNotIn("id_reassigned", delta["findings"][0])

    def test_collision_salt_uses_secondary_anchor(self):
        with tempfile.TemporaryDirectory() as tmp:
            twin = dict(
                defect_class="missing-timeout",
                evidence=[
                    {"reference": "src/a.ts:1", "role": "affected"},
                    {"reference": "src/b.ts:9", "role": "affected"},
                ])
            f1 = self._finding(title="first", **twin)
            f2 = self._finding(title="second", **twin)
            delta = self._run([f1, f2], Path(tmp))
            ids = {f["id"] for f in delta["findings"]}
            self.assertEqual(len(ids), 2)
            self.assertEqual(delta["delta_summary"]["id_collisions"], 1)
            salted = [f for f in delta["findings"]
                      if f.get("id_reassigned")]
            self.assertEqual(len(salted), 1)
            # The salt is the secondary anchor -- deterministic: feeding the
            # same pair again produces the same salted id.
            delta2 = self._run(
                [self._finding(title="first", **twin),
                 self._finding(title="second", **twin)], Path(tmp))
            salted2 = {f["id"] for f in delta2["findings"]
                       if f.get("id_reassigned")}
            self.assertEqual({salted[0]["id"]}, salted2)

    def test_lapsed_fixed_adjudication_retires(self):
        with tempfile.TemporaryDirectory() as tmp:
            prev = [self._finding(title="gone defect")]
            prev[0]["id"] = findings_state.compute_id(prev[0])
            delta = self._run(
                [], Path(tmp), previous=prev,
                lapsed_adjudications={
                    prev[0]["id"]: {"adjudication": "fixed",
                                    "reason": "removed"}})
            self.assertEqual(delta["delta_summary"]["retired"], 1)
            self.assertEqual(delta["delta_summary"]["not_observed"], 0)
            res = delta["resolved_findings"][0]
            self.assertEqual(res["resolution_kind"], "retired")
            self.assertEqual(res["lapsed_adjudication"]["reason"],
                             "removed")

    def test_lapsed_unadjudicated_stays_not_observed(self):
        with tempfile.TemporaryDirectory() as tmp:
            prev = [self._finding(title="vanished")]
            prev[0]["id"] = findings_state.compute_id(prev[0])
            delta = self._run([], Path(tmp), previous=prev)
            self.assertEqual(delta["delta_summary"]["not_observed"], 1)


class TestChallengeSweepFlag(unittest.TestCase):
    def test_prepare_threat_tasks_emits_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            groups = tmp / "component-groups.json"
            groups.write_text(json.dumps({"g1": ["Comp"]}),
                              encoding="utf-8")
            disc = tmp / "discovery.json"
            disc.write_text(json.dumps({
                "components": [{"name": "Comp", "root_path": "src"}],
                "flows": [],
            }), encoding="utf-8")
            graph = tmp / "arch-graph.json"
            graph.write_text(json.dumps({"nodes": [], "edges": []}),
                             encoding="utf-8")
            index = tmp / "repo-index.json"
            index.write_text(json.dumps({}), encoding="utf-8")
            facts = tmp / "repo-facts.json"
            facts.write_text(json.dumps({}), encoding="utf-8")
            outdir = tmp / "out"
            script = (PROJECT_ROOT / "plugin" / "scripts"
                      / "prepare_threat_tasks.py")
            r = subprocess.run(
                [sys.executable, str(script),
                 "--work-dir", str(tmp), "--repo", str(tmp),
                 "--plugin-root", str(PROJECT_ROOT / "plugin"),
                 "--arch-graph", str(graph),
                 "--component-groups", str(groups),
                 "--discovery-manifest", str(disc),
                 "--repo-index", str(index), "--repo-facts", str(facts),
                 "--output-dir", str(outdir),
                 "--no-use-scoped-graph",
                 "--challenge-sweep"],
                capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            task = json.loads(
                (tmp / "threat-groups" / "g1" / "threat-model-task.json")
                .read_text(encoding="utf-8"))
            self.assertTrue(task["challenge_sweep"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
