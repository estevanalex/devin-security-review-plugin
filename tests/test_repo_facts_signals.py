#!/usr/bin/env python3
"""Regression tests for the keyed repo-facts signals added under spec #88
item 5 (ticket #101):

- ``dockerfiles_missing_user`` -- one entry per Dockerfile*/Containerfile*
  whose FINAL build stage carries no USER directive (the container runs as
  the base image's default user, root for most bases). Keyed by ``file`` --
  the signal is an absence, so it has no line anchor.
- ``proxy_header_signals`` -- file/line anchors for proxy-header and
  proxy-trust markers (x_forwarded_for, x_real_ip, forwarded,
  trusted_proxies, proxy_protocol). Keyed by ``file:line``, the same
  ``signal_key`` shape ``signal_disposition[]`` rows use.

Both are emitted by ``scout_repo.py``'s ``build_index()``; the tests call it
directly on materialised fixture trees (no git needed -- ``files`` is passed
explicitly and every git helper in build_index fails soft).
"""

import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "plugin" / "scripts"))

from scout_repo import build_index


def _write(repo: Path, rel: str, content: str) -> None:
    path = repo / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _facts(repo: Path, files: list[str]) -> dict:
    _index, facts, _arch = build_index(repo, files)
    return facts


class TestDockerfilesMissingUser(unittest.TestCase):
    def test_single_stage_without_user_is_signalled(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write(repo, "Dockerfile",
                   "FROM python:3.12-slim\n"
                   "COPY . /app\n"
                   "CMD [\"python\", \"-m\", \"app\"]\n")
            _write(repo, "app.py", "print('hi')\n")
            facts = _facts(repo, ["Dockerfile", "app.py"])
            sig = facts["dockerfiles_missing_user"]
            self.assertEqual(len(sig), 1, sig)
            entry = sig[0]
            self.assertEqual(entry["file"], "Dockerfile")
            self.assertEqual(entry["stage_count"], 1)
            self.assertIs(entry["user_in_non_final_stage"], False)
            self.assertEqual(entry["final_from_line"], 1)

    def test_single_stage_with_user_is_clean(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write(repo, "Dockerfile",
                   "FROM python:3.12-slim\n"
                   "COPY . /app\n"
                   "USER app\n"
                   "CMD [\"python\", \"-m\", \"app\"]\n")
            _write(repo, "app.py", "print('hi')\n")
            facts = _facts(repo, ["Dockerfile", "app.py"])
            self.assertEqual(facts["dockerfiles_missing_user"], [])

    def test_lowercase_user_directive_counts(self):
        # Dockerfile instructions are case-insensitive; a lowercase `user`
        # still sets the runtime user and must not be reported missing.
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write(repo, "Dockerfile",
                   "FROM alpine:3.20\n"
                   "user app\n"
                   "CMD [\"id\"]\n")
            facts = _facts(repo, ["Dockerfile"])
            self.assertEqual(facts["dockerfiles_missing_user"], [])

    def test_arg_indirect_user_counts(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write(repo, "Dockerfile",
                   "FROM alpine:3.20\n"
                   "ARG APP_USER=app\n"
                   "USER ${APP_USER}\n"
                   "CMD [\"id\"]\n")
            facts = _facts(repo, ["Dockerfile"])
            self.assertEqual(facts["dockerfiles_missing_user"], [])

    def test_multi_stage_user_only_in_builder_is_signalled(self):
        # Docker treats USER as per-stage: a USER in the builder stage does
        # not set the runtime user of the final image.
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write(repo, "Dockerfile",
                   "FROM golang:1.22 AS build\n"
                   "USER nobody\n"
                   "WORKDIR /src\n"
                   "FROM gcr.io/distroless/base\n"
                   "COPY --from=build /src/app /app\n"
                   "ENTRYPOINT [\"/app\"]\n")
            facts = _facts(repo, ["Dockerfile"])
            sig = facts["dockerfiles_missing_user"]
            self.assertEqual(len(sig), 1, sig)
            entry = sig[0]
            self.assertEqual(entry["file"], "Dockerfile")
            self.assertEqual(entry["stage_count"], 2)
            self.assertIs(entry["user_in_non_final_stage"], True)
            self.assertEqual(entry["final_from_line"], 4)

    def test_multi_stage_user_in_final_stage_is_clean(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write(repo, "Dockerfile",
                   "FROM golang:1.22 AS build\n"
                   "WORKDIR /src\n"
                   "RUN go build -o /out/app .\n"
                   "FROM gcr.io/distroless/base\n"
                   "COPY --from=build /out/app /app\n"
                   "USER nonroot\n"
                   "ENTRYPOINT [\"/app\"]\n")
            facts = _facts(repo, ["Dockerfile"])
            self.assertEqual(facts["dockerfiles_missing_user"], [])

    def test_containerfile_is_covered(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write(repo, "container/Containerfile",
                   "FROM fedora:40\n"
                   "RUN dnf install -y httpd\n"
                   "CMD [\"httpd\", \"-DFOREGROUND\"]\n")
            facts = _facts(repo, ["container/Containerfile"])
            sig = facts["dockerfiles_missing_user"]
            self.assertEqual(len(sig), 1, sig)
            self.assertEqual(sig[0]["file"], "container/Containerfile")

    def test_commented_out_user_does_not_count(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write(repo, "Dockerfile",
                   "FROM alpine:3.20\n"
                   "# USER app\n"
                   "CMD [\"id\"]\n")
            facts = _facts(repo, ["Dockerfile"])
            self.assertEqual(len(facts["dockerfiles_missing_user"]), 1)


class TestProxyHeaderSignals(unittest.TestCase):
    def test_nginx_proxy_set_header_anchors(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write(repo, "deploy/nginx.conf",
                   "server {\n"
                   "  listen 80;\n"
                   "  location / {\n"
                   "    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n"
                   "    proxy_set_header X-Real-IP $remote_addr;\n"
                   "  }\n"
                   "}\n")
            facts = _facts(repo, ["deploy/nginx.conf"])
            sig = facts["proxy_header_signals"]
            keyed = {(s["file"], s["line"], s["signal"]) for s in sig}
            self.assertIn(("deploy/nginx.conf", 4, "x_forwarded_for"), keyed)
            self.assertIn(("deploy/nginx.conf", 5, "x_real_ip"), keyed)

    def test_uncategorized_conf_file_via_name_hint(self):
        # nginx conf.d snippets are not in any file category; the filename
        # hint (*.conf) still gets them scanned.
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write(repo, "nginx/conf.d/default.conf",
                   "location / {\n"
                   "  proxy_set_header X-Forwarded-For $remote_addr;\n"
                   "}\n")
            facts = _facts(repo, ["nginx/conf.d/default.conf"])
            signals = {s["signal"] for s in facts["proxy_header_signals"]}
            self.assertIn("x_forwarded_for", signals)

    def test_forwarded_marker_does_not_duplicate_x_forwarded_for(self):
        # The RFC 7239 'Forwarded' marker must not fire on the
        # 'X-Forwarded-For' header name (the '-' before 'Forwarded').
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write(repo, "deploy/nginx.conf",
                   "location / {\n"
                   "  proxy_set_header X-Forwarded-For $remote_addr;\n"
                   "  proxy_set_header Forwarded \"for=192.0.2.1\";\n"
                   "}\n")
            facts = _facts(repo, ["deploy/nginx.conf"])
            line2 = [s["signal"] for s in facts["proxy_header_signals"] if s["line"] == 2]
            line3 = [s["signal"] for s in facts["proxy_header_signals"] if s["line"] == 3]
            self.assertEqual(line2, ["x_forwarded_for"], line2)
            self.assertEqual(line3, ["forwarded"], line3)

    def test_compose_traefik_forwardedheaders(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write(repo, "docker-compose.yml",
                   "services:\n"
                   "  web:\n"
                   "    labels:\n"
                   "      - traefik.http.middlewares.m.forwardedheaders.trustedips=10.0.0.0/8\n")
            facts = _facts(repo, ["docker-compose.yml"])
            signals = {s["signal"] for s in facts["proxy_header_signals"]}
            self.assertIn("forwarded", signals)
            self.assertIn("trusted_proxies", signals)

    def test_settings_py_trusted_proxies_via_name_hint(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write(repo, "web/settings.py",
                   "TRUSTED_PROXIES = [\"10.0.0.0/8\"]\n")
            facts = _facts(repo, ["web/settings.py"])
            signals = {s["signal"] for s in facts["proxy_header_signals"]}
            self.assertIn("trusted_proxies", signals)

    def test_middleware_source_category(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write(repo, "src/middleware/realip.py",
                   "def client_ip(request):\n"
                   "    return request.META.get(\"HTTP_X_REAL_IP\")\n")
            facts = _facts(repo, ["src/middleware/realip.py"])
            signals = {s["signal"] for s in facts["proxy_header_signals"]}
            self.assertIn("x_real_ip", signals)

    def test_iac_proxy_protocol(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write(repo, "infra/main.tf",
                   "resource \"aws_lb\" \"edge\" {\n"
                   "  proxy_protocol = true\n"
                   "}\n")
            facts = _facts(repo, ["infra/main.tf"])
            signals = {s["signal"] for s in facts["proxy_header_signals"]}
            self.assertIn("proxy_protocol", signals)

    def test_docs_and_generated_output_are_not_scanned(self):
        # The extractor scans config/code, not prose or build output.
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write(repo, "README.md",
                   "We set X-Forwarded-For in the gateway.\n")
            _write(repo, "dist/server.js",
                   "const ip = req.headers['x-forwarded-for'];\n")
            facts = _facts(repo, ["README.md", "dist/server.js"])
            self.assertEqual(facts["proxy_header_signals"], [])

    def test_clean_repo_emits_empty_lists(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write(repo, "app.py", "print('hello')\n")
            _write(repo, "Dockerfile",
                   "FROM alpine:3.20\nUSER app\nCMD [\"id\"]\n")
            facts = _facts(repo, ["app.py", "Dockerfile"])
            self.assertEqual(facts["dockerfiles_missing_user"], [])
            self.assertEqual(facts["proxy_header_signals"], [])


if __name__ == "__main__":
    unittest.main()
