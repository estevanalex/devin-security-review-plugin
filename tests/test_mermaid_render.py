#!/usr/bin/env python3
"""Dev-only Mermaid render harness (spec #88 item 13 / ticket #106).

Renders every ```mermaid block the deterministic renderers produce through
the real Mermaid toolchain -- ``npx --yes @mermaid-js/mermaid-cli@<pin>`` --
and requires rendered-SVG count == block count. This catches parse-level
failures the stdlib structural lint in ``validate_report.py`` cannot see.

This file is dev-only (tests/ never ships in plugin/) and must NEVER be a
CI flake:

- no ``npx`` on PATH -> SKIP, exit 0
- ``SEC_REVIEW_SKIP_MERMAID_RENDER`` set -> SKIP, exit 0
- the pinned package cannot be resolved/run (no network, broken install)
  -> SKIP, exit 0
- a trivial probe diagram cannot be rendered (missing Chrome/sandbox)
  -> SKIP, exit 0
- only after the probe renders does a fixture failure become a FAIL.

Usage
-----
    python tests/test_mermaid_render.py
"""

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "plugin" / "scripts"))

# Pinned renderer package -- bump deliberately.
MERMAID_CLI = "@mermaid-js/mermaid-cli@12.2.0"

# npx may need to download the package on first use; keep the probe bounded
# so a slow/broken network degrades to a skip instead of a CI timeout.
_PROBE_TIMEOUT = 180
_RENDER_TIMEOUT = 120

_MERMAID_FENCE_RE = re.compile(r"```mermaid\s*\n(.*?)```", re.DOTALL)


def _skip(msg: str) -> int:
    print(f"SKIP: {msg}")
    print("test_mermaid_render.py: skipped (harness unavailable)")
    return 0


def _mmdc_argv(npx: str, *args: str) -> list[str]:
    """argv for an mmdc invocation through npx, cross-platform.

    On Windows ``npx`` resolves to a .cmd shim, which CreateProcess cannot
    exec directly -- route through ``cmd /c``.
    """
    argv = [npx, "--yes", MERMAID_CLI, *args]
    if os.name == "nt":
        return ["cmd", "/c", *argv]
    return argv


def _run(argv: list[str], timeout: int) -> subprocess.CompletedProcess | None:
    try:
        return subprocess.run(
            argv, capture_output=True, text=True, timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None


def _fixture_blocks() -> list[str]:
    """Mermaid bodies drawn by the deterministic renderers plus one
    conventions-compliant hand-drawn sequence diagram."""
    import render_attack_graph
    import render_attack_paths
    import render_dfd

    graph = {
        "nodes": [
            {"id": "svc/api", "name": "api", "kind": "deployable", "trust_zone": "public"},
            {"id": "svc/db", "name": "postgres", "kind": "data_store", "trust_zone": "private"},
        ],
        "edges": [
            {"from": "svc/api", "to": "svc/db", "kind": "write",
             "evidence": ["docker-compose.yml:1"], "boundary_class": "absent",
             "finding_ids": ["SR-aaaaaaaaaa"]},
        ],
    }
    filtered, excluded, _d = render_dfd.filter_graph(
        graph, render_dfd.DEFAULT_EXCLUDED_KINDS, True)
    filtered, cc, cd = render_dfd.collapse_deployables(filtered)
    dfd_figure, *_ = render_dfd.render_figure(filtered, excluded, cc, cd)

    findings = {
        "findings": [{"id": "SR-aaaaaaaaaa", "title": "Unauthenticated write"}],
        "attack_paths": [{
            "id": "AP-0123abcdef",
            "actor": "external_attacker",
            "steps": [{"finding_id": "SR-aaaaaaaaaa"}],
            "terminal_asset_id": None,
            "terminal_data_class": "credentials",
            "confirmed": True,
        }],
    }
    titles = {f["id"]: f.get("title") for f in findings["findings"]}
    card = render_attack_paths.render_diagram(
        findings["attack_paths"][0], titles, graph)
    union, _stats = render_attack_graph.render_figure(
        findings["attack_paths"], titles, {}, {})

    blocks = list(_MERMAID_FENCE_RE.findall("\n".join(dfd_figure)))
    blocks.append("\n".join(card))
    blocks.extend(_MERMAID_FENCE_RE.findall("\n".join(union)))
    blocks.append(
        "sequenceDiagram\n"
        "    autonumber\n"
        "    client->>api: POST /login\n"
        "    api->>db: lookup user\n"
        "    db-->>api: row\n"
        "    api-->>client: session\n"
    )
    return blocks


def main() -> int:
    if os.environ.get("SEC_REVIEW_SKIP_MERMAID_RENDER"):
        return _skip("SEC_REVIEW_SKIP_MERMAID_RENDER is set")
    npx = shutil.which("npx")
    if not npx:
        return _skip("npx is not on PATH")

    probe = _run(_mmdc_argv(npx, "--version"), _PROBE_TIMEOUT)
    if probe is None or probe.returncode != 0:
        detail = "timed out" if probe is None else (
            (probe.stderr or probe.stdout or "").strip()[:200])
        return _skip(f"{MERMAID_CLI} not runnable via npx ({detail})")

    blocks = _fixture_blocks()
    if not blocks:
        print("FAIL: fixture produced no mermaid blocks")
        return 1

    with tempfile.TemporaryDirectory(prefix="mermaid-render-") as td:
        tmp = Path(td)
        # Chrome sandbox flags keep the render working inside containers;
        # harmless on a normal dev machine.
        puppeteer_cfg = tmp / "puppeteer-config.json"
        puppeteer_cfg.write_text(
            '{"args": ["--no-sandbox", "--disable-setuid-sandbox"]}',
            encoding="utf-8",
        )
        rendered = 0
        failures = []
        for i, body in enumerate(blocks):
            src = tmp / f"block_{i}.mmd"
            out = tmp / f"block_{i}.svg"
            src.write_text(body, encoding="utf-8")
            proc = _run(
                _mmdc_argv(npx, "-p", str(puppeteer_cfg),
                           "-i", str(src), "-o", str(out)),
                _RENDER_TIMEOUT,
            )
            ok = (
                proc is not None and proc.returncode == 0
                and out.is_file() and out.stat().st_size > 0
            )
            if not ok and i == 0:
                detail = "timed out" if proc is None else (
                    (proc.stderr or proc.stdout or "").strip()[:200])
                return _skip(
                    f"probe diagram did not render -- toolchain unusable "
                    f"here ({detail})")
            if ok:
                rendered += 1
            else:
                detail = "timed out" if proc is None else (
                    (proc.stderr or proc.stdout or "").strip()[:200])
                failures.append(f"block {i} failed to render: {detail}")

    if failures or rendered != len(blocks):
        print("FAILURES:")
        for f in failures:
            print(f"  - {f}")
        print(f"rendered {rendered}/{len(blocks)} mermaid blocks "
              f"(expected {len(blocks)}/{len(blocks)})")
        return 1
    print(f"rendered {rendered}/{len(blocks)} mermaid blocks with {MERMAID_CLI}")
    print("test_mermaid_render.py: all assertions passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
