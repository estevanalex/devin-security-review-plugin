#!/usr/bin/env python3
"""Smoke test for group_components.py.

Usage
-----
    python scripts/test_group_merge.py

Exit codes
----------
0   all assertions passed
1   an assertion or script failed
"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path


SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "plugin" / "scripts"


def run_script(script_name: str, args: list[str]) -> subprocess.CompletedProcess:
    script = SCRIPTS_DIR / script_name
    return subprocess.run(
        [sys.executable, str(script)] + args,
        capture_output=True,
        text=True,
    )


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        manifest = tmp_path / "manifest.json"
        groups_out = tmp_path / "groups.json"

        manifest.write_text(
            json.dumps(
                {
                    "components": [
                        {"name": "auth-api", "service": "auth", "type": "service"},
                        {"name": "auth-db", "service": "auth", "type": "data-store"},
                        {"name": "orders-api", "service": "orders", "type": "service"},
                        {"name": "shared-logger", "service": "orders", "type": "service"},
                    ]
                },
                indent=2,
            ),
            encoding="utf-8",
        )

        # Group by service + type: auth__service, auth__data-store, orders__service.
        p = run_script(
            "group_components.py",
            ["--manifest", str(manifest), "--out", str(groups_out), "--max-per-group", "5"],
        )
        if p.returncode != 0:
            print(f"group_components.py failed: {p.stderr}", file=sys.stderr)
            return 1
        groups = json.loads(groups_out.read_text(encoding="utf-8"))
        assert "auth__service" in groups, f"expected 'auth__service' group, got {groups.keys()}"
        assert "auth__data-store" in groups, f"expected 'auth__data-store' group, got {groups.keys()}"
        assert "orders__service" in groups, f"expected 'orders__service' group, got {groups.keys()}"
        assert groups["auth__service"] == ["auth-api"], groups["auth__service"]
        assert groups["auth__data-store"] == ["auth-db"], groups["auth__data-store"]
        assert groups["orders__service"] == ["orders-api", "shared-logger"], groups["orders__service"]

        # Fallback chunking when no service/type.
        manifest_no_svc = tmp_path / "manifest_no_svc.json"
        manifest_no_svc.write_text(
            json.dumps(
                {
                    "components": [
                        {"name": "a"},
                        {"name": "b"},
                        {"name": "c"},
                        {"name": "d"},
                    ]
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        groups_no_svc = tmp_path / "groups_no_svc.json"
        p = run_script(
            "group_components.py",
            ["--manifest", str(manifest_no_svc), "--out", str(groups_no_svc), "--max-per-group", "2"],
        )
        if p.returncode != 0:
            print(f"group_components.py fallback failed: {p.stderr}", file=sys.stderr)
            return 1
        fallback = json.loads(groups_no_svc.read_text(encoding="utf-8"))
        assert "group-1" in fallback and "group-2" in fallback, fallback

    print("OK: group_components smoke test passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
