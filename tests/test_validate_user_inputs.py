#!/usr/bin/env python3
"""Regression tests for scripts/validate_user_inputs.py context.json checks.

Asserts the user-input gate's handling of the optional per-asset
`criticality` field (context-schema.json `fields.assets[].value[]`):

1. A schema-shaped context.json with no `assets` field validates clean.
2. `criticality` values `crown-jewel`, `standard` and `low` are accepted.
3. Any other value — including the risk-rating words `high`/`medium`,
   which deliberately collide with nothing here — is rejected with a
   clear error naming the field and the allowed enum.
4. A non-string `criticality` is rejected.
5. `fields.assets.value` that is not a list, or entries that are not
   objects, are rejected.
6. An absent context.json is skipped, not an error.

Usage
-----
    python tests/test_validate_user_inputs.py
"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "plugin" / "scripts"

SCRIPT = SCRIPTS_DIR / "validate_user_inputs.py"

VALID_VALUES = ("crown-jewel", "standard", "low")


def _context_doc(assets_value=None, include_assets=True):
    fields = {
        "application_type": {"value": "web API", "source": "confirmed"},
        "exposure": {"value": "internet-facing", "source": "confirmed"},
        "operators": {"value": "the reviewed organisation", "source": "inferred"},
        "data_classes": {"value": ["pii"], "source": "confirmed"},
    }
    if include_assets:
        fields["assets"] = {"value": assets_value if assets_value is not None else [],
                            "source": "confirmed"}
    return {
        "schema_version": "1.0",
        "fields": fields,
        "inferred_on": "2026-01-15",
        "confirmed_on": "2026-01-16",
        "confirmed_by": "J. Smith",
        "inference_fingerprint": "abc123",
    }


def _asset(**overrides):
    asset = {
        "id": "asset:orders",
        "name": "Orders",
        "data_classes": ["financial"],
        "worst_case": "Exposure or manipulation of financial tenant data.",
        "stored_in": ["datastore:orders"],
    }
    asset.update(overrides)
    return asset


def _run(ns_dir: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--ns-dir", str(ns_dir)],
        capture_output=True, text=True,
    )


def _write_context(tmp: Path, doc) -> Path:
    ns = tmp / "ns"
    ns.mkdir(parents=True, exist_ok=True)
    (ns / "context.json").write_text(json.dumps(doc), encoding="utf-8")
    return ns


def test_no_context_file_is_skipped() -> None:
    with tempfile.TemporaryDirectory() as td:
        ns = Path(td) / "ns"
        ns.mkdir()
        r = _run(ns)
        assert r.returncode == 0, r.stderr + r.stdout
        assert "not present" in r.stdout


def test_context_without_assets_validates() -> None:
    with tempfile.TemporaryDirectory() as td:
        ns = _write_context(Path(td), _context_doc(include_assets=False))
        r = _run(ns)
        assert r.returncode == 0, r.stderr + r.stdout


def test_empty_assets_list_validates() -> None:
    with tempfile.TemporaryDirectory() as td:
        ns = _write_context(Path(td), _context_doc(assets_value=[]))
        r = _run(ns)
        assert r.returncode == 0, r.stderr + r.stdout


def test_asset_without_criticality_validates() -> None:
    with tempfile.TemporaryDirectory() as td:
        ns = _write_context(Path(td), _context_doc(assets_value=[_asset()]))
        r = _run(ns)
        assert r.returncode == 0, r.stderr + r.stdout


def test_all_valid_criticality_values_accepted() -> None:
    for value in VALID_VALUES:
        with tempfile.TemporaryDirectory() as td:
            ns = _write_context(
                Path(td), _context_doc(assets_value=[_asset(criticality=value)]))
            r = _run(ns)
            assert r.returncode == 0, f"{value!r} rejected: {r.stderr}{r.stdout}"


def test_invalid_criticality_rejected() -> None:
    for value in ("high", "medium", "critical", "Crown-Jewel", "crown_jewel", ""):
        with tempfile.TemporaryDirectory() as td:
            ns = _write_context(
                Path(td), _context_doc(assets_value=[_asset(criticality=value)]))
            r = _run(ns)
            assert r.returncode == 1, f"{value!r} unexpectedly accepted"
            assert "criticality" in r.stderr, r.stderr
            for allowed in VALID_VALUES:
                assert allowed in r.stderr, r.stderr


def test_non_string_criticality_rejected() -> None:
    for value in (3, ["crown-jewel"], {"tier": "crown-jewel"}, True):
        with tempfile.TemporaryDirectory() as td:
            ns = _write_context(
                Path(td), _context_doc(assets_value=[_asset(criticality=value)]))
            r = _run(ns)
            assert r.returncode == 1, f"{value!r} unexpectedly accepted"
            assert "criticality" in r.stderr, r.stderr


def test_mixed_valid_and_invalid_assets_rejected() -> None:
    with tempfile.TemporaryDirectory() as td:
        assets = [_asset(id="asset:ok", criticality="standard"),
                  _asset(id="asset:bad", criticality="high")]
        ns = _write_context(Path(td), _context_doc(assets_value=assets))
        r = _run(ns)
        assert r.returncode == 1, r.stderr + r.stdout
        assert "asset:bad" in r.stderr or "criticality" in r.stderr, r.stderr


def test_assets_value_not_a_list_rejected() -> None:
    with tempfile.TemporaryDirectory() as td:
        doc = _context_doc()
        doc["fields"]["assets"] = {"value": {"id": "asset:x"}, "source": "confirmed"}
        ns = _write_context(Path(td), doc)
        r = _run(ns)
        assert r.returncode == 1, r.stderr + r.stdout
        assert "assets" in r.stderr, r.stderr


def test_asset_entry_not_an_object_rejected() -> None:
    with tempfile.TemporaryDirectory() as td:
        ns = _write_context(Path(td), _context_doc(assets_value=["asset:orders"]))
        r = _run(ns)
        assert r.returncode == 1, r.stderr + r.stdout


def test_missing_required_context_fields_rejected() -> None:
    with tempfile.TemporaryDirectory() as td:
        doc = _context_doc()
        del doc["fields"]["exposure"]
        ns = _write_context(Path(td), doc)
        r = _run(ns)
        assert r.returncode == 1, r.stderr + r.stdout
        assert "exposure" in r.stderr, r.stderr


def main() -> int:
    tests = [v for k, v in sorted(globals().items())
             if k.startswith("test_") and callable(v)]
    failures = 0
    for t in tests:
        try:
            t()
            print(f"[PASS] {t.__name__}")
        except AssertionError as exc:
            failures += 1
            print(f"[FAIL] {t.__name__}: {exc}")
        except Exception as exc:  # noqa: BLE001
            failures += 1
            print(f"[ERROR] {t.__name__}: {exc}")
    print(f"\n{len(tests) - failures}/{len(tests)} passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
