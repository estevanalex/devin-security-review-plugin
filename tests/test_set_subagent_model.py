"""Regression coverage for set_subagent_model.py (the -auto profile pin)."""

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT = REPO_ROOT / "plugin" / "scripts" / "set_subagent_model.py"
AGENTS_DIR = REPO_ROOT / "plugin" / "agents"

AUTO_PROFILES = (
    "discovery-subagent-auto",
    "threat-model-subagent-auto",
    "threat-model-qa-subagent-auto",
    "report-qa-subagent-auto",
)


def _fixture(root: Path) -> Path:
    """Copy the shipped -auto profiles into a scratch plugin root."""
    (root / "agents").mkdir(parents=True)
    for name in AUTO_PROFILES:
        shutil.copy(AGENTS_DIR / f"{name}.md", root / "agents" / f"{name}.md")
    return root


def _run(*args: str) -> tuple[int, dict | None, str]:
    proc = subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        capture_output=True, text=True)
    data = None
    if proc.stdout.strip():
        try:
            data = json.loads(proc.stdout)
        except json.JSONDecodeError:
            pass
    return proc.returncode, data, proc.stderr


def _pinned_model(profile: Path) -> str | None:
    for line in profile.read_text(encoding="utf-8").split("\n"):
        if line.startswith("model:"):
            return line.split(":", 1)[1].strip()
    return None


def test_pin_writes_model_into_all_auto_profiles() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = _fixture(Path(tmp))
        code, data, err = _run("--model", "opus",
                               "--plugin-root", str(root))
        assert code == 0, err
        assert data["updated"] is True
        for name in AUTO_PROFILES:
            assert data["profiles"][name] == "opus", data
            assert _pinned_model(root / "agents" / f"{name}.md") == "opus"


def test_repin_replaces_not_duplicates() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = _fixture(Path(tmp))
        _run("--model", "opus", "--plugin-root", str(root))
        code, data, err = _run("--model", "gpt-5",
                               "--plugin-root", str(root))
        assert code == 0, err
        profile = (root / "agents" / "discovery-subagent-auto.md").read_text(
            encoding="utf-8")
        assert profile.count("model:") == 1, profile
        assert _pinned_model(root / "agents" / "discovery-subagent-auto.md") \
            == "gpt-5"


def test_clear_restores_unpinned() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = _fixture(Path(tmp))
        _run("--model", "opus", "--plugin-root", str(root))
        code, data, err = _run("--clear", "--plugin-root", str(root))
        assert code == 0, err
        assert data["updated"] is False
        for name in AUTO_PROFILES:
            assert data["profiles"][name] is None, data
            assert _pinned_model(root / "agents" / f"{name}.md") is None


def test_show_reports_current_pins() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = _fixture(Path(tmp))
        code, data, _ = _run("--plugin-root", str(root))  # default = show
        assert code == 0
        assert all(v is None for v in data["profiles"].values()), data
        _run("--model", "sonnet", "--plugin-root", str(root))
        code, data, _ = _run("--show", "--plugin-root", str(root))
        assert code == 0
        assert all(v == "sonnet" for v in data["profiles"].values()), data


def test_invalid_alias_rejected() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = _fixture(Path(tmp))
        code, _, err = _run("--model", "bad model!",
                            "--plugin-root", str(root))
        assert code == 2, err
        assert _pinned_model(
            root / "agents" / "discovery-subagent-auto.md") is None


def test_missing_profile_errors() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "agents").mkdir()
        code, _, err = _run("--model", "opus", "--plugin-root", str(root))
        assert code == 2, err


def test_pin_does_not_touch_canonical_profiles() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = _fixture(Path(tmp))
        canonical = AGENTS_DIR / "discovery-subagent.md"
        before = canonical.read_text(encoding="utf-8")
        _run("--model", "opus", "--plugin-root", str(root))
        assert canonical.read_text(encoding="utf-8") == before


def main() -> int:
    tests = (
        test_pin_writes_model_into_all_auto_profiles,
        test_repin_replaces_not_duplicates,
        test_clear_restores_unpinned,
        test_show_reports_current_pins,
        test_invalid_alias_rejected,
        test_missing_profile_errors,
        test_pin_does_not_touch_canonical_profiles,
    )
    for test in tests:
        test()
        print(f"[PASS] {test.__name__}")
    print(f"{len(tests)}/{len(tests)} passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
