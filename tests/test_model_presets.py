"""Regression coverage for the review subagent model presets."""

import contextlib
import io
import json
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "plugin" / "scripts"
PLUGIN_ROOT = REPO_ROOT / "plugin"
sys.path.insert(0, str(SCRIPTS_DIR))

import sec_review  # noqa: E402


ROLES = (
    "discovery-subagent",
    "threat-model-subagent",
    "threat-model-qa-subagent",
    "report-qa-subagent",
)


def _init(repo: Path, *args: str) -> dict:
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        code = sec_review.main(["init", "--repo", str(repo), *args])
    assert code == 0
    return json.loads(output.getvalue())


def test_init_defaults_to_high_preset_and_accepts_alternates() -> None:
    for preset_args, expected in (((), "swe-2-high"),
                                  (("--model-preset", "swe-2-medium"),
                                   "swe-2-medium"),
                                  (("--model-preset", "auto"), "auto")):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            action = _init(repo, *preset_args)
            assert action["action"] == "run_script"
            state = json.loads(
                (repo / ".devin" / "sec-review" / ".work" /
                 "driver-state.json").read_text(encoding="utf-8"))
            assert state["config"]["model_preset"] == expected


def test_each_role_resolves_to_a_preset_pinned_profile() -> None:
    for preset, suffix in (("swe-2-high", ""), ("swe-2-medium", "-medium"),
                           ("auto", "-auto")):
        state = {"config": {"model_preset": preset}}
        for role in ROLES:
            profile = sec_review._agent_profile(state, role)
            assert profile == f"{role}{suffix}"
            content = (PLUGIN_ROOT / "agents" / f"{profile}.md").read_text(
                encoding="utf-8")
            if preset == "auto":
                # Unpinned by contract: resolves to the default subagent model.
                assert "\nmodel:" not in f"\n{content}"
            else:
                assert f"model: {preset}" in content


def test_legacy_driver_state_defaults_to_high_profile() -> None:
    state = {"config": {}}
    assert sec_review._agent_profile(state, "discovery-subagent") == \
        "discovery-subagent"


def main() -> int:
    tests = (
        test_init_defaults_to_high_preset_and_accepts_alternates,
        test_each_role_resolves_to_a_preset_pinned_profile,
        test_legacy_driver_state_defaults_to_high_profile,
    )
    for test in tests:
        test()
        print(f"[PASS] {test.__name__}")
    print(f"{len(tests)}/{len(tests)} passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
