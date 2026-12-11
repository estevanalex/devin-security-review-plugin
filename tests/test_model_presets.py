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


AUTO_PROFILE_FILES = [
    PLUGIN_ROOT / "agents" / f"{role}-auto.md" for role in ROLES
]
REVIEW_SKILL_FILE = PLUGIN_ROOT / "skills" / "review" / "SKILL.md"


def _snapshot(paths: list[Path]) -> dict[Path, bytes]:
    return {p: p.read_bytes() for p in paths}


def _restore(snapshot: dict[Path, bytes]) -> None:
    for path, content in snapshot.items():
        path.write_bytes(content)


def test_init_subagent_model_pins_auto_profiles() -> None:
    snap = _snapshot(AUTO_PROFILE_FILES)
    try:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            action = _init(repo, "--subagent-model", "opus")
            assert action["action"] == "run_script"
            state = json.loads(
                (repo / ".devin" / "sec-review" / ".work" /
                 "driver-state.json").read_text(encoding="utf-8"))
            assert state["config"]["model_preset"] == "auto"
            assert state["config"]["subagent_model"] == "opus"
            for path in AUTO_PROFILE_FILES:
                assert "model: opus" in path.read_text(encoding="utf-8")
    finally:
        _restore(snap)


def test_init_subagent_model_conflicts_with_pinned_preset() -> None:
    snap = _snapshot(AUTO_PROFILE_FILES)
    try:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            with contextlib.redirect_stdout(io.StringIO()):
                code = sec_review.main(
                    ["init", "--repo", str(repo),
                     "--model-preset", "swe-2-medium",
                     "--subagent-model", "opus"])
            assert code == 2
            assert not (repo / ".devin" / "sec-review" / ".work" /
                        "driver-state.json").exists()
        # Compatible combination is accepted.
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            action = _init(repo, "--model-preset", "auto",
                           "--subagent-model", "gpt-5")
            assert action["action"] == "run_script"
    finally:
        _restore(snap)


def test_init_orchestrator_model_repins_skill_frontmatter() -> None:
    snap = _snapshot([REVIEW_SKILL_FILE])
    try:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            _init(repo, "--orchestrator-model", "opus")
            assert "model: opus" in REVIEW_SKILL_FILE.read_text(
                encoding="utf-8")
            state = json.loads(
                (repo / ".devin" / "sec-review" / ".work" /
                 "driver-state.json").read_text(encoding="utf-8"))
            assert state["config"]["orchestrator_model_requested"] == "opus"
    finally:
        _restore(snap)

    snap = _snapshot([REVIEW_SKILL_FILE])
    try:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            _init(repo, "--orchestrator-model", "auto")
            content = REVIEW_SKILL_FILE.read_text(encoding="utf-8")
            assert "\nmodel:" not in f"\n{content.split('---')[1]}"
            state = json.loads(
                (repo / ".devin" / "sec-review" / ".work" /
                 "driver-state.json").read_text(encoding="utf-8"))
            assert state["config"]["orchestrator_model_requested"] == "auto"
    finally:
        _restore(snap)


def test_per_role_model_overrides() -> None:
    snap = _snapshot(AUTO_PROFILE_FILES)
    try:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            _init(repo, "--model-threat-model", "opus",
                  "--model-report-qa", "swe-2-medium")
            state = json.loads(
                (repo / ".devin" / "sec-review" / ".work" /
                 "driver-state.json").read_text(encoding="utf-8"))
            overrides = state["config"]["subagent_models"]
            assert overrides["threat-model-subagent"] == "opus"
            assert overrides["report-qa-subagent"] == "swe-2-medium"
            assert "discovery-subagent" not in overrides
            # Alias -> pinned -auto profile; preset name -> shipped variant;
            # unflagged roles stay on the base preset.
            assert "model: opus" in (
                PLUGIN_ROOT / "agents" /
                "threat-model-subagent-auto.md").read_text(encoding="utf-8")
            assert sec_review._agent_profile(
                state, "threat-model-subagent") == \
                "threat-model-subagent-auto"
            assert sec_review._agent_profile(
                state, "report-qa-subagent") == "report-qa-subagent-medium"
            assert sec_review._agent_profile(
                state, "discovery-subagent") == "discovery-subagent"
    finally:
        _restore(snap)


def test_per_role_flag_wins_over_subagent_model_and_auto_clears() -> None:
    snap = _snapshot(AUTO_PROFILE_FILES)
    try:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            _init(repo, "--force", "--subagent-model", "sonnet",
                  "--model-threat-model", "opus")
            assert "model: opus" in (
                PLUGIN_ROOT / "agents" /
                "threat-model-subagent-auto.md").read_text(encoding="utf-8")
            assert "model: sonnet" in (
                PLUGIN_ROOT / "agents" /
                "report-qa-subagent-auto.md").read_text(encoding="utf-8")
            # An explicit per-role 'auto' drops that role's pin.
            _init(repo, "--force", "--model-report-qa", "auto")
            content = (PLUGIN_ROOT / "agents" /
                       "report-qa-subagent-auto.md").read_text(
                           encoding="utf-8")
            assert "\nmodel:" not in f"\n{content}"
    finally:
        _restore(snap)


def test_provider_error_aborts_instead_of_recovering() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        wdir = Path(tmp) / "work"
        wdir.mkdir()
        resp = wdir / "discovery-response.txt"
        resp.write_text(
            "The Discovery subagent failed to start: no API providers are "
            "available for gpt-5-6-luna-high", encoding="utf-8")
        state = {"config": {"work_dir": str(wdir),
                            "plugin_root": str(PLUGIN_ROOT)},
                 "done": {"discovery": {"ts": "x"}}, "notes": [],
                 "retries": {}}
        missing = [wdir / "discovery-section.md"]
        action = sec_review._subagent_gate(state, "discovery", missing)
        assert action["action"] == "abort"
        assert "gpt-5-6-luna-high" in action["errors"][0]
        # A response without the signature still takes the recovery path.
        resp.write_text("subagent ran out of turns", encoding="utf-8")
        action = sec_review._subagent_gate(state, "discovery", missing)
        assert action["action"] == "run_script"
        assert "persist_subagent_output.py" in json.dumps(action)
        # No response file at all -> recovery path too.
        resp.unlink()
        action = sec_review._subagent_gate(
            {"config": {"work_dir": str(wdir),
                        "plugin_root": str(PLUGIN_ROOT)},
             "done": {"discovery": {"ts": "x"}}, "notes": [],
             "retries": {}}, "discovery", missing)
        assert action["action"] == "run_script"


def main() -> int:
    tests = (
        test_init_defaults_to_high_preset_and_accepts_alternates,
        test_each_role_resolves_to_a_preset_pinned_profile,
        test_legacy_driver_state_defaults_to_high_profile,
        test_init_subagent_model_pins_auto_profiles,
        test_init_subagent_model_conflicts_with_pinned_preset,
        test_init_orchestrator_model_repins_skill_frontmatter,
        test_per_role_model_overrides,
        test_per_role_flag_wins_over_subagent_model_and_auto_clears,
        test_provider_error_aborts_instead_of_recovering,
    )
    for test in tests:
        test()
        print(f"[PASS] {test.__name__}")
    print(f"{len(tests)}/{len(tests)} passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
