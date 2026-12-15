#!/usr/bin/env python3
"""Regression tests for the boundary + coverage hardening batch
(decisions.md §18; issues #20 remainder, #22-#24, #26, #27).

Covers:

- ``secret_mask.py`` — canonical patterns/masking; ``mask_value`` output
  shape, ``mask_text`` ``<redacted:kind>`` substitution, ``mask_jsonable``
  preserving keys/structure/IDs.
- ``scout_repo.py`` — tracked-symlink detection via git index mode 120000
  (``git update-index --cacheinfo``, so no filesystem symlink privilege is
  needed) and the never-follow read guards.
- ``findings_state.in_diff_scope`` — component-level widening via
  ``changed_components`` with anchor-rule fallback.
- ``finalize_report._detection_rollup`` — the labeled-heuristic
  tri-state over ``mitigation.recommendation`` prose.
- ``preflight._scan_target_agent_config`` — executable vs instruction
  config classification.

Usage
-----
    python tests/test_hardening_batch2.py
"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "plugin" / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import findings_state  # noqa: E402
import finalize_report  # noqa: E402
import preflight  # noqa: E402
import scout_repo  # noqa: E402
import secret_mask  # noqa: E402

PASS = []
FAIL = []


def check(name, fn):
    try:
        fn()
        PASS.append(name)
        print(f"passed: {name}")
    except Exception as exc:  # noqa: BLE001
        FAIL.append((name, exc))
        print(f"FAILED: {name}: {exc}")


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True, text=True,
    )
    assert proc.returncode == 0, f"git {' '.join(args)}: {proc.stderr}"
    return proc


# ---------------------------------------------------------------- secret_mask

def test_mask_value_long():
    out = secret_mask.mask_value("AKIAIOSFODNN7EXAMPLE")
    assert out == "AKIA...MPLE", out
    assert "AKIAIOSFODNN7EXAMPLE" not in out


def test_mask_value_short():
    assert secret_mask.mask_value("abc") == "***"
    assert secret_mask.mask_value("") == ""


def test_mask_text_redacts():
    text = 'key = "AKIAIOSFODNN7EXAMPLE" end'
    out = secret_mask.mask_text(text)
    assert "AKIAIOSFODNN7EXAMPLE" not in out
    assert "<redacted:aws_access_key_id>" in out
    assert "key = " in out  # surrounding prose preserved


def test_mask_text_ado_password_table_row():
    # D1: the value class must not eat a closing code-span backtick or a
    # table delimiter — a secrets-table row keeps its column count.
    row = ("| 4 | `.env.example:57` | `BOOTSTRAP_ADMIN_PASSWORD=ChangeMe123!` "
           "| Live-if-copied |")
    masked = secret_mask.mask_text(row)
    assert masked.count("|") == row.count("|"), masked
    assert "ChangeMe123!" not in masked
    assert "BOOTSTRAP_ADMIN_<redacted:ado_password>`" in masked

    # `|`, `<`, `>` and `` ` `` all terminate the value, so prose markup
    # around an assignment survives masking.
    assert secret_mask.mask_text("Password=abc123|next") == \
        "<redacted:ado_password>|next"
    assert secret_mask.mask_text("Pwd=abc123<b>x") == \
        "<redacted:ado_password><b>x"


def test_mask_text_idempotent():
    # D1 secondary defect: `Password=<redacted:*>` must not re-arm — masking
    # is a fixed point over its own output.
    once = secret_mask.mask_text(
        "Password=ChangeMe123! and key = \"AKIAIOSFODNN7EXAMPLE\"")
    assert "ChangeMe123!" not in once
    assert "AKIAIOSFODNN7EXAMPLE" not in once
    assert secret_mask.mask_text(once) == once

    # Matches overlapping an existing <redacted:*> span are skipped — even
    # the quoted-assignment pattern, which would otherwise consume the span
    # inside its quoted value.
    assert secret_mask.mask_text("Password=<redacted:ado_password>") == \
        "Password=<redacted:ado_password>"
    assert secret_mask.mask_text('password="<redacted:ado_password>"') == \
        'password="<redacted:ado_password>"'


def test_mask_jsonable_preserves_keys_and_ids():
    doc = {
        "id": "SR-abc123",
        "evidence": [{"reference": "src/app.py:10"}],
        "description": "leaks AKIAIOSFODNN7EXAMPLE here",
        "count": 3,
        "nested": {"token": "sk-abcdefghijklmnopqrst"},
    }
    out = secret_mask.mask_jsonable(doc)
    assert out["id"] == "SR-abc123"           # stable ID untouched
    assert out["evidence"][0]["reference"] == "src/app.py:10"
    assert out["count"] == 3
    assert "AKIAIOSFODNN7EXAMPLE" not in out["description"]
    assert "<redacted:" in out["description"]
    assert "sk-abcdefghijklmnopqrst" not in out["nested"]["token"]
    # input not mutated
    assert "AKIAIOSFODNN7EXAMPLE" in doc["description"]


def test_scout_and_history_share_patterns():
    import scan_history
    assert scout_repo.SECRET_PATTERNS is secret_mask.SECRET_PATTERNS
    assert scan_history.SECRET_PATTERNS is secret_mask.SECRET_PATTERNS
    assert len(secret_mask.SECRET_PATTERNS) == 22


# ----------------------------------------------------------------- symlinks

def test_git_tracked_symlinks_mode_120000():
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp) / "repo"
        repo.mkdir()
        _git(repo, "init", "-q", "-b", "main")
        _git(repo, "config", "user.email", "a@b.c")
        _git(repo, "config", "user.name", "t")
        (repo / "real.txt").write_text("x", encoding="utf-8")
        _git(repo, "add", "-A")
        _git(repo, "commit", "-q", "-m", "init")
        # Inject a mode-120000 index entry without needing symlink
        # privileges: the blob content is the link target text.
        blob = _git(repo, "hash-object", "-w", "--stdin",
                    input=None) if False else None
        proc = subprocess.run(
            ["git", "-C", str(repo), "hash-object", "-w", "--stdin"],
            input="../../etc/passwd", capture_output=True, text=True)
        assert proc.returncode == 0, proc.stderr
        sha = proc.stdout.strip()
        _git(repo, "update-index", "--add", "--cacheinfo",
             f"120000,{sha},escape.txt")
        _git(repo, "commit", "-q", "-m", "add symlink")
        # update-index stages without touching the working tree; simulate
        # checkout the way a symlink-less platform materialises it (the
        # blob text *is* the target path).
        (repo / "escape.txt").write_text("../../etc/passwd",
                                         encoding="utf-8")
        links = scout_repo.git_tracked_symlinks(repo)
        assert links == ["escape.txt"], links
        target = scout_repo._symlink_target(repo, "escape.txt")
        assert target == "../../etc/passwd", target


def test_is_binary_never_opens_symlink(tmp_path=None):
    # A symlink (where the platform allows creating one) must classify as
    # binary so no reader opens it. Where symlink creation is unavailable
    # (Windows without privilege), the is_symlink guard still holds for
    # real links; here we assert the predicate itself.
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        target = repo / "outside-secret.txt"
        target.write_text("hunter2", encoding="utf-8")
        link = repo / "link.txt"
        try:
            link.symlink_to(target)
        except (OSError, NotImplementedError):
            print("  (symlink creation unavailable — predicate check skipped)")
            return
        assert scout_repo.is_binary(link) is True
        assert scout_repo.read_text_lines(link) is None
        assert scout_repo.read_json_safe(link) is None
        assert scout_repo._read_text_safe(repo, "link.txt") is None


# ------------------------------------------------------------- diff scope

def _finding(component: str, ref: str = "src/unchanged.py") -> dict:
    return {
        "component": component,
        "evidence": [{"reference": ref}],
    }


def test_in_diff_scope_component_widening():
    changed_files = {"src/caller.py"}
    changed_components = {"orders api"}
    # Anchor outside the diff, but component proven changed -> in scope.
    f = _finding("Orders API", "src/sink.py")
    assert findings_state.in_diff_scope(f, changed_files, changed_components)
    # Anchor inside the diff -> in scope regardless of component.
    f2 = _finding("Billing", "src/caller.py")
    assert findings_state.in_diff_scope(f2, changed_files, changed_components)
    # Neither -> out of scope.
    f3 = _finding("Billing", "src/sink.py")
    assert not findings_state.in_diff_scope(f3, changed_files, changed_components)


def test_in_diff_scope_fallback_without_components():
    changed_files = {"src/caller.py"}
    f = _finding("Orders API", "src/sink.py")
    assert not findings_state.in_diff_scope(f, changed_files)
    assert not findings_state.in_diff_scope(f, changed_files, set())
    # Malformed/empty component normalizes to no match -> anchor rule.
    f2 = _finding("", "src/sink.py")
    assert not findings_state.in_diff_scope(f2, changed_files, changed_components={"x"})


# ------------------------------------------------------- detection roll-up

def test_detection_rollup_tri_state(tmp_path=None):
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp) / "findings.json"
        p.write_text(json.dumps({"findings": [
            {"mitigation": {"recommendation":
                "Add an audit log line and alert on tenant_mismatch events."}},
            {"mitigation": {"recommendation":
                "Pin the version. No detection surface applies — this is a "
                "build-time control with no runtime observable."}},
            {"mitigation": {"recommendation":
                "Upgrade the dependency to the patched release."}},
        ]}), encoding="utf-8")
        r = finalize_report._detection_rollup(p)
        # No finding carries the schema detection field, so all three fall
        # back to prose classification (heur_* provenance).
        assert r == {"total": 3, "schema_total": 0,
                     "schema_names_signal": 0, "schema_declares_none": 0,
                     "heur_total": 3, "heur_names_signal": 1,
                     "heur_declares_none": 1, "heur_silent": 1}, r


def test_detection_rollup_schema_field_wins():
    """A finding's detection.status is authoritative over its prose."""
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp) / "findings.json"
        p.write_text(json.dumps({"findings": [
            # prose says nothing detectable; schema says names-signal
            {"detection": {"status": "names-signal",
                           "signal": "audit.ts:88 tenant_mismatch"},
             "mitigation": {"recommendation": "Upgrade the dependency."}},
            # prose names a signal; schema declares none applicable
            {"detection": {"status": "declares-none-applicable",
                           "justification": "build-time pin"},
             "mitigation": {"recommendation":
                 "Alert on the audit log when the event fires."}},
        ]}), encoding="utf-8")
        r = finalize_report._detection_rollup(p)
        assert r["schema_total"] == 2, r
        assert r["schema_names_signal"] == 1, r
        assert r["schema_declares_none"] == 1, r
        assert r["heur_total"] == 0, r


def test_detection_rollup_unreadable():
    assert finalize_report._detection_rollup(
        Path("does-not-exist.json")) is None


# --------------------------------------------------- target agent config

def test_scan_target_agent_config_classes():
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp) / "repo"
        (repo / ".devin").mkdir(parents=True)
        (repo / ".claude").mkdir()
        (repo / ".devin" / "hooks.v1.json").write_text("{}")
        (repo / ".devin" / "mcp_config.json").write_text("{}")
        (repo / ".claude" / "settings.json").write_text("{}")
        (repo / "AGENTS.md").write_text("instructions")
        (repo / ".devin" / "rules").mkdir()
        ex, ins = preflight._scan_target_agent_config(repo)
        assert ".devin\\hooks.v1.json" in ex or ".devin/hooks.v1.json" in ex
        assert any("mcp_config" in p for p in ex)
        assert any("settings.json" in p for p in ex)
        assert any("AGENTS.md" in p for p in ins)
        assert any("rules" in p for p in ins)


def test_scan_target_agent_config_clean_repo():
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp) / "repo"
        repo.mkdir()
        (repo / "src").mkdir()
        (repo / "src" / "a.py").write_text("x")
        ex, ins = preflight._scan_target_agent_config(repo)
        assert ex == [] and ins == [], (ex, ins)


# -------------------------------------------------------------------- main

def main() -> int:
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        check(t.__name__, t)
    print(f"\n{len(PASS)} passed, {len(FAIL)} failed")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
