#!/usr/bin/env python3
"""Regression test for tools/prepare_release.py release preparation.

Exercises the development-only preparation command through its subprocess CLI
against synthetic repository fixtures: version propagation, scaffolded
authored files, idempotent re-runs, and the fail modes (regressing version,
missing licenses, malformed input). Also proves the build_release.py scaffold
guard: scaffolded files validate during prep but are rejected at publish time.

Usage
-----
    python tests/test_prepare_release.py

Exit codes
----------
0   all assertions passed
1   an assertion or subprocess invocation failed
"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PREPARE_RELEASE = REPO_ROOT / "tools" / "prepare_release.py"
BUILD_RELEASE = REPO_ROOT / "tools" / "build_release.py"
CURRENT = "1.2.3"
VERSION = "1.3.0"
TAG = f"v{VERSION}"
LICENSE_TEXT = "Synthetic MIT license text\n"


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def _skill(version: str = CURRENT) -> str:
    return (
        "---\n"
        "name: synthetic\n"
        f"version: \"{version}\"\n"
        "description: synthetic fixture skill\n"
        "---\n"
        "# Synthetic skill\n"
    )


def _make_repo(root: Path) -> Path:
    """Minimum synthetic tree for prepare_release at CURRENT -> VERSION."""
    repo = root / "repo"
    _write(
        repo / "plugin" / ".devin-plugin" / "plugin.json",
        json.dumps(
            {
                "name": "security-architecture-review",
                "version": CURRENT,
                "description": "synthetic fixture",
            },
            indent=2,
        )
        + "\n",
    )
    _write(repo / "plugin" / "skills" / "review" / "SKILL.md", _skill())
    _write(repo / "plugin" / "skills" / "discovery" / "SKILL.md", _skill())
    _write(
        repo / "plugin" / "README.md",
        "# Synthetic plugin\n\n"
        "| | | |\n"
        "|---|---|---|\n"
        f"| Plugin | `security-architecture-review` | {CURRENT} |\n",
    )
    _write(repo / "plugin" / "LICENSE", LICENSE_TEXT)
    _write(repo / "LICENSE", LICENSE_TEXT)
    _write(
        repo / "CHANGELOG.md",
        "# Changelog\n\n"
        f"## v{CURRENT} - synthetic prior release\n\n"
        "- Synthetic change.\n",
    )
    _write(
        repo / "security-architecture-review-plugin-requirements.md",
        f"# Requirements\n\n**Status:** v{CURRENT}. Synthetic requirements.\n",
    )
    return repo


def _run(repo: Path, version: str = VERSION, script: Path = PREPARE_RELEASE, extra=()) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(script), "--repo-root", str(repo), "--version", version, *extra],
        capture_output=True,
        text=True,
    )


def _build(repo: Path, output_dir: Path, version: str = VERSION) -> subprocess.CompletedProcess:
    return subprocess.run(
        [
            sys.executable,
            str(BUILD_RELEASE),
            "--repo-root",
            str(repo),
            "--version",
            version,
            "--output-dir",
            str(output_dir),
        ],
        capture_output=True,
        text=True,
    )


def _diag(proc: subprocess.CompletedProcess) -> str:
    return proc.stdout + proc.stderr


def main() -> int:
    failures = []

    def check(name: str, cond: bool, detail: str = ""):
        if not cond:
            failures.append(f"{name}: {detail}")

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        repo = _make_repo(tmp)

        # --- happy path: versions propagate, authored files scaffold ---
        proc = _run(repo)
        diag = _diag(proc)
        check("prep-rc", proc.returncode == 0, f"rc={proc.returncode} {diag}")
        manifest = json.loads((repo / "plugin" / ".devin-plugin" / "plugin.json").read_text())
        check("manifest-bumped", manifest["version"] == VERSION, repr(manifest["version"]))
        check(
            "skill-bumped",
            f'version: "{VERSION}"' in (repo / "plugin" / "skills" / "review" / "SKILL.md").read_text()
            and f'version: "{VERSION}"' in (repo / "plugin" / "skills" / "discovery" / "SKILL.md").read_text(),
        )
        check(
            "readme-bumped",
            f"| {VERSION} |" in (repo / "plugin" / "README.md").read_text(),
        )
        check(
            "requirements-bumped",
            f"**Status:** v{VERSION}" in (repo / "security-architecture-review-plugin-requirements.md").read_text(),
        )
        changelog = (repo / "CHANGELOG.md").read_text()
        first_entry = next(l for l in changelog.splitlines() if l.startswith("## "))
        check("changelog-scaffold", first_entry.startswith(f"## v{VERSION}"), first_entry)
        check("changelog-marker", "TODO(release)" in changelog)
        check(
            "changelog-prior-preserved",
            f"## v{CURRENT}" in changelog,
        )
        notes = repo / "docs" / "releases" / f"{TAG}.md"
        check("notes-scaffolded", notes.is_file() and "TODO(release)" in notes.read_text())

        # --- scaffold markers pass prep identity but fail publish validation ---
        build_proc = _build(repo, tmp / "dist")
        build_diag = _diag(build_proc)
        check("publish-rejects-scaffolds", build_proc.returncode != 0, f"rc={build_proc.returncode}")
        check(
            "publish-diagnostic-names-marker",
            "TODO(release)" in build_diag and "scaffold" in build_diag.lower(),
            build_diag,
        )
        check("no-zip-written", not (tmp / "dist" / f"security-architecture-review-{TAG}.zip").exists())

        # --- authored replacements satisfy the publish contract ---
        changelog_text = (repo / "CHANGELOG.md").read_text()
        (repo / "CHANGELOG.md").write_text(
            changelog_text
            .replace("TODO(release): release title", "authored title")
            .replace(
                "<!-- TODO(release): maintainer-authored summary. Replace this entry with the curated changelog prose before merging the release PR. -->",
                "Authored summary.",
            )
            .replace("- TODO(release): headline change.", "- Authored change."),
            encoding="utf-8",
        )
        notes.write_text(notes.read_text().split("<!--")[0] + "## Highlights\n\n- Authored change.\n", encoding="utf-8")
        build_proc = _build(repo, tmp / "dist-authored")
        check("authored-build-rc", build_proc.returncode == 0, _diag(build_proc))

        # --- idempotent: a second run changes nothing and reports no scaffold ---
        proc = _run(repo)
        diag = _diag(proc)
        check("rerun-rc", proc.returncode == 0, f"rc={proc.returncode} {diag}")
        check("rerun-no-scaffold", "scaffolded" not in diag, diag)

        # --- regressing to an older version is rejected ---
        old_repo = _make_repo(tmp / "old-version-case")
        proc = _run(old_repo, version="1.0.0")
        diag = _diag(proc)
        check("older-version-rc", proc.returncode != 0, f"rc={proc.returncode}")
        check("older-version-diagnostic", "older" in diag.lower() and "1.0.0" in diag, diag)
        old_manifest = json.loads((old_repo / "plugin" / ".devin-plugin" / "plugin.json").read_text())
        check("older-version-untouched", old_manifest["version"] == CURRENT)

        # --- malformed versions are rejected like build_release.py ---
        for malformed in ("1.2", "1.2.3.4", "1.02.3", "1.2.3-rc.1", TAG):
            proc = _run(repo, version=malformed)
            check(f"malformed-{malformed}-rc", proc.returncode != 0, f"rc={proc.returncode}")
            check(
                f"malformed-{malformed}-diagnostic",
                "semantic version" in _diag(proc).lower(),
                _diag(proc),
            )

        # --- missing license files are reported, never generated ---
        nolicense_repo = _make_repo(tmp / "no-license-case")
        (nolicense_repo / "plugin" / "LICENSE").unlink()
        proc = _run(nolicense_repo)
        diag = _diag(proc)
        check("license-missing-rc", proc.returncode != 0, f"rc={proc.returncode}")
        check("license-missing-diagnostic", "license" in diag.lower(), diag)
        check("license-not-generated", not (nolicense_repo / "plugin" / "LICENSE").exists())

        # --- existing authored notes/changelog entries are never clobbered ---
        authored_repo = _make_repo(tmp / "authored-case")
        authored_repo.joinpath("CHANGELOG.md").write_text(
            "# Changelog\n\n"
            f"## {TAG} - authored release\n\n"
            "- Authored change.\n\n"
            f"## v{CURRENT} - synthetic prior release\n\n"
            "- Synthetic change.\n",
            encoding="utf-8",
        )
        _write(authored_repo / "docs" / "releases" / f"{TAG}.md", f"# {TAG}\n\nAuthored notes.\n")
        proc = _run(authored_repo)
        diag = _diag(proc)
        check("authored-rc", proc.returncode == 0, f"rc={proc.returncode} {diag}")
        check("authored-changelog-kept", "authored release" in authored_repo.joinpath("CHANGELOG.md").read_text())
        check("authored-notes-kept", "Authored notes." in authored_repo.joinpath("docs", "releases", f"{TAG}.md").read_text())
        check("authored-no-scaffold", "scaffolded" not in diag, diag)

    if failures:
        print("FAILURES:")
        for failure in failures:
            print(f"  - {failure}")
        return 1
    print("test_prepare_release.py: all assertions passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
