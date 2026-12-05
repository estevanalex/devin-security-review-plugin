#!/usr/bin/env python3
"""Regression test for tools/build_release.py release packaging.

Exercises the development-only packaging command through its subprocess CLI
against synthetic repository fixtures. The real repository does not yet carry
release license files, so these fixtures prove both the success contract and
the release-identity failure modes without performing a real release bump.

Usage
-----
    python tests/test_build_release.py

Exit codes
----------
0   all assertions passed
1   an assertion or subprocess invocation failed
"""

import hashlib
import json
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
BUILD_RELEASE = REPO_ROOT / "tools" / "build_release.py"
VERSION = "1.2.3"
TAG = f"v{VERSION}"
ZIP_NAME = f"security-architecture-review-v{VERSION}.zip"
LICENSE_TEXT = "Synthetic MIT license text\n"


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def _skill(version: str = VERSION) -> str:
    return (
        "---\n"
        "name: synthetic\n"
        f"version: \"{version}\"\n"
        "description: synthetic fixture skill\n"
        "---\n"
        "# Synthetic skill\n"
    )


def _make_repo(root: Path) -> Path:
    """Create the minimum synthetic release tree accepted by the contract."""
    repo = root / "repo"
    _write(
        repo / "plugin" / ".devin-plugin" / "plugin.json",
        json.dumps(
            {
                "name": "security-architecture-review",
                "version": VERSION,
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
        f"| Plugin | `security-architecture-review` | {VERSION} |\n",
    )
    _write(repo / "plugin" / "LICENSE", LICENSE_TEXT)
    _write(repo / "plugin" / "scripts" / "runtime.py", "print('runtime')\n")
    _write(repo / "plugin" / "docs" / "guide.md", "# Shipped guide\n")
    _write(repo / "LICENSE", LICENSE_TEXT)
    _write(
        repo / "CHANGELOG.md",
        "# Changelog\n\n"
        f"## {TAG} - synthetic release\n\n"
        "- Synthetic change.\n",
    )
    _write(
        repo / "docs" / "releases" / f"{TAG}.md",
        f"# {TAG}\n\nSynthetic release notes.\n",
    )

    # Development-only root content must never enter the plugin zip.
    _write(repo / "tools" / "dev_only.py", "print('dev only')\n")
    _write(repo / "tests" / "test_dev_only.py", "print('dev only')\n")
    _write(repo / "AGENTS.md", "development only\n")
    _write(repo / "decisions.md", "development only\n")
    _write(repo / "security-architecture-review-plugin-requirements.md", "development only\n")
    return repo


def _run(repo: Path, output_dir: Path, version: str = VERSION) -> subprocess.CompletedProcess:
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


def _diagnostics(proc: subprocess.CompletedProcess) -> str:
    return proc.stdout + proc.stderr


def main() -> int:
    failures = []

    def check(name: str, cond: bool, detail: str = ""):
        if not cond:
            failures.append(f"{name}: {detail}")

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        repo = _make_repo(tmp)

        # --- valid synthetic release: zip, checksum, contents, boundary ---
        out = tmp / "dist"
        proc = _run(repo, out)
        check("valid-rc", proc.returncode == 0,
              f"rc={proc.returncode} stdout={proc.stdout!r} stderr={proc.stderr!r}")
        zip_path = out / ZIP_NAME
        checksum_path = out / f"{ZIP_NAME}.sha256"
        check("zip-exists", zip_path.is_file(), f"missing {zip_path}")
        check("checksum-exists", checksum_path.is_file(), f"missing {checksum_path}")

        if zip_path.is_file():
            with zipfile.ZipFile(zip_path) as zf:
                names = zf.namelist()
                check("manifest-at-root", ".devin-plugin/plugin.json" in names, repr(names))
                check("hidden-metadata-present", ".devin-plugin/plugin.json" in names, repr(names))
                check("plugin-readme-present", "README.md" in names, repr(names))
                check("plugin-docs-present", "docs/guide.md" in names, repr(names))
                check("license-present", "LICENSE" in names, repr(names))
                check("license-content",
                      zf.read("LICENSE").decode("utf-8") == LICENSE_TEXT
                      if "LICENSE" in names else False)
                check("sorted-entries", names == sorted(names), repr(names))
                check("no-plugin-prefix", not any(name.startswith("plugin/") for name in names), repr(names))
                check("no-dev-tools", not any(name.startswith("tools/") for name in names), repr(names))
                check("no-dev-tests", not any(name.startswith("tests/") for name in names), repr(names))
                check("no-dev-root-docs", "AGENTS.md" not in names and "decisions.md" not in names, repr(names))
                check("no-release-notes", not any(name.startswith("docs/releases/") for name in names), repr(names))
                check("normalized-times",
                      all(info.date_time == (1980, 1, 1, 0, 0, 0) for info in zf.infolist()),
                      repr([info.date_time for info in zf.infolist()]))

        if zip_path.is_file() and checksum_path.is_file():
            digest = hashlib.sha256(zip_path.read_bytes()).hexdigest()
            checksum_text = checksum_path.read_text(encoding="utf-8")
            check("checksum-format",
                  checksum_text == f"{digest}  {ZIP_NAME}\n",
                  repr(checksum_text))

        # --- deterministic bytes across repeated builds over unchanged input ---
        out_again = tmp / "dist-again"
        proc_again = _run(repo, out_again)
        check("repeat-rc", proc_again.returncode == 0,
              f"rc={proc_again.returncode} stderr={proc_again.stderr!r}")
        zip_again = out_again / ZIP_NAME
        if zip_path.is_file() and zip_again.is_file():
            check("deterministic-zip", zip_path.read_bytes() == zip_again.read_bytes())
        if checksum_path.is_file() and (out_again / f"{ZIP_NAME}.sha256").is_file():
            check("deterministic-checksum",
                  checksum_path.read_bytes() == (out_again / f"{ZIP_NAME}.sha256").read_bytes())

        # --- version/manifest disagreement fails before writing artifacts ---
        bad_out = tmp / "bad-out"
        proc = _run(repo, bad_out, version="9.9.9")
        bad_diag = _diagnostics(proc)
        check("manifest-mismatch-rc", proc.returncode != 0,
              f"rc={proc.returncode}")
        check("manifest-mismatch-diagnostic",
              "manifest" in bad_diag.lower() and "9.9.9" in bad_diag and VERSION in bad_diag,
              bad_diag)
        check("manifest-mismatch-no-zip", not (bad_out / ZIP_NAME).exists())

        # --- malformed versions, prereleases, and tag names are unsupported ---
        for malformed in ("1.2", "1.2.3.4", "1.02.3", "1.2.3-rc.1", TAG):
            malformed_out = tmp / f"malformed-{malformed.replace('.', '-').replace('/', '-')}"
            proc = _run(repo, malformed_out, version=malformed)
            diag = _diagnostics(proc)
            check(f"malformed-{malformed}-rc", proc.returncode != 0,
                  f"rc={proc.returncode}")
            check(f"malformed-{malformed}-diagnostic",
                  "semantic version" in diag.lower() or "x.y.z" in diag.lower(),
                  diag)

        # --- skill version mismatch fails and names the skill ---
        skill_repo = _make_repo(tmp / "skill-mismatch-case")
        skill_path = skill_repo / "plugin" / "skills" / "discovery" / "SKILL.md"
        skill_path.write_text(_skill(version="0.0.1"), encoding="utf-8", newline="\n")
        proc = _run(skill_repo, tmp / "skill-out")
        diag = _diagnostics(proc)
        check("skill-mismatch-rc", proc.returncode != 0, f"rc={proc.returncode}")
        check("skill-mismatch-diagnostic",
              "skill" in diag.lower() and "discovery" in diag and "0.0.1" in diag,
              diag)

        # --- user-facing plugin README version identity is enforced ---
        readme_repo = _make_repo(tmp / "readme-mismatch-case")
        readme = readme_repo / "plugin" / "README.md"
        readme.write_text(readme.read_text(encoding="utf-8").replace(VERSION, "0.0.1"), encoding="utf-8", newline="\n")
        proc = _run(readme_repo, tmp / "readme-out")
        diag = _diagnostics(proc)
        check("readme-mismatch-rc", proc.returncode != 0, f"rc={proc.returncode}")
        check("readme-mismatch-diagnostic",
              "user-facing" in diag.lower() or "readme" in diag.lower(),
              diag)

        # --- missing or wrong top-level changelog identity fails ---
        changelog_repo = _make_repo(tmp / "changelog-mismatch-case")
        changelog = changelog_repo / "CHANGELOG.md"
        changelog.write_text("# Changelog\n\n## v0.0.1 - wrong release\n", encoding="utf-8", newline="\n")
        proc = _run(changelog_repo, tmp / "changelog-out")
        diag = _diagnostics(proc)
        check("changelog-mismatch-rc", proc.returncode != 0, f"rc={proc.returncode}")
        check("changelog-mismatch-diagnostic",
              "changelog" in diag.lower() and TAG in diag and "v0.0.1" in diag,
              diag)

        missing_changelog_repo = _make_repo(tmp / "missing-changelog-case")
        (missing_changelog_repo / "CHANGELOG.md").unlink()
        proc = _run(missing_changelog_repo, tmp / "missing-changelog-out")
        diag = _diagnostics(proc)
        check("changelog-missing-rc", proc.returncode != 0, f"rc={proc.returncode}")
        check("changelog-missing-diagnostic", "changelog" in diag.lower(), diag)

        # --- versioned release notes must exist ---
        notes_repo = _make_repo(tmp / "missing-notes-case")
        (notes_repo / "docs" / "releases" / f"{TAG}.md").unlink()
        proc = _run(notes_repo, tmp / "notes-out")
        diag = _diagnostics(proc)
        check("notes-missing-rc", proc.returncode != 0, f"rc={proc.returncode}")
        check("notes-missing-diagnostic",
              "release notes" in diag.lower() and f"docs/releases/{TAG}.md" in diag.replace("\\", "/"),
              diag)

        # --- root/package license files must exist and stay byte-identical ---
        missing_license_repo = _make_repo(tmp / "missing-license-case")
        (missing_license_repo / "plugin" / "LICENSE").unlink()
        proc = _run(missing_license_repo, tmp / "license-out")
        diag = _diagnostics(proc)
        check("license-missing-rc", proc.returncode != 0, f"rc={proc.returncode}")
        check("license-missing-diagnostic",
              "license" in diag.lower() and "plugin/LICENSE" in diag.replace("\\", "/"),
              diag)

        mismatched_license_repo = _make_repo(tmp / "mismatched-license-case")
        _write(mismatched_license_repo / "plugin" / "LICENSE", "different license text\n")
        proc = _run(mismatched_license_repo, tmp / "license-mismatch-out")
        diag = _diagnostics(proc)
        check("license-mismatch-rc", proc.returncode != 0, f"rc={proc.returncode}")
        check("license-mismatch-diagnostic",
              "license" in diag.lower() and ("byte-identical" in diag.lower() or "match" in diag.lower()),
              diag)

    if failures:
        print("FAILURES:")
        for failure in failures:
            print(f"  - {failure}")
        return 1
    print("test_build_release.py: all assertions passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
