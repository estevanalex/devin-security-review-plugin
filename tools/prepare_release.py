#!/usr/bin/env python3
"""Prepare the deterministic portion of a governed release unit.

This is development-only repository maintenance tooling, like
tools/build_release.py; it never ships with an installed plugin.

Command
-------
    python tools/prepare_release.py --version X.Y.Z

``--repo-root`` is accepted for tests and unusual checkouts; normal use relies
on the default repository root derived from this file's location.

The script performs every mechanical release-prep edit required by
docs/release-operations.md, then re-runs the build_release.py identity
validators so a prep failure surfaces before the release PR is opened:

- ``plugin/.devin-plugin/plugin.json`` version field
- every ``plugin/skills/*/SKILL.md`` frontmatter ``version`` field
- the ``plugin/README.md`` version table row
- the ``**Status:**`` line in ``security-architecture-review-plugin-requirements.md``
- license presence and byte-equality of ``LICENSE`` / ``plugin/LICENSE``
  (license text is authored content and is never generated)

The two authored artifacts are scaffolded only when absent:

- the top-level ``## vX.Y.Z`` ``CHANGELOG.md`` entry
- ``docs/releases/vX.Y.Z.md`` release notes

Scaffold text carries ``TODO(release)`` markers, which build_release.py
rejects at publish time — a merged scaffold can never ship. The maintainer
replaces them in the release PR that the prepare-release workflow opens;
automation does not invent release notes or titles.
"""

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_release  # noqa: E402

SEMVER_RE = build_release.SEMVER_RE
CHANGELOG_VERSION_RE = build_release.CHANGELOG_VERSION_RE
SCAFFOLD_MARKER = build_release.SCAFFOLD_MARKER

MANIFEST_REL = Path("plugin") / ".devin-plugin" / "plugin.json"
REQUIREMENTS_REL = "security-architecture-review-plugin-requirements.md"


def parse_args(argv=None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Perform the deterministic edits for a governed release unit."
    )
    parser.add_argument(
        "--version",
        required=True,
        help="intended semantic version in bare X.Y.Z form (no v prefix or prerelease)",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="repository root to edit (default: parent of tools/)",
    )
    return parser.parse_args(argv)


def _read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _write_text(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8", newline="\n")


def _version_tuple(version: str) -> tuple:
    return tuple(int(part) for part in version.split("."))


def _bump_manifest(repo_root: Path, version: str, updated: list, errors: list) -> None:
    manifest_path = repo_root / MANIFEST_REL
    if not manifest_path.is_file():
        errors.append(f"plugin manifest missing: {MANIFEST_REL.as_posix()}")
        return
    try:
        text = _read_text(manifest_path)
        manifest = json.loads(text)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        errors.append(f"plugin manifest {MANIFEST_REL.as_posix()} is not readable JSON: {exc}")
        return

    current = str(manifest.get("version", ""))
    if current == version:
        return
    if SEMVER_RE.fullmatch(current) and _version_tuple(version) < _version_tuple(current):
        errors.append(
            f"intended version {version} is older than the manifest version {current}; "
            "releases only move forward"
        )
        return

    new_text, count = re.subn(
        r'("version"\s*:\s*")[^"]*(")', rf"\g<1>{version}\g<2>", text, count=1
    )
    if count != 1:
        errors.append(f"could not rewrite version field in {MANIFEST_REL.as_posix()}")
        return
    _write_text(manifest_path, new_text)
    updated.append(MANIFEST_REL.as_posix())


def _bump_skills(repo_root: Path, version: str, updated: list, errors: list) -> None:
    skills_dir = repo_root / "plugin" / "skills"
    skill_files = sorted(skills_dir.glob("*/SKILL.md")) if skills_dir.is_dir() else []
    if not skill_files:
        errors.append("no skill version inputs found: plugin/skills/*/SKILL.md")
        return
    bumped = []
    for skill_file in skill_files:
        try:
            text = _read_text(skill_file)
        except (OSError, UnicodeDecodeError) as exc:
            errors.append(f"skill {skill_file.parent.name!r} SKILL.md is not readable: {exc}")
            continue
        frontmatter = re.match(r"^---\s*\n(.*?)\n---", text, re.DOTALL)
        if not frontmatter or not build_release.FRONTMATTER_VERSION_RE.search(frontmatter.group(1)):
            errors.append(f"skill {skill_file.parent.name!r} has no frontmatter version field")
            continue
        match = build_release.FRONTMATTER_VERSION_RE.search(frontmatter.group(1))
        if match.group(1).strip() == version:
            continue
        new_frontmatter = build_release.FRONTMATTER_VERSION_RE.sub(
            lambda m: m.group(0).replace(m.group(1), version, 1),
            frontmatter.group(1),
            count=1,
        )
        _write_text(
            skill_file,
            text[: frontmatter.start(1)] + new_frontmatter + text[frontmatter.end(1):],
        )
        bumped.append(skill_file.parent.name)
    if bumped:
        updated.append(f"plugin/skills/*/SKILL.md ({', '.join(bumped)})")


def _bump_readme(repo_root: Path, version: str, plugin_name: str, updated: list, errors: list) -> None:
    readme_path = repo_root / "plugin" / "README.md"
    if not readme_path.is_file():
        errors.append("user-facing version reference missing: plugin/README.md")
        return
    try:
        text = _read_text(readme_path)
    except (OSError, UnicodeDecodeError) as exc:
        errors.append(f"user-facing plugin/README.md is not readable: {exc}")
        return
    pattern = re.compile(rf"({re.escape(plugin_name)}[^\n]*?\|\s*v?)\d+\.\d+\.\d+")
    new_text, count = pattern.subn(rf"\g<1>{version}", text)
    if count == 0:
        errors.append(
            f"plugin/README.md has no version table row for {plugin_name!r} to update"
        )
        return
    if new_text != text:
        _write_text(readme_path, new_text)
        updated.append("plugin/README.md")


def _bump_requirements(repo_root: Path, version: str, updated: list, errors: list) -> None:
    requirements_path = repo_root / REQUIREMENTS_REL
    if not requirements_path.is_file():
        errors.append(f"requirements document missing: {REQUIREMENTS_REL}")
        return
    try:
        text = _read_text(requirements_path)
    except (OSError, UnicodeDecodeError) as exc:
        errors.append(f"requirements document {REQUIREMENTS_REL} is not readable: {exc}")
        return
    pattern = re.compile(r"(?m)^(\*\*Status:\*\*\s*v)\d+\.\d+\.\d+")
    new_text, count = pattern.subn(rf"\g<1>{version}", text, count=1)
    if count == 0:
        errors.append(f"{REQUIREMENTS_REL} has no **Status:** version line to update")
        return
    if new_text != text:
        _write_text(requirements_path, new_text)
        updated.append(REQUIREMENTS_REL)


def _check_licenses(repo_root: Path, errors: list) -> None:
    # License text is authored content; the license transition is a maintainer
    # decision. The script only verifies the files build_release.py requires.
    license_errors = []
    build_release._validate_license_files(repo_root, license_errors)
    if license_errors:
        errors.extend(license_errors)


def _ensure_changelog(repo_root: Path, version: str, updated: list, scaffolded: list, errors: list) -> None:
    changelog_path = repo_root / "CHANGELOG.md"
    if not changelog_path.is_file():
        errors.append("changelog missing: CHANGELOG.md")
        return
    try:
        text = _read_text(changelog_path)
    except (OSError, UnicodeDecodeError) as exc:
        errors.append(f"changelog CHANGELOG.md is not readable: {exc}")
        return

    lines = text.splitlines(keepends=True)
    first_entry = next((i for i, line in enumerate(lines) if line.startswith("## ")), None)
    if first_entry is not None:
        match = CHANGELOG_VERSION_RE.match(lines[first_entry])
        if match and match.group(1) == version:
            return  # authored entry already exists; never clobber it

    scaffold = (
        f"## v{version} — {SCAFFOLD_MARKER}: release title\n\n"
        f"<!-- {SCAFFOLD_MARKER}: maintainer-authored summary. Replace this entry "
        "with the curated changelog prose before merging the release PR. -->\n\n"
        f"- {SCAFFOLD_MARKER}: headline change.\n\n"
    )
    insert_at = first_entry if first_entry is not None else len(lines)
    lines[insert_at:insert_at] = [scaffold]
    _write_text(changelog_path, "".join(lines))
    scaffolded.append("CHANGELOG.md")


def _ensure_release_notes(repo_root: Path, version: str, scaffolded: list) -> None:
    notes_path = repo_root / "docs" / "releases" / f"v{version}.md"
    if notes_path.is_file():
        return  # authored notes already exist; never clobber them
    notes_path.parent.mkdir(parents=True, exist_ok=True)
    _write_text(
        notes_path,
        f"# v{version} — Security Architecture Review & Threat Modeling\n\n"
        f"<!-- {SCAFFOLD_MARKER}: maintainer-authored release notes. This file is\n"
        "     used verbatim as the GitHub Release body — replace the scaffold\n"
        "     before merging the release PR. -->\n\n"
        "## Highlights\n\n"
        f"- {SCAFFOLD_MARKER}: headline change.\n\n"
        "## Install\n\n"
        "```bash\n"
        'devin plugins install "https://github.com/estevanalex/devin-security-review-plugin#plugin"\n'
        "```\n",
    )
    scaffolded.append(f"docs/releases/v{version}.md")


def prepare_release(repo_root: Path, version: str) -> int:
    updated: list = []
    scaffolded: list = []
    errors: list = []

    _bump_manifest(repo_root, version, updated, errors)
    _bump_skills(repo_root, version, updated, errors)
    _bump_readme(repo_root, version, build_release.EXPECTED_PLUGIN_NAME, updated, errors)
    _bump_requirements(repo_root, version, updated, errors)
    _check_licenses(repo_root, errors)
    _ensure_changelog(repo_root, version, updated, scaffolded, errors)
    _ensure_release_notes(repo_root, version, scaffolded)

    if errors:
        print("release preparation failed:", file=sys.stderr)
        for error in errors:
            print(f"  - {error}", file=sys.stderr)
        return 1

    identity_errors, _ = build_release.validate_release_identity(
        repo_root, version, allow_scaffolds=True
    )
    if identity_errors:
        print("release identity validation failed after preparation:", file=sys.stderr)
        for error in identity_errors:
            print(f"  - {error}", file=sys.stderr)
        return 1

    print(f"prepared release unit v{version}")
    for path in updated:
        print(f"  updated: {path}")
    for path in scaffolded:
        print(f"  scaffolded (replace {SCAFFOLD_MARKER} text before merging): {path}")
    if not updated and not scaffolded:
        print("  no changes — release unit already fully prepared")
    return 0


def main(argv=None) -> int:
    args = parse_args(argv)
    if not SEMVER_RE.fullmatch(args.version):
        print(
            f"error: --version {args.version!r} must be a semantic version in X.Y.Z "
            "form; tag names (vX.Y.Z), prereleases, build metadata, partial versions, "
            "and leading-zero components are unsupported",
            file=sys.stderr,
        )
        return 2

    repo_root = args.repo_root.resolve()
    if not (repo_root / "plugin").is_dir():
        print(f"error: plugin directory missing under repository root: {repo_root}", file=sys.stderr)
        return 1
    return prepare_release(repo_root, args.version)


if __name__ == "__main__":
    sys.exit(main())
