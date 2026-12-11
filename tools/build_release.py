#!/usr/bin/env python3
"""Validate and build a deterministic plugin release zip and checksum.

This is development-only repository maintenance tooling. It deliberately lives
in tools/ rather than plugin/ so packaging machinery never ships with an
installed plugin.

Command
-------
    python tools/build_release.py --version X.Y.Z --output-dir dist

``--repo-root`` is accepted for tests and unusual checkouts; normal use relies
on the default repository root derived from this file's location. The command
performs all release-identity validation before writing artifacts. It produces
``security-architecture-review-vX.Y.Z.zip`` and the sibling
``security-architecture-review-vX.Y.Z.zip.sha256`` checksum file.

Only semantic versions in bare ``X.Y.Z`` form are supported. Tag names
(``vX.Y.Z``), prereleases, build metadata, and partial versions are rejected so
an accidental dispatch input cannot create a mismatched release.
"""

import argparse
import hashlib
import json
import re
import sys
import zipfile
from pathlib import Path

EXPECTED_PLUGIN_NAME = "security-architecture-review"
SEMVER_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
CHANGELOG_VERSION_RE = re.compile(r"^##\s+v(\d+\.\d+\.\d+)(?=\s|$)")
FRONTMATTER_VERSION_RE = re.compile(
    r"(?m)^version:\s*[\"']?([^\s\"']+)[\"']?\s*(?:#.*)?$"
)
ZIP_TIMESTAMP = (1980, 1, 1, 0, 0, 0)
# prepare_release.py scaffolds the authored release files with this marker;
# publishing must reject it so a placeholder can never ship as release evidence.
SCAFFOLD_MARKER = "TODO(release)"


def parse_args(argv=None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Validate release identity and build the deterministic plugin zip/checksum."
    )
    parser.add_argument(
        "--version",
        required=True,
        help="intended semantic version in bare X.Y.Z form (no v prefix or prerelease)",
    )
    parser.add_argument(
        "--output-dir",
        required=True,
        type=Path,
        help="directory that receives the release zip and .zip.sha256 checksum",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="repository root to package (default: parent of tools/)",
    )
    return parser.parse_args(argv)


def _rel(path: Path, root: Path) -> str:
    return path.relative_to(root).as_posix()


def _read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _validate_manifest(repo_root: Path, version: str, errors: list) -> str:
    manifest_path = repo_root / "plugin" / ".devin-plugin" / "plugin.json"
    if not manifest_path.is_file():
        errors.append("plugin manifest missing: plugin/.devin-plugin/plugin.json")
        return EXPECTED_PLUGIN_NAME

    try:
        manifest = json.loads(_read_text(manifest_path))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        errors.append(f"plugin manifest plugin/.devin-plugin/plugin.json is not readable JSON: {exc}")
        return EXPECTED_PLUGIN_NAME

    plugin_name = manifest.get("name")
    if plugin_name != EXPECTED_PLUGIN_NAME:
        errors.append(
            f"plugin manifest name {plugin_name!r} does not match expected "
            f"{EXPECTED_PLUGIN_NAME!r}"
        )
        plugin_name = EXPECTED_PLUGIN_NAME

    manifest_version = str(manifest.get("version", ""))
    if manifest_version != version:
        errors.append(
            f"plugin manifest version {manifest_version or '<missing>'} does not match "
            f"intended version {version}"
        )
    return str(plugin_name)


def _validate_skill_versions(repo_root: Path, version: str, errors: list) -> None:
    skills_dir = repo_root / "plugin" / "skills"
    if not skills_dir.is_dir():
        errors.append("skill directory missing: plugin/skills")
        return

    skill_files = sorted(skills_dir.glob("*/SKILL.md"))
    if not skill_files:
        errors.append("no skill version inputs found: plugin/skills/*/SKILL.md")
        return

    for skill_file in skill_files:
        skill_name = skill_file.parent.name
        try:
            text = _read_text(skill_file)
        except (OSError, UnicodeDecodeError) as exc:
            errors.append(f"skill {skill_name!r} SKILL.md is not readable: {exc}")
            continue

        frontmatter = re.match(r"^---\s*\n(.*?)\n---", text, re.DOTALL)
        if not frontmatter:
            errors.append(f"skill {skill_name!r} has no YAML frontmatter version field")
            continue
        match = FRONTMATTER_VERSION_RE.search(frontmatter.group(1))
        if not match:
            errors.append(f"skill {skill_name!r} has no version field")
            continue
        skill_version = match.group(1).strip()
        if skill_version != version:
            errors.append(
                f"skill {skill_name!r} version {skill_version} does not match "
                f"intended version {version}"
            )


def _validate_user_facing_versions(repo_root: Path, version: str, plugin_name: str, errors: list) -> None:
    readme_path = repo_root / "plugin" / "README.md"
    if not readme_path.is_file():
        errors.append("user-facing version reference missing: plugin/README.md")
        return
    try:
        text = _read_text(readme_path)
    except (OSError, UnicodeDecodeError) as exc:
        errors.append(f"user-facing plugin/README.md is not readable: {exc}")
        return

    found = []
    table_reference = re.compile(
        rf"{re.escape(plugin_name)}[^\n]*?\|\s*v?(\d+\.\d+\.\d+)"
    )
    found.extend(match.group(1) for match in table_reference.finditer(text))

    # Historical README releases also carried a parenthesized sec-review version
    # reference. Keep validating that form when present so old documentation
    # cannot drift if it is reintroduced.
    sec_review_reference = re.compile(r"sec-review/[^\n]*?\(v(\d+\.\d+\.\d+)\)")
    found.extend(match.group(1) for match in sec_review_reference.finditer(text))

    if not found:
        errors.append(
            "user-facing version reference missing: plugin/README.md does not "
            f"identify {plugin_name} with a semantic version"
        )
        return
    for found_version in sorted(set(found)):
        if found_version != version:
            errors.append(
                f"user-facing plugin/README.md version {found_version} does not match "
                f"intended version {version}"
            )


def _validate_changelog(repo_root: Path, version: str, errors: list) -> None:
    changelog_path = repo_root / "CHANGELOG.md"
    if not changelog_path.is_file():
        errors.append("changelog missing: CHANGELOG.md")
        return
    try:
        lines = _read_text(changelog_path).splitlines()
    except (OSError, UnicodeDecodeError) as exc:
        errors.append(f"changelog CHANGELOG.md is not readable: {exc}")
        return

    first_entry = next((line for line in lines if line.startswith("## ")), "")
    if not first_entry:
        errors.append(
            f"changelog identity missing: CHANGELOG.md has no top-level ## v{version} entry"
        )
        return

    match = CHANGELOG_VERSION_RE.match(first_entry)
    if not match:
        errors.append(
            f"changelog top-level entry {first_entry!r} is not a supported "
            f"## vX.Y.Z release heading for intended version {version}"
        )
        return
    if match.group(1) != version:
        errors.append(
            f"changelog top-level entry v{match.group(1)} does not match "
            f"intended version v{version}"
        )


def _validate_release_notes(repo_root: Path, version: str, errors: list) -> None:
    notes_path = repo_root / "docs" / "releases" / f"v{version}.md"
    rel_notes = f"docs/releases/v{version}.md"
    if not notes_path.is_file():
        errors.append(f"release notes missing: {rel_notes}")
        return
    try:
        if not _read_text(notes_path).strip():
            errors.append(f"release notes empty: {rel_notes}")
    except (OSError, UnicodeDecodeError) as exc:
        errors.append(f"release notes {rel_notes} are not readable: {exc}")


def _validate_license_files(repo_root: Path, errors: list) -> None:
    root_license = repo_root / "LICENSE"
    package_license = repo_root / "plugin" / "LICENSE"
    root_exists = root_license.is_file()
    package_exists = package_license.is_file()

    if not root_exists:
        errors.append("root license missing: LICENSE")
    if not package_exists:
        errors.append("package license missing: plugin/LICENSE")
    if not (root_exists and package_exists):
        return

    try:
        root_bytes = root_license.read_bytes()
        package_bytes = package_license.read_bytes()
    except OSError as exc:
        errors.append(f"license files are not readable: {exc}")
        return
    if root_bytes != package_bytes:
        errors.append("root LICENSE and package plugin/LICENSE must be byte-identical")


def _validate_no_scaffold_markers(repo_root: Path, version: str, errors: list) -> None:
    """The authored release files must not carry prepare-time scaffold markers."""
    notes_path = repo_root / "docs" / "releases" / f"v{version}.md"
    rel_notes = f"docs/releases/v{version}.md"
    try:
        if notes_path.is_file() and SCAFFOLD_MARKER in _read_text(notes_path):
            errors.append(
                f"release notes {rel_notes} still contain {SCAFFOLD_MARKER} scaffold "
                "text; replace it with authored notes before publishing"
            )
    except (OSError, UnicodeDecodeError):
        pass  # readability problems are reported by _validate_release_notes

    changelog_path = repo_root / "CHANGELOG.md"
    try:
        lines = _read_text(changelog_path).splitlines() if changelog_path.is_file() else []
    except (OSError, UnicodeDecodeError):
        return
    headings = [i for i, line in enumerate(lines) if line.startswith("## ")]
    if not headings:
        return
    top_entry = lines[headings[0]:headings[1] if len(headings) > 1 else len(lines)]
    if any(SCAFFOLD_MARKER in line for line in top_entry):
        errors.append(
            f"changelog top-level entry still contains {SCAFFOLD_MARKER} scaffold "
            "text; replace it with authored prose before publishing"
        )


def validate_release_identity(repo_root: Path, version: str, allow_scaffolds: bool = False) -> tuple:
    """Return (errors, plugin_name) for every release-identity input."""
    errors = []
    plugin_name = _validate_manifest(repo_root, version, errors)
    _validate_skill_versions(repo_root, version, errors)
    _validate_user_facing_versions(repo_root, version, plugin_name, errors)
    _validate_changelog(repo_root, version, errors)
    _validate_release_notes(repo_root, version, errors)
    _validate_license_files(repo_root, errors)
    if not allow_scaffolds:
        _validate_no_scaffold_markers(repo_root, version, errors)
    return errors, plugin_name


def _plugin_files(plugin_dir: Path) -> list:
    """Return plugin files in deterministic zip order as (arcname, source)."""
    files = []
    for path in plugin_dir.rglob("*"):
        if not path.is_file():
            continue
        arcname = path.relative_to(plugin_dir).as_posix()
        files.append((arcname, path))
    return sorted(files, key=lambda item: item[0])


def write_deterministic_zip(plugin_dir: Path, zip_path: Path) -> None:
    """Write plugin/ contents with stable order, timestamps, and metadata."""
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for arcname, source in _plugin_files(plugin_dir):
            info = zipfile.ZipInfo(arcname, date_time=ZIP_TIMESTAMP)
            info.compress_type = zipfile.ZIP_DEFLATED
            # Normalize ownership/permission metadata as well as timestamps.
            # create_system 0 avoids embedding host-platform differences in the
            # version-made-by field; mode 0100644 is the canonical regular file.
            info.create_system = 0
            info.external_attr = 0o100644 << 16
            archive.writestr(info, source.read_bytes())


def build_release(repo_root: Path, version: str, output_dir: Path) -> int:
    errors, plugin_name = validate_release_identity(repo_root, version)
    if errors:
        print("release identity validation failed:", file=sys.stderr)
        for error in errors:
            print(f"  - {error}", file=sys.stderr)
        return 1

    artifact_name = f"{plugin_name}-v{version}.zip"
    try:
        output_dir.mkdir(parents=True, exist_ok=True)
        zip_path = output_dir / artifact_name
        checksum_path = output_dir / f"{artifact_name}.sha256"
        write_deterministic_zip(repo_root / "plugin", zip_path)
        digest = hashlib.sha256(zip_path.read_bytes()).hexdigest()
        with checksum_path.open("w", encoding="utf-8", newline="\n") as handle:
            handle.write(f"{digest}  {artifact_name}\n")
    except OSError as exc:
        print(f"error writing release artifacts: {exc}", file=sys.stderr)
        return 1

    print(f"validated release identity v{version}")
    print(f"wrote {zip_path}")
    print(f"wrote {checksum_path}")
    print(f"sha256 {digest}")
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
    return build_release(repo_root, args.version, args.output_dir)


if __name__ == "__main__":
    sys.exit(main())
