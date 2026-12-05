# Plugin release and packaging proposal

**Date:** 2026-12-05
**Status:** Draft — for grilling; no release automation implemented yet

## Recommendation

Keep `plugin/` as the single source of truth and add a lightweight release ritual: release PR → protected merge to `main` → version tag → GitHub Release → zipped plugin asset.

This preserves the current simple install path while giving final users three deliberate consumption modes:

| Lane | User behavior | Update behavior |
|---|---|---|
| Latest from git | `devin plugins install "https://github.com/estevanalex/devin-security-review-plugin#plugin"` | Tracks the repository default branch when updated |
| Pinned organizational install | Depend on the `git-subdir` source with a `sha` or release `ref` in a meta-plugin or managed manifest | Changes only when the pin is edited |
| Uploaded zip | Upload the release zip through Devin Customize | No automatic update; each upload is deliberate |

Devin's plugin dependency forms support `sha` pins and floating `ref` values for object-form `git-subdir` sources. A pinned organizational dependency would look like:

```json
{
  "source": "git-subdir",
  "url": "https://github.com/estevanalex/devin-security-review-plugin.git",
  "path": "plugin",
  "ref": "v0.8.0"
}
```

Use a full commit `sha` instead of `ref` when the deployment must never move.

## Proposed release process

1. **Open a release PR.** Bump `plugin/.devin-plugin/plugin.json`, every `plugin/skills/*/SKILL.md` version field, and user-facing version references together. Update `CHANGELOG.md` with engineering detail and write shorter user-facing release notes.
2. **Validate.** Require `python tools/validate-sec-review-plugin.py` locally and, once CI exists, as the `validate` status check.
3. **Merge through the protected `main` flow.** Treat `main` as the latest stable plugin source; do not merge release-incomplete version bumps.
4. **Tag the merge commit** as `vX.Y.Z` and push the tag.
5. **Package the plugin.** Produce `security-architecture-review-vX.Y.Z.zip` from the contents of `plugin/` so `.devin-plugin/plugin.json` is at the zip root. Do not package the repository root: it contains development-only files.
6. **Create the GitHub Release** for that tag with curated final-user notes and the zip asset.
7. **Smoke-test the package.** Unzip to a temporary directory, run `devin plugins install --local <unzipped-plugin>`, verify `devin plugins info security-architecture-review`, then remove the local test install.

## Suggested automation shape

Two small workflows are enough:

```text
validate.yml
  on: pull_request, push to main
  run: python tools/validate-sec-review-plugin.py

release.yml
  on: pushed tag matching v*
  run:
    validate
    zip plugin/ with .devin-plugin/plugin.json at zip root
    create or update the GitHub Release asset
```

Keep the packaging step simple and deterministic. A Python zip script is preferable to shell-specific zip commands because this repository is maintained on Windows as well as Unix-like systems.

## Distribution decision

The lightest support model is:

- **`main` is latest stable.** Because git installs track the default branch, only merge code that is safe for users who update.
- **Tags are immutable evidence.** Every user-facing release gets a `vX.Y.Z` tag and GitHub Release notes.
- **Zip assets are controlled installs.** Use them for users or organizations that want deliberate upgrades rather than floating git updates.
- **Optional Devin upload API later.** Devin also supports organization/enterprise plugin uploads from CI. Consider that only if this plugin becomes a managed organizational plugin; it requires `DEVIN_ORG_ID` and `DEVIN_API_KEY` secret handling.

## Questions to grill

1. Should `main` always represent latest stable, or does this repository need a separate development branch despite the extra complexity?
2. Is a GitHub Release zip enough for final users, or should the release workflow publish through Devin's organization/enterprise upload API?
3. Should the plugin remain private, become public, or be prepared for a marketplace-style distribution lane?
4. The manifest currently says `license: "UNLICENSED"`. What license is appropriate before broader final-user distribution?
5. Should `validate` run on one platform or a small Ubuntu/Windows matrix before release?
6. Are tags enough immutability, or should the documentation recommend full-SHA pins for managed installations?
