# Plugin release and packaging proposal

**Date:** 2026-12-05
**Status:** Partially implemented — release machinery merged in PR #50; tag protection and first `v0.8.1` release pending

## Agreed distribution model

Keep `plugin/` as the single source of truth and add a lightweight, governed release system. The repository is intentionally public, and `main` always represents the latest stable plugin source. There is no separate development branch.

A **Plugin installer** is a person or organization that installs, pins, or upgrades the plugin. A **Distribution lane** is one of the three supported ways such an installer obtains and updates the plugin:

| Distribution lane | Installer behavior | Update behavior | Recommendation |
|---|---|---|---|
| Floating git | `devin plugins install "https://github.com/estevanalex/devin-security-review-plugin#plugin"` | Tracks the repository default branch when updated | Easy but less controlled |
| Pinned git | Depend on the `git-subdir` source with a release `ref` or full `sha` | Changes only when the pin is edited | Default recommendation for most Plugin installers |
| Zip upload | Upload the release zip through Devin Customize | No automatic update; each upload is deliberate | Deliberate organizational lane |

Use a full commit `sha` for managed organizational installations that must never move. Tags are the normal human-friendly pin. Example object-form dependency:

```json
{
  "source": "git-subdir",
  "url": "https://github.com/estevanalex/devin-security-review-plugin.git",
  "path": "plugin",
  "ref": "v0.8.1"
}
```

## Versioning and release identity

Releases use semantic versions and tags named exactly `vX.Y.Z`. Even during `0.x`, use predictable intent: patch for fixes, minor for backward-compatible capability, and carefully document any breaking change.

The first governed release will be `v0.8.1`, not a retroactive `v0.8.0`, because plugin code changed after the `0.8.0` version bump.

Every user-facing release is one complete unit:

1. maintainer-authored release PR;
2. synchronized version bumps;
3. MIT license update;
4. changelog entry;
5. release notes;
6. protected merge to `main`;
7. annotated `vX.Y.Z` tag;
8. GitHub Release;
9. deterministic zip asset;
10. SHA-256 checksum asset.

Partial releases are treated as process failures, not as valid shortcuts.

## License decision

Use the MIT License before the first governed release. The source tree carries both:

- root `LICENSE`, so GitHub and repository visitors can detect it; and
- `plugin/LICENSE`, so the packaged zip naturally carries the license.

Release validation requires the two files to remain byte-identical. The manifest license changes from `UNLICENSED` to `MIT` in the same `v0.8.1` release PR.

## Release preparation

Release preparation remains maintainer-authored. Automation packages and publishes; it does not decide versions, invent release notes, or classify changes.

A release PR contains:

- the version bump in `plugin/.devin-plugin/plugin.json`;
- matching version fields in every `plugin/skills/*/SKILL.md`;
- user-facing version reference updates;
- a top-level `CHANGELOG.md` entry beginning `## vX.Y.Z`;
- release notes at `docs/releases/vX.Y.Z.md`;
- license changes when applicable.

The changelog remains engineering-facing. Release notes are shorter notes for Plugin installers and are reviewable in the release PR rather than written after the fact in the GitHub UI.

## Release entry point

The normal release entry point is manual `workflow_dispatch`, not pushing a tag. This corrects the earlier tag-triggered design.

Reason: release tags are immutable. If validation ran only after a tag push, a validation failure could leave a bad tag that could not be moved or deleted. Manual dispatch validates everything first and creates the tag only after deterministic checks pass.

Release dispatch requires a `version` input. The workflow fails unless it exactly matches the plugin manifest version. The workflow always releases the current head of protected `main`; it does not accept an arbitrary commit input.

## Release workflow contract

The release workflow runs on Ubuntu only. Packaging is platform-independent; the existing Ubuntu/Windows `validate` matrix remains responsible for platform coverage.

Workflow order:

1. check out the current head of `main`;
2. validate the repository with `python tools/validate-sec-review-plugin.py`;
3. validate release identity;
4. build the deterministic zip and checksum;
5. verify license inclusion;
6. create the annotated tag;
7. create or update the GitHub Release and upload assets.

Everything deterministic happens before tag creation. Tag creation is the first irreversible step.

Release identity validation fails unless all of these agree:

- dispatch input version;
- `vX.Y.Z` tag name;
- plugin manifest version;
- skill versions;
- user-facing version references;
- top-level changelog entry;
- `docs/releases/vX.Y.Z.md` release-notes document.

The workflow uses a single release concurrency group so two release runs cannot interleave. It uses only the GitHub permissions needed for tagging and releasing, expected to be `contents: write`. It uses no Devin credentials or organization secrets.

## Tag behavior

The workflow creates annotated tags, not lightweight tags. Tag names must exactly match `vX.Y.Z`; prefixes, suffixes, prerelease markers, and freeform names are unsupported.

If a run is retried and the tag already exists, the workflow continues only when the tag points to the exact expected `main` commit. If it points anywhere else, the workflow fails. Retries may repair missing or partial release assets, but must never move or mutate a tag.

## Packaging contract

The packaging implementation lives in development-only tooling as `tools/build_release.py`; it is not shipped inside `plugin/`.

The tool exposes one high-level command that validates release identity, builds the zip, and writes the checksum. It produces:

- `security-architecture-review-vX.Y.Z.zip`
- `security-architecture-review-vX.Y.Z.zip.sha256`

The zip contains the contents of `plugin/` with `.devin-plugin/plugin.json` at the zip root. It never packages the repository root or development-only files. Hidden plugin files, including `.devin-plugin/`, are included.

Zip output is deterministic in the glossary sense: files are written in sorted order with normalized timestamps so identical plugin contents produce byte-identical zip output.

CI performs deterministic package validation. The live Devin CLI smoke test remains a manual maintainer checklist item because it depends on local CLI/authentication state:

1. unzip the release asset to a temporary directory;
2. run `devin plugins install --local <unzipped-plugin>`;
3. verify `devin plugins info security-architecture-review`;
4. remove the local test install.

## Tag protection

Before the first release, an operator creates and activates a tag ruleset named `protect-release-tags` with:

- target: tag;
- refs: `refs/tags/v*`;
- enforcement: active;
- bypass actors: none;
- rules: restrict updates and restrict deletions.

Tag creation is not restricted. Restricting creation with an empty bypass list would prevent anyone from cutting a release. Once created, a release tag cannot move or disappear.

This ruleset is operator-controlled repository governance. The release workflow documents and expects it but does not try to create, edit, or verify it through additional API permissions.

## Implementation sequence

1. Implement release packaging validation/tooling and the manual-dispatch release workflow through a normal PR. **Done in PR #50.**
2. Update installer-facing documentation for the three distribution lanes. **Done in PR #50.**
3. Activate `protect-release-tags` before the first release. **Pending.**
4. Open the separate `v0.8.1` release PR with license, versions, changelog, and release notes. **Pending.**
5. Merge the release PR through protected `main`. **Pending.**
6. Manually dispatch the release workflow for `0.8.1`. **Pending.**
7. Perform the manual Devin CLI smoke test against the produced zip. **Pending.**

## Deferred or out of scope

- Devin organization/enterprise upload API publishing. That API accepts a JSON file listing rather than the zip and requires `DEVIN_ORG_ID` plus `DEVIN_API_KEY` secret handling.
- Marketplace submission.
- Alpha, beta, release-candidate, and nightly release lanes.
- Signing, SLSA provenance, and cosign-style attestations.
- Automated version selection or generated release notes.
- A separate development branch.
