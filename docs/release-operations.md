# Release operations runbook

Maintainer-facing runbook for governed releases of the `security-architecture-review` plugin. This file is development-only operational documentation. Do not copy it into `plugin/` or `plugin/docs/`; installer-facing documentation belongs in the shipped plugin docs and covers Distribution lanes, not repository release operations.

## Release model

`main` represents the latest stable plugin source. There is no separate development branch. A governed release is one complete unit:

1. maintainer-authored release PR;
2. protected merge to `main`;
3. manual release-workflow dispatch for the intended version;
4. annotated `vX.Y.Z` tag;
5. GitHub Release using the reviewed release notes;
6. deterministic plugin zip asset;
7. SHA-256 checksum asset.

The first governed release is **`v0.9.0`**. Do not cut a retroactive `v0.8.0` release: plugin code changed after the `0.8.0` version bump. Tag protection must already be active before the `v0.9.0` release workflow is dispatched.

## 1. One-time operator setup: `protect-release-tags`

An operator with repository administration access must create this ruleset manually. The release workflow does not create, edit, or verify rulesets and must not receive additional API permissions for that purpose.

Create the ruleset **before the first governed release**. The practical checkpoint is before dispatching `v0.9.0`; earlier is better.

GitHub UI path: **Settings → Rules → Rulesets → New ruleset → New tag ruleset**.

Use exactly this configuration:

| Setting | Required value |
|---|---|
| Ruleset name | `protect-release-tags` |
| Enforcement status | **Active** |
| Target | Tag |
| Included refs | `refs/tags/v*` |
| Bypass actors | **None** — leave the bypass list empty |
| Restrict creations | **Off** |
| Restrict updates | **On** |
| Restrict deletions | **On** |
| Other tag rules | **Off** |

The target set must be the include pattern `refs/tags/v*`; do not target every tag. Creation must remain unrestricted because the bypass list is empty: restricting creation would prevent anyone, including the release workflow, from cutting future release tags. Once a tag is created, the update and deletion restrictions make it immutable release evidence.

After saving, read the ruleset back in the UI and verify every row above. In particular, verify that the bypass list is still empty and that **Restrict creations** was not enabled accidentally.

This runbook only documents the operator action. Do not activate or modify the ruleset as part of ordinary documentation or packaging changes.

## 2. Prepare the release PR

Release preparation is maintainer-authored. Automation packages and publishes; it does not choose the version, invent release notes, or classify changes.

Two lanes produce the release PR:

- **Automated (default):** dispatch the `prepare-release` workflow with the intended `X.Y.Z` version. It runs `tools/prepare_release.py` on `main`, which performs every mechanical edit below, scaffolds the CHANGELOG entry and `docs/releases/vX.Y.Z.md` with `TODO(release)` markers when absent, runs the repository validator, and opens `release/vX.Y.Z` as a PR. The maintainer replaces the scaffold text in that PR — `build_release.py` rejects `TODO(release)` markers at publish time, so a merged scaffold can never ship. Note that workflow-authored PRs may not trigger pull_request checks automatically; preparation and validation already ran inside the prepare-release job.
- **Manual:** perform the edits below by hand, then run both checks at the end of this section.

Choose a bare semantic version `X.Y.Z`. Tags add the `v` prefix, but the version value stored in the manifest and passed to the workflow has no prefix. Prerelease, build-metadata, partial-version, and leading-zero forms are unsupported.

The release PR must contain the complete release unit in one reviewable change:

- `plugin/.devin-plugin/plugin.json` with `"version": "X.Y.Z"`.
- A matching `version: "X.Y.Z"` field in every `plugin/skills/*/SKILL.md` frontmatter block.
- Matching user-facing version references in `plugin/README.md`.
- The version references required by the repository maintenance rules in `security-architecture-review-plugin-requirements.md` and `decisions.md`.
- A top-level `CHANGELOG.md` entry whose first release heading is `## vX.Y.Z` (additional heading text after the version is allowed).
- Curated installer-facing release notes at `docs/releases/vX.Y.Z.md`. The workflow uses this file as the GitHub Release body, so review it as the exact release communication rather than treating it as a draft.
- License synchronization when applicable. Root `LICENSE` and `plugin/LICENSE` must both exist and be byte-identical before packaging can succeed. For the first governed release, `v0.9.0`, the agreed license transition is part of the release PR: add the MIT license text to both files and change the plugin manifest license from `UNLICENSED` to `MIT`.

The packaging command mechanically checks the manifest, skill versions, `plugin/README.md` version reference, changelog identity, release-notes document, and license file equality. The remaining synchronized files are still required by `AGENTS.md` even when they are not part of that mechanical identity check.

Do not commit generated zips or checksum files, and do not create tags or GitHub Release objects while preparing the release PR. Those are publishing outputs.

Before opening or merging the release PR, run both checks from a clean checkout of the release branch:

```bash
python tools/validate-sec-review-plugin.py
python tools/build_release.py --version X.Y.Z --output-dir <temporary-empty-output-directory>
```

The second command must use the bare version (`0.9.0`, for example), not the tag name (`v0.9.0`). It validates release identity before writing artifacts and should produce:

- `security-architecture-review-vX.Y.Z.zip`
- `security-architecture-review-vX.Y.Z.zip.sha256`

Merge the release PR through the normal protected-`main` pull-request path. A partial release unit is a process failure, not a valid shortcut.

## 3. Dispatch the release manually

The release workflow is triggered only by `workflow_dispatch`. The normal publishing entry point is manual dispatch, never pushing a tag. Do not create the release tag locally or in the GitHub UI.

After the release PR merges, dispatch promptly and coordinate so no unrelated pull request lands first. The workflow always publishes the current head of protected `main`; it does not accept an arbitrary commit, branch, or tag input. If another commit reaches `main` before dispatch, that newer head is what a fresh dispatch will publish.

In GitHub:

1. Open **Actions**.
2. Open the release publishing workflow.
3. Choose **Run workflow**.
4. Use `main` as the branch context if the UI presents a branch selector.
5. Enter the intended bare semantic version in the `version` input — for the first governed release, exactly `0.9.0`.
6. Start the run.

The input must exactly match the plugin manifest version at the current head of `main`. Do not include a `v` prefix. A missing, malformed, `v`-prefixed, or mismatched version must fail before the release zip is written or the tag is created. There is deliberately no commit input.

## 4. Expected workflow ordering and outputs

The release workflow runs on Ubuntu only. Platform coverage remains the job of the existing Ubuntu/Windows validation matrix. Publishing steps must occur in this order:

1. Check out the current head of protected `main`.
2. Run `python tools/validate-sec-review-plugin.py`.
3. Validate release identity across the dispatch input, intended `vX.Y.Z` tag name, plugin manifest, skill versions, user-facing version references, top-level changelog entry, versioned release notes, and license files.
4. Build the deterministic zip and its SHA-256 checksum with `tools/build_release.py`.
5. Verify the license is present in the packaged plugin tree.
6. Create the annotated `vX.Y.Z` tag.
7. Create or update the GitHub Release, using `docs/releases/vX.Y.Z.md` as the body, and upload or replace the zip and checksum assets.

Everything deterministic happens before tag creation. Tag creation is the first irreversible step: release tags are immutable once `protect-release-tags` is active.

The expected assets are exactly:

- `security-architecture-review-vX.Y.Z.zip`
- `security-architecture-review-vX.Y.Z.zip.sha256`

The zip contains the contents of `plugin/` with `.devin-plugin/plugin.json` at the zip root. Development-only repository content is not part of the artifact.

## 5. Concurrency and permissions

All release publishing runs share one release concurrency group and are serialized. Do not dispatch overlapping releases intentionally. If a second dispatch occurs, GitHub concurrency control must prevent simultaneous publishing; wait for the active run to finish and inspect its result before starting another.

The workflow uses only the GitHub permission needed to create tags, releases, and assets: `contents: write`. It must not use Devin credentials, Devin organization secrets, or unrelated GitHub permissions. It also must not use ruleset administration APIs; tag protection is operator-controlled repository governance.

## 6. Failure and retry behavior

Use the failure point to choose the recovery action.

| Failure point | Required operator action |
|---|---|
| Before annotated tag creation | No immutable release object should exist. For a validation or content failure, fix the cause in a new pull request and merge it before dispatching again. For a transient tooling or network failure, retry once the cause is clear. |
| After annotated tag creation but before the Release or assets finish | Use **Re-run jobs** on the original workflow run for the same version. The workflow may continue only when the existing tag points at the exact commit that run is publishing. It may create a missing Release, upload missing assets, or replace partial assets, but it must never move, mutate, or delete the tag. |
| Existing tag points anywhere else | The workflow must fail. Stop. Do not use a ruleset bypass, manually delete the tag, or try to move it. Treat the mismatch as a release-integrity incident. |
| Content mistake discovered after the tag exists | Never fix it by moving the tag. Prepare the next governed version instead. |

A fresh dispatch is not interchangeable with re-running the original job: a fresh dispatch means whatever is current `main` at that moment. If `main` has advanced since a partial release, do not start a fresh dispatch unless publishing that newer head is the deliberate intent.

## 7. Verify the published release

After the workflow succeeds, inspect the GitHub Release before telling Plugin installers to use it:

- The tag name is exactly `vX.Y.Z` and is annotated.
- The Release body matches the reviewed `docs/releases/vX.Y.Z.md` notes.
- The two expected assets are present with the exact names listed above.
- No extra generated artifact was uploaded.
- The checksum file names the zip and carries a 64-character lowercase SHA-256 digest.

Then perform the manual Devin CLI smoke test against the published zip. This is deliberately manual because it depends on local CLI installation and authentication state; CI does not replace it.

### Manual Devin CLI smoke test

Use a clean temporary directory. If the machine already has a machine-local install of this plugin that you need to preserve, use a different test machine or account because the final removal step removes the machine-local registration.

1. Download `security-architecture-review-vX.Y.Z.zip` and `security-architecture-review-vX.Y.Z.zip.sha256` from the GitHub Release into the temporary directory.
2. Verify the zip bytes against the checksum before extraction. On macOS/Linux, run `sha256sum -c security-architecture-review-vX.Y.Z.zip.sha256` from the download directory. On Windows, compare the SHA-256 value reported by `certutil -hashfile security-architecture-review-vX.Y.Z.zip SHA256` or PowerShell `Get-FileHash` with the first field of the checksum file.
3. Extract the zip into an empty temporary directory. The extraction directory itself is the plugin root: it must contain `.devin-plugin/plugin.json` directly, not a nested `plugin/` directory.
4. Install the extracted plugin locally:

   ```bash
   devin plugins install --local <unzipped-plugin>
   ```

5. Verify that the CLI can load the installed metadata:

   ```bash
   devin plugins info security-architecture-review
   ```

   Confirm that the reported version is `X.Y.Z` and that the command does not report missing manifest, skill, hook, or script metadata.

6. Remove the machine-local smoke-test install:

   ```bash
   devin plugins remove --local security-architecture-review
   ```

7. Delete the temporary download and extraction directories.

The smoke test passes only when installation succeeds, `devin plugins info` loads the expected version and metadata, and the test install is removed cleanly.

## 8. First governed release: `v0.9.0`

Use this condensed checklist for the first governed release:

- [ ] Confirm `protect-release-tags` is active with target `refs/tags/v*`, update and deletion restricted, creation unrestricted, and an empty bypass list.
- [ ] Open the `v0.9.0` release PR — either dispatch the `prepare-release` workflow with version `0.9.0` and complete the scaffolded sections, or author the PR manually with synchronized versions, the top-level `## v0.9.0` changelog entry, `docs/releases/v0.9.0.md`, and the agreed MIT license synchronization.
- [ ] Run the full repository validator and the packaging command locally for version `0.9.0` (the automated lane runs both inside the prepare-release job).
- [ ] Merge the release PR to protected `main`.
- [ ] Manually dispatch the release workflow with version input `0.9.0` before unrelated commits land on `main`.
- [ ] Inspect the created annotated `v0.9.0` tag, GitHub Release, zip, and checksum.
- [ ] Perform the manual Devin CLI smoke test against the published zip.
