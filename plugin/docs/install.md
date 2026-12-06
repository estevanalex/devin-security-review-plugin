# Installation

## Prerequisites

| Requirement | Why |
|---|---|
| **Python 3.10+** on `PATH` as `python` | Runs the fail-closed guardrails, the findings-state logic, and the report validator. The scripts use `dict | None` union syntax and other Python 3.10+ features. The orchestrator refuses to start if the guard self-test fails — see `docs/guardrails.md`. |
| **Git repository** as the target | Used for scale triage, git-history secret scanning, and the commit SHA recorded in the report. |
| **Signed-in Devin CLI** (`devin auth login`) | `devin plugins` commands require authentication; an enterprise can also disable CLI plugins for its members. |
| **Symlink privileges** (Windows only) | `devin plugins install` creates symlinks. See below. |

## Windows: `devin plugins install` needs symlink privileges

Installation fails on Windows without the privilege to create symbolic links. Use **one** of:

- Run the install from an **Administrator** terminal, or
- Enable **Developer Mode** (Settings → System → For developers → Developer Mode), which grants symlink creation to standard users, or
- Install from **WSL**.

This is a Windows platform requirement, not a plugin defect. Once installed, the plugin runs normally in a non-elevated session.

## If your interpreter is not `python`

`hooks.json` invokes `python`. If your environment only provides `python3` (common on Linux and macOS), edit the command in `hooks.json` to use `python3`. The orchestrator detects the mismatch at preflight and stops with an explanatory message rather than running with inert guardrails.

## Choose a Distribution lane

A **Plugin installer** chooses a **Distribution lane**: how the plugin is obtained and updated. That role is distinct from a **Report reader** — a person reading review output — and a **Consumer** — a downstream process reading plugin artifacts programmatically.

| Distribution lane | How it installs | Update posture | Recommendation |
|---|---|---|---|
| Floating git | CLI install from the `#plugin` git subdirectory | Re-fetches `main` when updated | Easy but less controlled |
| Pinned git | Object-form `git-subdir` source with a release tag `ref` or full commit `sha` | Upgrade is a deliberate pin edit | Default recommendation for most Plugin installers |
| Zip upload | Verified release zip uploaded through Devin Customize | No automatic update; every upgrade is deliberate | Deliberate organizational lane |

The `vX.Y.Z` strings below are placeholders. A release tag or release zip is available only when it appears in the repository's [GitHub Releases](https://github.com/estevanalex/devin-security-review-plugin/releases); these examples do not imply that a release has already been published.

### Floating git: easy but less controlled

Install the plugin subdirectory directly from the public repository:

```bash
devin plugins install "https://github.com/estevanalex/devin-security-review-plugin#plugin"
```

The GitHub shorthand `estevanalex/devin-security-review-plugin#plugin` works too. Add `--local` to install on this machine only, and `-y` to skip the trust prompt.

`main` is intended to represent the latest stable plugin source, but this lane still floats: `devin plugins update security-architecture-review` re-fetches the current `main` content. Choose it when convenience matters more than controlling exactly when the plugin changes.

### Pinned git: default recommendation

Pinned git makes plugin changes deliberate. Release tags use the exact `vX.Y.Z` form. Use a release tag as the normal human-readable pin once a suitable tag is published; use a full commit SHA for managed organizational installations that must never move.

A pinned installation uses the object-form `git-subdir` source in a managed scope manifest or a repository's `.devin/config.json`. In Devin Customize, use **Plugin settings** (the gear) → **Edit manifest** for the intended scope. The positional `devin plugins install` command does not expose a branch, tag, or SHA selector. A release-tag pin has this shape:

```json
{
  "requiredPlugins": [
    {
      "source": "git-subdir",
      "url": "https://github.com/estevanalex/devin-security-review-plugin.git",
      "path": "plugin",
      "ref": "vX.Y.Z"
    }
  ]
}
```

Replace `vX.Y.Z` with a release tag that exists in GitHub Releases. Do not use a branch name as a pin; branches float.

For the strongest pin, replace `"ref"` with `"sha"` and a full 40-character commit SHA — the two fields are mutually exclusive:

```json
{
  "requiredPlugins": [
    {
      "source": "git-subdir",
      "url": "https://github.com/estevanalex/devin-security-review-plugin.git",
      "path": "plugin",
      "sha": "<full-40-character-commit-sha>"
    }
  ]
}
```

Until a suitable release tag exists, pin the full commit SHA you reviewed. To upgrade either form, edit the pin deliberately and let the plugin source re-resolve.

### Zip upload: deliberate organizational lane

Use zip upload when an organization wants each installation or upgrade to be an explicit administrative action, without depending on git access from Devin Customize.

For a published release:

1. Download `security-architecture-review-vX.Y.Z.zip` and `security-architecture-review-vX.Y.Z.zip.sha256` from that release.
2. Verify the zip bytes against the SHA-256 checksum before upload.
3. In Devin Customize, open **Plugins**, choose **Add plugin**, then **Upload .zip**, and upload the verified zip at the intended scope.

The uploaded plugin does not track git or update itself. Upgrade by repeating those steps with a newer verified release zip. Do not upload GitHub's automatically generated source archive for this lane; the release zip is the artifact shaped with the installable plugin at its root.

## Install from a local checkout

The development repository's root is **not** the plugin — it also carries `decisions.md`, the requirements spec, the evaluation harness, and other maintainer-only content that has no reason to ship. The installable plugin is the `plugin/` subdirectory.

For local development, from the repository root:

```bash
devin plugins install --local ./plugin
```

A local folder install must use `--local`, which links it on this machine. This is also the fallback when you need to inspect or check out a non-default branch yourself, because the positional `devin plugins install` command accepts no branch selector.

## Verify the installation

Verify what registered:

```bash
devin plugins info security-architecture-review
```

Before your first run, see the recommended session setup (SWE model +
Bypass permission mode) in [`docs/usage.md`](usage.md).
