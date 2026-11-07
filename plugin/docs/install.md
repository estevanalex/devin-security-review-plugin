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

## Install from the repository

The development repository's root is **not** the plugin — it also carries `decisions.md`, the requirements spec, the evaluation harness, and other maintainer-only content that has no reason to ship. The installable plugin is the `plugin/` subdirectory; point the install command at it with a `#plugin` subfolder selector on the git URL:

```bash
devin plugins install "https://github.com/estevanalex/devin-security-review-plugin#plugin"
```

The GitHub shorthand `estevanalex/devin-security-review-plugin#plugin` works too. `devin plugins install --help` documents no branch selector, so a non-default branch must be checked out locally and installed from the local path (`devin plugins install ./plugin`).

For local development, from the repository root:

```bash
devin plugins install ./plugin
```

Add `--local` to install on this machine only, and `-y` to skip the trust prompt.

Verify what registered:

```bash
devin plugins info security-architecture-review
```

Before your first run, see the recommended session setup (SWE model +
Bypass permission mode) in [`docs/usage.md`](usage.md).
