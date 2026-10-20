# apac-devin-sec-review-plugin — development repository

This is the **development repository** for the `security-architecture-review` Devin CLI plugin. It is not itself the installable plugin.

## Where things live

| Path | What it is | Ships to users? |
|---|---|---|
| [`plugin/`](plugin/) | The installable plugin — skills, agent profiles, runtime scripts, bundled reference corpus, and user-facing docs. | **Yes** |
| `AGENTS.md` | Devin's session rules for maintaining this repository. | No |
| `decisions.md` | Append-only engineering decision log. | No |
| `security-architecture-review-plugin-requirements.md` | The requirements specification — source of truth for what the plugin must do. | No |
| `CHANGELOG.md` | Engineering-level change history (mechanism detail, not curated release notes). | No |
| `evaluation/` | The plugin's own scoring harness and synthetic test-repository corpora. | No |
| `tools/` | Dev-only CLI utilities: the plugin-structure validator (`validate-sec-review-plugin.py`) and the evaluation harness (`evaluate.py`, `ci.py`, `materialise_corpus.py`). | No |
| `tests/` | Regression tests for the scripts under `plugin/scripts/`. | No |

## Why the split

Until this restructure, `devin plugins install <url>` installed the entire repository root — the plugin ships as a git checkout, with no build or packaging step. Everything above was tracked in the same tree the plugin shipped from, regardless of whether an end user had any use for it. See `decisions.md`'s 1.0.0 architecture decision for the full rationale.

## Installing the plugin

```bash
devin plugins install "https://dev.azure.com/access-devops/APAC%20Product%20Security/_git/apac-devin-sec-review-plugin#plugin"
```

See [`plugin/README.md`](plugin/README.md) and [`plugin/docs/install.md`](plugin/docs/install.md) for full installation and usage instructions.

## Contributing

See [`plugin/docs/extending.md`](plugin/docs/extending.md) for where to add subagents, skills, reference material, and frameworks. Read `AGENTS.md` before making changes — it defines the always-on rules for sessions working in this repository, including the write-scope boundary this plugin itself enforces when reviewing a target repository.

Before committing, run:

```bash
python tools/validate-sec-review-plugin.py
```
