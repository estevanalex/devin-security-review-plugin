# security-architecture-review-plugin — development repository

This is the **development repository** for the `security-architecture-review` Devin CLI plugin. It is not itself the installable plugin.

## Where things live

| Path | What it is | Included in an installed plugin? |
|---|---|---|
| [`plugin/`](plugin/) | The installable plugin — skills, agent profiles, runtime scripts, bundled reference corpus, and shipped documentation. | **Yes** |
| `AGENTS.md` | Devin's session rules for maintaining this repository. | No |
| `decisions.md` | Append-only engineering decision log. | No |
| `security-architecture-review-plugin-requirements.md` | The requirements specification — source of truth for what the plugin must do. | No |
| `CHANGELOG.md` | Engineering-level change history (mechanism detail, not curated release notes). | No |
| `evaluation/` | The plugin's own scoring harness and synthetic test-repository corpora. | No |
| [`research/`](research/) | Maintainer research, review write-ups, and proposals awaiting grilling or decision. | No |
| `tools/` | Dev-only CLI utilities: the plugin-structure validator (`validate-sec-review-plugin.py`) and its unbound-name check (`unbound_names.py`); the evaluation harness (`evaluate.py`, `ci.py`, `materialise_corpus.py`); the synthetic diff-basis preparer (`prepare_diff_basis.py`); the finding-ID stability measurer (`measure_id_stability.py`); the per-file test runner (`run_tests.py`); release tooling (`prepare_release.py`, `build_release.py`); and the US-English spelling sweep (`us_english_sweep.py`). | No |
| `tests/` | Regression tests for the scripts under `plugin/scripts/`. | No |
| `ROADMAP.md` | Approved improvement plan for the next release — dev-only work items with blocking edges. | No |
| `GLOSSARY.md` | Canonical domain vocabulary for this repository. | No |

## Why the split

Until this restructure, `devin plugins install <url>` installed the entire repository root — the git Distribution lanes ship as a checkout, with no installer-run build step. Everything above was tracked in the same tree those lanes shipped from, regardless of whether a Plugin installer had any use for it. See the directory-split decision in `decisions.md` for the full rationale.

## Installing the plugin

Pinned git is the default recommendation for most Plugin installers. The command below is the floating git Distribution lane — easy, but less controlled because updates re-fetch `main`:

```bash
devin plugins install "https://github.com/estevanalex/devin-security-review-plugin#plugin"
```

See [`plugin/README.md`](plugin/README.md) and [`plugin/docs/install.md`](plugin/docs/install.md) for the floating git, pinned git, and zip upload Distribution lanes plus full installation and usage instructions.

## Contributing

See [`plugin/docs/extending.md`](plugin/docs/extending.md) for where to add subagents, skills, reference material, and frameworks. Read `AGENTS.md` before making changes — it defines the always-on rules for sessions working in this repository, including the write-scope boundary this plugin itself enforces when reviewing a target repository.

Maintainers cutting a governed release must follow [`docs/release-operations.md`](docs/release-operations.md). That runbook is development-only and is deliberately not duplicated in the shipped plugin documentation.

Before committing, run:

```bash
python tools/validate-sec-review-plugin.py
```
