# Documentation index

This folder contains the detailed documentation for the `security-architecture-review` plugin. The top-level `README.md` is the concise landing page; these files expand on each area.

- [`install.md`](install.md) — prerequisites, the floating git/pinned git/zip upload Distribution lanes, Windows symlink privileges, `python` vs `python3`, and install verification.
- [`usage.md`](usage.md) — command reference, flags, the `triage` skill, console output and cost guidance.
- [`output-and-artifacts.md`](output-and-artifacts.md) — report sections, `findings.json`, `.work/` contents, triage baseline and DFD corrections.
- [`plugin-structure.md`](plugin-structure.md) — the four analysis subagents plus QA, pipeline and bundled Python scripts.
- [`scripts.md`](scripts.md) — purpose, data flow (reads/writes) and output schema for every script in `plugin/scripts/`.
- [`reviewing-platform-controls.md`](reviewing-platform-controls.md) — how controls declared in the repository are reviewed, and how platform-enforced controls are treated.
- [`frameworks.md`](frameworks.md) — frameworks applied by component type, pinned versions and the bundled reference corpus.
- [`findings-baseline-and-quality.md`](findings-baseline-and-quality.md) — findings scope, stable IDs, re-run delta, triage baseline and the quality gate.
- [`ci.md`](ci.md) — running the review in CI: headless `devin -p` invocation, the `ci_gate.py` exit-code contract, SARIF publishing and SBOM export.
- [`guardrails.md`](guardrails.md) — write scope, the `PreToolUse` write guard, sentinel lifecycle, the guard-arming probe, preflight self-test, and the no-network-access design.
- [`interactive-dfd-scaling-portability.md`](interactive-dfd-scaling-portability.md) — `--interactive` DFD review, repo-scale triage and why the orchestrator uses Python scripts.
- [`extending.md`](extending.md) — how to add subagents, skills, references and new frameworks/standards.
