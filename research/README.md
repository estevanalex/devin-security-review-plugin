# Research

Development-only research and proposal documents. Nothing in this folder ships in `plugin/`.

## What belongs here

Use this folder for documents that are inputs to a decision, not the decision itself:

- proposals that need grilling before implementation
- external review write-ups and comparisons
- architecture, release, or process explorations that may later affect the roadmap, requirements, or plugin docs

Do not use it for accepted decisions (`decisions.md`), approved near-term work (`ROADMAP.md`), outcome contracts (`security-architecture-review-plugin-requirements.md`), or user-facing plugin documentation (`plugin/docs/`).

## Lifecycle

1. **Draft** — write the proposal with a status, evidence, and questions to resolve.
2. **Grill** — stress-test the proposal, sharpen domain terms, and record important resolutions inline.
3. **Decide** — accept, reject, revise, or park it. Record binding outcomes in `decisions.md` or the appropriate source of truth.
4. **Implement or archive** — update the proposal's status so stale drafts are not silently re-proposed. Keep the document here as evidence.

## Naming

For new documents, use `<topic>-<YYYY-MM-DD>.md`. If several documents cover the same topic on the same date, add a short suffix rather than overwriting or branching the name.

## Current documents

| Document | Current role |
|---|---|
| [`plugin-instruction-review-proposal-2026-12-05.md`](plugin-instruction-review-proposal-2026-12-05.md) | Proposal for maintainer review and grilling; no runtime behavior changed |
| [`plugin-qa-improvement-2026-11-20.md`](plugin-qa-improvement-2026-11-20.md) | Source analysis of quality/coverage gap archetypes |
| [`plugin-qa-improvement-change-request.md`](plugin-qa-improvement-change-request.md) | Historical change request; reconcile its status before reusing it |
| [`main-ruleset-proposal-2026-12-05.md`](main-ruleset-proposal-2026-12-05.md) | Implemented lightweight protection rules for `main`; `protect-main` ruleset active |
| [`plugin-release-packaging-proposal-2026-12-05.md`](plugin-release-packaging-proposal-2026-12-05.md) | Partially implemented release, tagging, and packaging flow; first `v0.8.1` release pending |
