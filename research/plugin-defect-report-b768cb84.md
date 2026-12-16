# Plugin Defect Report — deterministic issues from run b768cb84

- **Plugin:** devin-security-review-plugin v0.10.1
- **Run:** session `b768cb84`, repo `componode` @ `1042fd4`, mode `full` (2,293 files), 2026-12-15
- **Outcome:** report shipped after one remediation round; `validate_report` went from 8 errors / 62 warnings to 0 errors / 56 warnings.
- **Audience:** plugin developer. Every defect below is mechanical — reproducible from the artifacts on disk, fixable in a script or in a prompt/instruction contract, and none required security judgement to confirm.

Artifacts referenced: `D:\Repositories\componode\.devin\sec-review\` (output) and `…\.work\` (work dir).

---

## D1 — `ado_password` mask pattern eats the closing backtick, breaking table rows

**Where:** `scripts/secret_mask.py:54` — `("ado_password", re.compile(r"(?i)(?:Password|Pwd)\s*=\s*[^;\"'\s]{3,}"), "medium")`, applied via `mask_text` to report prose at assembly.

**Symptom:** validator error `line 120: Markdown table has inconsistent column counts (…, data=[5, 5, 5, 3, 5, 5, 5, 5, 5])`. Secrets-table row 4 rendered as:

```
| 4 | `.env.example:57` | `BOOTSTRAP_ADMIN_<redacted:ado_password> | Live-if-copied — …
```

**Root cause:** the value char-class `[^;\"'\s]{3,}` does not exclude the backtick. Against source cell `` `BOOTSTRAP_ADMIN_PASSWORD=ChangeMe123!` `` the match spans `PASSWORD=ChangeMe123!\`` — including the closing backtick — so the cell loses its terminator and the row's pipe count drops to 3.

**Secondary defect (non-idempotence):** the same pattern matched the already-masked `PASSWORD=<redacted:bootstrap_admin_password>` (the `<redacted:…>` span is itself `[^;\"'\s]{3,}`-shaped) and re-mangled it on the second assembly pass — masking is not self-stabilizing for `Password=<redacted:*>` text.

**Fix:** exclude `` ` `` (and probably `|` and `<`) from the value class — `[^;\"'\s`|]{3,}` — or skip matches already inside a `<redacted:*>` span. Consider a unit test: secrets-table row in → masked row still has equal pipe count.

**Workaround applied:** cell rewritten to `BOOTSTRAP_ADMIN_PASSWORD` (no `=`) in `.work/discovery-summary.md`.

## D2 — `flow_checks[]` never merged into the consolidated manifest

**Where:** aggregation/threat-model-qa boundary — `.work/threat-model-manifest.json` had **no** `flow_checks` key while every `threat-groups/*/threat-model-manifest.json` carried full rows (232 total).

**Symptom:** 4 validator errors — `flow_checks[]: security-category flow 'F1'…'F4' has no disposition for: flow-state-bound-to-initiator, …` (all 8 properties). The assembled appendix fragment also omitted the "Flow property checklist" line entirely (`_assurance_fragments` only renders it when `flow_checks` is non-empty).

**Fix:** the consolidation step should merge per-group `flow_checks[]` into the top manifest (canonicalizing `flow_id` — see D3). Alternatively emit the merge in `finalize_report.py` before validation. The data existed; only the plumbing was missing.

**Workaround applied:** merged 232 rows verbatim into `threat-model-manifest.json['flow_checks']` with `flow_id` canonicalized to `F<n>`; all F1–F4 properties then covered.

## D3 — Group-emitted `flow_id` aliases diverge from discovery's canonical ids

**Where:** `threat-groups/*/threat-model-manifest.json` `flow_checks[].flow_id`.

**Symptom:** 6 of 16 distinct ids were descriptive aliases absent from the rendered inventory: `F1-password-login`, `F2-oidc-sso`, `F3-agent-enrollment`, `F4-session-rbac`, `F8-url-check-dispatch`, `F10-importer-outbound`. Merged verbatim they would produce `flow_checks[] row names flow X, which is missing from the rendered '### Flow Inventory by Category' table` errors, and a count mismatch: `finalize` counts raw ids (16) while the validator normalizes (`F1-password-login` → `F1`, 14).

**Fix:** pin canonical `F<n>` ids in the threat-model prompt (emit the discovery flow list into the group prompt and require ids verbatim), or canonicalize at merge time with `report_integrity.normalize_flow_id`. Note `finalize_report._assurance_fragments` should count canonicalized ids too, or the N-flows statement can disagree with the validator's normalized set.

## D4 — `supersedes` self-references and circular links from pending→stable remap

**Where:** `.work/findings.json` / `findings-delta.json` / output `findings.json` — `supersedes[]` values.

**Symptom:** 37 of 47 findings carried `supersedes` containing **their own** stable id (`SR-x → SR-x`); additionally `SR-a3c3db0ca9 ↔ SR-489686a74f` superseded each other.

**Root cause:** group findings carry `supersedes` pointing at prior-run stable ids (correct intent). During delta, persisting findings are remapped to their *same* prior stable id — so the supersedes edge collapses into a self-loop (or a 2-cycle when two current findings reference each other's prior ids).

**Fix:** after stable-id assignment, prune every `supersedes` entry that resolves to a live current stable id (or, stricter, assert supersedes targets ⊆ prior-register ids not in the current register). One rule fixes both defect shapes.

**Workaround applied:** dropped all `supersedes` values present in the current 47-id set across `.work/findings.json`, `.work/findings-delta.json`, and output `findings.json`.

## D5 — `rationale.asset_id` contradicts the analysis prose

**Where:** `findings[].rationale` — `SR-9024a063c6`, `SR-37d20ea523`.

**Symptom:** `impact` text states `asset_id is null` / `No modeled data asset is affected` while `rationale.asset_id` was populated with `asset:user-auth-material` — a dangling binding the QA pass flagged.

**Root cause:** consolidation/QA populated the field independently of (and against) the analysis text.

**Fix:** either have threat-model-qa omit `asset_id` when the impact prose declares none, or add a validator cross-check: prose claiming null + non-null field → error/warning.

**Workaround applied:** set `rationale.asset_id` to `null` in both findings files.

## D6 — `attack_paths[].terminal_asset_id: null` + missing terminal asset node

**Where:** `findings.json` attack path `AP-972e20b686` (CI-dispatch → app-token → docs-site publish).

**Symptom:** validator error `attack_paths[AP-972e20b686] terminal_asset_id=None does not exist in arch-graph.json assets[]`.

**Root cause (two gaps):** (a) threat-model-qa emitted `null` for a confirmed path's terminal; (b) `arch-graph.json` had no asset/node for the GitHub Pages public-content surface the path terminates on — so there was nothing valid to bind.

**Fix:** schema-check at QA-verify: every confirmed attack path needs a non-null `terminal_asset_id` ∈ `assets[]`; and discovery's asset inventory should cover public publishing surfaces (a Pages/SaaS-hosted content asset was absent — the docs site was a component but had no asset).

**Workaround applied:** added `asset:docs-site-public-content` to `arch-graph.json` and bound it in both findings files.

## D7 — Discovery tables missing contract columns

**Where:** `.work/discovery-summary.md`.

**Symptom:** two validator errors:
- `### Component and Technology Inventory` missing the `Surface` column (contract: `| Component | Surface | Type and Technology | Evidence |`)
- `### Tenancy Model` missing `negative test result` (contract: `| Data Store | Isolation Mechanism | negative test result | Tenant Isolation Result | Finding |`)

**Fix:** the discovery subagent prompt should enumerate required columns per table verbatim (it apparently doesn't, or doesn't enforce), and/or `verify` should schema-check table headers before aggregation — these were only caught at final validation, after the whole pipeline ran.

**Workaround applied:** added both columns in source and report.

## D8 — Non-ASCII in Mermaid blocks

**Where:** `.work/dfd-summary.md` (6 blocks) and `.work/discovery-summary.md` (6 lines) — `—` in subgraph/Note labels, `→` inside a node label (`APP2["app: migrate → keyring → bootstrap → listen"]`).

**Symptom:** 7 validator warnings `mermaid block … contains non-ASCII character(s)`.

**Fix:** instruct the DFD/discovery prompts to use ASCII-only inside ```` ```mermaid ```` fences, or run a cheap `ord(ch) > 127` lint on mermaid blocks in the same step that renders them (`render_dfd`/`persist_subagent_output`).

**Workaround applied:** `—` → `-`, `→` → `->` inside mermaid fences only.

## D9 — Discovery candidates carry schema-invalid fields

**Where:** `discovery-manifest.json` candidates DC-1..DC-13.

**Symptom:** 26 warnings — every candidate has `confidence: 'None'` (invalid enum; the literal Python `None` rendered as a string) and no `question_to_verify`.

**Fix:** (a) the discovery prompt's candidate schema should state the allowed `confidence` values and require `question_to_verify` for unpromoted candidates; (b) `validate_inputs`/`verify` should reject `'None'` — a string — rather than letting it surface only at report validation. A `.get('confidence')` returning the string `'None'` strongly suggests the subagent serialized a null.

## D10 — `sweep_disposition[]` absent from the consolidated manifest

**Where:** `.work/threat-model-manifest.json` — no `sweep_disposition` key.

**Symptom:** warning `carries no sweep_disposition[] — the per-family sweep audit cannot distinguish 'checked, clean' from 'never checked'`; the appendix renders the fallback "cannot distinguish" fragment.

**Fix:** same class as D2 — the QA consolidation didn't carry group-level sweep records upward. If the schema intends QA to emit it, the prompt/verify should enforce non-empty `sweep_disposition[]` before finalize; if not emitted, the warning is structural noise that will fire on every run.

## D11 — Two `violated` flow_check rows with no finding/evidence link

**Where:** group manifests (sharedlibraries group) — `F1` `sibling-revocation`, `F2` `secret-in-url`, disposition `violated`, no `finding_id`/`evidence`.

**Symptom:** post-merge warnings — a violation recorded without the defect landing in the register or a candidate.

**Fix:** enforce at group-manifest verify: `disposition == 'violated'` ⇒ non-empty `finding_id` or `evidence` (validator already warns; catching it at group verify would let the driver retry the group instead of shipping the warning).

## D12 — Recommendations coverage gap (12 Mediums uncovered)

**Where:** `threat-model-manifest.json` `recommendations[]` vs register.

**Symptom:** warning — 12 active Medium findings covered by no recommendation: `SR-4a528c6308`, `SR-5897ee50d1`, `SR-97b6aa149e`, `SR-e45f36e13d`, `SR-6e2e736011`, `SR-9a0abd8f5f`, `SR-4862c54c9c`, `SR-bedb5917f4`, `SR-6d651f5d54`, `SR-8b13c96627`, `SR-b74b4c1c15`, `SR-e3eaccf9e3`.

**Fix:** instruct QA to emit a recommendation (or an explicit `no-recommendation` record) for every active Medium+; or accept a declared gap — the warning currently can't distinguish "no fix worth recommending" from "forgot".

## D13 — Untriaged repo-facts signals never reconciled

**Where:** `repo-facts.json` — 17–20 secret candidates, 1 runtime security setting (`vite.config.ts`), 5–8 high-risk code patterns not referenced in the report or register. (Counts shifted between passes as report references changed — itself a sign the reconciliation is text-level, not id-level.)

**Fix:** these are sweep-shaped signals — either route them into a group's checklist (so each gets a finding/candidate/explicit-clearance) or have QA emit a `sweep_disposition` entry per signal class. Today they surface only as an unbounded warning list.

## D14 — Missing contract subsection `### Micro-Frontend / Shared Runtime Flows`

**Where:** `dfd-summary.md` / rendered DFD section.

**Symptom:** warning — heading absent despite repo-facts MFE/shared-runtime signals.

**Fix:** `render_dfd` should emit the contract subsection whenever repo-facts carries MFE signals (even a "no qualifying flows — signals resolved to X" body), matching how other required headings behave. An absent heading when signals exist is the ambiguity the check exists for.

## D15 — Orchestrator-authored counts can drift from manifests

**Where:** `appendix.md` / report — verification-bounds prose.

**Symptom:** report-qa defect — prose claimed `1 finding left Inferred, not confirmed` while `threat-model-manifest.json['inferred_findings']` listed 2 (`SR-5cdcf98ce1`, `SR-489686a74f`).

**Fix:** render the inferred-count mechanically like the other assurance fragments (risk roll-up, control ledger), or add a validator check: count of `inferred` findings in `findings.json` vs any "N finding(s) left Inferred" statement in the report. Same class of drift applies to "N citations unsupported".

## D16 — `terminal_asset_id`/pending-id asymmetry between findings and attack paths

**Where:** `.work/findings.json` — findings carry `SR-PENDING-*` ids and attack paths `AP-PENDING-*` ids; stable ids are assigned at delta/finalize.

**Observation (not a bug, a footgun):** remediation had to patch **three** copies of the register (`.work/findings.json` with PENDING ids + `pending-to-stable-id.json` indirection, `.work/findings-delta.json`, output `findings.json`) plus `arch-graph.json` to make one logical fix stick through re-assembly. The `remediate` action's contract doesn't say which file is authoritative per field — `findings-delta.json` turned out to feed the output register, `findings.json` the flow_checks-adjacent checks.

**Fix:** document per-field authoritative sources in the remediate action's `policy`, or have the driver apply register-level fixes itself via a bounded script (it's a well-scoped transform: "reconcile supersedes/asset_id/terminal_asset_id").

## D17 — `confidence`/`question_to_verify` and `sweep_disposition` warnings are unactionable in remediation

**Where:** remediate policy vs warning classes.

**Symptom:** warnings whose only fix is re-analysis (G7 overlaps, DC candidate fields, sweep dispositions, untriaged signals, MFE heading content) permanently occupy the warning budget — ~54 of 56 warnings this run. The gate "PASSED (with warnings)" carries no signal for a *new* warning in a future run.

**Fix (optional):** a baseline/waive mechanism for acknowledged residual warnings, or a `notes_for_appendix`-style structured channel so the appendix can be generated rather than hand-written.

## D18 — Raw secret value persisted in work-dir prose

**Where:** `.work/discovery-summary.md` row 4 originally carried `BOOTSTRAP_ADMIN_PASSWORD=ChangeMe123!` verbatim (masked only in the output report).

**Observation:** the mask boundary is output-only — work-dir files are "internal evidence" and retain the value. Probably intentional (citation fidelity), but note the subagent *reproduced* a secret-shaped span into prose in the first place; `mask_text` at section-write time would prevent the D1 class entirely if applied upstream.

---

## Fix-priority summary

| ID | Defect | Layer to fix | Effect if unfixed |
|---|---|---|---|
| D1 | `ado_password` eats backtick / re-masks placeholders | `secret_mask.py` pattern | Hard validator error every run containing `Password=` in prose |
| D2 | `flow_checks[]` not consolidated | aggregation / `finalize_report.py` | 4 hard errors + missing coverage fragment |
| D4 | self/circular `supersedes` | delta / stable-id assignment | register contradicts itself; QA defect class |
| D5 | `rationale.asset_id` vs prose | QA verify or new validator check | dangling asset bindings |
| D6 | null `terminal_asset_id` + missing asset | QA verify + discovery asset inventory | hard error |
| D7 | contract table columns | discovery prompt + early header check | hard errors caught only at final gate |
| D3 | flow_id aliases | group prompt + canonicalization | inventory/count mismatch errors on any flow_checks merge |
| D8 | non-ASCII mermaid | prompts + mermaid lint | 7 warnings |
| D9 | DC `confidence`/`question_to_verify` | discovery prompt + verify enum check | 26 warnings |
| D10 | `sweep_disposition[]` absent | QA schema/verify | permanent warning + degraded fragment |
| D11 | `violated` rows without evidence | group verify | warnings |
| D12 | recommendation coverage | QA prompt or declared-gap schema | warning |
| D13 | untriaged repo-facts signals | sweep routing / disposition records | warnings, unbounded |
| D14 | missing MFE heading | `render_dfd` contract emission | warning |
| D15 | prose counts drift | mechanical render or validator check | QA defect class |
| D16 | multi-file register authority | remediate contract / driver script | remediation cost + risk of partial fixes |
| D17 | residual-warning budget | baseline mechanism (optional) | warning fatigue |
| D18 | raw secret in work-dir prose | upstream `mask_text` (policy decision) | secrets sit unmasked in `.work` |
