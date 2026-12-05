# Plugin Instruction and Context Review — Proposal

**Date:** 2026-12-05
**Status:** For maintainer review; proposal only, no runtime behavior changed
**Reviewed revision:** `fd2826d` (`main`, synchronized with `origin/main`)
**Purpose:** Stress-test the shipped instructions, references, and rules for accuracy, context efficiency, and how much room the models have to exercise judgment.

## Executive recommendation

Do not solve this by broadly deleting instructions. The plugin has real output contracts, user-owned state, an instruction-bound execution boundary, and useful machine-checked safety and quality gates. Removing those to make prompts shorter would trade visible friction for missed findings, unsafe tool use, or outputs downstream consumers cannot read.

The better direction is to make the instruction hierarchy explicit:

1. **Keep the outcome and safety contracts hard.** Preserve evidence discipline, untrusted-content handling, write containment, no target-code execution, coverage honesty, the findings schema, stable IDs, and user-owned triage behavior.
2. **Correct claims that overstate what the runtime enforces or what `--full` removes.** These are more important than shaving words: they affect trust and user expectations.
3. **Load analysis guidance by branch.** Keep the main procedure short, use references only when a discovered condition calls for them, and avoid rereading large output templates in every component-group task.
4. **Give models discretion over analysis, not the interface.** Treat taxonomies and checklists as minimum coverage lenses rather than an exhaustive list of possible threats; keep the stable report and machine-readable contracts fixed.
5. **Benchmark before changing model pins or prompt length.** Measure detection quality, variance, context load, and time with the current evaluation corpus. “Less instruction” and “more model freedom” are hypotheses to test, not guaranteed improvements.

The plugin already benefits from progressive disclosure: its runtime instructions are mostly in invoked skills and task-specific agent profiles, not a plugin-root `AGENTS.md` that is always loaded. Devin documentation says a skill's full body and supporting files load on invocation, while its name and description are what the model sees by default. Therefore the repository's total word count is **not** the context cost of every session. The clear avoidable load is narrower: some invoked stages explicitly require reading all listed references, including documents that are only conditionally relevant.

## Review basis

I reviewed the shipped skills, custom-agent profiles, references, user-facing docs, the development decision ledger, and the evaluation baseline. The relevant findings below cite the current file and line numbers so they can be checked against the reviewed revision.

At rest, the six `plugin/skills/*/SKILL.md` files contain about 16.6k words and the four custom-agent profiles about 26.7k words, or roughly 43.3k total before counting references. This is an inventory of the prompt corpus, **not** a claim that all of it is injected at once. The review skill delegates to profiles; the plugin structure document says the driver tells each subagent to read its profile. Instrument the actual files read per stage before assigning a context cost to mirrored skill/profile content.

## Findings and proposals

### P1 — Make the no-network boundary accurate

**Evidence**

- `plugin/docs/guardrails.md:143-173` describes network isolation as capability absence and says an injected fetch instruction is “unexecutable by construction.”
- The same document at `:177-255` says there is no declarative `exec` deny mechanism and that an agent can still build, install, or fetch if it chooses.
- Each analysis profile grants `exec`; for example, `plugin/agents/threat-model-subagent.md:6-12,114-126`.
- The skills also use absolute language such as “No network access” (`plugin/skills/review/SKILL.md:280-283`; `plugin/skills/threat-model/SKILL.md:408`).

**Assessment**

There is no dedicated `fetch`/`webfetch` tool in these profiles, and the bundled scripts do not make outbound requests. But `exec` remains available and can invoke network-capable shell tools or code. The plugin's own later “Exec restrictions” section correctly labels this limitation instruction-bound; the earlier capability-absence claim is stronger than the actual boundary.

**Proposal**

- Change the rule's name and wording to **“No network use; dedicated fetch tools are absent, but `exec` network access is instruction-bound.”**
- State the positive behavior first: use only repository-local evidence and bundled references; do not make network requests. Then disclose that this is a model instruction, not an `exec` sandbox.
- Keep the no-fetch profile check, but describe exactly what it proves. It proves no dedicated fetch tool is granted; it does not prove shell networking is blocked.
- If no-network is intended as a security guarantee rather than a behavioral requirement, investigate an OS/container/network policy that blocks outbound access for the review process. Only call it enforced after a probe demonstrates the block on each supported surface.
- Update the README, guardrails page, skills, and agent profiles from one approved wording. Keep the untrusted-repository rule and do not grant a network tool as a shortcut.

**Why this matters:** An honest residual-risk statement is more valuable than a stronger-sounding but false isolation claim. The current guardrails page already has most of the nuance; the fix is to remove the contradiction and consistently distinguish tool absence from command-level network access.

### P1 — Define exactly what “full” means

**Evidence**

- `plugin/README.md:25,85` and `plugin/docs/usage.md:211` say `--full` lifts every internal cap.
- `plugin/skills/review/SKILL.md:103,133,220-224` makes the same broad claim.
- `decisions.md:1142-1146` says `--full` does not lift `--max-per-group`, graph-hop, batching, per-file, and hygiene-dedup bounds. That section also says a report-QA citation sample remains, but later decision 32 says citation quote-and-verify now applies to all citations (`decisions.md:1261-1263`); that particular caveat is stale.

**Assessment**

The product has more than one kind of bound. `--full` lifts scan and candidate-read/adjudication coverage limits, but some context-window, batching, and anti-hang limits remain. “Every cap” makes a stronger promise than the code and decisions support. Conversely, “exhaustive” should not be read as “every operation in the pipeline has no limit.”

**Proposal**

- Define three terms in one source of truth: **coverage limits** (which `--full` lifts), **resource/robustness limits** (which remain), and **scope limits** (for example, `--since`).
- Replace “lifts every internal cap” with a precise statement such as: “`--full` disables the sampled-mode candidate/history/hygiene caps and enables exhaustive candidate adjudication; context and batching safeguards remain.”
- Make the Appendix disclose any remaining bound that actually reduced analysis. A bound that only changes task grouping need not be presented as a coverage gap.
- Reconcile `decisions.md` section 30 with section 32 so the citation-sampling note is removed, then use the same wording in the README, usage guide, skill, and requirements document.
- Add a validator assertion or docs test that rejects the phrase “every cap” unless the implementation truly has no non-liftable caps.

**Why this matters:** It preserves the useful user choice between sampled and exhaustive candidate review without implying an unbounded scan or an unlimited context window.

### P2 — Remove contradictory live-fetch guidance

**Evidence**

- `plugin/skills/threat-model/SKILL.md:63-64` says the bundled corpus is authoritative and the profile has no network access.
- `plugin/skills/threat-model/SKILL.md:131-143` nevertheless tells the agent to note whether references were “refreshed by live fetch.”
- `plugin/references/frameworks/README.md:1-5` says live web fetching is unavailable and a reference shortfall must be reported.

**Proposal**

Remove the live-fetch clause. Say that the skill uses the pinned local corpus, does not refresh references during a review, and records a `reference_gap` when the bundled material is insufficient or past its review date. Keep framework refreshes as a maintainer-time activity, with a source/version and retrieval date recorded in the corpus.

**Why this matters:** This is a direct contradiction in an active instruction. An agent may either waste effort trying to fetch or claim a refresh that did not happen. The pinned corpus is a good reproducibility and safety decision; the runtime instructions should reinforce it.

### P2 — Benchmark the model pin instead of assuming it is optimal

**Evidence**

- `review`, `triage`, and all four agent profiles pin `swe-2-1-high`; examples include `plugin/skills/review/SKILL.md:17`, `plugin/agents/discovery-subagent.md:4`, and `plugin/agents/threat-model-subagent.md:4`.
- The review skill says the pin overrides the session model (`plugin/skills/review/SKILL.md:124-130`).
- `plugin/docs/plugin-structure.md:47` and `decisions.md:1276-1287` explain the chosen high tier and the prior cap on Max-tier use.
- Devin's skill documentation defines `model` as an override of the active session model; its subagent documentation says a custom profile's `model` field pins that profile. See [Creating Skills](https://docs.devin.ai/cli/extensibility/skills/creating-skills) and [Subagents](https://docs.devin.ai/cli/subagents).
- The current evaluation baseline explicitly says several runs emulated profiles with `subagent_general` and did not exercise multi-model isolation (`evaluation/baseline.json:62,110,130,151`).

**Assessment**

The high-tier choice is deliberate, not accidental, and may be the right default for deep security work. However, it also means an installed review skill does not simply use the model selected for the session. The current evidence does not establish that every stage—including low-complexity triage—needs the same tier, nor does it compare the pinned tier with current alternatives on the current pipeline.

**Proposal**

- Do not remove the pins immediately. First run a paired evaluation with the pinned configuration and a small number of currently supported alternatives (for example, a standard SWE tier and one capable non-SWE model).
- Keep the target commit, arguments, references, and output contract identical. Repeat each condition at least three times on representative corpora: a clean/negative control, an agentic repo, and a multi-service or polyglot repo.
- Gate every candidate on must-find recall, must-not-find behavior, citations, structural validation, coverage disclosure, and false-positive review. Compare severity consistency, finding-set variance/ID stability, elapsed time, and phase/subagent counts as quality/performance measures.
- Test prompt/reference reductions separately from model changes; changing both at once would make a regression hard to diagnose.
- Decide whether the product should keep a consistent high default, offer a documented maintainer override, or expose supported model profiles to users. Do not imply that choosing a session model changes a custom subagent whose profile is pinned.
- Do not invent cost figures. Record cost only where the platform exposes it reliably; otherwise point users to session statistics and report observable run-time measures.

**Why this matters:** It answers “let models do their best” with evidence. The model pin may be a quality control, a needless override for some stages, or both; only stage-by-stage measurements can distinguish those cases.

### P2 — Use conditional reference loading and eliminate avoidable repetition

**Evidence**

- `plugin/skills/discovery/SKILL.md:75-99` explicitly says every listed reference is read on every invocation; its table contains 15 references for discovery, DFD, tenancy, secrets, deployment, and diagram work.
- `plugin/skills/threat-model/SKILL.md:66-85` requires a shared set of references, then selects additional frameworks by component type. The unconditional set includes `references/report-template.md`, which is 579 lines; the threat-model task runs per component group (`plugin/docs/plugin-structure.md:47`).
- The six skills and four profiles contain about 43.3k words in total. `AGENTS.md` also requires skill/agent pairs to stay in sync, making duplication a maintenance burden as well as a possible context cost.
- Devin's [local customization guide](https://docs.devin.ai/desktop/devin-local/customizations) describes skill progressive disclosure: supporting material is available when a skill is invoked; it is not all injected as always-on context.

**Assessment**

The plugin already does several things well: it has no plugin-root `AGENTS.md`, scopes framework loading using `applicable_frameworks`, and uses manifest pointers so later agents need not read whole report sections. Do not discard those mechanisms or claim the entire 43.3k words are loaded per review.

The avoidable part is explicit: discovery reads all 15 references even when a branch such as multi-tenancy or a particular integration is absent; threat-model groups repeatedly read a large report template although most do not author the full report. The mirrored skill/profile instructions also make edits harder to keep aligned.

**Proposal**

1. **Measure the active context first.** Add a development-only trace or checklist recording which skill, agent, and reference files each stage actually reads. Capture file/word counts per stage, not a repository-wide total.
2. **Keep a short stage procedure.** Put the stage goal, required inputs, output contract, and completion checks in the invoked instruction. Move rare syntax, examples, and long taxonomies behind a pointer that names the exact trigger for reading them.
3. **Make reference triggers explicit.** Examples: read tenancy guidance when a multi-tenant store or tenant identity is found; read CI/CD detail when a build/deploy boundary exists; read framework files only for applicable component types. Continue to require baseline evidence and schema files where every finding depends on them.
4. **Replace the full template dependency.** Extract the threat-model findings/output requirements into a concise contract or schema; load report-template examples only when authoring the final report or resolving a template-specific QA defect.
5. **Choose one canonical home for mirrored instructions.** After confirming the actual profile/skill invocation path, either make the profile a small role-and-pointer document or generate/check the mirrored fragments from one source. Add a sync test for any hard rule that remains duplicated.
6. **Keep complete coverage separate from reference loading.** Conditional loading controls context, not whether a relevant control family or flow is considered. Require the model to record a coverage gap when the applicable reference or source cannot be inspected.

**Why this matters:** Context reduction should come from not loading irrelevant material, not from making the reviewer skip relevant analysis. The discovery skill's own “always read all references” statement is the clearest first target.

### P2 — Separate fixed contracts from analysis guidance

**Evidence**

- The review skill tightly specifies action execution, output ownership, and formatting (`plugin/skills/review/SKILL.md:75-94,144-193`).
- Discovery and threat modeling also prescribe detailed taxonomies, step sequences, exact output sections, and repeated “never” constraints. Some are machine contracts; others are analysis tactics or examples.
- The plugin already has deterministic scripts for schema, ID, citation, and report checks (`plugin/docs/plugin-structure.md`, pipeline section).

**Proposal**

Classify each instruction as one of four kinds and write it accordingly:

| Kind | Keep it firm? | Best home |
|---|---|---|
| User-visible outcome contract (report sections, schema, IDs, scope/delta semantics) | Yes; gate mechanically where possible | Requirements, schemas, validators, concise skill contract |
| Safety boundary (write scope, untrusted content, no target execution, user-owned state) | Yes; state exact enforcement and residual limits | Guardrails plus profile reminder; hooks/scripts for enforceable parts |
| Analysis coverage lens (control families, framework categories, SAST shapes) | Required as a minimum checklist, not a whitelist | Short procedure with conditional reference pointers |
| Style and examples (wording, table examples, candidate heuristics) | Guidance, not a reason to suppress a valid finding | On-demand reference |

Add a positive instruction to the analysis profiles: **“Use the taxonomy and examples to widen coverage; they are not an exhaustive list of threats. Follow repository-specific evidence even when it does not match a named example, and use the existing `*-other` class where appropriate.”** Do not invent new schema values or framework IDs. Conversely, do not make exact IDs, citations, output fields, or user-owned data behavior “flexible”; those are real contracts.

Review repeated prohibitions sentence by sentence. Keep prohibitions that carry a safety boundary, but pair them with the desired behavior. Remove duplicate prohibitions and stylistic no-ops only after an ablation run shows they do not affect outcomes.

**Why this matters:** The goal is not a softer security review. It is to stop incidental process phrasing from competing with the safety and outcome contracts, while giving the model room to notice threats the checklist did not anticipate.

### P3 — Evaluate the DFD presentation burden before changing it

**Evidence**

- Discovery requires diagrams for documented flow categories (`plugin/skills/discovery/SKILL.md:204-220`), and the design decision says every documented flow is drawn (`decisions.md`, decision 28).
- The report also carries structured `flows[]`, flow-property coverage, and narrative evidence; these are separate ways to represent related information.

**Proposal**

Keep the complete, machine-readable flow inventory and its coverage checks. Experiment with a more compact reader-facing representation: one diagram per meaningful trust-boundary or flow family, plus a concise table for the individual flows, rather than duplicative narrative and a diagram for every repetitive path. Compare the current and compact reports blind for flow comprehension, boundary accuracy, security-finding recall, diagram parse success, and report length. Change the output contract only if the compact version preserves reader utility and all existing coverage assertions.

**Why this matters:** Diagrams are valuable, but a formatting contract should earn its context and report space. This is a measured optional optimization, not a recommendation to drop DFD coverage.

### P3 — Refresh the evaluation evidence and stale development notes

**Evidence**

- `evaluation/baseline.json:258-260` says only four of nine corpora have a second run, only one native schema-3.0 run exists, and fresh schema-3.0 runs across the corpora remain outstanding.
- Some run notes say profiles were emulated and multi-model isolation was not exercised (`evaluation/baseline.json:62,110,130,151`).
- The baseline's `plugin_version` is `1.0.0` (`evaluation/baseline.json:5`), while the shipped manifest and README say `0.8.0`; confirm whether this field is historical plugin provenance or stale metadata.
- `research/plugin-qa-improvement-change-request.md:3` still says “proposal for approval — no implementation yet,” while `decisions.md:1209-1274` records the v0.8.0 implementation of several of its central items (control falsification, flow checks, rejected-chain accounting, coverage tables, and citation quote verification).
- `plugin/skills/review/SKILL.md:316-324` broadly warns that Python `-c` one-liners produce Windows parser/encoding errors; the actual failure depends on quoting and console encoding, not on every `python -c` invocation.

**Proposal**

- Refresh the schema-3.0 evaluation results on real plugin profiles before using the older baseline as evidence for prompt/model choices. Run repeated tests for finding-set variance; current one-run corpora cannot establish stability.
- Clarify the evaluation baseline's `plugin_version` field against the shipped plugin version; label the field's historical meaning if it is not meant to track the current manifest.
- Add a comparison report for prompt/model experiments that distinguishes hard evaluation gates from quality metrics and records exactly which profile/model ran.
- Mark the November change request as implemented, partially implemented, or superseded, with links to the decision and any remaining work. Reconcile the stale citation-sampling caveat in decision 30 with decision 32.
- Narrow the Windows note to the real risks: prefer bundled scripts for repeatability; quote commands carefully and set UTF-8 output when needed. Avoid stating that all one-liners fail.
- Keep the existing synthetic negative cases; reducing instructions without preserving false-positive tests would reward a reviewer that reports everything.

**Why this matters:** Prompt and model changes are only defensible if the baseline exercises the current pipeline. The repository's evaluation guidance correctly says behavior should be measured rather than argued; the next version of this proposal should follow that rule.

## Suggested implementation sequence

1. **Accuracy-only pass:** fix the network wording, live-fetch contradiction, `--full` semantics, stale decision/change-request status, and Windows shell wording. This should not weaken runtime behavior.
2. **Context inventory:** measure actual per-stage file loads and identify duplicated profile/skill instructions and always-loaded references. Do not optimize based on total repository word count.
3. **Controlled ablations:** test one change at a time—conditional references, compact output guidance, then model choices—against the same commits and evaluation corpora.
4. **Review the DFD tradeoff:** only after the lower-risk accuracy and context work has data.
5. **Update contracts and release notes:** if any change alters report outputs, coverage disclosure, findings semantics, or security boundaries, update the requirements source of truth and the matching tests/docs before releasing.

## Acceptance criteria

- Every statement about a runtime boundary identifies whether it is **mechanically enforced**, **probed but platform-dependent**, or **instruction-bound**.
- `--full` documentation names what it lifts and what it retains; no user-facing page says “every cap” unless that becomes literally true.
- No runtime instruction implies that a reference was refreshed if the review is offline.
- Any prompt reduction or model change passes all existing hard evaluation gates: must-find recall, must-not-find behavior, schema/structure, citations, scope honesty, and user-owned-state constraints.
- Performance comparisons include per-stage elapsed time and active profile/model; cost claims are made only from platform-reported usage data.
- New reference pointers state a clear trigger, and mirrored hard rules have one canonical source or a test that detects drift.

## Questions to grill

1. Is “no network” a security guarantee the plugin must enforce, or a required behavior with an explicitly accepted `exec` residual? If it is a guarantee, which supported runtime can block and probe shell networking?
2. Should `--full` mean “all surfaced candidates considered within fixed resource safeguards,” or should it promise an unbounded analysis? The current implementation supports the former.
3. Is a uniform `swe-2-1-high` default worth overriding the user's session model for discovery, every per-group threat task, QA, and triage? What regression would justify keeping that override?
4. Which is the product's primary optimization target: recall, low false-positive rate, review latency, cost transparency, or report usability? They may not all move together.
5. Do readers need every flow represented as a diagram, or do they need a complete flow inventory plus diagrams that expose the important trust boundaries?
6. Are the control/framework lists guardrails against omission, or do we want them to define the boundary of what counts as a finding? The recommendation here is the former.

## Primary references

- Devin, [Creating Skills](https://docs.devin.ai/cli/extensibility/skills/creating-skills) — skill model overrides, frontmatter, and the distinction between auto-approved skill tools and restricted subagent-profile tools. Accessed 2026-12-05.
- Devin, [Subagents](https://docs.devin.ai/cli/subagents) — custom profile model selection and profile behavior. Accessed 2026-12-05.
- Devin, [Local Customizations](https://docs.devin.ai/desktop/devin-local/customizations) — skill progressive disclosure and supporting files. Accessed 2026-12-05.
- Devin, [Plugin Overview](https://docs.devin.ai/cli/extensibility/plugins/overview) — plugin composition and optional root `AGENTS.md` rules. Accessed 2026-12-05.
- Devin, [Plugin Ecosystem](https://docs.devin.ai/product-guides/plugin-ecosystem) — hook behavior and supported plugin components. Accessed 2026-12-05.

## Files reviewed

`plugin/skills/`, `plugin/agents/`, `plugin/references/`, `plugin/docs/`, `plugin/README.md`, `plugin/.devin-plugin/plugin.json`, `security-architecture-review-plugin-requirements.md`, `decisions.md`, `evaluation/README.md`, `evaluation/baseline.json`, `research/plugin-qa-improvement-2026-11-20.md`, `research/plugin-qa-improvement-change-request.md`, and `AGENTS.md`.
