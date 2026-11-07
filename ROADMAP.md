# Security Architecture Review Plugin — Roadmap

**Status:** improvement proposals evaluated and **approved** (grilling
session, all recommendations accepted with the shapes recorded below).
This file is the committed work plan. Development-only — never ships to
`plugin/`.

Delivery shape (settled): themed commits on one branch; a single version
bump to `0.2.0` when the batch lands, applying the AGENTS.md sync rules
(`plugin.json`, every `SKILL.md` version + changelog, `plugin/README.md`
table, `CHANGELOG.md`, requirements Status, `decisions.md`). Contract
amendments are called out per item; `decisions.md` gains a mechanism entry
for each shipped item at implementation time.

Execution order is dependency-driven: measurement first (its result gates
trust in the ID contract), then interop, findings quality, self-protection,
evaluation rigour, housekeeping.

---

## Wave 1 — Trust foundations

### W1.1 Re-measure finding-ID stability under schema 3.0 (was A2)

`evaluation/baseline.json` `id_stability` still records the v2-basis ~7%
measurement that motivated the rebase; no post-change numbers exist. Run
each corpus a second time, score with `tools/evaluate.py --baseline`,
record whether `defect_class | file-anchor` actually stabilised IDs.

- **Touches:** `evaluation/baseline.json`, `evaluation/results/`.
- **Contract:** none. **Effort:** S.
- **Gate:** if stability did not improve materially, revisit the ID basis
  before building consumer-facing features on it.

### W1.2 SBOM export — `export_sbom.py` → CycloneDX (was A1, scope decided)

Read-only transform of `arch-graph.json` (`<out>/.work/arch-graph.json`,
`--graph` input matching the other consumers' file-arg pattern) to CycloneDX
JSON covering **third-party packages only** — `package_coordinates`
{ecosystem, name, version, direct, resolved_via} → purl/components +
dependency graph. First-party arch-graph nodes are out of scope for v1
(additive later if portfolio consumers want them). Spec version pinned at
implementation (1.5 preferred for consumer compatibility).

- **Touches:** new `plugin/scripts/export_sbom.py`, new
  `plugin/references/*-schema.json` for the output, `plugin/docs/scripts.md`
  row, `plugin/docs/ci.md` consumer note, `tests/test_export_sbom.py`,
  **OUT-19 amendment** (fifth bundled consumer).
- **Contract:** OUT-19. **Effort:** M. **Risk:** low — emit-only.

### W1.3 Dependency-vulnerability disclosure (was A3c)

Every report's coverage disclosure states plainly that
`reachable-vulnerable-dependency` / `known-exploited-dependency` are out of
scope (no advisory feed, OUT-14) and that the SBOM export + a downstream
scanner is the intended path — "no dep-vuln findings" must never read as
"no vulnerable dependencies".

- **Touches:** `plugin/references/report-template.md` coverage section,
  `plugin/references/evidence-rules.md` if needed, agent/skill mirrors per
  AGENTS.md sync rule.
- **Contract:** none (disclosure wording). **Effort:** XS.

---

## Wave 2 — Findings quality

### W2.1 Detection guidance — prose level (was B1a)

Mitigation/narrative guidance requires naming the detection signal that
would evidence exploitation (log line, metric, alert) or stating "no
detection surface applicable"; the QA audit samples for it. No schema
field — machine-readable detection data only on proven consumer demand.

- **Touches:** `plugin/references/evidence-rules.md`,
  `plugin/references/report-template.md`, matching agent/skill guidance.
- **Contract:** none. **Effort:** S.

### W2.2 Asset criticality — context.json input (was B2, shape decided)

Optional `criticality` on `context.json` `assets[]` with enum
**`crown-jewel | standard | low`** — deliberately not `high|medium|low`,
which already means risk rating. Feeds Impact reasoning in threat-model/QA
passes and report narrative; absent ⇒ current behaviour, disclosed.
`findings.json` unchanged — no schema bump; emission only on consumer
demand. Requires consumers to actually maintain `context.json` to earn its
keep.

- **Touches:** `plugin/references/context-schema.json`,
  `plugin/references/risk-matrix.md`,
  `plugin/references/discovery/data-classification.md`, threat-model
  agent/skill guidance, `plugin/docs/usage.md` context.json docs.
- **Contract:** context-schema (optional field — verify whether an OUT-18
  note is warranted at implementation). **Effort:** S–M.

### W2.3 Compliance crosswalks — NIST CSF 2.0 + SOC 2 (was B3, both approved)

Two pinned reference files under `plugin/references/frameworks/` in the
same pattern as `iso-27001-annex-a.md`: `nist-csf-2.0.md` (functions →
defect-class mapping) and `soc2-cc.md` (Trust Services Criteria →
defect-class mapping), each with pinned version/retrieval/review-by dates.
Admit both in `categories[].framework` where the schema allows; update
`frameworks/README.md` currency table and `plugin/docs/frameworks.md`.

- **Touches:** two new reference files, `frameworks/README.md`,
  `docs/frameworks.md`, possibly `findings-schema.json` framework enum +
  `defect-classes.md`.
- **Contract:** possible schema enum note. **Effort:** S each.

### W2.4 OWASP ASVS verification reference (was B4)

Pinned subset `plugin/references/frameworks/owasp-asvs.md` (latest stable
at implementation time, per corpus convention) so each finding's
`verification` hint can cite a stable requirement ID (`ASVS V4.x`).

- **Touches:** new reference file, `frameworks/README.md`, agent/skill
  verification-field guidance.
- **Contract:** none. **Effort:** S–M.

---

## Wave 3 — Plugin self-protection

### W3.1 Guard-presence probe (was D1, fail-loud approved)

At `init`/preflight, verify the write guard is actually armed for this
session — hook registered, sentinel writable, matcher covers the session's
write tools. **Fail loudly** (abort) on a determined-unsupported surface
*and* on an inconclusive probe, per the OUT-11 fail-closed principle;
downgrade-with-disclosure is the fallback only if Desktop probing proves
unreliable in practice.

- **Touches:** `preflight.py` or `sec_review.py init`, possibly
  `hook_guard.py --probe`, `plugin/docs/guardrails.md`, **OUT-21 wording**
  if behaviour shifts from "out of scope" to "detected and refused".
- **Contract:** OUT-21 possibly. **Effort:** S–M. **Risk:** medium —
  false refusals on supported surfaces; test on CLI and Desktop.

### W3.2 Exec-call telemetry — disclose only (was D2b)

Count exec-tool calls observed during a run and disclose the count in the
report's coverage section ("target-code execution is instruction-bound,
not mechanically enforced"). No enforcement — a scoped exec denylist is
parked until a dedicated legit-vs-illegit exec test corpus exists (a wrong
deny breaks every review).

- **Touches:** hook or driver counting, report-template coverage section,
  `docs/guardrails.md` residual-gap note updated.
- **Contract:** none. **Effort:** S.

---

## Wave 4 — Evaluation rigour

### W4.1 Diff/sampled-mode corpus eval (was C1, harness first)

Extend the evaluation harness to run existing corpora under `--since`
(synthetic diff basis) and forced `sampled` mode; assert the scoped
disclosure, excluded-component lists and carry-forward semantics appear
and scores stay honest. Reuses existing ground truth — no new corpus.

- **Touches:** `tools/evaluate.py` or a sibling, `evaluation/baseline.json`
  entries for the new modes.
- **Contract:** none (evaluation-only). **Effort:** S–M.

### W4.2 `terraform-iac` corpus (was C1)

New synthetic corpus with planted IaC-plane findings: exposure keys,
state-file adjacency, unpinned providers, public buckets — exercising the
secrets/IaC discovery paths end-to-end.

- **Touches:** `evaluation/corpora/terraform-iac/`, `expected.json`,
  `evaluation/baseline.json`.
- **Contract:** none. **Effort:** M.

### W4.3 Adversarial corpus extensions (was C3)

Extend `prompt-injection-repo` with obfuscated finding shapes: findings in
minified/generated code, base64-encoded config blobs, citations split
across files — measuring whether citation discipline degrades under
evasion.

- **Touches:** `evaluation/corpora/prompt-injection-repo/`,
  `expected.json`, baseline entry.
- **Contract:** none. **Effort:** S.

---

## Wave 5 — Housekeeping

- **W5.1 `tools/run_tests.py`** — discovers and runs all `tests/test_*.py`,
  reports per-file pass/fail. No pytest migration. Effort XS.
- **W5.2 `--previous` documentation** — verified: `sec_review.py`
  auto-passes `--previous <out>/findings.json` when present, so delta is
  automatic within the same `--out`; document that in `docs/usage.md` and
  defer a user-facing flag until a cross-location consumer exists.
  Effort XS.

---

## Parked with explicit triggers (not rejected — revisit on evidence)

| Item | Trigger to revive |
|---|---|
| Bundled advisory snapshot (A3b) | Evidence of consumers without vuln scanners |
| `detection` schema field (B1b) | Consumer asks for machine-readable detection data |
| Criticality in `findings.json` (B2b) | Consumer demand → schema 3.1 |
| Non-Azure work-item emitters (A4) | A real Jira/GitHub Issues consumer |
| LINDDUN privacy lens (C2) | Confirmed PII-processing review target |
| `api-first` / serverless corpora | Target-shape demand |
| Framework expansion: SAMM, CSA CCM, MASVS (E2) | Consumer demand per framework |
| Scoped exec enforcement (D2a) | Dedicated legit-vs-illegit exec test corpus |

## Rejected (recorded so they are not re-proposed)

- HTML/PDF report export — Markdown+Mermaid is the contract.
- Auto-remediation / code-writing — findings only is the design.
- Live advisory/framework fetch — OUT-14 absolute; pinned offline corpora
  are the only compliant path.
- Attack-chain candidate generator revival — measured ~1% yield; organic
  QA-confirmed paths stay.
- Jira/Slack/notification integrations — consumer-pipeline concerns.
- Penetration testing / dynamic analysis — out of scope by design.
