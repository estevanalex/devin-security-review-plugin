# Objectives-Sync Review — 2026-09-30

Companion session to `roadmap-grilling-session.md`. Question put to the
design tree: **do the plugin's objectives match what a security architecture
review and threat modelling tool should deliver from a code repository?**

Status: **Complete — frontier empty.** All three rounds settled
"as recommended" 2026-09-30. Outcomes folded into `ROADMAP.md` WP-B.
The PII fact behind Q4 was never provided — the privacy lens stays parked
until it is.

---

## 1. Verdict

Largely in sync — ahead of typical tools on evidence discipline, finding-ID
stability intent, re-run delta tracking, and the user-owned triage baseline.
Four real deltas against the standard deliverable shape (SDL/PASTA-style
review reports + industry tool conventions):

| # | Delta | Why it matters |
|---|---|---|
| 1 | **No residual-risk framing** | Findings score pre-mitigation only; a risk owner accepts *residual* risk, which is never stated. `risk-matrix.md`'s "No CVSS" is a separate, deliberate call — residual risk ≠ CVSS. |
| 2 | **No CWE mapping** | `defect-classes.md` maps to OWASP/API/ATT&CK only. CWE is the interoperable weakness taxonomy and the native `taxa` for the SARIF export already on the roadmap (WP-D). |
| 3 | **Compliance audience vs no governance mapping** | README names "compliance and audit consumers"; nothing maps to ISO 27001, NIST CSF or SOC 2. Objective and audience claim disagree. |
| 4 | **No privacy-threat lens** | No LINDDUN-class taxonomy; data classification exists but privacy threats are unmodelled. Conditional on targets handling PII. |

Minor: no per-finding remediation-verification hint; no
requirement-traceability (partially covered by the WP-D work-item plan).

## 2. Confirmed in-sync (not gaps)

- CVSS absence is a **stated** decision (`references/risk-matrix.md`:
  "Method: 3 × 3 … No CVSS") — defensible for design-time review where
  per-vuln vector precision can't be honestly evidenced from static analysis.
- Threat-actor vocabulary, platform-control review (three-tier),
  prompt-injection surface reporting, and coverage honesty all exceed the
  common baseline.

## 3. Grilling — Round 1

- **Q1 — Residual risk.** Add a post-mitigation risk statement per finding
  (expected rating *if the mitigation lands*) and an exec-summary roll-up?
  ➡️ Yes — small OUT-7/OUT-8 extension; it is the field a risk owner
  actually signs against.
- **Q2 — CWE mapping.** Add a CWE column to `defect-classes.md` and an
  optional `cwe[]` on findings?
  ➡️ Yes — closed-vocabulary mechanism already exists; it is also the
  `taxa` the WP-D SARIF export will resolve.
- **Q3 — Governance mapping.** Crosswalk defect classes to ISO 27001:2022
  Annex A / NIST CSF 2.0, or trim the "compliance and audit" audience claim?
  ➡️ Add the crosswalk — the audience is real for an APAC InfoSec tool, and
  it reuses the same pinned-corpus machinery.
- **Q4 — Privacy threat lens.** Scope a LINDDUN-class framework in, or defer?
  ➡️ Defer unless a review target demonstrably handles PII under an APAC
  privacy regime — the taxonomy only earns its corpus slot with a concrete
  driver. **(Needs your fact: do targets process PII?)**
- **Q5 — Remediation verification.** Require a per-finding "what proves the
  fix worked" hint?
  ➡️ Yes — strengthens the findings-only contract and complements the
  mechanical `Resolved` detection already in the delta loop.
- **Q6 — CVSS reaffirmation.** Confirm "No CVSS" stays a stated decision in
  the contract?
  ➡️ Reaffirm — write it into the requirements doc explicitly so the absence
  reads as designed, not missing.
- **Q7 — Requirement traceability.** Findings → requirement IDs for backlog?
  ➡️ No — defer to WP-D work-item export; tickets carry finding content,
  keeping ID bookkeeping singular.

## 4. Round 1 — settled (all "as recommended", 2026-09-30)

| Q | Decision |
|---|---|
| Q1 | Add per-finding post-mitigation risk statement + exec-summary roll-up. |
| Q2 | Add CWE column to `defect-classes.md` + optional `cwe[]` on findings. |
| Q3 | Add governance crosswalk to a pinned framework file — audience claim stands. |
| Q4 | Privacy threat lens deferred — enters scope only if a target demonstrably handles PII under an APAC privacy regime. |
| Q5 | Per-finding remediation-verification hint required. |
| Q6 | "No CVSS" reaffirmed and written into the requirements doc as a stated decision. |
| Q7 | No requirement-traceability field — deferred to WP-D work-item export. |

## 5. Grilling — Round 2 (frontier)

- **Q8 — Schema placement.** Fold `risk_after_mitigation`, `cwe[]` and
  `verification` into the schema-3.0 bump already scheduled in WP-B?
  ➡️ Yes — same rationale as the roadmap session's bundling: all optional
  fields, one migration note covers them, consumers pay for one version
  change.
- **Q9 — Crosswalk target.** Which governance framework first — ISO
  27001:2022 Annex A or NIST CSF 2.0?
  ➡️ ISO 27001:2022 Annex A — it is the audit lingua franca for APAC
  enterprises; NIST CSF is voluntary and SOC 2 is US-centric. A second
  crosswalk can follow the same pattern later.
- **Q10 — Crosswalk attachment.** Per-finding `governance[]` field vs
  defect-class-level mapping cited through `categories`?
  ➡️ Defect-class-level: a pinned `references/frameworks/iso-27001-annex-a.md`
  carrying the class→control crosswalk, cited via the existing `categories`
  mechanism — zero schema change, and the mapping stays deterministic rather
  than re-asserted per finding.
- **Q11 — Sequencing.** Do these ride WP-B (v1.x) or defer to v2.0?
  ➡️ WP-B. CWE + residual-risk + verification are schema-3.0 passengers; the
  ISO crosswalk is a reference file + vocabulary sync — the same class of
  change WP-B already is. Nothing here needs the v2.0 platform surface.
- **Q12 — Term: "residual risk".** Does it mean the model's expected
  post-mitigation rating, or the human's accepted-risk decision in the
  triage baseline?
  ➡️ Pin it as the *model's* expected rating-if-mitigated — a per-finding
  computed field. The triage baseline's `accepted-risk` stays the *human*
  decision term. Two concepts, two terms, no collision.

## 6. Round 2 — settled (all "as recommended", 2026-09-30)

| Q | Decision |
|---|---|
| Q8 | `risk_after_mitigation`, `cwe[]`, `verification` fold into the WP-B schema-3.0 bump. |
| Q9 | Governance crosswalk target: ISO 27001:2022 Annex A first. |
| Q10 | Crosswalk attaches at defect-class level in a pinned `iso-27001-annex-a.md`, cited via `categories` — no schema change. |
| Q11 | All of it rides WP-B (v1.x). |
| Q12 | "Residual risk" = the model's expected rating-if-mitigated (computed per-finding field); `accepted-risk` remains the human triage term. |

## 7. Grilling — Round 3 (final frontier)

- **Q13 — Residual roll-up mechanics.** What does the exec-summary
  residual-risk statement look like?
  ➡️ A deterministic two-column roll-up computed by the assembly script
  from `findings.json` — findings counted by current rating vs expected
  rating-if-all-mitigations-land ("7 High → 2 High expected
  post-mitigation"). Computed, not prose — consistent with the
  set-difference honesty already used for component coverage.
- **Q14 — `cwe[]` requiredness.** Optional forever, or required where the
  taxonomy defines one?
  ➡️ Required-when-mapped: `defect-classes.md` carries the CWE column, so
  emitting `cwe[]` is mechanical where a mapping exists; a class with no
  sensible CWE stays absent and says so in `coverage_gaps`. Optional-
  forever invites silent omission.

## 8. Round 3 — settled (all "as recommended", 2026-09-30)

| Q | Decision |
|---|---|
| Q13 | Exec-summary residual risk = deterministic two-column roll-up computed from `findings.json` (current rating vs expected-if-mitigated). |
| Q14 | `cwe[]` is required-when-mapped — the taxonomy column makes it mechanical; unmapped classes disclose in `coverage_gaps`. |

## 9. Outcome — verdict and amendments

**Verdict:** the objectives were substantially in sync with what a security
architecture review and threat modelling tool should deliver — the four
deltas found (residual risk, CWE, governance mapping, verification hint)
are contract-level additions, not redesigns. All land in WP-B.

**Requirements-doc amendments implied** (land when WP-B ships, per the
roadmap's contract-hygiene rule):

- OUT-2 / schema: `schema_version` 3.0 gains `risk_after_mitigation`,
  `cwe[]` (required-when-mapped), `verification` alongside the already-
  planned ID-anchor/`expected_units`/SARIF fields.
- OUT-6: CWE column joins `defect-classes.md`; ISO 27001:2022 Annex A
  joins the pinned framework corpus (defect-class-level crosswalk).
- OUT-7: residual-risk field + the "No CVSS" decision written explicitly.
- OUT-8: per-finding remediation-verification hint.
- OUT-10: Exec Summary carries the deterministic residual-risk roll-up.

**Parked:** privacy-threat framework (LINDDUN-class) — enters scope only if
a review target demonstrably handles PII under an APAC privacy regime.
