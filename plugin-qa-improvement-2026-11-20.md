# Review-Plugin QA & Coverage Improvement Guidance

**Date:** 2026-11-20
**Context:** Follow-up to `security-review-2026-11-19-b18b63d3.md`. That review was compared against an independent automated security scan of the same repository at the same commit. The independent scan corroborated most overlapping findings but surfaced several real defects the review missed — including one case where the review credited a control as *enforced* while a defect in that same control went unreported. This document converts those observations into generic process and QA instructions for future review runs.

The findings that motivated this guidance are deliberately described only as defect *archetypes*. The instructions below must cover them, but the goal is durable quality improvement, not a one-off punch list.

---

## 1. Gap archetypes observed

| # | Archetype | What went wrong (generalized) | Generic lesson |
|---|---|---|---|
| G1 | **Atomicity assumed, not tested** | A credential-consumption path was credited as an *enforced* control ("single-use", "transactional") because the check and the write both exist. In reality the validity check ran *outside* the transaction and the write did not re-assert the predicate — a classic check-then-act (TOCTOU) race. A related guarantee (revoking the principal's other live sessions on credential change) was also absent and unnoticed. | A control may only be listed as *enforced* after a falsification attempt passes. Presence of a mechanism is not proof of a guarantee. |
| G2 | **Rejected attack path swallowed a defect** | A multi-defect flow was analyzed for an attack chain; the chain was rejected because no exploitable secret crossed a boundary, and with it a real, independently-exploitable defect (a flow-state object not bound to the initiating party — enabling a forced-login pattern) was dropped entirely. | Attack-path adjudication must never delete a defect. Rejection reasons belong on the finding, not in place of it. |
| G3 | **Flow reviewed for one defect class, not all** | The same flow was scored for an open redirect and a token-in-URL leak, but its state/nonce-binding property was never checked. | Multi-step security flows need a *property checklist*, not a defect hunt: enumerate every property the flow is supposed to guarantee, then verify each. |
| G4 | **Canonicalization blind spot in an identifier guard** | A network-egress guard blocks dangerous *literal* addresses but was not tested against address-family transition/embedding forms (e.g., IPv6 transition prefixes that embed blocked IPv4 ranges) or name-vs-address resolution gaps. | Any guard that compares the *written form* of an identifier must be tested against every canonical form the underlying layer accepts. |
| G5 | **Validation strictness checked, presence not** | The review correctly swept for schemas that strip instead of reject, but missed a handler that casts the request body with *no schema at all*. | Boundary validation has two axes: present/absent and strict/permissive. Sweep both. |
| G6 | **Severity miscalibrated both ways** | A pure information-disclosure finding was rated High by bundling adjacent impacts, while a sibling availability finding was arguably under-rated. The independent scanner had the mirror-image error on the same defect. | Ratings need a calibration pass against the confirmed threat model and a rubric anchor — and a consistency check across same-class peers. |
| G7 | **Control-vs-finding contradiction undetected** | The defect in G1 lived in the same code the Controls-Observed table cited as evidence of enforcement. No pass noticed the contradiction. | Any overlap between "enforced control" evidence and "defect" evidence must be auto-flagged for adjudication. |

---

## 2. Improvement instructions, by pipeline stage

### 2.1 Discovery stage — emit control *guarantees*, not control *names*

For every candidate control, require the structured fields:

- `guarantee` — one sentence, testable ("token X cannot be redeemed twice", "no cookie-auth route under prefix P skips CSRF")
- `evidence` — file:line where the mechanism lives
- `falsification` — the input or sequence that would break the guarantee, and whether it was checked

A control with an unattempted falsification is `unverified`, not `enforced`. The falsification attempt is the single highest-value addition to the pipeline: TOCTOU, default-allow resolution, prefix/suffix string matching, and boundary-ordering defects all surface here and nowhere else.

### 2.2 Threat-model stage — per-flow property checklists

For every multi-step security flow (login, SSO, password reset, enrollment, token exchange, session revocation), enumerate a standard property checklist and disposition each item `verified | violated | not-applicable`:

- Is flow state bound to the initiating party (browser/session/device)?
- Is every credential single-use **atomically** (consume-and-check in one operation)?
- Is every time-bound value enforced server-side with a real expiry?
- Does credential rotation/reset revoke sibling sessions and tokens?
- Are all redirect/callback destinations validated against an allowlist or same-origin rule?
- Does any secret or token travel in a URL, query string, referrer, or log line?
- Is every destination scheme/transport constrained (no plaintext upgrade paths)?
- Can the flow be initiated unauthenticated, and if so what resource bounds apply?

Record the checklist outcome in the manifest even when every item passes — the absence of a checklist is how G2/G3 happened.

### 2.3 Threat-model stage — generic defect-shape sweep list

Every run should apply this pattern list to internet-facing and data-touching code, in addition to component-specific analysis:

1. **Check-then-act**: a SELECT whose predicate is not re-asserted inside the subsequent write (TOCTOU). Search: read → conditional-throw → transaction patterns in auth, token, quota, and inventory code.
2. **Cast-only boundaries**: `req.body as T` / `req.query as T` / `as {` on request objects with no schema between wire and handler.
3. **Name-vs-address guards**: any safety check on a hostname/URL/IP that compares the *written* form while the consumer resolves to a different form — DNS resolution, IPv6 transition prefixes (NAT64 `64:ff9b::/96`, 6to4 `2002::/16`, IPv4-mapped `::ffff:0:0/96`), alternate IP notations (decimal/hex/octal, trailing dots), IDNA/punycode.
4. **Prefix/suffix string security checks**: `startsWith`/`endsWith`/`includes` on hostnames, paths, origins, or URL prefixes used as a boundary decision — requires canonical parse, never substring.
5. **Default-allow resolution**: `MAP[key] ?? allow`-shaped authorization or capability lookups; fail-open on missing entries.
6. **Unbounded growth**: module-level Map/Array/string accumulation with no TTL, cap, or sweep — especially on unauthenticated entry points; buffering an unbounded body before slicing a bounded preview.
7. **Secret material in URLs/logs**: tokens or credentials interpolated into query strings, redirect URLs, or structured/unstructured log fields (including `req.url` logging).
8. **Deprecated bypass paths**: legacy resolution branches (env/file fallbacks, deprecated fields) that route around the hardened path — if a deprecation exists, check whether the old path can still reach sensitive material.

Each pattern hit should become a candidate finding with the same adjudication bar as discovery-seeded candidates.

### 2.4 Consolidation/QA stage — attack-path adjudication must preserve defects

Rule: rejecting an attack path rejects the *chain*, never the constituent defects. Before finalizing a rejection, confirm each step's defect either (a) exists as an individual finding, or (b) is recorded as not-a-defect with a reason. A chain rejected because "no usable secret crosses" can still contain a defect that is exploitable for a different impact (e.g., forced login, policy bypass, logging injection).

### 2.5 Consolidation/QA stage — contradiction detection pass

Automated cross-reference before report assembly:

- **Controls vs findings**: if a finding's evidence overlaps an *enforced* control's evidence (same function/file:line range), flag it. Either the control is weaker than claimed (downgrade to `partial`/`unverified` and note the defect) or the finding is wrong. G7 is exactly this miss.
- **Docs vs code, both directions**: today the pipeline checks doc-claims-against-code well. Add the reverse — code behaviors that contradict what docs/comments claim ("restricted in production" comments with no enforcement are findings, not corroboration).
- **Report vs register**: recompute every table row from `findings.json` at assembly time rather than trusting authored text (the plugin already does this for the Status column — extend to L, I, risk, and actor fields).

### 2.6 Consolidation/QA stage — severity calibration pass

- **Anchor to the confirmed threat model.** If business context confirms "internet-facing" and "no attacker ruled out," no finding's rating may carry a conditional of the form "would be X if exposed" — apply the confirmed exposure.
- **Peer consistency check.** Group findings by (defect class, actor set, data class); any rating that differs from its group peers without a stated justification is flagged. Pure telemetry disclosure, availability-only, and credential-material findings should each cluster coherently.
- **Rubric recomputation.** Recompute risk from the L×I fields against the risk matrix and flag any row where the stated rating doesn't match the computed cell.
- **Impact bundling check.** Where a finding's stated impact bundles adjacent consequences ("recon material for other attacks"), require the rating to reflect the *direct* impact; amplification belongs in narrative and attack paths, not the standalone rating.

### 2.7 Report QA stage — coverage accounting

Publish a disposition for every enumerated surface, not only for surfaces with findings:

- Every route file (and ideally every handler): which defect families were swept, and the verdict.
- Every flow in the DFD inventory: checklist outcome (per §2.2).
- Every control: `enforced | partial | absent | unverified` with falsification status.
- Every defect *family* in §2.3: "swept, N hits" or "swept, none" or "not swept" — a family with zero findings that was never actually swept is a coverage hole, not a clean bill (this is the missing-family audit: if an entire class like race conditions or business-logic flaws is absent from the register, prove it was looked for).

---

## 3. Double-checking understanding against reliable sources

Ordered ground-truth hierarchy for any claim the review makes:

1. **The repository code itself.** Every `file:line` citation must be re-fetched verbatim at QA time and the content must match the claim. If the quote doesn't support the claim, the claim is re-scoped or dropped. (The pipeline already corrected a stale cookie-flag claim this way — that loop should run on *every* citation, not only ones a reviewer happened to doubt.)
2. **The project's declared intent** — ADRs, constitution, `docs/security.md`. Treat these as *claims to test*, never as enforcement evidence. A documented control that isn't in code is drift; code that contradicts a documented control is a finding.
3. **Canonical external references**, matched to claim type:
   - Auth/session/OIDC properties → OWASP Cheat Sheets (Session Management, CSRF Prevention, SSRF Prevention) and RFC 6749 / OpenID Connect Core (state, nonce, redirect validation semantics)
   - Defect classes → CWE/CAPEC entries (use CWE IDs for taxonomy, but rate on demonstrated reachability + impact, not CWE severity defaults)
   - Severity anchoring → a fixed rubric (the plugin's own L×I matrix) applied literally; optional secondary anchor like CVSS v4 base metrics for calibration, clearly labeled as an estimate
   - Library/framework defaults → the pinned version's own docs/source (e.g., what a websocket library's default `maxPayload` actually is, whether a DB driver's TLS mode verifies certificates) — never assume a default; the lockfile pins the version, read that version's behavior
4. **User-confirmed facts** — `context.json`, confirmed threat-model answers. Severity may be moved by a confirmed fact, never by an inferred one; unconfirmed assumptions belong in Platform Assumptions.
5. **Cross-run consistency** — the baseline and prior findings register. A defect identical to a previously-resolved finding is a regression and should be flagged as such; a finding that contradicts a prior "clean" verdict needs explicit reconciliation.

Specific verification techniques to bake into QA:

- **Quote-and-verify**: re-read each cited range; the quoted code must visibly contain the claimed behavior. Cheap, mechanical, catches stale line numbers and hallucinated citations.
- **Negative test per control**: attempt to state the input/sequence that defeats each claimed guarantee (§2.1). If one exists, it's a finding.
- **Actor re-derivation**: independently recompute each finding's `reachable_by` from route guards and deployment topology instead of trusting the authoring stage's actor list.
- **Counter-evidence search**: for each finding, grep for the remediation already existing elsewhere (the fix pattern may be present in a sibling module — useful both to confirm the defect is real and to point the recommendation at an in-repo pattern).

---

## 4. Pre-publication QA gate (checklist)

A run should not publish until each item is dispositioned:

- [ ] Every citation re-verified against the working tree at the reviewed commit
- [ ] Every *enforced* control has a recorded falsification attempt
- [ ] No overlap between enforced-control evidence and defect evidence remains unadjudicated
- [ ] Every DFD flow has a property-checklist outcome on record
- [ ] Every §2.3 defect-shape sweep reports hits / none / not-swept
- [ ] Every rejected attack path has its constituent defects accounted for in the register
- [ ] Every severity recomputes cleanly from L×I and is consistent with same-class peers under the confirmed threat model
- [ ] Coverage accounting (routes, flows, controls, families) published with the report
- [ ] Findings that duplicate prior runs reconcile against the baseline (persisting / regressed / resolved)

---

## 5. Strengths to preserve

The comparison also confirmed what this pipeline does better than a flat scanner — keep these while fixing the gaps:

- **Attack-path synthesis** (multi-step chains with cheapest-break analysis) — the scanner found no chains at all.
- **Deployment-plane coverage** — shipped defaults, TLS modes, Compose topology, CI/CD supply chain. The scanner stayed inside application code and missed the highest-impact items entirely.
- **Controls-Observed inventory** — rare and valuable; it just needs the falsification gate from §2.1.
- **Baseline/delta tracking** (New / Persisting / Resolved) — enables trend analysis scanners can't do.
- **Honest limitation accounting** — the Coverage-and-Limitations and Outstanding-QA-Defects sections are exemplary; extend the same candor to per-family sweep disposition (§2.7).
- **Stable finding IDs and triage baseline** — makes the register operable over time rather than a one-shot report.
