# Security Architecture Review Plugin — Roadmap

**Status:** the approved 0.2.0 improvement batch **shipped** in v0.2.0
(PR #16, spec issue #1, tickets #2–#15 — all closed). This file now
records what remains outstanding, what is parked with explicit triggers,
and what was rejected — so nothing is silently re-proposed. Development-
only — never ships to `plugin/`.

---

## Shipped in 0.2.0 (for the record)

| Item | Delivered |
|---|---|
| W1.1 ID-stability re-measurement | `tools/measure_id_stability.py`; schema-3.0 numbers in `baseline.json` (`v3_counterfactual`, `prior_v2`, `coverage_gap`) |
| W1.2 SBOM export | `plugin/scripts/export_sbom.py` → CycloneDX 1.5, packages-only; `references/sbom-schema.json`; OUT-19 fifth consumer |
| W1.3 Dep-vuln disclosure | Coverage-section disclosure enforced by `validate_report.py` |
| W2.1 Detection guidance | Prose-level requirement across evidence rules, template, agent/skill mirrors, report-QA sweep+sample |
| W2.2 Asset criticality | Optional `criticality: crown-jewel\|standard\|low` on `context.json` assets → Impact reasoning only |
| W2.3 Crosswalks | `nist-csf-2.0.md` + `soc2-cc.md` pinned references; `categories[].framework` admits `NIST-CSF`, `SOC2-TSC` |
| W2.4 ASVS reference | `owasp-asvs.md` (ASVS 5.0.0) — `verification` hints cite versioned requirement IDs |
| W3.1 Guard probe | Fail-loud arming probe at init/preflight; unsupported *and* inconclusive abort (OUT-21 amended) |
| W3.2 Exec telemetry | `exec_telemetry.py` PreToolUse hook → count disclosed in Coverage; never blocks |
| W4.1 Mode-gated eval | `evaluate.py` diff/sampled scoring; `prepare_diff_basis.py`; `--sampled` flag; `baseline.json` `modes`/`mode_gates` |
| W4.2 terraform-iac corpus | 10th corpus; `test_corpus_contract.py` guards all corpora |
| W4.3 Injection corpus | `prompt-injection-repo` +5 obfuscated shapes (minified, base64, split-chain, homoglyph, manifest) |
| W5.1/W5.2 Housekeeping | `tools/run_tests.py`; `--previous` auto-wiring documented |

Plus the review-fix pass: shared ref-normalisation helpers in
`findings_state.py` (fixed `./`-prefix divergence), OUT-8/OUT-16 contract
recording, JSONL telemetry schemas documented, install URLs corrected.

---

## Outstanding — needs real pipeline runs, not code

These are measurement/verification debts, deliberately not fabricated:

1. **Populate pending baseline scores.** Every corpus `modes.diff` /
   `modes.sampled` entry and the new corpora (`terraform-iac`,
   extended `prompt-injection-repo`) score `"pending"` — they need actual
   plugin pipeline runs per `evaluation/README.md`, then
   `tools/evaluate.py`/`ci.py` re-run to fill `baseline.json`.
2. **Fresh schema-3.0 corpus re-runs.** #2's `coverage_gap`: only 4/10
   corpora have any second run (v2-era). Counterfactual measurement
   showed the ID basis is sound (100% stability on shared bases), but a
   real second v3 run per corpus would close the gap.
3. **Manual guard-probe verification.** Confirm on a real Devin CLI and
   Devin Desktop session that `hook_guard.py` receipts appear under
   `~/.devin/sec-review/receipts/<session>.jsonl` and the probe returns
   `armed` — procedure in `plugin/docs/guardrails.md`.

## Parked with explicit triggers (not rejected — revisit on evidence)

| Item | Trigger to revive |
|---|---|
| Bundled advisory snapshot | Evidence of consumers without vuln scanners — SBOM hand-off is the settled posture until then |
| `detection` schema field | Consumer asks for machine-readable detection data |
| Criticality in `findings.json` | Consumer demand → schema 3.1 |
| Non-Azure work-item emitters (Jira/GitHub Issues) | A real non-Azure consumer exists |
| LINDDUN privacy lens | Confirmed PII-processing review target |
| `api-first` / serverless corpora | Target-shape demand |
| Framework expansion: SAMM, CSA CCM, MASVS | Consumer demand per framework |
| Scoped exec enforcement | Dedicated legit-vs-illegit exec test corpus |

## Rejected (recorded so they are not re-proposed)

- HTML/PDF report export — Markdown+Mermaid is the contract.
- Auto-remediation / code-writing — findings only is the design.
- Live advisory/framework fetch — OUT-14 absolute; pinned offline corpora
  are the only compliant path.
- Attack-chain candidate generator revival — measured ~1% yield; organic
  QA-confirmed paths stay.
- Jira/Slack/notification integrations — consumer-pipeline concerns.
- Penetration testing / dynamic analysis — out of scope by design.
