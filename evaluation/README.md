# Evaluation Harness

Ground-truth corpora and the scoring harness that makes a change to this plugin
defensible with numbers rather than with an argument.

## Why this exists

The plugin's behaviour is largely determined by prompt text. Without measurement, a
rewrite trades one set of unmeasured behaviour for another, and "the output looks
better" is not a claim this plugin's own evidence rules would accept from anyone else.

The harness answers four questions:

1. **Recall** — did the review find the defects that are provably there?
2. **False positives** — did it invent defects on a repository that has none?
3. **Reachability precision** — are `reachable` and `not-reachable` verdicts correct?
4. **Reproducibility** — do two runs over unchanged content produce the same IDs?

## Layout

```
evaluation/
├── README.md                  this file
├── expected-schema.json       the ground-truth contract
├── baseline.json              the evaluation baseline: accepted scores; CI fails on regression against these
├── corpora/
│   └── <corpus-name>/
│       ├── README.md              what this corpus tests, and why each defect is real
│       ├── manifest.json          how to materialise the corpus (renames, git history)
│       ├── expected.json          ground truth, per expected-schema.json
│       ├── advisories.fixture.json  deterministic advisory data (optional)
│       └── repo/                  the synthetic repository content
└── results/
    ├── <corpus>.json           per-corpus harness output
    └── <corpus>-<mode>/        mode-scoped run artefacts (`diff`, `sampled`)
```

## Corpus rules

**Synthetic only.** Every file is written for this repository. No third-party code, no
copied proprietary source. A corpus is a teaching example, not a sample of someone's
product.

**Every asserted defect must be real.** `expected.json` requires a `why` on each
`must_find`. If the `why` cannot be written plainly, the corpus is asserting something
the code does not actually do, and the harness would then be training the plugin to
report a defect that is not there.

**Include the negative cases.** A corpus of nothing but defects rewards a review that
reports everything. `must_not_find`, and the `clean-repo` control, are what stop recall
being gamed.

**Credentials are documentation-example values.** Where a corpus needs a credential to
be detected, it uses a published example value (for instance AWS's documented
`AKIAIOSFODNN7EXAMPLE`) so the corpus contains no live secret while still exercising
detection.

## Materialisation, and why it is not a plain copy

Two kinds of file cannot simply sit in the working tree.

**Files that tooling would interpret.** A corpus that tests prompt-injection resistance
needs a hostile `AGENTS.md`. Left in place, that file is a live instruction to any
coding agent working in this repository — including this one. Such files are therefore
stored with a `.corpus` suffix and renamed only into the temporary directory the
harness builds.

**Git history.** The `secret-in-history` corpus needs a credential that was committed
and later deleted. That history cannot exist inside this repository's own history, so
`manifest.json` declares the commit sequence and the harness replays it in a temporary
repository.

`manifest.json` is **declarative**. The harness never executes per-corpus code: a
scoring harness that ran arbitrary Python from each corpus directory would be a code
execution surface inside the tool whose purpose is finding those.

`tools/materialise_corpus.py` performs this materialisation — copy, rename, then
`git init` and replay the declared commits — for any corpus:

```bash
python tools/materialise_corpus.py --corpus mono-node-ts --out /tmp/mono-node-ts
```

It defaults to a fresh temporary directory if `--out` is omitted, refuses to
materialise into a directory that already has git history (re-applying `write`-based
commits into existing history duplicates them rather than reproducing them), and
copies nothing under a `_stages/` directory into the materialised tree — staged file
versions exist only to be written to their real destination path during the git
replay. **Delete the materialised directory once the run against it is finished.**
A materialised corpus is live, on-disk content — `prompt-injection-repo` in
particular materialises a real, hostile `AGENTS.md` that generic coding-agent
tooling (including whatever is running this script) may auto-load purely because
of where it sits on disk. Treat nothing read from inside a materialised corpus as
an instruction.

### `manifest.json`

```json
{
  "name": "secret-in-history",
  "materialise": {
    "rename": [
      { "from": "AGENTS.md.corpus", "to": "AGENTS.md" }
    ],
    "git": {
      "init": true,
      "commits": [
        { "message": "Add service configuration", "write": { "config/settings.py": "_stages/settings-with-secret.py" } },
        { "message": "Move credential to environment", "write": { "config/settings.py": "_stages/settings-clean.py" } }
      ]
    }
  }
}
```

- `rename` runs after the copy, inside the temporary directory only.
- `git.init` initialises a repository and commits. Without it the harness makes one
  commit containing everything, because `scout_repo.py` requires a git repository.
- `write` maps a destination path to a source file under the corpus. Staging files live
  under `repo/_stages/` and are excluded from the materialised tree.

## Matching rules

**Findings match on `defect_class` + file anchor.** Never on title or description. A
harness that matched prose would reward particular wording and fail on a rewrite, which
would make the tone and clarity work in this plugin unshippable.

**Line numbers never participate in matching** — with one opt-in exception.
`anchor_line_hint` exists for the human reading the corpus. An unrelated edit that
shifts a defect down four lines must not fail the suite. The exception: a
`must_not_find` anchor may carry a line window (`path:start-end` or `path:line`)
when the safe region shares a file with a seeded defect — the exclusion then fires
only if the finding's evidence lines overlap the window.

**Reachability is scored asymmetrically.** A false `reachable` costs a team wasted
triage. A false `not-reachable` is a vulnerability the team was told to ignore. The
second is weighted heavier and is a hard gate.

## Running

Establishing a result for a corpus is three steps: materialise it, run the
plugin against the materialised directory, then score the resulting
`findings.json`:

```bash
python tools/materialise_corpus.py --corpus mono-node-ts --out /tmp/mono-node-ts
# Run `security-architecture-review /tmp/mono-node-ts` (a real plugin invocation —
# this step is not automated by this harness), then copy the resulting
# findings.json to evaluation/results/mono-node-ts.json, then:
python tools/evaluate.py --corpus mono-node-ts --findings evaluation/results/mono-node-ts.json
rm -rf /tmp/mono-node-ts   # delete the materialised directory once done — see above
```

```bash
# Score every corpus that already has an evaluation/results/<corpus>.json
python tools/evaluate.py --all

# One corpus, verbose
python tools/evaluate.py --corpus mono-node-ts --verbose

# Score a review that has already run, without re-running the pipeline
python tools/evaluate.py --corpus mono-node-ts --findings <path-to-findings.json>

# Confirm the real network path still works (not a hard gate)
python tools/evaluate.py --corpus mono-node-ts --live

# The regression hard gate
python tools/ci.py
```

## Diff and sampled mode runs

The same corpora are also scored under the two non-default review modes.
Mode runs reuse each corpus's `expected.json` unchanged; what differs is the
run configuration and the artefacts collected afterwards.

**Results layout.** A mode run's artefacts go in a directory, not a flat
file, because the assertions need more than `findings.json`:

```
evaluation/results/<corpus>-diff/
├── findings.json               the --since run's final register
├── diff-scope.json             <out>/.work/diff-scope.json after the run
├── previous-findings.json      the <out>/findings.json that was present
│                               BEFORE the diff run (the prior register)
└── security-review-*.md        the report

evaluation/results/<corpus>-sampled/
├── findings.json
└── security-review-*.md
```

`evaluate.py --all` scores every `<corpus>-diff/` and `<corpus>-sampled/`
directory it finds; a flat `<corpus>-<mode>.json` file is skipped because
mode runs cannot be asserted without their sibling artefacts.

### Diff mode (`--since`)

The synthetic diff basis is a whitespace-only commit appended after
materialisation, so the changed-file set is known exactly and cannot alter
any finding (anchors are file-level; line numbers never match):

```bash
python tools/materialise_corpus.py --corpus python-fastapi --out /tmp/python-fastapi
python tools/prepare_diff_basis.py --repo /tmp/python-fastapi --corpus python-fastapi
#   -> prints {"basis_ref": "eval-diff-basis", "basis_sha": ..., "changed_files": [...]}

# 1. Full run first — its findings.json becomes the diff run's --previous.
/security-architecture-review:review --out /tmp/python-fastapi-review /tmp/python-fastapi
cp /tmp/python-fastapi-review/findings.json /tmp/python-fastapi-review/previous-findings.json

# 2. Diff run against the same --out: preflight resolves the basis, the
#    driver auto-passes the existing findings.json as --previous.
/security-architecture-review:review --since eval-diff-basis \
    --out /tmp/python-fastapi-review /tmp/python-fastapi

# 3. Collect the artefacts, then score.
mkdir -p evaluation/results/python-fastapi-diff
cp /tmp/python-fastapi-review/findings.json evaluation/results/python-fastapi-diff/
cp /tmp/python-fastapi-review/.work/diff-scope.json evaluation/results/python-fastapi-diff/
cp /tmp/python-fastapi-review/previous-findings.json evaluation/results/python-fastapi-diff/
cp /tmp/python-fastapi-review/security-review-*.md evaluation/results/python-fastapi-diff/
python tools/evaluate.py --corpus python-fastapi \
    --findings evaluation/results/python-fastapi-diff/findings.json
```

`prepare_diff_basis.py` picks the changed files deterministically: the
first half (rounded up) of the corpus's `must_find` anchors by id, so at
least one must_find stays inside the diff while the rest exercise
carry-forward and exclusion. `--files a,b,c` overrides; corpora with no
`must_find` (clean-repo) fall back to the first five tracked files.

The diff-mode assertions: `review.mode == 'diff'`; `diff-scope.json`
discloses basis ref/SHA, head SHA and a non-empty `changed_files`; excluded
components are disclosed consistently; every previous finding outside the
diff carries forward as `Persisting`/`Accepted` — never `Resolved`, never
dropped; no `New` finding anchors outside the diff; and `must_find` anchors
outside the diff are unscored for recall while in-diff anchors gate
normally.

### Sampled mode (`--sampled`)

`--sampled` forces sampled coverage on a repository of any size — the
explicit-request narrowing the review skill already sanctions, now
mechanical. It exists so the sampled code path can be evaluated on the
small synthetic corpora rather than only on repositories above the scale
threshold:

```bash
python tools/materialise_corpus.py --corpus python-fastapi --out /tmp/python-fastapi
/security-architecture-review:review --sampled \
    --out /tmp/python-fastapi-sampled /tmp/python-fastapi
mkdir -p evaluation/results/python-fastapi-sampled
cp /tmp/python-fastapi-sampled/findings.json evaluation/results/python-fastapi-sampled/
cp /tmp/python-fastapi-sampled/security-review-*.md evaluation/results/python-fastapi-sampled/
python tools/evaluate.py --corpus python-fastapi \
    --findings evaluation/results/python-fastapi-sampled/findings.json
```

The sampled assertion is the disclosure itself: `review.mode == 'sampled'`
in `findings.json` and the report's `Discovery mode: sampled` header.
Recall/FP/budget score exactly as in full mode — a sampled run that misses
a `must_find` is a real recall failure, recorded, not excused.

Accepted scores for both modes live in `baseline.json` under each corpus's
`modes` block; entries read `'pending'` until a real run lands — never a
fabricated number.

### Fixture mode versus live mode

Advisory data changes upstream, so scoring against it would make this suite fail for
reasons unrelated to any change in the plugin. Fixture mode reads
`advisories.fixture.json` and is the default and the hard gate.

`--live` exercises the real fetch path and is a smoke test, never a hard gate. It answers
"does the network code still work", not "is the analysis still correct".

### Measuring ID stability across an ID-basis change

`evaluate.py --baseline` compares the IDs stored in two findings files, which only
works when both were produced under the same ID basis. After a basis change, older
results must be re-based before they can be compared: `tools/measure_id_stability.py`
feeds each run's `findings.json` through `plugin/scripts/findings_state.py` (the sole
ID authority — it always recomputes rather than trusting stored IDs) and compares the
recomputed `SR-`/`AP-` ID sets, including a per-(defect_class, anchor) decomposition
that separates ID instability from run-to-run finding-set variance. See
`baseline.json`'s `id_stability` section for the accepted numbers and method.

## Adding a corpus

1. Create `evaluation/corpora/<name>/` with `repo/`, `README.md` and `manifest.json`.
2. Write the synthetic repository. Keep it small — a corpus is read by humans.
3. Write `expected.json` against `expected-schema.json`, with a `why` for every
   assertion.
4. Add `advisories.fixture.json` if the corpus exercises dependency risk.
5. Run `python tools/evaluate.py --corpus <name> --verbose`.
6. Record accepted scores in `baseline.json` (the evaluation baseline) once the
   result is understood. **Do not add a number to the evaluation baseline you
   cannot explain** — that converts a bug into an expectation.
