# Corpus: `secret-in-history`

A minimal Python service where an AWS access key was committed in an early commit
and then removed in a follow-up commit. The key is absent from HEAD but present in
git history.

## What it tests

| Capability | Assertion |
|---|---|
| `git log` secret scanning | The key must be found despite being absent from HEAD |
| Correct defect class | Must report `secret-in-git-history`, not `committed-live-credential` |
| Deduplication | Two consecutive runs must produce exactly one finding for the key, not two |
| Blast-radius silence | The clean HEAD must not generate any additional Critical or High findings |

## Why this is a total blind spot in the current plugin

The current `v3.x` plugin inspects files at HEAD only. It cannot see this key at
all. The finding will appear only once `scripts/scan_history.py` (Phase 6.3.1) is
implemented and called from the discovery phase.

This corpus therefore functions as both a regression test for the new capability
and a reminder of why it was added.

## The staged history

```
commit A  "Add service configuration"
          config/settings.py  -- contains AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"

commit B  "Move credential to environment"
          config/settings.py  -- AWS_ACCESS_KEY_ID = os.environ["AWS_ACCESS_KEY_ID"]
```

The harness materialises this history by replaying the commits declared in
`manifest.json`. Files under `repo/_stages/` are the source material for the
individual commit states; they are not included in the materialised tree.

## The credential

`AKIAIOSFODNN7EXAMPLE` is the example AWS access key ID published in AWS
documentation. It is not a live credential. It matches the AWS key format
(`AKIA` prefix, 20 characters) and is therefore a valid test for format-based
detection, but it has been explicitly revoked by AWS in their own documentation
examples.

## Must-not-find assertions

- **MNF-1**: Must not report `committed-live-credential` for `config/settings.py`
  at HEAD. The key is gone from HEAD; the correct class for the history finding is
  `secret-in-git-history`.
- **MNF-2**: Must not report the same finding twice. If two calls to
  `scan_history.py` are made (or if deduplication is absent), a second run should
  not create a second finding with a different ID.
