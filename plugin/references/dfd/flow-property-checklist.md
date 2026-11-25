# Per-Flow Property Checklist

Every flow in `discovery-manifest.json`'s `flows[]` whose `category` is a
security category — **Authentication**, **Authorization**, **Webhooks
(inbound)**, or **Tenant lifecycle** — plus any other multi-step flow the
threat-model stage judges security-relevant, must have every property below
dispositioned in `flow_checks[]`. The checklist exists because a flow that was
reviewed "for security" but only checked for one defect class silently drops
the rest — the state-binding and session-revocation defects that were missed
this way are the reason this file exists.

## Recording

Each disposition is a `flow_checks[]` row on the threat-model manifest
(per-group manifests carry the rows for the flows they assessed; the
consolidated `threat-model-manifest.json` carries the union, completed for
every security-category flow):

```json
{
  "flow_id": "F3",
  "property": "flow-state-bound-to-initiator",
  "disposition": "verified | violated | not-applicable | not-checked",
  "evidence": "path:line",
  "reason": "required for not-applicable / not-checked; optional otherwise",
  "finding_id": "SR-PENDING-... (when disposition is 'violated')"
}
```

- `verified` — the property holds; cite the code that establishes it.
- `violated` — the property fails; name the finding it produced (or the
  candidate it joins). A `violated` row with no finding or candidate is a
  dropped defect — never leave one.
- `not-applicable` — the property cannot apply to this flow (e.g. no redirects
  in a webhook intake); state why in `reason`.
- `not-checked` — the property applies but was not assessed; `reason` is
  required and the row is surfaced mechanically under coverage accounting.
  Use it rather than guessing a disposition.

## The properties

| Property key | What to check |
|---|---|
| `flow-state-bound-to-initiator` | State, nonce, or correlation values are bound to the party/session that initiated the flow — not just "present and unexpired". An attacker must not be able to replay a victim's state or inject their own into the victim's callback. |
| `atomic-single-use` | Credentials consumed by the flow (reset tokens, invite codes, OTPs, one-time URLs) are validated and consumed in one atomic step — a check-then-consume split lets a parallel request replay them; a consumed token that stays valid is a defect. |
| `server-side-expiry` | Time-bound values expire on the server (TTL/deadline stored and enforced server-side), not only in a client-supplied or client-checked field. |
| `sibling-revocation` | Changing a credential (password reset, token rotation, key change) revokes the *other* live sessions/tokens it should invalidate — a credential change that leaves sibling sessions live is a defect, not a nitpick. |
| `redirect-allowlist` | Redirect, callback, and return targets are validated against an allowlist (exact or pinned-origin), not by substring/prefix/shape checks — and the validation cannot be bypassed by the canonical forms in `targeted-sast-checklists.md` (encoded, absolute-vs-relative, `//host`, `https:\\`, IDNA). |
| `secret-in-url` | No credential, token, or secret travels in a URL, query parameter, fragment, referrer, or routine log line anywhere along the flow — URLs are logged by proxies, stored in history, and sent as referrers. |
| `destination-scheme-constraint` | The flow's redirect/callback/outbound destinations are constrained to the expected scheme and transport (https only, no `http` fallback, no downgradable redirect hop). |
| `unauth-initiation-bounds` | If the flow can be initiated unauthenticated, the initiation is resource-bounded: rate-limited per caller (not just globally), and cannot fan out to unbounded downstream work (emails, DB writes, token generation per request). |

A property row is an evidence row like any other: `verified` claims need
citations that resolve, `violated` claims need findings, and `not-checked`
is a declared limitation — never silently omitted.
