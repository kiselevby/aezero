# Spec issues found while implementing aezero/1 from the written specification

The sections before "Draft 0.3" were written against draft 0.2 and use its section numbers.

Severity: [H] interoperability or safety can break between correct-looking implementations;
[M] implementations will likely diverge in observable behavior; [L] clarity / edge case.

## Conformance and vectors

1. [M] **Signature bytes vs. randomized signers.** SPEC 8.1 says an implementation must "reproduce every
   entry in vectors.json (... signatures ...)". RFC 8032 Ed25519 is deterministic, but common platform
   libraries add randomness, so reproducing signature bytes may be impossible without writing Ed25519 by
   hand. Choice: verify every vector signature; do not claim byte reproduction. Suggest the spec say
   "signatures MUST verify; deterministic implementations reproduce them byte for byte".
2. [M] **Evaluation vector ledger intents have no `id`.** Section 7 implies pending entries are resolved by
   a later `payment`/`aborted` entry, and `aborted` carries only `intent.id`, so linking is by intent id;
   vector ledger entries omit `id`. Choice: link by `intent.id`; a `pending` entry without an id is
   always unresolved (counts against limits).

## Canonical form / documents

3. [L] **Lone surrogates.** ECMAScript `JSON.stringify` escapes lone surrogates (`\udXXX`); RFC 8785 rejects
   them. The spec says the two are identical "for the value space in 1.1" without excluding them.
   Choice: reject lone surrogates at parse time.
4. [L] **`-0`, leading zeros, exponent forms like `1e3`, `1.0`.** Not stated whether integer-valued
   non-plain numbers are errors or normalized. Choice: reject all of them (and `-0`).
5. [L] **Duplicate key comparison** ("SHOULD reject"). Choice: reject, comparing keys after unescaping.

## Pay flow (6.2)

6. [H] **Order of pre-evaluation refusals is not specified**, nor their order relative to evaluation.
   Different implementations will return different codes for the same input (e.g. an expired request
   in a home with a torn ledger). Choice: local state first (fail closed: `INSECURE_PERMISSIONS`,
   `INVALID_IDENTITY`/`CORRUPTED_STATE`, unreadable `policy.json` -> `CORRUPTED_STATE`), then request
   format, `INVALID_REQUEST_SIGNATURE`, `REQUEST_EXPIRED`, reconciliation of pending entries,
   `DUPLICATE_PAYMENT`, `PAYMENT_PENDING`, `NO_ADAPTER`, `NO_WALLET`, then evaluation.
7. [M] **No code for a malformed request** (wrong `type`/`v`, missing fields, bad amount). Choice:
   `INVALID_REQUEST`.
8. [M] **Result vocabulary of a pay attempt is undefined** (status names, where reasons go, how the
   approval request and funding request are returned). Choice: `status` in `paid | deny |
   approval-required | funding-required | refused | aborted | unresolved`, `reasons` array,
   `approvalRequest`/`fundingRequest` members.
9. [M] **Expiry boundary.** "current time after `expires`" (strict) vs. policy "within `issued`–`expires`"
   (inclusivity unstated). Choice: request valid while `now <= expires`; policy valid while
   `issued <= now <= expires`.
10. [M] **Funding request amount**: full payment amount or the shortfall? Choice: shortfall.
    Reported with status `funding-required` and reason `INSUFFICIENT_FUNDS` (not a defined code).
11. [M] **`at` of a reconciled `payment` entry.** Period limits use `at`; the spec does not say whether a
    payment resolved later takes the time of resolution or of the original `pending`. Choice: time of
    resolution (conservative: counts longer).
12. [M] **Approval round trip is underspecified.** The approval binds the intent digest, which includes
    a fresh random `id` and `created`; the spec does not say where the agent stores the intent while
    waiting, how an approval is submitted, or what exactly `INTENT_MISMATCH` compares. Not implemented
    beyond emitting `aezero/approval-request`.
13. [M] **Untrusted input rule vs. signatures.** 2.3 says discard all non-spec fields, but 1.1 says
    signatures and digests cover unknown fields; stripping a request's unknown fields would break its
    signature and digest. Choice: from a 402 body take only `extensions.aezero.request` (and check
    `protocol == "aezero/1"`), keep the request object byte-for-value intact for signature/digest, and
    use only the spec fields.
14. [L] **Trusted adapters.** `NO_ADAPTER` means "no trusted adapter", but the trust store does not define
    how an adapter is recorded (what is digested). Choice: the built-in aezsim adapter is trusted;
    `trust.json` is created empty.
15. [L] **Locking mechanism.** Atomicity is required but no mechanism or busy code is defined
    (acceptance mentions `SIGNER_BUSY`, which is not in the 6.2 table). Choice: kernel advisory lock on
    `<home>/.lock` (released automatically when a process dies), 15 s timeout -> `SIGNER_BUSY`.

## Verification (6.4)

16. [M] **No failure codes defined for payee verification.** Choice: `INVALID_RECEIPT`,
    `INVALID_RECEIPT_SIGNATURE`, `UNKNOWN_REQUEST`, `NETWORK_MISMATCH`, `NO_ADAPTER`, `TX_NOT_FOUND`,
    `SETTLEMENT_MISMATCH` (wrong recipient or asset), `UNDERPAID`, `REFERENCE_MISMATCH`, `REPLAYED`.
17. [L] **Receipt `payer` is not bound to the settlement sender.** Any key can sign a receipt citing a
    correct, unaccepted transaction for the payee's own request. Harmless for the payee (it was paid)
    but the `payer` attribution is unverified. Noted only.
18. [L] **How the payee knows its issued requests** is not specified; the ledger `issued` kind holds the
    full document. Choice: look up by `digest(issued.request)`.

## Identity / home

19. [M] **Wallet key file names and formats under `secrets/wallets/`** are unspecified, so homes are not
    portable between implementations even though 3.2 says "copying the home directory moves the
    identity". Choice: `secrets/wallets/<network with ':' replaced by '-'>.key`, hex seed + newline.
    `identity.key` is written as hex + newline; surrounding whitespace is accepted on read.
20. [L] **`created` on identity updates** (original creation time or time of this version?). Choice:
    keep the original.
21. [L] Whether `init` creates `trust.json` is not stated. Choice: create an empty trust store.

## aezsim:testnet (Appendix A)

22. [H] **Content of `txs[tx]`.** Only `{from, to, asset, amount, reference}` is listed; whether the
    signature, nonce, or whole signed transfer is stored is unstated, so another implementation cannot
    re-check the wallet signature. Choice: store exactly the five listed fields.
23. [M] **State file serialization and unknown members** (pretty vs. canonical, trailing newline,
    preserving other top-level keys) are unspecified. Choice: canonical JSON + newline, unknown
    top-level members preserved, missing file = empty network, atomic replace via rename.
24. [M] **Transfer validation** beyond "reference is a digest, balance sufficient" (zero amount, address
    format, self-transfer, asset format) is unspecified. Choice: only the two listed checks plus a valid
    amount string.
25. [L] **Balance key for the native asset** is presumably `"<address>|native"`. Assumed.
26. [L] **Adapter name** in wallet entries is free text; vectors use `sim-ledger`. Used that.
27. [L] **Look-up "from" matching** uses the `from` address only; a payer that sends two transfers with
    the same reference resolves to the first. Choice: first match in `txs` order.

## Draft 0.3

Section numbers below are those of draft 0.3.

### Conformance and vectors

28. [H] **Stage of the "signature with padding" negative vector (9, 1.3, schemas.json).** The vector is
    marked `check: "signature"`, but `schemas.json` `$defs/sig.value` has the pattern `^[A-Za-z0-9_-]{86}$`,
    which a padded value (88 characters with `==`) fails, so any implementation that validates the schema
    while parsing (1.1: patterns are part of the document rules) rejects it at the parse stage instead.
    Decision: the parse stage checks only that `sig` is an object; the formats of `sig.alg`, `sig.key` and
    `sig.value` are checked by signature verification. The document is rejected either way. Suggest either
    changing the vector to `check: "parse"` or saying that `sig` formats belong to the signature stage.
29. [L] **"non-canonical base64url key" vector does not isolate the rule it names (9, 1.3).** Its `payee`
    (`...KBAEup`) differs from `sig.key` (`...KBAEuo`) as a string, so a verifier with a lax base64url decoder
    still rejects it because the keys are not equal. It does not test that a decoder rejects non-zero
    trailing bits. This implementation rejects the key in both ways; the self-test covers the decoder
    rule separately. Suggest a vector whose `payee` and `sig.key` are both the non-canonical string.
30. [M] **Signature bytes (9 item 1, 1.3).** Draft 0.3 says signers that follow RFC 8032 exactly reproduce
    the signature bytes, but it does not say whether reproducing them is required. Platform libraries (here
    CryptoKit) randomize Ed25519. Decision: this implementation now signs with its own RFC 8032 code
    (checked by the platform verifier before use) and reproduces every vector signature byte for byte.
31. [L] **Parse stage scope for nested documents (9, schemas.json).** `operator-request.intent` refers to
    `$defs/intent`, which requires `sig`; it is unstated whether the nested intent's signature (and that its
    `agent` equals the request's `agent`) is part of verifying an operator request. Decision: the nested
    intent is schema-checked at parse and its signature checked, by the same `agent` key, at the signature
    stage.

### Documents and formats

32. [M] **What a "valid 32-byte encoding" of a public key is (1.3).** Not defined whether a y coordinate
    `>= p`, `x = 0` with the sign bit set, points off the curve, or small-order points are invalid.
    Decision: reject non-canonical encodings (y >= p, and the sign bit with x = 0) and points off the curve;
    accept small-order points. RFC 8032 decoding only requires the first two.
33. [L] **Length of `text` fields (schemas.json `$defs/text`).** `minLength`/`maxLength` count characters;
    the spec does not say whether that is code points, UTF-16 units or bytes. Decision: Unicode code points
    (JSON Schema semantics).
34. [L] **`operator-request` kinds (3.4, schemas.json `oneOf`).** Fields belonging to another kind (e.g. a
    `network` on kind `approval`) are allowed by the schema but have no meaning; 1.7 says to discard them.
    A `kind` outside the three is rejected by the `oneOf`, while 1.1 says unknown *types* are rejected but
    is silent about unknown kinds. Decision: reject an unknown kind; ignore other kinds' fields.
35. [L] **Shape of the `mandate` draft (3.4).** "the fields of a mandate, unsigned" does not say whether
    `type` and `v` are included or whether `agent` may be omitted. Decision: the draft is a complete
    unsigned `aezero/policy` object (`type`, `v`, `agent` of the requesting identity, no `sig`); `wallets`
    is copied from the identity.
36. [L] **Funding request amount (3.4, 4.4)** is still the open question of item 10: full payment amount
    or shortfall. Decision unchanged: shortfall. `reason` is free text naming the terms digest.
37. [L] **No canonical form for `aezsim:testnet` transaction ids (4.6 step 5, Appendix B).** Appendix A
    defines canonical forms only for EVM. Decision: aezsim tx ids are compared as exact strings (they are
    produced as lowercase hex, and `confirm` looks them up exactly, so an uppercase variant is not found and
    cannot be replayed).

### Time

38. [M] **CLOCK_ROLLBACK scope (3.6 I6, 4.4).** I6 requires refusal "when the current time is earlier than
    the latest `at` in its ledger", and 4.4 lists it for paying. It is unstated whether payee operations
    (issuing terms, verifying receipts) and read-only queries also refuse. Decision: every command that
    loads signer state checks it, including `request`, `verify`, `wallet`, `set-operator`, `install-policy`
    and `status`. A side effect for tests: once any entry is written at a later time, the same home cannot
    be used at an earlier simulated time.
39. [L] **Semantic change of existing documents (Appendix C, 1.5).** Appendix C says documents of draft 0.2
    are unchanged, but half-open windows change their meaning: a draft 0.2 mandate or request was valid at
    the instant `expires`; under draft 0.3 it is not. Implementations of both drafts disagree at exactly
    that second. Decision: draft 0.3 semantics only (`now >= expires` is expired, for mandates and terms).

### Mandate and ledger

40. [H] **What "fits" means for a fee (3.2).** "refused unless that entry exists and the action's maximum
    fee fits in it" does not say which limits the fee must fit: `maxPerPayment`, what remains of
    `maxPerPeriod`, or both; whether the payment amount is added when the fee is in the same asset; and
    whether `approvalAbove` applies to fees. Decision: the fee, plus the payment amount when it is in the
    same network and asset, must be at most `maxPerPayment`, and `spent` + that sum must be at most
    `maxPerPeriod`; `approvalAbove` does not apply to fees.
41. [M] **Actions on networks without fees (3.2, 6, `FEES_NOT_ALLOWED`).** "An action that may pay a fee"
    suggests no fee entry is needed when the adapter's maximum fee is zero, but this is not stated, and
    the rule would otherwise force a `native` entry into every mandate. Decision: an adapter maximum fee of
    zero (aezsim) needs no limits entry; `FEES_NOT_ALLOWED` is never returned on `aezsim:testnet`.
42. [M] **Shape and network of recorded fees (3.5, 6).** Section 6 has adapters report
    `fee: { asset, amount }` with no network, and the `received` entry has no `network` field, so an
    implementation cannot tell which network's limit entry a `received` fee counts against. Decision: a fee
    object may carry `network`; otherwise it belongs to the intent's network (`payment`, `pending`) or to a
    `network` field this implementation adds to `received` entries. A `received` fee with no network
    counts against nothing (there is none on aezsim).
43. [M] **Fees of unresolved `pending` entries (3.3 step 6, 3.5).** Step 6 sums "amount (and fees)" of
    spending entries, and unresolved `pending` entries are spending entries, but the `pending` row has no
    `fee` field and the fee is not known until settlement. Decision: a `fee` member on a `pending` entry
    (for example a maximum fee) counts while the entry is unresolved; this implementation writes none.
44. [L] **"later" in the definition of an unresolved `pending` entry (3.5).** Later in file order or by
    `at`? Entries can share an `at`. Decision: file order. An `aborted` entry that appears before its
    `pending` entry does not resolve it.
45. [L] **`bound` field of `received` (3.5).** Its type is not given. Decision: boolean (`false` on aezsim).
46. [M] **STALE_MANDATE scope (3.2).** "A signer installs a mandate only if it is valid (signed by the
    operator, for this agent, current) and its `issued` is later ... Otherwise it refuses with
    `STALE_MANDATE`." It reads as if a forged or wrong-agent mandate is also `STALE_MANDATE`. Decision: a
    schema, signature or agent failure is `INVALID_POLICY`; a mandate that is not current (now outside
    `[issued, expires)`, including one issued in the future) or not newer than the installed one is
    `STALE_MANDATE`. Re-installing the same mandate is therefore refused. Note that "current" forbids
    installing a mandate ahead of its `issued` time.
47. [L] **Installed mandate unreadable during install (3.2, 3.5).** If the installed mandate cannot be read,
    "later than the one it replaces" cannot be decided. Decision: `CORRUPTED_STATE` (fail closed), not a
    silent replacement.

### Paying and verifying

48. [M] **Order of refusals versus state checks (4.4).** The table puts `INSECURE_STATE` after
    `CORRUPTED_STATE` and `INVALID_IDENTITY`, so to report the first applicable code an implementation must
    read secret state before checking its permissions. Decision: follow the table order (read, check
    identity, then permissions, then clock). Reconciliation of unresolved `pending` entries is not placed
    in the table; it runs after `REQUEST_EXPIRED` and before `DUPLICATE_PAYMENT`.
49. [L] **Mainnet refusal is unreachable for networks without an adapter (3.3 step 2, 4.4).** `NO_ADAPTER`
    is checked before evaluation, so a mainnet network this signer has no adapter for is refused with
    `NO_ADAPTER`, never `MAINNET_DISABLED`. Both refuse; only the code differs. Covered by the evaluation
    vectors (with `isolated: false`) rather than end-to-end.
50. [M] **Verification codes for local conditions (4.6).** 4.6 gives codes for the six checks only. A
    receipt for a network the payee has no adapter for, a receipt without `tx` on a network where the payer
    settles, and local state failures have none. Decision: `NO_ADAPTER`; `NOT_SETTLED` (detail
    `NO_TRANSACTION`); and the 4.4 state codes. A `detail` member names the exact failed check.
51. [L] **Pay result vocabulary (4.4)** is still undefined (item 8). Decision: `status`, `reasons`, plus
    `intent` and `operatorRequest` (kind `approval`) for `approval-required`, and `operatorRequest` (kind
    `funding`) for `funding-required`.
52. [L] **Payer-settled payments on a network that cannot bind (4.2, 4.6 step 4).** For anonymous
    payments the reference is `request`, so any key can sign a receipt for someone else's settlement (item 17
    of draft 0.2). Draft 0.3 now says so explicitly. This CLI reports `bound: false` and does not present
    `payer` as the payer's identity.

### Isolation

53. [M] **Test clocks versus I6 (3.6).** A command-line `--now` (used by the interoperability harness) is
    a clock the caller sets, which I6 forbids for an isolated signer. Decision: kept for tests; it is one of
    the reasons this signer reports `isolation: "unverified"` and refuses mainnet. Suggest the spec say
    how conformance harnesses should supply time to an isolated signer.
54. [L] **"At every start" for a command-line signer (3.6 Verification).** Each CLI invocation is a start.
    Decision: every command performs the observable checks (state file modes, clock) and `status` reports
    the result. The separate-identity check always fails here, because the signer runs as its caller.
55. [L] **x402 field names (7).** Draft 0.3 moves the terms to `extensions.aezero.info.request`, while the
    removed draft 0.2 body used `extensions.aezero.request`. This implementation has no HTTP binding and
    accepts only plain `aezero/request` documents; it rejects either wrapper with `INVALID_REQUEST`.

### Status after the final draft 0.3 text

Resolved by the specification (implementation aligned):

- 28: "signature with padding" is now `check: "parse"`; the `sig` formats are checked at parse again.
- 29: a new vector uses the non-canonical key string in both `payee` and `sig.key`.
- 30: 9 requires byte equality only from exact RFC 8032 signers. Signing now uses CryptoKit (constant time,
  randomized); the RFC 8032 routine is kept for the self-test only, with the public test seeds.
- 31: 3.4 requires operator tools to verify the request and, for `approval`, the intent signature by `agent`.
- 32: 1.3 lists the rules (canonical y, small-order y values, cofactorless equation). The small-order list
  also covers the x = 0 encodings with the sign bit set, so the separate check was dropped.
- 33: 1.1, code points.
- 35: 3.4, `draft` without `type`, `v`, `sig`; `draft.agent`, when present, equals `agent`.
- 36: 3.4, `funding.amount` is the payment amount (changed from the shortfall).
- 38: 3.6 I6, every operation that reads or writes state.
- 39: Appendix C now states the two acceptance changes.
- 40, 41: 3.2, the fee must fit `maxPerPeriod` only (with the amount when in the same asset); the mandate
  must be valid and the network in `networks`; a network without fees needs no entry.
- 42: 3.5, `fee` is `{ asset, amount }` or `null`, on the network of its entry (`received` has `network`).
- 44: 3.5, ledger order.
- 46: 3.2, `INVALID_POLICY` for invalid or non-current mandates (changed: a mandate issued in the future
  is now `INVALID_POLICY`), `STALE_MANDATE` for one not newer than the installed one.
- 50 (in part): 4.6 step 3 now requires `settlement.tx`.
- 52: 4.2 and 4.6 define identified and anonymous payments.
- 53: I6 says an isolated signer never takes the time from a request; `--now` is documented as a test
  hook of this unisolated signer.

Still open: 34 (unknown `kind` is rejected only by the schema's `oneOf`, not by the text), 37, 45 (type of
`bound`), 47, 48 (where reconciliation sits among the refusal codes; codes and order are now
informative, so this is low), 49, 50 (no code for a receipt on a network without an adapter), 51, 54, 55.

### New in the final text

56. [M] **Where a pending entry's maximum fee is recorded (3.5).** "Until then it counts as spending,
    together with its maximum fee", but the `pending` row lists only `intent` and `authorization`, so the
    maximum fee has no defined field and another implementation reading the same ledger cannot count it.
    Decision: a `fee` member (`{ asset, amount }`, on `intent.network`) on a `pending` entry is its maximum
    fee. aezsim writes none.
57. [L] **"Authority summary" (3.6) is not defined.** Decision: the `status` command reports `isolation`
    with the identity, operator, mandate digest and window, network classification and ledger counts.
58. [M] **Mixed-order public keys (1.3).** The rules reject small-order points and non-canonical encodings
    but accept a key with an order-8 component (A = [a]B + T). With the cofactorless equation, a signature
    that only satisfies the cofactored equation is rejected, so verifiers that differ on cofactoring
    disagree on such keys. The self-test builds such a forgery: this implementation's own check rejects it
    (and CryptoKit also rejects it on this platform, although Apple does not document its equation).
    Suggest a negative vector for a mixed-order key so implementations that use a cofactored library notice.
59. [L] **Fee rule for payee actions (3.2, 4.5 step 5).** The fee rule needs "the network is in
    `networks`", so a payee that settles received authorizations must list the receiving network in its
    own mandate even if it never pays there. Probably intended; not stated.
60. [L] **Approval checks order (4.4).** Approval codes are checked after `FEES_NOT_ALLOWED`. This CLI does
    not consume approvals, so the codes do not occur; noted for completeness.
61. [L] **Number rule scope (1.1).** The number rule applies to documents. It is unstated whether it also
    applies to local files such as the ledger and the aezsim state. Decision: the strict parser is used for
    every JSON input, so it applies everywhere.

### Status after the last specification update

- 34 resolved: 3.4 now says a request with an unknown `kind` is rejected.
- 56 resolved: 3.5 names the field `maxFee` (`{ asset, amount }` or `null`) on `pending` entries. This
  implementation writes `maxFee: null` on aezsim and counts an unresolved entry's `maxFee`.
- 58: a negative vector is provided in `tests/mixed-order-vector.json`. It is an `aezero/request` whose
  `payee` and `sig.key` are A = [a]B + T, with T the order-8 point of the first listed encoding. A passes
  the encoding rules of 1.3 (canonical, not small order), and so does R = [r]B. The signature satisfies
  [8][S]B = [8]R + [8][k]A but not [S]B = R + [k]A, because k is not a multiple of 8. It must be rejected
  at the signature stage. Here the cofactorless equation rejects it; CryptoKit alone also rejects it on
  this platform.
- 59: the final 3.2 text now states that a payee that settles payments itself needs a mandate covering fees.

### Final triage before 0.3.0-beta.0

Resolved in the specification text:
- 45: `bound` is a boolean and `payer` an identity or null (3.5).
- 47: an unreadable installed mandate gives `CORRUPTED_STATE` (3.2).
- 48: the state codes may be checked in any order; reconciliation of the same terms runs before the duplicate checks (4.4).
- 50: `NO_ADAPTER` and the 4.4 state codes are named in 4.6.
- 53: a signer that takes the time from its caller is not isolated (3.6, "Test time").
- 54: "at every start" means every request for a signer started per request (3.6).

Documented, no change:
- 37: Appendix B defines aezsim tx ids as 64 lowercase hex; exact comparison is correct.
- 49: both codes refuse; codes are informative.
- 51: the pay result shape is an implementation's interface; only the documents are normative.
- 55: this implementation has no HTTP binding.
- 60, 61: as recorded above.
