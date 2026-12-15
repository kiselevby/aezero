# Spec issues found while implementing aezero/1 from the written specification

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
