# SPEC_ISSUES — aezero/1 independent implementation (Python)

Every place where SPEC.md / vectors.json / schemas.json / ACCEPTANCE.md was ambiguous,
under-specified, contradictory, or silent, with the interpretation this implementation chose.
Severity: **[H]** affects interoperability or security, **[M]** affects behaviour, **[L]** cosmetic.

## Common conventions (§1)

1. **[M] §1.1/§1.2 Duplicate object keys.** Not addressed. JCS (RFC 8785) says nothing about parsing. Chosen: any JSON with duplicate keys is rejected while parsing (otherwise two parsers could disagree on what was signed).
2. **[M] §1.1 Non-integer numbers.** "MUST NOT appear", but the spec does not say what to do when one does (reject the document? reject only when signing?). Chosen: the strict parser rejects the whole input (floats, `1e3`, `1.0`, NaN/Infinity, integers outside ±(2^53−1)). That includes ledger lines, which then cause `CORRUPTED_STATE`.
3. **[L] §1.2 Lone surrogates / control characters.** "escaped as by ECMAScript JSON.stringify" means the ES2019 well-formed stringify (lone surrogates become `\udXXX`, lowercase hex, and control characters other than \b\f\n\r\t become `\u00XX`). There are no vectors for lone surrogates, for U+007F, or for key ordering where UTF-16 order and code-point order differ (for example U+FF61 vs U+1F600). Chosen: implemented exactly as JSON.stringify does and added my own tests.
4. **[H] §1.1 versus §2.3 rule 1: unknown fields.** §1.1 says to ignore unknown fields, and signatures and digests cover them. §2.3 says to "discard all other fields". If an implementation really discarded them, the request digest would change and the payee would never recognise the payment. Chosen: discard them only from the *view* that may reach a model, and keep the full received document for signature checks, digests, intents and references. Discarded paths are reported in `ignored`. The spec should say this explicitly.
5. **[L] §1.3 Extra members inside `sig`.** The signing input removes the whole `sig` member, so extra members in `sig` (allowed by the schema) are not authenticated. Chosen: ignore them, and require `alg == "ed25519"` and `key` equal to the key the document type requires.
6. **[M] §1.5 Time comparisons and fractional seconds.** The schema allows fractional seconds, but the spec does not say whether interval bounds are inclusive. Chosen: a policy is valid when `issued <= now <= expires` (both ends inclusive). A request is expired when `now > expires` (the text says "after"). An approval is expired when `now > expires`. Times are compared as instants, with fractions truncated to microseconds.
7. **[L] §1.6 `id` length.** "at least 16 random bytes" is 22 base64url characters. The schema allows 22–128. I generate 16 bytes.

## Discovery (§2)

8. **[M] §2.1 Descriptor signature.** "signed by identity, if identity is present" does not say whether `sig` is *mandatory* when `identity` is present, or what `sig` without `identity` means. Chosen: the same rule as §6.1. If `identity` is present, a valid `sig` by that identity is required. A `sig` without `identity` makes the descriptor invalid.
9. **[M] §2.4 / §6.2 "trusted adapter" (`NO_ADAPTER`).** The trust store lists artifact digests, but the spec does not say how an adapter becomes "trusted" or whether the signer must check the running adapter's digest. Chosen: adapters compiled into the implementation and injected by the caller count as trusted. The trust store is used only for `specDigest` claims and for operator-added artifacts. An artifact is added only when called with `operator_approved=True`, never because a counterparty referenced it.
10. **[M] §2.5 versus §5.3 step 3.** §2.5 puts policy networks into the intersection ("MUST NOT pay"), and §5.3 has its own `NETWORK_NOT_ALLOWED` deny. For a request whose network the policy does not allow, it is unclear which code applies. Chosen: the refusal codes before evaluation consider only adapters and wallets (`NO_ADAPTER`, `NO_WALLET`). The policy part is left to evaluation (`deny / NETWORK_NOT_ALLOWED`). `choose_network()` is also provided for descriptors.
11. **[L] §2.2/§6.5 402 body `protocol`.** Nothing says what to do when `extensions.aezero.protocol` is missing or not `aezero/1`. Chosen: reject with `UNSUPPORTED_PROTOCOL`. All other members of the body (other payment schemes, extra members of `extensions` and `extensions.aezero`) are reported as ignored.

## Identity (§3)

12. **[L] §3.1 Initial `seq`.** Not specified. Chosen: 0 at creation, +1 on every update (adding a wallet, setting the operator). This matches the vector: seq 1 with one wallet. However, the vector also has a non-null operator at seq 1, which cannot happen with "+1 per update" starting at 0 unless the operator was set at creation. So the vector suggests either that the initial seq is 1 or that operator and wallet were added in one update. It does not settle the question.
13. **[M] §3.1 Setting the operator.** No procedure is defined. Chosen: allowed only while `operator` is null (seq+1, re-signed). Setting the same value again is a no-op. Setting a different value gives `OPERATOR_IMMUTABLE` (an undefined code).
14. **[M] §3.2 Missing `ledger.jsonl`.** The spec says an unreadable ledger fails closed, but does not say whether a *missing* ledger means "empty history". Deleting the file would reset the limits (T15/T20). Chosen: `init` creates an empty ledger, and a missing ledger at payment time gives `CORRUPTED_STATE`.
15. **[M] §3.2 / §6.2 `INSECURE_PERMISSIONS`.** "readable or writable by other users". Chosen: refuse if `secrets/`, `secrets/identity.key`, `secrets/wallets/` or any file in it has any group or other permission bit (including execute), or is a symlink.
16. **[L] §3.2 Wallet key file layout.** Only "adapter key material, mode 0600" is given. Chosen: `secrets/wallets/<network with ':' replaced by '_'>.key`, containing the hex seed. As a result, homes cannot be shared between implementations, only identities. (The spec does not say whether a home should be portable across implementations. "Copying the home directory moves the identity" implies at least the identity key format is fixed: hex seed in `secrets/identity.key`, which I follow.)
17. **[L] `init` on an existing home.** Not specified. Chosen: return the existing identity, verified and unchanged, rather than overwrite it.

## Wallet / adapters (§4, Appendix A)

18. **[L] §4.1 Adapter name.** The vectors use `"adapter": "sim-ledger"`, while Appendix A gives no name. Chosen: `"aezsim"`. The field is informational. Peers must not depend on it.
19. **[H] §4.2 Lookup by reference.** "Given {network, reference}, return the settling transaction". On a shared network several transactions can carry the same reference, for example when someone else pays the same request. Reconciliation could then attribute another party's transfer to our pending entry and write a `payment` that we never made, which would also wrongly free our request for "duplicate" purposes. Chosen: lookup also filters by sender = our wallet address, and reconciliation checks recipient, asset and exact amount before writing `payment`.
20. **[M] §4.2 Balance query.** §6.2 requires checking the wallet balance ("If ... the wallet balance is too low"), but §4.2 lists no balance capability for adapters. Chosen: added `balance(network, address, asset)` to the adapter interface.
21. **[H] Appendix A transfer details.** Several details are under-specified:
    - The serialization of the state file (whitespace, key order) is not specified. Chosen: the reader accepts any JSON. The writer uses sorted keys and 2-space indentation, written atomically via rename.
    - Amount strings versus integers: balances and tx amounts are written as decimal strings. A non-string balance is treated as an unreadable state.
    - Validation of `amount` is not stated (0? larger than the balance is rejected). Chosen: `0` is allowed.
    - `nonce` is a JSON integer.
    - The signing key for the transfer is the *wallet* key, so `sig.key` is the wallet's `aez:ed25519:` id, not the identity.
    - The signed transfer is not stored in the state, so nobody can recompute or verify a `tx` id after the fact. This also means a second implementation cannot check my tx ids. **There is no vector for an aezsim address, transfer document, or tx id**, so cross-implementation equality of tx ids is untested. Tx ids are only used as opaque keys, so interop does not depend on it.
    - "Reject the transfer if reference is not a digest" is implemented with the schema digest pattern.
    - A missing state file is treated as `{"balances":{},"txs":{}}`.
22. **[M] Appendix A "no locking" versus ACCEPTANCE A4b (8 concurrent processes).** The state file has no locking, so concurrent writers from *different* homes can lose updates. Concurrency within one agent home is serialized by the home lock. A payer and a payee using the network at the same moment would race. Chosen: accept this, as the appendix says ("take turns").
23. **[L] ACCEPTANCE mentions `aezmem:testnet`.** This is not defined anywhere in SPEC.md. Not implemented. My tests use a second fake network only to test mainnet classification.

## Authority (§5)

24. **[H] §5.2 `payees` contains identities, but §5.3 step 7 compares only `payTo`.** The intent carries no payee identity, so an identity in `payees` could never match under a literal reading. Chosen: the step 7 check passes if `payTo` is in `payees` **or** the request's `payee` key is in `payees`. That key must come from a request whose signature was verified, and the signer passes it alongside the intent. Pure intent evaluation, as in the vectors, uses only `payTo`.
25. **[M] §5.2 `"*"`.** "The single string `"*"` allows any payee", and step 7 says "`payees` is not `["*"]`". A list like `["*", "aezsim1..."]` is ambiguous. Chosen: the literal reading. Only exactly `["*"]` is the wildcard.
26. **[M] §5.2 Several `limits` entries for the same network and asset.** Not specified. Chosen: all matching entries apply (steps 5, 6 and 8 fail if any entry fails).
27. **[H] §5.3 step 6 period window.** "in the last `periodSeconds`" leaves several points open: the boundary, which timestamp to use, and how pending and payment entries for the same intent are combined. Chosen:
    - Count an entry when its ledger `at > now − periodSeconds`. Future-dated entries are counted.
    - Use the ledger entry's `at`, not `intent.created`.
    - Count `payment` entries, plus `pending` entries whose `intent.id` has no later `payment` or `aborted` entry. One intent is counted once.
    - Ledger entries may carry partial intents. The vector's `over period limit` ledger entry has only network, asset and amount, with no `id` or `request`. Such a pending entry would count as permanently unresolved.
28. **[M] §5.3 step 0/1 with malformed documents.** A schema-invalid intent gives `INVALID_INTENT`. A schema-invalid policy, a null identity operator, or a policy whose `agent` does not match gives `NO_POLICY`.
29. **[M] §5.3 step 2 classification without an adapter.** The vectors classify networks with a separate `testnets` list (`eip155:1` has no adapter and is mainnet). Chosen: use the adapter's classification if an adapter exists, otherwise a configured list of known testnets, otherwise mainnet.
30. **[L] `reasons` is a list, but "the first failing check decides".** So it always has at most one element. The vectors confirm this (for example, a payee not on the list *and* over the threshold reports only `PAYEE_NOT_ALLOWED`).
31. **[H] §5.4 Approval failure codes are undefined.** ACCEPTANCE requires rejecting an approval for a different intent, an expired approval, a wrong signer, and reuse, but defines no codes. Chosen: status `refused` with `APPROVAL_MISMATCH`, `APPROVAL_EXPIRED`, `INVALID_APPROVAL` (wrong signer or malformed) or `APPROVAL_USED`.
32. **[M] §5.4 Re-evaluation when paying with an approval.** The approved intent is evaluated again at pay time, against the current time and ledger. A `deny` wins (an approval cannot override it). If it now evaluates to `allow`, the approval is ignored and not consumed. `approval-used` records the digest of the *approval document*. Note that the operator could sign two different approvals for one intent, and reuse protection then rests on `DUPLICATE_PAYMENT`.
33. **[L] §5.4 `aezero/approval-request`.** The spec does not say whether it is signed. The schema has no `sig`. Chosen: unsigned (the embedded intent is signed).
34. **[M] §5.5 Funding request `amount`.** The spec does not say whether this is the request amount or the shortfall. Chosen: the shortfall (`amount − balance`). The funding request is produced only after the decision is `allow` (or approved), and no approval is consumed.

## Exchange (§6)

35. **[H] §6.2 Order of the refusal codes.** The refusal table is unordered. Chosen order:
    1. `SIGNER_BUSY`
    2. local state: `INSECURE_PERMISSIONS`, `CORRUPTED_STATE`, `INVALID_IDENTITY`
    3. `INVALID_REQUEST` (malformed request; undefined code)
    4. `INVALID_REQUEST_SIGNATURE`
    5. `REQUEST_EXPIRED`
    6. `NO_ADAPTER`
    7. `NO_WALLET`
    8. `DUPLICATE_PAYMENT`
    9. `PAYMENT_PENDING`
    10. `INTENT_MISMATCH`
    11. evaluation

    Two implementations can return different codes for a request that fails several checks.
36. **[H] §6.2 Missing codes and statuses.** Several outcomes have no defined code or status:
    - **Malformed request:** `INVALID_REQUEST`.
    - **Lock held:** `SIGNER_BUSY`, which appears only in ACCEPTANCE.
    - **Adapter cannot read the network:** `NETWORK_UNAVAILABLE`.
    - **Certain transfer failure** (written as `aborted`): the CLI status list has no "aborted", so it is reported as `refused` with reason `TRANSFER_FAILED` and `"aborted": true`.
37. **[M] §6.2 `INTENT_MISMATCH` fields.** The spec does not say which fields must match. Chosen: `request` (digest), `network`, `asset`, `amount`, `payTo`, and `agent` equal to our id.
38. **[L] §6.2 After `aborted`.** It is implied but not stated that a request whose only entry is aborted may be paid again. Chosen: yes.
39. **[M] §6.2 Reconciled receipts.** For a pending entry resolved later, the receipt is created and signed at reconcile time (`created` = reconcile time).
40. **[H] §6.4 step 2 "that request is not expired".** If this is evaluated at *verification* time, a payer who paid just before expiry but whose receipt reached the payee after expiry has paid, and the payee rejects the payment (keeping the funds, with no refund path). Implemented literally (`now > expires` means `REQUEST_EXPIRED`). The spec should probably compare against a settlement time or allow a grace period.
41. **[H] §6.4 Verification failure codes are undefined.** Chosen:
    - `INVALID_RECEIPT` (format)
    - `INVALID_RECEIPT_SIGNATURE`
    - `UNKNOWN_REQUEST`
    - `REQUEST_EXPIRED`
    - `NETWORK_MISMATCH`
    - `NO_ADAPTER`
    - `TX_NOT_FOUND`
    - `WRONG_RECIPIENT`
    - `WRONG_ASSET`
    - `UNDERPAID`
    - `REFERENCE_MISMATCH`
    - `ALREADY_ACCEPTED`
42. **[M] §6.4 Verification details.**
    - Step 3 says "at least amount", so overpayment is accepted. Recipient and asset must be equal.
    - The receipt's `payer` is never tied to the transaction's sender. Anyone can present a correctly referenced transfer made by someone else. This is harmless for the payee, since the funds arrived, but the spec could say so.
    - Step 5 replay is keyed on *either* the request digest or the tx.
43. **[L] §6.4 Atomicity.** Implemented with the same per-home lock as payments.
44. **[L] §6.5** The header value is `base64url(canonical receipt)`. No HTTP client or server is implemented (none is required). `receipt_header()` is provided.

## Ledger (§7)

45. **[H] §7 `aborted` field "`intent.id`".** The notation is ambiguous: it could mean a nested `{"intent": {"id": ...}}`, a top-level `"intent.id"` key, or an `intentId`. Chosen: `{"kind":"aborted","intent":{"id":"..."},"reason":"..."}`. The reader also accepts `intent` given as a string id.
46. **[M] §7 What counts as an "unreadable" ledger.** Chosen: any of the following causes `CORRUPTED_STATE`:
    - a missing file;
    - a last line without a trailing newline (torn line);
    - any line that is not strict JSON;
    - an entry that is not an object;
    - an entry without a string `kind` and a valid RFC 3339 `at`;
    - a `payment` or `pending` entry without an intent carrying a valid network, asset and amount.
47. **[L] §7 Entry serialization.** Not specified. I write canonical JSON, one entry per line, appended with O_APPEND and fsync.

## Vectors

48. **[M] Gaps.** The vectors match the text everywhere I checked. All entries reproduce, and the cross-references (intent→request, approval→intent, receipt→request digests) are consistent. They do not cover:
    - step 0 (`INVALID_INTENT`);
    - a policy signed by a non-operator key;
    - mainnet with `mainnet: true`;
    - pending entries in the period sum;
    - aezsim addresses, transfers or tx ids;
    - descriptor or 402 parsing;
    - funding or approval requests.

    The identity vector uses the placeholder address `aezsim1111…`, which is not a derived address. That is fine, but worth noting.

## CLI contract (task-level, not SPEC)

49. **[M] Exit codes.** `pay` returns exit 0 for every protocol outcome (`paid`, `approval-required`, `denied`, `refused`, `insufficient-funds`, `unresolved`). Only usage, file and argument errors print `{"error": CODE}` with exit 1. `operator-approve --intent` accepts a bare intent, an approval-request, or a whole `pay` result. `verify --receipt` accepts a receipt or a whole `pay` result.
