# SPEC_ISSUES — aezero/1 independent implementation (Python)

Every place where SPEC.md / vectors.json / schemas.json / ACCEPTANCE.md was ambiguous,
under-specified, contradictory, or silent, with the interpretation this implementation chose.
Severity: **[H]** affects interoperability or security, **[M]** affects behaviour, **[L]** cosmetic.

Items 1–49 were written against draft 0.2 and use its section numbers. The section "Draft 0.3"
at the end uses the draft 0.3 numbering and says which earlier items it resolves or replaces.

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

## Draft 0.3

Section numbers below are those of draft 0.3.

### Earlier items resolved or replaced by draft 0.3

- Resolved by the text: 1 and 2 (1.1 now forbids duplicate keys and non-integers, and requires rejection), 4 (1.7 rule 1 says "before passing any content to a language model"), 6 (no fractional seconds; `[issued, expires)` is half-open; an approval or request is expired when now >= `expires`), 12 (`seq` starts at 0), 24 (only `payTo` is compared; the identity-in-`payees` extension is removed), 26 (the first matching `limits` entry is used), 30 (approval reasons list every applicable check among 7 and 8), 33 (operator requests are signed by the agent), 40 (4.6 step 2 no longer checks expiry), 41 (4.6 now names `INVALID_RECEIPT`, `UNKNOWN_REQUEST`, `NOT_SETTLED`, `WRONG_REFERENCE`, `REPLAY`, `NOT_FINAL`; this implementation now uses them), 45 (`aborted.intent` is an object holding only `id`), 19 (6 now defines lookup by `{ network, reference, from }`), and the `INVALID_REQUEST` / `SIGNER_BUSY` parts of 36.
- Removed with the feature: 8, 9, 10, 11 and 44 (descriptor, trust store, 402 body, `AEZERO-Receipt` header). `pay` now accepts only a plain `aezero/request`; anything else is refused with `INVALID_REQUEST`.
- Replaced: 15 by D18 (`INSECURE_STATE`), 27 by D11, 35 by D17.
- Still open: 5, 21, 22, 23 (ACCEPTANCE still names `aezmem:testnet`, still undefined in SPEC.md), 31 (see D13), 32, 39, 42, 46.

### Common conventions, vectors (§1, §9)

- **D1 [H] §1.1 / §9: `vectors.json` cannot be read by a conforming parser.** Its `negative` list holds `"seq": 1.5` as a JSON value, so a parser that applies section 1 to all input (as mine did) fails on the vectors file itself; this is the one test that errored before this update. The text does not say that the vectors file is exempt, nor how a `doc` entry (already decoded by whatever parser read the file) should be "rejected at parsing". Chosen: the test reads `vectors.json` with a lenient JSON parser; `text` entries go through the strict parser, and `doc` entries go through a value-space check on the decoded value (non-integers, unsafe integers, unpaired surrogates, non-string keys) followed by schema validation. Suggest: say so in §9, or encode every `parse` case as `text`.
- **D2 [M] §1.1 "Non-integer numbers MUST NOT appear".** Whether `1.0` or `1e3` is a non-integer *number* depends on the parser: `JSON.parse("1.0") === 1` in ECMAScript, so a JavaScript implementation cannot see the difference, while Python can. Two implementations can therefore disagree on whether `{"seq":1.0}` is a valid document. Chosen: reject any fraction or exponent syntax in raw text. Suggest: state the rule on the JSON text (the grammar of an integer), not on the value.
- **D3 [M] §9 / negative "signature with padding".** Marked `check: "signature"`, but `schemas.json` gives `sig.value` the pattern `^[A-Za-z0-9_-]{86}$`, so the padded value (88 characters) already fails the schema, that is, at parsing. Chosen: it is rejected at parsing; the test lists it as the one signature entry caught earlier. Suggest: mark it `parse`, or drop the pattern from `sig.value` and leave it to the base64url rule of 1.3.
- **D4 [M] §1.3 / negative "non-canonical base64url key".** The entry's `payee` is a non-canonical encoding (non-zero trailing bits) of the same 32 bytes as `sig.key`. Any verifier that compares the key strings (1.3: "check that `sig.key` is the key the rules require") rejects it, even with a lax base64url decoder, so the vector does not test the decoding rule it is named after. It would only catch a verifier that compares decoded bytes. Also, the `key` pattern in `schemas.json` admits non-canonical encodings, so it is unclear whether such a key should fail at parsing or only at signature verification. Chosen: key identifiers are compared as strings everywhere (`agent`, `payer`, `operator`, `payee`), and a non-canonical encoding is rejected when decoded during verification. Suggest: a vector where `sig.key` itself is non-canonical, and a rule that key identifiers must be canonical at parse time.
- **D5 [M] §1.3 Ed25519 strictness beyond `S`.** "A public key that is not a valid 32-byte encoding" is not defined: is a non-canonical `y` (≥ p) invalid? A small-order point? The same questions apply to `R` inside the signature. The `S ≥ L` vector is caught both by my explicit check and by the library. Chosen: reject `S ≥ L`, and a public key or `R` whose `y` is not below p; small-order points are left to the library (not rejected explicitly). Suggest: name the exact rule (for example the "strict" rules of RFC 8032 §5.1.7 or ZIP-215) and add vectors.
- **D6 [L] §1.5 / Appendix C "documents ... are unchanged".** Draft 0.2 documents with fractional seconds, or produced under inclusive windows, were valid and are now invalid or behave differently. "Unchanged" holds only for the documents in the vectors. Chosen: draft 0.3 rules only; no compatibility mode.

### Mandate (§3)

- **D7 [M] §3.3 evaluation inputs omit isolation.** Step 2 depends on whether isolation is verified, but the list of inputs (intent, mandate, identity, classification, time, ledger) does not include it. The vectors add an `isolated` flag per case. Chosen: `evaluate(..., isolated=False)`; this signer always passes `False` (it reports `unverified`), so mainnet is always refused.
- **D8 [M] §3.2 `STALE_MANDATE` covers what exactly?** "Installs a mandate only if it is valid (signed by the operator, for this agent, current) and its `issued` is later ... Otherwise it refuses with `STALE_MANDATE`." Read literally, a wrong signature is also `STALE_MANDATE`. Chosen: `INVALID_POLICY` when it is not a schema-valid mandate signed by the identity's operator for this agent (or the identity has no operator); `STALE_MANDATE` when it is not current (now outside `[issued, expires)`) or its `issued` is not later than the installed one's. Consequences worth stating in the spec: an operator cannot pre-sign a mandate that starts in the future; two mandates signed within the same second cannot replace each other; an installed mandate that has expired still blocks any mandate with an earlier or equal `issued`. An unreadable installed mandate gives `CORRUPTED_STATE`.
- **D9 [H] §3.2 "the action's maximum fee fits in it".** Not defined. Chosen: the limits entry for (network of the action, fee asset) must exist, the maximum fee must be ≤ `maxPerPayment`, and period spending + maximum fee (+ the payment amount when the payment is in the fee's asset) must be ≤ `maxPerPeriod`. `approvalAbove` is not applied to fees, and the fee asset's network is not checked against `networks`. A maximum fee of 0 (or none, as on `aezsim:testnet`) is "may not pay a fee", so no entry is required. Open points the spec should settle: whether step 6 of 3.3 should include the payment's own maximum fee when the fee is in the same asset; and that an unresolved `pending` entry counts only its amount, not its possible fee, until a fee is recorded, so fees of in-flight payments are not reserved.
- **D10 [H] §3.5 fee records lack a network.** 6 says adapters report `fee: { asset, amount }`, and fees count "against the limit entry for the fee's asset" of some network; a `received` entry has no `network` field at all, so its fee cannot be attributed to a limit without another lookup. Chosen: fees written by this implementation are `{network, asset, amount}`, or `null` when nothing was paid. When reading a fee without `network`, a `payment` uses `intent.network` and a `received` entry uses the network of the `issued` terms with the same digest. A fee that cannot be attributed does not count (it matches no limit), which is a gap.
- **D11 [L] §3.3 step 6 boundary.** No vector has an entry exactly at `now − periodSeconds`. Chosen as before: counted only when `at > now − periodSeconds`; future-dated entries count.
- **D12 [M] §3.6 I6 `CLOCK_ROLLBACK` scope.** The property says "refuses", ACCEPTANCE A4b says "refuses every payment", 4.4 lists it only among payment refusals. Chosen: every operation that reads the signer state with a clock refuses: paying, issuing terms, verifying receipts, installing a mandate, reconciling, and mandate requests. The comparison is at second precision (`at` has no fractions; the current time is truncated). Not specified: how to recover from a ledger entry dated in the future (for example written while the clock was wrong); the signer stays blocked until the clock passes it.

### Operator requests (§3.4)

- **D13 [M] §4.4 order of `INTENT_MISMATCH` and approval errors.** The table says `INTENT_MISMATCH` is checked after evaluation. A caller-supplied intent for different terms is therefore evaluated first and can yield `denied` (with that intent) instead of `INTENT_MISMATCH`. Approval failures still have no codes and no place in the order. Chosen: evaluate the supplied intent; on `deny` return `denied`; otherwise check `INTENT_MISMATCH` before anything else (so no approval operator request is ever produced for an intent that does not match the terms); then approval checks (`INVALID_APPROVAL`, `APPROVAL_MISMATCH`, `APPROVAL_EXPIRED`, `APPROVAL_USED`, still my own codes); then `FEES_NOT_ALLOWED`; then the balance.
- **D14 [M] §3.4 kind `mandate`: shape of `draft`.** "The fields of a mandate, unsigned" does not say whether `type` and `v` are included, whether `draft.agent` must equal the request's `agent`, or whether the draft must otherwise validate as a policy. `schemas.json` only says `object`. Chosen: `draft` holds the policy fields without `type`, `v`, `sig`; `agent` defaults to the requesting identity and must equal it; nothing else is validated (a request is only a request). `wallets` is a copy of the identity's wallets.
- **D15 [L] §3.4 consistency inside an operator request.** Nothing requires an `approval` request's `intent.agent` to equal its `agent`, or its `reasons` to be reason codes (the schema allows any text). Chosen: not checked when parsing; the operator tool signs approvals only for the intent itself.
- **D16 [L] §4.4 funding amount.** "Returns an operator request of kind `funding`" does not say whether `amount` is the payment amount or the shortfall, nor whether a maximum fee in another asset should also be requested. Chosen as before: the shortfall in the payment asset only.

### Payment (§4)

- **D17 [M] §4.4 table order is now taken as the check order.** "Reporting the first applicable code" with the table makes the order normative-looking, although codes are "informative". Chosen: `SIGNER_BUSY`, `CORRUPTED_STATE` (identity, ledger and mandate are all read first), `INVALID_IDENTITY`, `INSECURE_STATE`, `CLOCK_ROLLBACK`, `INVALID_REQUEST`, `INVALID_REQUEST_SIGNATURE`, `REQUEST_EXPIRED`, `DUPLICATE_PAYMENT`, `PAYMENT_PENDING`, `NO_ADAPTER`, `NO_WALLET`, evaluation, then D13. This moves `NO_ADAPTER`/`NO_WALLET` after the duplicate checks, unlike my draft 0.2 order.
- **D18 [M] §4.4 `INSECURE_STATE` for an unisolated signer.** "An isolation check that the implementation requires failed, or secret state is accessible to others." Chosen: unverified isolation by itself is not `INSECURE_STATE` (it only disables mainnet, 3.6). Refused: any group/other permission bit or a symlink on `secrets/` and its files; a group/other write bit or a symlink on the home directory, `identity.json`, `policy.json` and `ledger.jsonl`. The home directory is created with mode 0700.
- **D19 [M] §3.6 "Verification ... at every start".** For a CLI, every command is a start. The spec does not say how isolation is reported to the caller. Chosen: `Signer.status()` and the CLI command `status` return `{"identity", "isolation": "unverified", "networks": {network: testnet|mainnet}}`.
- **D20 [M] §4.3 / §4.6 receipts without `tx`.** 4.6 step 3 needs `settlement.tx`, which a payee-settled receipt does not have; 4.5 describes that path but 4.6 is the only verification procedure. Chosen: a receipt without `tx` is a valid document, and `verify` rejects it with `NOT_SETTLED`, because no adapter here can submit authorizations (`aezsim:testnet` has none). The `settling` and `settle-aborted` ledger kinds are therefore never written.
- **D21 [M] §4.2 / §4.6 anonymous payments.** `aezsim:testnet` cannot bind the payer (Appendix B), so all its payments are anonymous. 4.6 then requires delivery "only over the channel that received the terms", which a library cannot enforce. Chosen: `verify` returns `"identified": false`, and the `received` entry records `bound: false` and `reference` (the terms digest), so the caller can apply the rule.
- **D22 [L] §4.6 `UNKNOWN_REQUEST` also covers a network mismatch**, per step 2. Recipient, asset and amount mismatches and a missing transaction are all `NOT_SETTLED` (step 3). `NO_ADAPTER` and `NETWORK_UNAVAILABLE` remain my own codes for a payee without an adapter or with an unreadable network. `NOT_FINAL` never occurs (aezsim transfers are final).
- **D23 [L] §7 / ACCEPTANCE A5 disagree on `extra.aezeroRequest`.** 7 says `accepts[i].extra.aezeroRequest` is the *digest* of the signed terms, with the terms in `extensions.aezero.info.request`; A5 says the endpoint serves "an AEZERO request in `accepts[].extra.aezeroRequest`". Not implemented here (no HTTP binding), noted for the authors.
- **D24 [L] Appendix A / `vectors-evm.json`.** Not implemented: this implementation ships no EVM adapter (9 item 5 applies only to shipped adapters), and Keccak-256 is not in the Python standard library (`hashlib.sha3_256` is NIST SHA3, which Appendix A warns against).

### CLI contract (task level)

- **D25 [M] Changed outputs.** `pay` returns `operatorRequest` (kind `approval` or `funding`) instead of `approvalRequest` / `fundingRequest`, and no `header`. `verify` returns the 4.6 codes (`REPLAY` instead of `ALREADY_ACCEPTED`, and so on). `install-policy` now verifies the mandate and may fail with `INVALID_POLICY`, `STALE_MANDATE` or `CLOCK_ROLLBACK`. `operator-approve --intent` accepts an intent, an operator request of kind `approval`, or a whole `pay` result. New commands: `status`, `mandate-request --fields`. All commands and flags used by `interop/run.mjs` are unchanged.

### Draft 0.3, final text: status of D1–D25

The final draft 0.3 text and vectors settle most of the items above. The implementation now follows the text in each case.

- **Resolved by the text:**
  - D1: every `negative` entry is raw JSON text, and `vectors.json` now loads with the strict parser.
  - D2: 1.1 states the number rule on the JSON text, `0|-?[1-9][0-9]*`. The parser now also rejects `-0`.
  - D3: "signature with padding" is now `check: parse`.
  - D4: the new "same bytes" vector uses the non-canonical key in both `payee` and `sig.key`, so only the decoding rule can reject it.
  - D5: 1.3 now lists the rules: S >= L, non-canonical A or R, small-order A or R, and the cofactorless equation. All of them are implemented explicitly; OpenSSL's verification is cofactorless.
  - D6: Appendix C now names the two rules that change what is accepted.
  - D7: isolation is a listed evaluation input, and `evaluate()` now requires it.
  - D8: a mandate that is not current is now `INVALID_POLICY`; `STALE_MANDATE` means only "not later than the installed one, expired or not".
  - D9: 3.2 gives the fee rule. It needs a valid mandate and the network in `networks`, and the check is spent + maxFee (+ the payment amount when in the same asset) <= maxPerPeriod. `maxPerPayment` and `approvalAbove` do not apply to fees. An unresolved `pending` entry also counts its maximum fee (3.5).
  - D10: a `fee` field is `{asset, amount}` or null, on the network of its entry: `intent.network` for `payment`, and the new `network` field for `received`, which this implementation now writes. A `received` entry with a fee but no valid `network` makes the ledger unreadable.
  - D12: `CLOCK_ROLLBACK` applies to every operation that reads or writes state. That includes `show`, `wallet`, `set-operator`, `install-policy`, `status` and `reconcile`. The library uses the system clock when no time is passed.
  - D13: `INTENT_MISMATCH` is checked before evaluation, `FEES_NOT_ALLOWED` after it, and the approval checks after both. `APPROVAL_USED` is renamed `APPROVAL_REUSED`.
  - D14: `draft` excludes `type`, `v` and `sig`; `draft.agent` equals `agent` when present.
  - D16: `funding.amount` is the payment amount; it was the shortfall before.
  - D17: the codes and their order are informative, and the table gives the reference order.
  - D19: isolation is reported with the authority summary (but see D29).
  - D20: 4.6 step 3 requires `settlement.tx`.
  - D23: ACCEPTANCE A5 now names `extensions.aezero.info.request`.
- **Partly resolved:**
  - D15: operator tools must now verify the request signature and the intent signature by `agent`. `operator-approve` does both (see `authority.intent_for_approval`). `reasons` is still free text.
  - D18: 3.6 now says a failed required check means refusing everything with `INSECURE_STATE`. The checks themselves are still implementation-defined, and mine are unchanged.
- **Still open:** D11 (no vector at the exact `now − periodSeconds` boundary), D21, D22, D24, and item 23 (ACCEPTANCE still mentions `aezmem:testnet`).

### New issues in the final text

- **D26 [M] §3.5 Where a `pending` entry keeps its maximum fee.** 3.5 says an unresolved `pending` entry counts "together with its maximum fee". The table gives `pending` only `intent` (and `authorization`), so there is no field for it. Chosen: `pending` entries carry `maxFee`, either `{asset, amount}` (on `intent.network`, like a `payment` fee) or null, and it counts only while the entry is unresolved. Once resolved, the fee recorded on the `payment` entry counts instead. Another implementation's ledger without `maxFee` simply counts no fee, but ledgers are not exchanged anyway.
- **D27 [M] §3.4 What the operator tool must show, and to whom the agent belongs.** "MUST show the operator the intent's network, asset, amount and payTo before signing" does not fit a CLI whose stdout must be the approval document. Adding fields to the approval would put them under the signature. Chosen: the summary goes to stderr. Also, the tool verifies the intent against its own `agent` field, but nothing checks that this agent is one the operator actually operates. The spec could require the operator tool to keep, or be given, the list of agent identities that name this operator.
- **D28 [L] §4.4 Asking for approval when fees would be refused.** The text puts `FEES_NOT_ALLOWED` after evaluation and the approval checks after both. It does not say where the *approval request* (an `approval-required` result without an approval) goes. Chosen: check fees first, so the operator is never asked to approve a payment that would then be refused for fees.
- **D29 [L] §3.6 "Authority summary" is not defined.** Chosen: `status` returns `identity`, `operator`, `isolation`, `mandate` (`issued`, `expires`, `mainnet`, `networks`, `limits`, `payees`, `valid`, or null) and `networks` (each wallet's network with its classification).
- **D30 [L] §1.3 A cofactorless library is assumed but not checkable.** The text fixes the equation. An implementation cannot easily check what its library does. With the small-order and canonical checks in place, cofactored and cofactorless verification still differ for signatures with a mixed-order R or A component (torsion added to a valid point), and no vector covers that case. Suggest a vector for it, as in the ZIP-215 test set.

### CLI contract, final text

- `pay` with insufficient funds: the `funding` operator request's `amount` is now the payment amount.
- `operator-approve --intent` accepts an intent, an operator request of kind `approval`, or a whole `pay` result. It verifies the signatures first and fails with `INVALID_OPERATOR_REQUEST` or `INVALID_INTENT`. It prints the payment summary on stderr.
- `status` returns the authority summary of D29.
- A mandate that is not current is refused by `install-policy` with `INVALID_POLICY`.
- All commands and flags used by `interop/run.mjs` are unchanged.

## Final triage before 0.3.0-beta.0

Resolved in the specification text:
- D11: a vector at the exact `now − periodSeconds` boundary is in `vectors.json` (outside the window).
- D15: `reasons` SHOULD be reason codes (3.4); operator tools verify both signatures.
- D18: 3.6 states that the properties are mandatory and the mechanism is not; the observable checks are listed there. The exact checks stay implementation-defined by design.
- D21: 4.6 states the delivery rule for anonymous payments; the `received` entry records `bound: false` (3.5 now types `bound` and `payer`).
- D27: the summary is shown outside the signed output (3.4). Which agents an operator signs for is the operator's responsibility, not a protocol check.
- D26, D28, D29, D30: resolved earlier (`maxFee`, fee check before approval, authority summary, mixed-order vector).

Documented, no change:
- D22: verification codes are informative; `NO_ADAPTER` and the 4.4 state codes are now named in 4.6.
- D24: this implementation ships no EVM adapter, so Appendix A does not apply to it (9).

## After 0.3.0-beta.0

- 5: resolved. 1.3 now allows only `alg`, `key` and `value` inside `sig`; a document with any other member there is rejected at parsing.
