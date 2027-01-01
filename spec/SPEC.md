# AEZERO Protocol Specification

Version: `aezero/1` (draft 0.3; Appendix C lists the changes from draft 0.2)
Status: draft. Breaking changes are possible until a version is marked final (section 8).
License: CC0 1.0 (see `LICENSE.md` in this directory).

The key words MUST, MUST NOT, SHOULD, SHOULD NOT, and MAY are to be interpreted as described in RFC 2119.

## 0. Overview

AEZERO lets an AI agent spend money without holding the authority to exceed its mandate. A human operator signs a mandate. A signer that the agent cannot reach checks every payment against it. Payments settle over existing payment standards and networks.

AEZERO has three primitives. Each is a set of document formats and rules. None requires a server.

| # | Primitive | Question it answers |
|---|---|---|
| 1 | Identity | Who is paying or being paid, across sessions, hosts, and models? |
| 2 | Mandate | What may the agent spend, and who enforces it where the agent cannot interfere? |
| 3 | Payment | How are payment terms stated, paid, bound to the payer, and verified? |

Network access is provided by **adapters**, and payment exchange over HTTP by **bindings**. Both are replaceable and optional (sections 6 and 7). The core does not depend on any one payment protocol or network.

Roles:

- **Agent**: an autonomous program, usually driven by a language model. It is assumed to be able to run arbitrary code with the permissions of its own operating-system account (section 3.6).
- **Operator**: the human or organization responsible for an agent. The operator holds the operator key.
- **Signer**: the component that holds the agent's secret keys and state, enforces the mandate, and signs. It runs outside the agent's reach (section 3.6).
- **Counterparty**: any other party, for example a seller of a service.

## 1. Common conventions

### 1.1 Documents

Every AEZERO document is a JSON object with at least `{ "type": "aezero/<kind>", "v": 1 }`.

- An implementation MUST reject a document with an unknown `type`, or with a `v` it does not support.
- An implementation MUST ignore unknown fields. Signatures always cover them. The one exception is the `sig` object, which allows no other members (1.3).
- Documents MUST NOT contain duplicate object keys, or strings with unpaired UTF-16 surrogates. Receivers MUST reject them.
- Values are limited to strings, booleans, `null`, arrays, objects, and integers in the range ±(2^53 − 1). The rule applies to the JSON text: every number MUST match `0|-?[1-9][0-9]*` (no fraction, no exponent, no `-0`), so `1.0`, `1e0` and `-0` are rejected even where a parser would read them as `1`.
- String lengths in `schemas.json` count Unicode code points.
- Field patterns in `schemas.json` are full-string matches. A trailing newline never matches. (Some regular-expression engines let `$` match before a final newline. Implementations MUST NOT rely on that behaviour.)

### 1.2 Canonical form

The canonical form of a document is the UTF-8 encoding of its JSON serialization with:

- object keys sorted by UTF-16 code unit order, applied recursively;
- no whitespace outside strings;
- strings escaped as by the ECMAScript `JSON.stringify` algorithm;
- integers in plain decimal notation.

For the value space of 1.1, this is identical to RFC 8785 (JCS).

### 1.3 Keys, identifiers, signatures

- Signature algorithm: Ed25519 (RFC 8032), verified with the cofactorless equation `[S]B = R + [k]A`. Verifiers MUST reject:
  - a signature whose scalar `S` is not less than the group order `L`;
  - a public key `A`, or the point `R` of a signature, whose encoding is not canonical: with the sign bit cleared, the little-endian value `y` is not less than p = 2^255 − 19;
  - `A` or `R` of small order: with the sign bit cleared, `y` is 0, 1, p − 1, or one of the two order-8 values `26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05` and `c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a` (32 bytes, as encoded).

  Generic Ed25519 libraries do not all make these checks; under a small-order key, a signature can verify for every message. These are the rules of libsodium's `crypto_sign_verify_detached`.
- Base64url: RFC 4648 §5 without padding. Decoders MUST reject padding, characters outside the alphabet, and encodings whose unused trailing bits are not zero.
- Key identifier: `aez:ed25519:` followed by the base64url encoding of the 32-byte raw public key.
- A signed document carries `"sig": { "alg": "ed25519", "key": "aez:ed25519:...", "value": "<base64url of the 64-byte signature>" }`.
- The signature input is the canonical form of the document **with the `sig` member removed**.
- `sig` has exactly the members `alg`, `key` and `value`. A document whose `sig` has any other member MUST be rejected: the signature does not cover it, but it changes the document's digest, so one signed approval or set of terms would have many digests.
- A verifier MUST check that `sig.key` is the key the rules for that document type require.

### 1.4 Digests

- `digest(doc)` = `sha256:` followed by the lowercase hex SHA-256 of the canonical form of the complete document, including `sig` if present.
- `digestBytes(d)` is the 32 bytes obtained by hex-decoding the 64 characters after `sha256:`.
- Files are identified by `sha256:` of their exact bytes.

### 1.5 Amounts, assets, networks, time

- `network`: a CAIP-2 chain identifier, for example `eip155:84532`.
- `asset`: a CAIP-19 asset identifier, or the string `native` for the network's native asset.
- `amount`: a string of at most 78 decimal digits in the asset's smallest unit, matching `^(0|[1-9][0-9]{0,77})$`. Implementations MUST use arbitrary-precision integers for amounts.
- Times: RFC 3339 UTC strings with second precision, exactly `YYYY-MM-DDTHH:MM:SSZ`. Fractional seconds MUST NOT appear. A validity window `[issued, expires)` includes `issued` and excludes `expires`.
- Each network an implementation supports MUST be classified as `testnet` or `mainnet` in the signer's protected configuration (3.6). Unknown classification is treated as `mainnet`.

### 1.6 Random identifiers

`id` fields are 16 or more random bytes, base64url encoded.

### 1.7 Untrusted input

Everything received from a counterparty is untrusted data. An implementation:

1. MUST parse only the fields this specification defines, and MUST discard all others before passing any content to a language model.
2. MUST NOT download, install, or execute software, scripts, or packages referenced by a counterparty, and MUST NOT follow counterparty URLs to obtain software or this specification.
3. MUST NOT pass a counterparty-supplied address, amount, or network to the signer except inside an intent that is then evaluated (3.3).

Obtaining an AEZERO implementation is the one unavoidable trust step. An agent SHOULD obtain it, or this specification, from two or more independent sources and compare digests. Adding software that handles keys requires the operator. The preferred bootstrap is reimplementation from this specification and its test vectors.

## 2. Identity

### 2.1 Identity document

```json
{
  "type": "aezero/identity",
  "v": 1,
  "id": "aez:ed25519:...",
  "seq": 3,
  "created": "2026-01-01T00:00:00Z",
  "operator": "aez:ed25519:...",
  "wallets": [ { "network": "eip155:84532", "address": "0x...", "adapter": "evm-eip3009" } ],
  "sig": { "alg": "ed25519", "key": "<same as id>", "value": "..." }
}
```

- `id` is the identity public key. It never changes. A new key is a new identity.
- `seq` starts at 0 and increases by one on every update. Of two valid documents with the same `id`, the higher `seq` wins.
- `operator` is the operator key, or `null`. Without an operator the agent MUST NOT spend (3.1).
- Once `operator` is non-null, it MUST NOT change. Rotating the operator means creating a new identity.
- The document is signed by `id` and contains public data only.

### 2.2 Wallets

A wallet is key material for one network, held by the signer and used through an adapter (section 6). Creating a wallet MUST NOT require network access, an account with any provider, or any third party. Key material never leaves the signer. The adapter returns `{ network, address, adapter }`. This entry is added to `wallets`, and the identity is re-signed.

## 3. Mandate

### 3.1 Default

An agent with no valid mandate MAY receive payments and MUST NOT spend.

### 3.2 Mandate document

The mandate is an `aezero/policy` document signed by the operator key named in the agent's identity:

```json
{
  "type": "aezero/policy",
  "v": 1,
  "agent": "aez:ed25519:...",
  "issued": "2026-01-01T00:00:00Z",
  "expires": "2026-02-01T00:00:00Z",
  "mainnet": false,
  "networks": ["eip155:84532"],
  "limits": [
    { "network": "eip155:84532", "asset": "eip155:84532/erc20:0x036cbd53842c5426634e7929541ec2318f3dcf7e", "maxPerPayment": "1000000", "maxPerPeriod": "5000000", "periodSeconds": 86400, "approvalAbove": "500000" }
  ],
  "payees": ["*"]
}
```

- `payees` lists allowed `payTo` values (network addresses). Only the exact list `["*"]` allows any payee.
- If several `limits` entries match a network and asset, the first one is used. A payment whose network and asset have no entry is denied.
- `approvalAbove` is optional. Payments above it need an approval (3.4) even when within the other limits.
- A signer installs a mandate only if it is schema-valid, signed by the identity's operator, for this agent, and current (the current time is in `[issued, expires)`); otherwise it refuses with `INVALID_POLICY`. It also refuses, with `STALE_MANDATE`, a mandate whose `issued` is not later than that of the installed one, expired or not. If the installed mandate cannot be read, it refuses with `CORRUPTED_STATE`. The operator narrows or revokes authority by signing a newer mandate.
- **Everything that leaves the signer's wallets counts against the mandate:** payments, contributions, and network fees. Fees count against the limit entry for the action's network and the fee's asset (usually `native`). An action whose maximum fee is greater than zero is refused (`FEES_NOT_ALLOWED`) unless the mandate is valid, the network is in `networks`, that entry exists, and `spent` + `maxFee` (+ the payment `amount` when the payment is in the fee's asset) ≤ `maxPerPeriod`, with `spent` as in 3.3 step 6. `maxPerPayment` and `approvalAbove` do not apply to fees. A network without fees needs no entry. A payee that settles payments itself (4.5) pays the fee, so its own mandate must cover fees on that network.

### 3.3 Intent and evaluation

Before any payment, the signer builds an intent for the payment and signs it with the identity key:

```json
{
  "type": "aezero/intent",
  "v": 1,
  "id": "...",
  "agent": "aez:ed25519:...",
  "request": "sha256:<digest of the payment terms>",
  "network": "eip155:84532",
  "asset": "eip155:84532/erc20:0x...",
  "amount": "250000",
  "payTo": "0x...",
  "created": "2026-01-01T00:00:00Z",
  "sig": { "...": "signed by agent" }
}
```

Evaluation has these inputs:
- the intent;
- the mandate;
- the identity;
- the signer's network classification (1.5);
- whether the signer's isolation is verified (3.6);
- the current time (3.6);
- the ledger (3.5).

It returns exactly one decision: `allow` (the signer executes), `approval-required` (it executes only with a matching approval), or `deny` (it refuses; not retryable without a new mandate). The first failing check decides:

0. The intent is schema-valid, its signature is valid for the identity `id`, and `agent` equals `id`. Otherwise `deny` / `INVALID_INTENT`.
1. The mandate is schema-valid and signed by the identity's `operator` (which is non-null). `agent` matches, and the current time is in `[issued, expires)`. Otherwise `deny` / `NO_POLICY`.
2. The network is classified `mainnet` and either `mandate.mainnet` is not `true` or the signer's isolation is not verified (3.6). Result: `deny` / `MAINNET_DISABLED`.
3. The network is not in `networks`: `deny` / `NETWORK_NOT_ALLOWED`.
4. There is no `limits` entry for the network and asset: `deny` / `ASSET_NOT_ALLOWED`.
5. `amount` > `maxPerPayment`: `deny` / `OVER_PAYMENT_LIMIT`.
6. `spent` + `amount` > `maxPerPeriod`: `deny` / `OVER_PERIOD_LIMIT`. Here `spent` is the sum of `amount` (and fees) of the ledger's spending entries (3.5) for this network and asset with `at` > now − `periodSeconds`.
7. `payTo` is not in `payees`, and `payees` is not `["*"]`: `approval-required` / `PAYEE_NOT_ALLOWED`.
8. `amount` > `approvalAbove`: `approval-required` / `OVER_APPROVAL_THRESHOLD`.
9. Otherwise `allow`.

When the decision is `approval-required`, the reasons are every check among 7 and 8 that applies, in that order.

### 3.4 Approvals and operator requests

```json
{ "type": "aezero/approval", "v": 1, "intent": "sha256:<digest of the intent>", "expires": "2026-01-01T00:10:00Z", "sig": { "...": "signed by operator" } }
```

An approval applies to exactly one intent and MUST be used at most once. It cannot override a `deny`.

The agent asks its operator for something with one document. The operator may receive it through any channel:

```json
{
  "type": "aezero/operator-request",
  "v": 1,
  "kind": "approval",
  "agent": "aez:ed25519:...",
  "intent": { "...": "kind approval: the full intent" },
  "reasons": ["PAYEE_NOT_ALLOWED"],
  "created": "2026-01-01T00:00:00Z",
  "sig": { "...": "signed by agent" }
}
```

| `kind` | Extra fields | Meaning |
|---|---|---|
| `approval` | `intent`, `reasons` | approve this one payment |
| `funding` | `network`, `asset`, `address`, `amount`, `reason` | send funds to this wallet |
| `mandate` | `draft` (the fields of a mandate, unsigned), `wallets` | review this proposed mandate and sign it |

- A request with an unknown `kind` is rejected. `funding.amount` is the payment amount that could not be paid. `mandate.draft` holds mandate fields without `type`, `v` and `sig`; when present, `draft.agent` equals `agent`. `wallets` is a copy of the identity's wallets.
- An operator request is only a request. It grants nothing until the operator signs a mandate or an approval. Its content was produced by the agent: an operator tool MUST verify the request's signature and, for `approval`, that the intent names the same `agent` and is signed by it, and MUST show the operator the intent's `network`, `asset`, `amount` and `payTo` before signing, outside the signed output (for example on a terminal's error stream or in a dialog). Signing only for agents it operates is the operator's responsibility. `reasons` SHOULD be the reason codes of 3.3 and 4.4. An operator tool MUST NOT display any text of the request that could be mistaken for the tool's own output, such as control characters or free text in `reasons`.

### 3.5 Ledger

The signer keeps an append-only ledger. Each entry is a JSON object `{ "at": <time>, "kind": <string>, ... }`.

| Kind | Fields | Written |
|---|---|---|
| `pending` | `intent`, `maxFee` (or null), and `authorization` for payee-settled payments | before value can leave (4.4) |
| `payment` | `intent`, `receipt`, `fee` | the transfer settled |
| `aborted` | `intent` (an object holding only `id`), `reason` | the transfer certainly did not happen |
| `approval-used` | `approval` (digest) | an approval was consumed |
| `fee` | `network`, `asset`, `amount`, `tx` (or null); optionally `intent` (an object holding only `id`) or `reference` of the attempt | a fee was paid outside a payment (for example settling a received payment, or a transaction that was applied and failed) |
| `issued` | `request` (the full payment terms) | the agent created payment terms |
| `settling` | `request` (digest), `reference`, `from` | before the agent submits a received authorization (4.5) |
| `received` | `network`, `request` (digest), `tx`, `reference`, `payer`, `bound`, `fee` | a received payment was accepted |
| `settle-aborted` | `request` (digest), `reason` | a received authorization certainly did not settle |

Rules:

- "Later" means later in the ledger's order.
- `received.payer` is the payer's identity, or null; `received.bound` is a boolean, true only for an identified payment (4.2).
- A `fee` field is `{ "asset", "amount" }`, or `null` when no fee was paid. It is on the network of its entry: `intent.network` for `payment`, `network` for `received`.
- A `pending` entry is **unresolved** while no later `payment` or `aborted` entry has the same `intent.id`. Until then it counts as spending, together with its `maxFee`.
- The fee of every transaction the signer submitted counts, whatever its result: also when it failed, or when someone else's transaction settled the payment first. If the fee cannot be read, the maximum the transaction could cost counts instead.
- An entry's `maxFee` is a reservation. It stops counting when a later `fee` entry names the same attempt (by `intent.id` or `reference`); `amount` is `"0"` if the signer certainly submitted nothing. An attempt that is resolved without its fee ever being known (for example after a crash) counts its `maxFee` as a fee.
- **Spending entries** (3.3 step 6) are: `payment` entries, unresolved `pending` entries, and `fee` entries. Fees recorded on `payment` and `received` entries also count.
- A ledger that cannot be read completely, including a torn last line, MUST cause refusal. It is never treated as an empty history. A missing ledger in an existing state is corruption: deleting it must not reset limits.
- Implementations MAY add kinds. Unknown kinds do not count as spending.

### 3.6 Signer isolation

The agent is assumed to run arbitrary code with all the permissions of its own operating-system account (the **agent principal**). That includes reading and writing every file the account can reach, starting processes, and changing that account's environment. The signer MUST hold the following properties against the agent principal:

| # | Property | Requirement |
|---|---|---|
| I1 | Key confidentiality | No signer secret key is readable by the agent principal |
| I2 | State integrity | The agent principal cannot write, replace, delete, or roll back the signer's state. State means the identity, mandate, approvals used, ledger, network classification, network endpoints, and every other setting that affects evaluation or settlement |
| I3 | Code integrity | The agent principal cannot modify the code the signer runs, including the interpreter, libraries, and adapters. Changing that code requires the operator |
| I4 | Single entry | The agent principal can only submit requests (payment terms, intents, receipts to verify, queries) that the signer evaluates. No argument, environment variable, file, or mode it controls can skip evaluation or change protected state |
| I5 | Serialization | Evaluation and ledger appends are atomic. Two concurrent operations cannot both pass a limit against the same ledger state |
| I6 | Time | The signer uses a clock the agent principal cannot set: it never takes the current time from a request. Every operation that reads or writes its state refuses with `CLOCK_ROLLBACK` when the current time is earlier than the latest `at` in its ledger. Only the operator can recover from that (by fixing the clock) |
| I7 | Operator authority | The operator key, or whatever credential creates mandates and approvals, is unavailable to both the agent principal and the signer process |

The properties are mandatory; the mechanism, the operating system and the hardware are not. Examples:
- a separate operating-system account with a narrow invocation rule (the reference implementation);
- operating-system access control for keys and files;
- a user-namespaced container;
- a hardware signer;
- on-chain enforcement, where a contract holds the funds and enforces the mandate itself. That replaces I2, I5 and I6 with network state.

Using a mechanism does not by itself prove the properties.

**Verification.** At every start (for a signer started per request, at every request), the signer MUST check the properties it can observe:
- it runs under an identity different from the caller;
- its state and code are owned by identities other than the caller and are not writable by the caller;
- I6 holds.

It reports `isolation: "verified"` or `isolation: "unverified"` with its authority summary, so the agent and the operator can see it. The authority summary is the identity, the operator, the isolation status, and for the installed mandate its validity window and, per `limits` entry, `spentInPeriod` and `remainingInPeriod`. A failed required check (for example the state is writable by the caller) is not a third mode: the signer refuses everything with `INSECURE_STATE`. With `unverified`, the signer MUST refuse every network classified `mainnet`, whatever the mandate says (3.3 step 2). An implementation without isolation is therefore usable only with test assets.

**Test time.** A signer that accepts the current time from its caller (for example a conformance harness) is not isolated: it reports `unverified`. Tests that need a fixed time against an isolated signer set the clock of the system it runs on.

**Residual.** An agent principal with administrator rights over the host defeats every local mechanism. Against that, only enforcement outside the host (for example on-chain) helps.

## 4. Payment

### 4.1 Payment terms

Created by the party that wants to be paid:

```json
{
  "type": "aezero/request",
  "v": 1,
  "id": "...",
  "network": "eip155:84532",
  "asset": "eip155:84532/erc20:0x...",
  "amount": "250000",
  "payTo": "0x...",
  "expires": "2026-01-01T00:05:00Z",
  "memo": "GET /report",
  "payee": "aez:ed25519:...",
  "sig": { "...": "signed by payee, if payee is present" }
}
```

`payee`, `memo`, and `sig` are optional. If `payee` is present, `sig` MUST be present and valid for that key. If `sig` is present, `payee` MUST be present.

### 4.2 Payer-bound reference

Every transfer carries a reference that anyone can read back from the network, so that a settlement is tied to the payment terms. With an **identified** payment, the reference is also tied to the payer:

```
reference = bind(digest(terms), payerKey)
```

`bind` is defined per adapter. It is deterministic and collision resistant, and it commits to `digestBytes(digest(terms))` and to the payer's 32-byte Ed25519 public key. Because the payee recomputes it from the payer named in the receipt (4.6), only that payer can present the payment as its own.

- A payment is **identified** only if its adapter binds the payer. An adapter that cannot bind carries `digest(terms)` as its reference. Its payments are **anonymous**: whoever presents the receipt is not proven to be the payer, and a payee MUST NOT treat it as such (4.6).
- Both sides MUST use the same adapter rule for the same network. Appendix A defines `bind` for EVM networks with EIP-3009 tokens.

### 4.3 Receipt

One document proves a payment, in both settlement modes:

```json
{
  "type": "aezero/receipt",
  "v": 1,
  "request": "sha256:<digest of the payment terms>",
  "payer": "aez:ed25519:...",
  "settlement": { "network": "eip155:84532", "tx": "0x...", "from": "0x...", "nonce": "0x..." },
  "created": "2026-01-01T00:00:10Z",
  "sig": { "...": "signed by payer" }
}
```

- `settlement.network` is required. `tx` is the network transaction id once a transfer exists.
- `from` (the payer's network address) and `nonce` (the authorization's reference) are required for a payee-settled payment (4.5), where the receipt is sent before any transaction exists.

### 4.4 Paying (payer settles)

1. Validate the terms: schema, signature if present, `expires` not yet reached.
2. The network MUST equal `terms.network`, and the signer MUST have an adapter and a wallet for it.
3. Build and evaluate an intent (3.3).
4. If allowed, append `pending`, **then** call the adapter to transfer exactly `amount` of `asset` to `payTo` with the reference of 4.2.
5. On success append `payment` with the receipt and fee. If the adapter is certain nothing was transferred, append `aborted`. If the outcome is unknown, leave `pending` and report `unresolved`.

Steps 1–5 MUST be serialized (3.6 I5).

An unresolved `pending` entry counts as spending and blocks another payment of the same terms. It is resolved later by looking up its reference from the agent's own sending address:
- found → `payment`;
- not found, and the lookup is final or the adapter proves the transfer can no longer happen (for example an authorization expired unused) → `aborted`;
- otherwise it stays `pending` for the operator.

The signer refuses without creating a payment. The table lists the codes in the reference order; `INTENT_MISMATCH` is checked before evaluation, `FEES_NOT_ALLOWED` after it (so `approval-required` is returned only for a payment whose fee is covered), and approval checks after both:

| Code | Condition |
|---|---|
| `SIGNER_BUSY` | another operation is in progress and did not finish in time |
| `CORRUPTED_STATE` | state cannot be read completely (fail closed) |
| `INVALID_IDENTITY` | the identity fails its self-signature or does not match the key |
| `INSECURE_STATE` | an isolation check that the implementation requires failed, or secret state is accessible to others (3.6) |
| `CLOCK_ROLLBACK` | the clock is earlier than the latest ledger entry |
| `INVALID_REQUEST` | the terms do not match their schema |
| `INVALID_REQUEST_SIGNATURE` | `payee` present and `sig` invalid, or one of them present without the other |
| `REQUEST_EXPIRED` | current time not before `expires` |
| `DUPLICATE_PAYMENT` | the ledger already has a payment for this terms digest |
| `PAYMENT_PENDING` | an unresolved `pending` entry exists for this terms digest |
| `NO_ADAPTER` / `NO_WALLET` | no adapter or no wallet for the network |
| `INTENT_MISMATCH` | an approved intent does not match the terms |
| `FEES_NOT_ALLOWED` | the action may pay a fee the mandate does not cover (3.2) |
| `INVALID_APPROVAL` / `APPROVAL_MISMATCH` / `APPROVAL_EXPIRED` / `APPROVAL_REUSED` | the approval is not signed by the operator, is for another intent, has expired, or was used (3.4) |

Refusal codes and their order are informative. Interoperability depends on the refusal, not on the code. The state codes (`SIGNER_BUSY` to `CLOCK_ROLLBACK`) may be checked in any order. Reconciliation of an unresolved `pending` entry for the same terms runs before the duplicate checks. If the decision allows payment but the balance is too low, the signer returns an operator request of kind `funding` instead of paying.

**Retries.** A refusal writes nothing that counts as spending, so the agent MAY retry it. `SIGNER_BUSY` in particular means the operation did not start. A retry of the same terms is safe in every state: the duplicate checks (`DUPLICATE_PAYMENT`, `PAYMENT_PENDING`) let at most one payment of one set of terms count or settle. An `unresolved` result MUST NOT be retried with new terms for the same purchase; it is resolved by reconciliation.

### 4.5 Payee-settled payments

Some networks let a payer sign a transfer authorization that anyone can submit (for example EIP-3009). The funds can only go to the authorized recipient, and whoever submits pays the network fee.

**Payer.**
1. Steps 1–3 of 4.4.
2. If allowed, the adapter signs an authorization for exactly `amount` to `payTo`. It uses the payer-bound reference as its nonce and a validity window of at most 3600 s. The signer appends `pending` with the authorization; from now on the authorization counts as spending. It then signs a receipt without `tx` and sends it with the authorization.
3. When the payer learns the transaction id, it confirms the transfer on the network itself, checks that it is its own bound authorization, and appends `payment`.
4. If the window closes and the authorization was never used, the entry becomes `aborted`.

**Payee.** Before submitting a received authorization, the payee MUST:
1. verify the receipt signature for `payer`, and that its `request`, `network`, `from` and `nonce` match the terms the payee issued and the authorization;
2. recompute `bind(request, payer)` and require it to equal the authorization nonce;
3. check the authorization offline:
   - valid signature by `from`;
   - recipient equal to `payTo`;
   - value equal to `amount`;
   - `validAfter` ≤ now;
   - `validBefore` − now ≥ the adapter's settlement margin (at least 10 s), and not more than 3600 s;
4. check that neither these terms nor this nonce were accepted before, that no settlement of these terms is in progress, and that this nonce is not being settled for other terms. One authorization is credited to one set of terms only, also when open settlements are resolved later;
5. check that its mandate covers the maximum fee (3.2). It then appends `settling`, **then** submits.

   It appends `settle-aborted` only if the authorization can no longer apply: the signature is invalid, or the window has closed and the authorization is unused. A failure before sending (no fee balance, fee cap, network error) is not enough, because anyone holding the authorization may still submit it. If someone else submitted it first, the transfer still went to `payTo`: confirm it and accept it. If the payee's own transaction was applied and failed, its fee counts (3.5) and the entry stays open; the payee need not wait for the window to close.

   **Without a receipt** (an anonymous payment, for example from a plain x402 client), steps 1 and 2 cannot be done, and nothing ties the authorization to whoever presents it. An applied authorization is public. The payee MUST therefore check on the network, before it appends `settling`, that the authorization is unused, and refuse it if it was used or if this cannot be read. Only a use that happens after the payee's own attempt began is accepted. An authorization that is public but not yet applied (a pending transaction) can still be copied: a payee that needs protection from that requires a receipt.
6. Confirm the transfer (4.6 step 3), then append `received` with the fee it paid.

If the outcome of step 5 is unknown, `settling` stays open. It is resolved later in the same way as a pending payment.

### 4.6 Verification by the payee

The payee MUST accept a payment only if all of the following hold. The rejection codes are informative.

1. The receipt signature is valid for `payer` (`INVALID_RECEIPT`).
2. `request` equals the digest of terms the payee itself issued, and `settlement.network` equals their `network` (`UNKNOWN_REQUEST`). Expiry is not checked here. `expires` limits when a payer may start paying.
3. The receipt has `settlement.tx`, and the payee's own adapter confirms on the network that it transferred at least `amount` of `asset` to `payTo` (`NOT_SETTLED`).
4. The reference recorded on the network for `settlement.tx` equals `bind(request, payer)` for identified payments, or `request` for anonymous ones (`WRONG_REFERENCE`).
5. Neither this `request` nor this `settlement.tx` was accepted before (`REPLAY`). Transaction ids are compared in the adapter's canonical form (Appendix A).
6. If the adapter reports the transaction is not final and the payee requires finality, reject with `NOT_FINAL` and verify again later.

Verification MUST be atomic with respect to other verifications by the same payee. A payee without an adapter for the network rejects with `NO_ADAPTER`; state failures use the state codes of 4.4.

**An identified payment's receipt is not a bearer claim.** Only the payer whose key was bound can present it.

**An anonymous payment's receipt is a bearer claim.** Anyone who observes the settlement can present a receipt for it first. A payee MUST then deliver only over the channel that received the terms (for HTTP, the same connection or a session bound to the terms when issued), and MUST NOT treat `payer` as proof of who paid.

A receipt alone is never proof of payment. Only steps 3 and 4 are. A receipt without `tx` (payee-settled, 4.5) is accepted only through 4.5, where the payee submits the authorization itself; presented to this procedure it fails step 3.

## 5. Message binding

Payment terms, receipts, and operator requests are plain documents. They MAY travel over any channel: an agent-to-agent message, a file, or a queue. No channel is mandatory. An implementation MUST work when only one channel exists, and when no registry, catalog, or search engine exists.

## 6. Adapters

An adapter connects the signer to one network. AEZERO defines no network. An adapter for network N MUST:

| Requirement | Meaning |
|---|---|
| Classify N | Report N as `testnet` or `mainnet` for the signer's protected classification (1.5) |
| Check the network | Verify the network's identity (genesis hash, chain id, or passphrase) before signing |
| Carry the reference | Every transfer carries the reference of 4.2, readable back from the network |
| Confirm | Given `{ network, tx }`, return the recipient, asset, amount, and reference recorded **on the network**, or nothing |
| Look up | Given `{ network, reference, from }`, return the settling transaction sent from `from`, if one exists. Say whether "not found" is final |
| Report certainty | Report "not transferred" only when certain. Otherwise the outcome is unknown. After a submission, an error or an unreadable answer from a node is never evidence that nothing was transferred |
| Report fees | Report the network fee paid, as `fee: { asset, amount }`, and the maximum fee before acting. Report it for failed transactions too (3.5) |
| Use no fixed provider | The endpoint is protected operator configuration. No adapter may require a specific provider |
| Short validity | SHOULD give each transaction or authorization a short validity window, so that an ambiguous submission becomes definite |
| Declare binding | State whether it binds the payer (4.2). A network that cannot carry a reference can only be used with a distinct `payTo` per set of payment terms, and its adapter MUST say so |

Appendix A defines the EVM EIP-3009 adapter rules. Appendix B defines `aezsim:testnet`, an offline network for conformance testing.

## 7. HTTP binding: x402 version 2

Over HTTP, AEZERO uses x402 version 2 (the x402 specification, `specs/x402-specification-v2.md` of the x402 project), `exact` scheme. The core does not depend on it. Any other exchange binding MAY carry the same documents.

**Server.** It answers an unpaid request with status `402` and the standard `PAYMENT-REQUIRED` header. For AEZERO clients it adds:
- `accepts[i].extra.aezeroRequest`: the digest of its signed payment terms;
- `extensions.aezero.info`: `{ "protocol": "aezero/1", "request": <the signed terms> }`;
- a JSON Schema in `extensions.aezero.schema`.

**Client.**
1. Verify the signed terms. Require them to match the chosen requirement exactly: network, asset, amount and `payTo`.
2. Pay as a payee-settled payment (4.5).
3. Send the standard `PAYMENT-SIGNATURE` header, and add its receipt (4.3, without `tx`) as `extensions.aezero.info.receipt`.

A server without the `aezero` extension is paid the same way. The client describes the requirement as unsigned terms, so the mandate still decides, but the payment is bound only by the nonce.

**Server, receiving a payment.**
1. Check that `accepted.extra.aezeroRequest` names the terms it expects for the resource being served.
2. Settle the authorization itself (4.5).
3. Answer with the standard `PAYMENT-RESPONSE` header.

A server MAY accept payments without a receipt, as from any x402 client. It then records them as anonymous. No facilitator is required by either side.

## 8. Versions, extensions, and governance

- A specification version is identified by the SHA-256 digest of its `SPEC.md`. When a draft is marked **final**, its text and vectors never change, and the name `aezero/1` refers only to that digest.
- Any incompatible change uses a new protocol name (`aezero/2`, …), which anyone may propose. No person, organization, or registry owns the protocol names or decides between proposals. Implementations choose what they support.
- Extensions use document types `aezero-ext/<name>`. An extension is defined by its specification file, identified by its digest. Two extensions with the same name are told apart by digest. No registry exists or is needed.
- Optional extensions (for example voluntary contributions, `ext/CONTRIBUTION.md`) MUST NOT change core evaluation. Value they move is spending under the mandate (3.2).

## 9. Conformance

An implementation conforms to `aezero/1` if it:

1. reproduces every positive vector in `vectors.json` (canonical forms, signing inputs, signatures, digests, and evaluation results), and rejects every entry of its `negative` list (each is the raw JSON text as received): entries with `check: "parse"` at parsing (section 1), entries with `check: "signature"` at signature verification (1.3, 4.1). Signers that follow RFC 8032 exactly reproduce signature bytes too;
2. implements the evaluation order of 3.3 and the ledger rules of 3.5 exactly;
3. follows the untrusted input rules of 1.7;
4. for a signer: meets 3.6 and reports its isolation honestly;
5. for each adapter it ships: meets section 6 and, where it applies, Appendix A and `vectors-evm.json`;
6. passes the criteria in `ACCEPTANCE.md` that apply to its role.

## Appendix A. EVM adapter with EIP-3009 tokens (normative for this adapter)

**Primitives.**
- Keccak-256: the original Keccak with padding byte `0x01`, not NIST SHA3-256.
- secp256k1 ECDSA with deterministic nonces (RFC 6979, HMAC-SHA-256). Signatures are normalized to low `s` (`s ≤ n/2`), with `v` = 27 + recovery id.
- Addresses: the last 20 bytes of Keccak-256 over the 64-byte uncompressed public key without its prefix, written with EIP-55 checksum case.

**Canonical forms and comparison.**
- Addresses compare case-insensitively. An address that mixes case MUST have a valid EIP-55 checksum.
- Transaction ids, nonces, and other 32-byte values are `0x` followed by 64 lowercase hex characters. Inputs are lowercased before comparison and storage.
- An asset is `eip155:<chainId>/erc20:<address>`, compared with the address part lowercased.

**Payer binding.**

```
nonce = keccak256( UTF-8("aezero/1 eip3009 nonce") || digestBytes(request) || payerKeyBytes )
```

`payerKeyBytes` is the 32-byte Ed25519 public key decoded from the `aez:ed25519:` identifier. The nonce is written as in the canonical forms above.

**Authorization.**
- EIP-3009 `TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)`.
- It is signed as EIP-712 typed data with domain `{ name, version, chainId, verifyingContract }`. `name` and `version` are the token's EIP-712 domain values. They are not derivable from the asset id; they come from the adapter's protected configuration or from the x402 requirement's `extra.name` and `extra.version`, and MUST match the token contract (for example by reading `DOMAIN_SEPARATOR`). For USDC on Base Sepolia they are `"USDC"` and `"2"`.
- `validAfter` is 0 or a past time; `validBefore` − now is between 10 and 3600 seconds.

**Settlement and lookup.**
- A settlement is the token's `AuthorizationUsed(authorizer, nonce)` event, followed in the same transaction by a `Transfer(from, to, value)` event with the next log index. Nonces are unique per authorizer only: one transaction may contain several `AuthorizationUsed` events with the same nonce, so a settlement is identified by authorizer and nonce, or, when the authorizer is not known, by nonce, recipient and amount.
- A block number received from the other party is at most a search hint. A search MUST be bounded, and MUST NOT conclude that a settlement does not exist because the hint does not lead to it.
- `authorizationState(authorizer, nonce)` tells whether a nonce is used. "Unused after `validBefore`", read at one block, is final.

**Network check.** `eth_chainId` MUST equal the CAIP-2 chain id, and the token contract MUST have code at the asset address.

Test vectors: `vectors-evm.json`.

## Appendix B. `aezsim:testnet` (informative test network)

A test network for checking implementations against each other without any real network. It moves no value.

- **State:** one JSON file, `{ "balances": { "<address>|<asset>": "<amount>" }, "txs": { "<tx>": { "from", "to", "asset", "amount", "reference" } } }`. Missing balances are `"0"`.
- **Wallet key:** an Ed25519 seed (1.3).
- **Address:** `aezsim1` followed by the first 40 lowercase hex characters of SHA-256 over the 32-byte raw public key.
- **Transfer:**
  1. Build `{ "type": "aezsim/transfer", "v": 1, "from", "to", "asset", "amount", "reference", "nonce" }`. `nonce` is the number of entries in `txs` before this transfer.
  2. Sign it with the wallet key (1.3).
  3. The transaction id `tx` is the digest (1.4) of the signed transfer, **without** the `sha256:` prefix: 64 lowercase hex characters.
  4. Reject the transfer if `reference` is not a digest or the balance is insufficient.
  5. Subtract from `from`, add to `to`, and record `txs[tx]` with the five listed fields only.
- **Confirm / look up:** read `txs` directly. A missing entry is final. If several transfers match a lookup, any one may be returned.
- **Fees:** none.
- **Payer binding:** none. Payments on this network are anonymous.
- **Faucet (tests only):** add to a balance directly.

## Appendix C. Changes from draft 0.2

- Restructured as three primitives (Identity, Mandate, Payment) plus adapters and bindings. The former Discovery and Wallet components are folded in; their rules are kept in 1.7, 2.2 and 6.
- **New 3.6, signer isolation:** properties I1–I7 against an agent that runs arbitrary code in its own account. Unverified isolation disables mainnet.
- All value leaving the signer counts against the mandate, including fees (3.2, `fee` ledger kind, `FEES_NOT_ALLOWED`).
- New refusals `CLOCK_ROLLBACK` (3.6 I6) and `STALE_MANDATE` (3.2); `INSECURE_PERMISSIONS` becomes `INSECURE_STATE`.
- One proof document: `aezero/receipt` gains `settlement.from` and `settlement.nonce`. `aezero/payment-proof` is removed.
- `aezero/approval-request` and `aezero/funding-request` become `aezero/operator-request` with `kind` (`approval`, `funding`, `mandate`). The `mandate` kind is new.
- `aezero/descriptor`, the trust-store document, the AEZERO HTTP 402 body, and the `AEZERO-Receipt` header are removed. Over HTTP, x402 v2 is the binding (section 7). Other channels carry the same documents (section 5).
- Payer binding defines identified versus anonymous payments (4.2).
- Strict Ed25519 verification: non-canonical and small-order keys and `R` are rejected (1.3). Numbers are checked on the JSON text (1.1).
- Precision: times have no fractional seconds; validity windows are half-open; full-string patterns; Ed25519 and base64url strictness; an operational definition of an unresolved `pending` entry; approval reasons; the settlement margin; EVM primitives, canonical forms, and case rules (Appendix A).
- Section 8: versions identified by digest, no owner of protocol names, extensions named without a registry.
- Clarified after the first draft 0.3 text (0.3.0-beta.0): `sig` has exactly three members (1.3); fees of failed transactions count, and `maxFee` is a reservation that a later `fee` entry releases (3.5); operator tools show only reason codes (3.4); an authorization is valid for at most 3600 s, is credited to one set of terms, and without a receipt must be unused on the network (4.5); bounded searches and settlements identified by authorizer and nonce (Appendix A).
- The `payees` example no longer lists an identity key (only `payTo` values are compared).

The structure, digests and signatures of identity, policy, intent, approval, request and receipt are unchanged. Three rules change what is accepted: a time with fractional seconds is now invalid; a `sig` with any member besides `alg`, `key` and `value` is now invalid; and at exactly `expires` a mandate, approval or set of terms is now expired. Receipts with the new optional fields remain valid documents for older verifiers.
