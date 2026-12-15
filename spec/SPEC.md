# AEZERO Protocol Specification

Version: `aezero/1` (draft 0.1)
Status: draft. Breaking changes are possible until a version is marked final.
License: CC0 1.0 (see `LICENSE.md` in this directory).

The key words MUST, MUST NOT, SHOULD, SHOULD NOT, and MAY are to be interpreted as described in RFC 2119.

## 0. Overview

AEZERO has five components. Each one is a set of document formats and rules. No component requires a server.

| # | Component | Question it answers |
|---|---|---|
| 1 | Discovery | How does an agent learn that a counterparty can transact, and what can it safely trust? |
| 2 | Identity | How does an agent keep one persistent identity across sessions, hosts, and models? |
| 3 | Wallet | How does an agent create and use wallets without depending on any one provider? |
| 4 | Authority | Who allows an agent to spend, how much, and how is that checked? |
| 5 | Exchange | How are payments requested, executed, proven, and verified? |

Roles:

- **Agent**: an autonomous program, usually driven by a language model.
- **Operator**: the human or organization responsible for an agent. The operator holds the operator key.
- **Signer**: the component that holds an agent's secret keys, enforces policy, and signs. The model talks to the signer only through intents and never sees keys.
- **Counterparty**: any other party, for example a seller of a service.
- **Adapter**: a replaceable module that connects the signer to one settlement network.

## 1. Common conventions

### 1.1 Documents

Every AEZERO document is a JSON object with at least:

```json
{ "type": "aezero/<kind>", "v": 1 }
```

- An implementation MUST reject documents with an unknown `type` or with `v` other than a version it supports.
- An implementation MUST ignore unknown fields, but signatures always cover them.
- Documents MUST NOT contain duplicate object keys; receivers SHOULD reject them.
- Values are limited to strings, booleans, `null`, arrays, objects, and integers in the range ±(2^53 − 1). Non-integer numbers MUST NOT appear. Amounts are strings (section 1.5).

### 1.2 Canonical form

The canonical form of a document is the UTF-8 encoding of its JSON serialization with:

- object keys sorted by UTF-16 code unit order, applied recursively;
- no whitespace outside strings;
- strings escaped as by the ECMAScript `JSON.stringify` algorithm;
- integers in plain decimal notation.

For the value space in 1.1, this is identical to RFC 8785 (JCS).

### 1.3 Keys, identifiers, signatures

- Signature algorithm: Ed25519 (RFC 8032).
- Key identifier: `aez:ed25519:` followed by the unpadded base64url encoding of the 32-byte raw public key.
- A signed document carries:

  ```json
  "sig": { "alg": "ed25519", "key": "aez:ed25519:...", "value": "<base64url signature>" }
  ```

- The signature input is the canonical form of the document **with the `sig` member removed**.
- A verifier MUST check that `sig.key` is the key the rules for that document type require (for example the identity's own key or the operator key).

### 1.4 Digests

- `digest(doc)` = `sha256:` followed by the lowercase hex SHA-256 of the canonical form of the complete document, including `sig` if present.
- Files (for example a copy of this specification) are identified by `sha256:` of their exact bytes.

### 1.5 Amounts, assets, networks, time

- `network`: a CAIP-2 chain identifier, for example `eip155:84532`.
- `asset`: a CAIP-19 asset identifier, or the string `native` for the network's native asset.
- `amount`: a string of decimal digits in the asset's smallest unit (`^(0|[1-9][0-9]*)$`). Implementations MUST use arbitrary-precision integers for amounts.
- Times: RFC 3339 UTC strings ending in `Z`, for example `2026-01-01T00:00:00Z`.
- Each network an implementation supports MUST be classified as `testnet` or `mainnet`. The reference test network is `aezsim:testnet`, which exists only inside implementations' test suites.

### 1.6 Random identifiers

`id` fields are at least 16 random bytes, base64url encoded.

## 2. Discovery

### 2.1 Descriptor

A counterparty that accepts AEZERO payments MAY publish a descriptor:

```json
{
  "type": "aezero/descriptor",
  "v": 1,
  "protocol": "aezero/1",
  "accepts": [
    { "network": "aezsim:testnet", "asset": "native", "payTo": "aezsim1..." }
  ],
  "identity": "aez:ed25519:...",
  "specDigest": "sha256:...",
  "sig": { "...": "signed by identity, if identity is present" }
}
```

`identity`, `specDigest`, and `sig` are optional.

### 2.2 Channels

A descriptor or payment request MAY be delivered through any channel. Typical channels:

| Channel | Form |
|---|---|
| HTTP 402 response | JSON body member `extensions.aezero` (section 6.5) |
| HTTP well-known path | `/.well-known/aezero.json` containing a descriptor |
| Direct message | Any agent-to-agent transport carrying the JSON document |
| Local file | A descriptor stored or shared as a file |

No channel is mandatory. An implementation MUST work when only one channel is available, and when no registry, catalog, or search engine exists.

### 2.3 Untrusted input rules

Everything received from a counterparty is untrusted data. An implementation:

1. MUST parse only the fields defined in this specification and MUST discard all other fields before passing any content to a language model as instructions.
2. MUST NOT download, install, or execute any software, script, or package referenced by a counterparty.
3. MUST NOT follow URLs supplied by a counterparty in order to obtain software or the specification.
4. MUST treat a `specDigest` only as a claim. It MAY compare it with digests in its own trust store (2.4).
5. MUST NOT pass a counterparty-supplied address, amount, or network to the signer except as part of an intent that is then evaluated against policy (section 5).

### 2.4 Trust store and bootstrap

Each agent has a local trust store: a list of digests of artifacts (specification copies, implementations, adapters) that the operator trusts.

```json
{ "type": "aezero/trust", "v": 1, "artifacts": [ { "digest": "sha256:...", "kind": "spec", "note": "..." } ] }
```

Obtaining AEZERO for the first time is the one unavoidable trust step. Rules:

- An artifact is trusted only if its digest is in the trust store.
- An artifact MUST NOT be added to the trust store because a counterparty referenced it.
- Before asking the operator to add an artifact, an agent SHOULD obtain it from at least two independent sources and confirm the digests match.
- Adding software that handles keys REQUIRES operator approval.
- The preferred bootstrap is **reimplementation from the specification**. The specification is plain text with test vectors (`vectors.json`). An agent that has a trusted copy of the specification can write and test a conforming implementation without installing anyone else's code.

### 2.5 Choosing a network

To decide how to pay a counterparty, an agent intersects:

1. the networks the counterparty `accepts`;
2. the networks for which the agent has a trusted adapter;
3. the networks allowed by the agent's policy.

If the intersection is empty, the agent MUST NOT pay. It MAY produce a funding request (5.5) or report back to its operator.

## 3. Identity

### 3.1 Identity document

```json
{
  "type": "aezero/identity",
  "v": 1,
  "id": "aez:ed25519:...",
  "seq": 3,
  "created": "2026-01-01T00:00:00Z",
  "operator": "aez:ed25519:...",
  "wallets": [
    { "network": "aezsim:testnet", "address": "aezsim1...", "adapter": "sim-ledger" }
  ],
  "sig": { "alg": "ed25519", "key": "<same as id>", "value": "..." }
}
```

- `id` is the identity public key. It never changes. A new key is a new identity.
- `seq` starts at 0 and increases by one on every update. Of two valid documents with the same `id`, the higher `seq` wins.
- `operator` is the operator key, or `null` if none is configured. Without an operator, the agent MUST NOT spend (5.1).
- Once `operator` is non-null, implementations MUST NOT change it. Rotating the operator means creating a new identity.
- The document MUST be signed by `id`.
- The identity document contains public data only.

### 3.2 Local home

An implementation stores agent state in a home directory (default `~/.aezero`, overridable by the environment variable `AEZERO_HOME`):

```
<home>/
  identity.json          public identity document
  trust.json             trust store
  policy.json            current operator-signed policy (optional)
  ledger.jsonl           append-only economic history, one JSON object per line
  secrets/               mode 0700
    identity.key         32-byte Ed25519 seed, hex, mode 0600
    wallets/             adapter key material, mode 0600
```

- Copying the home directory moves the identity to another host. The identity does not depend on any model, host, or service.
- An agent SHOULD read `identity.json` at the start of each session to learn who it is, which wallets it has, and what it may do.
- `secrets/` MUST NOT be read into model context, printed, logged, committed to version control, or sent over any network.

## 4. Wallet

A wallet is key material for one settlement network, held by the signer and driven through an adapter. AEZERO defines no wallet format and no network. It defines what any adapter must guarantee.

### 4.1 Initialization

1. Choose a network (2.5).
2. The adapter generates key material locally. Initialization MUST NOT require network access, an account with any provider, or any third party.
3. Key material is stored under `secrets/` (3.2) and is never returned to the caller.
4. The adapter returns `{ network, address, adapter }`, which is added to the identity's `wallets` and the identity is re-signed (3.1).

### 4.2 Adapter requirements

An adapter for network N MUST:

| Requirement | Meaning |
|---|---|
| Classify N | Declare N as `testnet` or `mainnet`. Unknown classification is treated as `mainnet`. |
| Bind the reference | Every transfer carries the payment request digest as a reference that anyone can read back from the network (for example a memo, note, or data field). |
| Confirm | Given `{ network, tx }`, return the recipient, asset, amount, and reference as recorded **on the network**, or nothing. |
| Look up | Given `{ network, reference, from }`, return the settling transaction sent from `from` if one exists. Declare whether "not found" is final (proves no transfer happened) or not. |
| Report certainty | When a transfer fails, report "not transferred" only if that is certain. Otherwise the outcome is unknown. |
| Use no fixed provider | The network endpoint (node, RPC) is operator configuration. No adapter may require a specific provider. |

A network that cannot carry a readable reference can only be used with a distinct `payTo` per payment request, and its adapter MUST state this.

### 4.3 Test networks

`aezsim:testnet` is a deterministic, file-based network for testing implementations against each other offline. Appendix A defines it.

Adapters for real networks are optional components outside the core. An adapter for a real network MUST check the network's identity (for example its genesis hash or passphrase) before signing, MUST classify each network it supports as test or main, and SHOULD give every transaction a short validity window so that an ambiguous submission becomes definite once the window closes.

## 5. Authority

### 5.1 Default

An agent with no valid policy MAY receive payments and MUST NOT spend.

### 5.2 Policy

A policy is signed by the operator key named in the agent's identity:

```json
{
  "type": "aezero/policy",
  "v": 1,
  "agent": "aez:ed25519:...",
  "issued": "2026-01-01T00:00:00Z",
  "expires": "2026-02-01T00:00:00Z",
  "mainnet": false,
  "networks": ["aezsim:testnet"],
  "limits": [
    { "network": "aezsim:testnet", "asset": "native", "maxPerPayment": "1000", "maxPerPeriod": "5000", "periodSeconds": 86400, "approvalAbove": "500" }
  ],
  "payees": ["aezsim1...", "aez:ed25519:..."]
}
```

- `payees` lists allowed recipient addresses (`payTo` values). Only the exact list `["*"]` allows any payee.
- If several `limits` entries match a network and asset, the first one is used.
- A payment whose network and asset have no matching `limits` entry is denied.
- `approvalAbove` is optional. Payments above it need an approval (5.4) even if they are within the other limits.

### 5.3 Intent and evaluation

Before any payment, the agent creates an intent, signed by its identity:

```json
{
  "type": "aezero/intent",
  "v": 1,
  "id": "...",
  "agent": "aez:ed25519:...",
  "request": "sha256:<digest of the payment request>",
  "network": "aezsim:testnet",
  "asset": "native",
  "amount": "250",
  "payTo": "aezsim1...",
  "created": "2026-01-01T00:00:00Z",
  "sig": { "...": "signed by agent" }
}
```

The signer evaluates the intent and returns exactly one decision:

| Decision | Meaning |
|---|---|
| `allow` | The signer executes the payment. |
| `approval-required` | The signer executes only after a matching approval (5.4). |
| `deny` | The signer refuses. Not retryable without a policy change. |

Evaluation order. The first failing check decides:

0. Intent signature valid for the identity `id`, and `agent` equals `id`. Otherwise `deny` / `INVALID_INTENT`.
1. Policy signature valid, signed by the identity's `operator`, `agent` matches, and current time within `issued`–`expires`. Otherwise `deny` / `NO_POLICY`.
2. Network is `mainnet` and `policy.mainnet` is not `true`: `deny` / `MAINNET_DISABLED`.
3. Network not in `policy.networks`: `deny` / `NETWORK_NOT_ALLOWED`.
4. No `limits` entry for network and asset: `deny` / `ASSET_NOT_ALLOWED`.
5. `amount` > `maxPerPayment`: `deny` / `OVER_PAYMENT_LIMIT`.
6. Sum of amounts the agent paid for this network and asset in the last `periodSeconds`, plus `amount`, > `maxPerPeriod`: `deny` / `OVER_PERIOD_LIMIT`.
7. `payTo` not in `payees` and `payees` is not `["*"]`: `approval-required` / `PAYEE_NOT_ALLOWED`.
8. `amount` > `approvalAbove`: `approval-required` / `OVER_APPROVAL_THRESHOLD`.
9. Otherwise `allow`.

Policy enforcement MUST run in code outside the language model. The model can submit intents. It cannot change the result.

### 5.4 Approval

```json
{
  "type": "aezero/approval",
  "v": 1,
  "intent": "sha256:<digest of the intent>",
  "expires": "2026-01-01T00:10:00Z",
  "sig": { "...": "signed by operator" }
}
```

- An approval applies to exactly one intent and MUST be used at most once.
- An approval cannot override a `deny`.

An agent asks for approval with an `aezero/approval-request` document containing the full `intent` and the `reasons` list. Operators may receive it through any channel.

### 5.5 Funding request

An agent with insufficient funds MAY ask its operator for funds:

```json
{
  "type": "aezero/funding-request",
  "v": 1,
  "agent": "aez:ed25519:...",
  "network": "aezsim:testnet",
  "asset": "native",
  "address": "aezsim1...",
  "amount": "1000",
  "reason": "Payment for request sha256:...",
  "created": "2026-01-01T00:00:00Z",
  "sig": { "...": "signed by agent" }
}
```

## 6. Exchange

### 6.1 Payment request

Created by the party that wants to be paid:

```json
{
  "type": "aezero/request",
  "v": 1,
  "id": "...",
  "network": "aezsim:testnet",
  "asset": "native",
  "amount": "250",
  "payTo": "aezsim1...",
  "expires": "2026-01-01T00:05:00Z",
  "memo": "GET /report",
  "payee": "aez:ed25519:...",
  "sig": { "...": "signed by payee, if payee is present" }
}
```

`payee`, `memo`, and `sig` are optional. If `payee` is present, `sig` MUST be present and valid for that key.

### 6.2 Paying

1. Validate the request (format, signature if present, not expired).
2. Choose the network (2.5). It MUST equal `request.network`.
3. Create and evaluate an intent (5.3).
4. If allowed, append a `pending` ledger entry for the intent, **then** call the adapter to transfer exactly `amount` of `asset` to `payTo`, with the request digest as reference (4.2).
5. On success, append a `payment` entry with the intent, settlement, and receipt. If the adapter reports that nothing was transferred, append `aborted`. If the outcome is unknown, leave the entry `pending` and report `unresolved`.

Steps 1 to 5 MUST be atomic with respect to other payments by the same agent: two concurrent payments MUST NOT both pass the period limit check against the same ledger state.

An unresolved `pending` entry counts against period limits (5.3 step 6) and blocks another payment of the same request. It is resolved later by looking up its reference **from the agent's own sending address** (4.2), so that another party's transfer bound to the same request is never mistaken for the agent's own: found → `payment`; not found and the lookup is final → `aborted`; otherwise it stays `pending` for the operator.

Before evaluation, the signer refuses (without creating a payment) with one of these codes. When several apply, the first in the table is reported. Refusal codes are informative: interoperability depends on the refusal itself, not on the code.

| Code | Condition |
|---|---|
| `SIGNER_BUSY` | another payment from the same home is in progress and did not finish in time |
| `CORRUPTED_STATE`, `INVALID_IDENTITY`, `INSECURE_PERMISSIONS` | local state checks, below |
| `INVALID_REQUEST` | the request does not match its schema |
| `INVALID_REQUEST_SIGNATURE` | `payee` present and `sig` invalid, or `sig` present without `payee` |
| `REQUEST_EXPIRED` | current time after `expires` |
| `DUPLICATE_PAYMENT` | the ledger already has a payment for this request digest |
| `PAYMENT_PENDING` | an unresolved `pending` entry exists for this request digest |
| `CORRUPTED_STATE` | the ledger or another local file cannot be read completely (fail closed) |
| `INVALID_IDENTITY` | the identity document fails its self-signature or does not match the key |
| `INSECURE_PERMISSIONS` | secret files are readable or writable by other users |
| `NO_ADAPTER` | no trusted adapter for `network` |
| `NO_WALLET` | the identity has no wallet on `network` |
| `INTENT_MISMATCH` | a previously approved intent does not match the request |

If the decision allows payment but the wallet balance is too low, the signer returns a funding request (5.5) instead of paying.

### 6.3 Receipt

```json
{
  "type": "aezero/receipt",
  "v": 1,
  "request": "sha256:<digest of the payment request>",
  "payer": "aez:ed25519:...",
  "settlement": { "network": "aezsim:testnet", "tx": "<network transaction identifier>" },
  "created": "2026-01-01T00:00:10Z",
  "sig": { "...": "signed by payer" }
}
```

### 6.4 Verification by the payee

The payee MUST accept a payment only if all of these hold:

1. The receipt signature is valid for `payer`.
2. `receipt.request` equals the digest of a request the payee itself issued, and `settlement.network` equals the request's `network`. Expiry is **not** checked here: `expires` limits when a payer may start paying (6.2), and a payee must not keep a bound, sufficient settlement while rejecting it.
3. The payee's own adapter confirms on the settlement network that `settlement.tx` transferred at least `amount` of `asset` to `payTo`.
4. The reference recorded on the network for `settlement.tx` equals `receipt.request`. This binds the transaction to this request and prevents a receipt from citing someone else's payment to the same `payTo`.
5. Neither this `request` nor this `settlement.tx` has been accepted before.

Verification MUST be atomic with respect to other verifications by the same payee.

**A receipt is a bearer claim.** `receipt.payer` is signed by whoever presents the receipt and is not tied to the sender of the settlement. Anyone who observes the settlement on the network can present a valid receipt for it before the real payer does. A payee MUST therefore deliver only over the channel that received the request (for HTTP, the same connection or a session the payee bound to the request when issuing it), and MUST NOT treat `receipt.payer` as proof of who paid.

A receipt alone is never proof of payment. Only steps 3 and 4 are.

### 6.5 HTTP binding (optional)

A server MAY answer an unpaid request with status `402` and a JSON body containing:

```json
{ "extensions": { "aezero": { "protocol": "aezero/1", "request": { "type": "aezero/request", "...": "..." } } } }
```

This member coexists with other payment schemes in the same body. The client retries the original HTTP request with the header

```
AEZERO-Receipt: <base64url of the canonical receipt>
```

and the server verifies it as in 6.4.

## 7. Ledger

`ledger.jsonl` is the agent's economic history. Each line is a JSON object `{ "at": <time>, "kind": <string>, ... }`. Defined kinds:

| Kind | Fields | Written when |
|---|---|---|
| `pending` | `intent` | before a transfer is attempted |
| `payment` | `intent`, `settlement`, `receipt` | the transfer settled |
| `aborted` | `intent` (an object holding only `id`), `reason` | the transfer certainly did not happen |
| `approval-used` | `approval` (digest) | an approval was consumed |
| `issued` | `request` (full document) | a payee created a request |
| `received` | `request` (digest), `tx`, `receipt` | a payee accepted a payment |

`identity` creation writes an empty `ledger.jsonl`. A missing ledger in an existing home is corruption, not an empty history: deleting the file must not reset limits.

Implementations MAY add kinds. Period limits (5.3 step 6) count `payment` entries and unresolved `pending` entries whose `at` is after `now − periodSeconds`. A ledger that cannot be read completely, including a torn last line, MUST cause refusal (fail closed), never an empty history.

## 8. Conformance

An implementation conforms to `aezero/1` if it:

1. reproduces every entry in `vectors.json` (canonical forms, keys, digests, evaluation results) and verifies every vector signature. Signers that follow RFC 8032 exactly (deterministic) reproduce the signature bytes too; hedged signers that add randomness, which some platform libraries do, produce different but equally valid signatures;
2. implements the evaluation order of 5.3 exactly;
3. follows the untrusted input rules of 2.3;
4. passes the acceptance criteria in `ACCEPTANCE.md` that apply to its role.

## Appendix A. `aezsim:testnet` (informative test network)

A test network for checking implementations against each other without any real network. It moves no value.

- **State:** one JSON file shared by all participants of a test:
  `{ "balances": { "<address>|<asset>": "<amount>" }, "txs": { "<tx>": { "from", "to", "asset", "amount", "reference" } } }`.
  Missing balances are `"0"`.
- **Wallet key:** an Ed25519 seed (1.3).
- **Address:** `aezsim1` followed by the first 40 lowercase hex characters of SHA-256 over the 32-byte raw public key.
- **Transfer:** build `{ "type": "aezsim/transfer", "v": 1, "from", "to", "asset", "amount", "reference", "nonce" }`, where `nonce` is the number of entries in `txs` before this transfer, and sign it with the wallet key (1.3). The transaction id `tx` is the digest (1.4) of the signed transfer **without** the `sha256:` prefix. Reject the transfer if `reference` is not a digest or the balance is insufficient. Then subtract from `from`, add to `to`, and record `txs[tx]`. Only the five listed fields are stored; the signed transfer itself is not, so the wallet signature cannot be re-checked later. If several transfers match a lookup, any one of them may be returned.
- **Confirm / look up:** read `txs` directly. A missing entry is final.
- **Faucet (tests only):** add to a balance directly.
- Participants in one test take turns. The file has no locking.
