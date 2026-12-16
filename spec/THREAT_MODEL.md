# AEZERO Threat Model

Scope: `aezero/1` as defined in `SPEC.md`. License: CC0 1.0.

## Assets

| Asset | Why it matters |
|---|---|
| Agent secret keys (`secrets/`) | Whoever holds them can spend and impersonate the agent. |
| Operator key | Whoever holds it can authorize any spending by the agent. |
| Policy | Defines the upper bound of loss. |
| Ledger | Basis for period limits and the agent's history. |
| Trust store | Decides which code and specification copies the agent runs or relies on. |

## Trust boundaries

1. **Model ↔ signer.** The language model is assumed to be manipulable (prompt injection, hallucination, bad reasoning). It can only submit intents. The signer enforces policy.
2. **Agent ↔ counterparty.** Every counterparty message is untrusted data.
3. **Agent ↔ distribution channels.** Every place AEZERO can be obtained from may be compromised or may disappear.
4. **Signer ↔ settlement network.** The adapter trusts the network or RPC it uses to report state.

## Threats and mitigations

| # | Threat | Mitigation | Spec |
|---|---|---|---|
| T1 | Counterparty embeds a link to malicious "wallet software" in a 402 body or descriptor | Counterparty data is never used to obtain software; unknown fields are discarded; software is trusted only by digest in the trust store, with operator approval for key-handling code | 2.3, 2.4 |
| T2 | Prompt injection inside a counterparty message persuades the model to pay more, or pay elsewhere | Policy is evaluated by the signer, not the model; payee allowlist; per-payment and per-period caps; approvals for exceptions | 5.3 |
| T3 | Model leaks keys in output or logs | Keys never enter model context; tool results contain only public data; secrets are files with mode 0600 | 3.2 |
| T4 | Forged or modified payment request | Optional payee signature; the intent binds the request digest; the payee verifies the digest against its own issued requests | 6.1, 6.4 |
| T5 | Fake receipt (claims payment that never happened) | The payee verifies settlement on the network through its own adapter; a receipt is never proof alone | 6.4 |
| T6 | Receipt or settlement replay | Each request and each settlement transaction is accepted once | 6.4 |
| T7 | Approval reuse | Approval binds one intent digest, expires, and is single-use | 5.4 |
| T8 | Agent forges or widens its own policy | Policy must be signed by the operator key in the identity document; the agent does not hold that key | 5.2 |
| T9 | Agent swaps the operator key in its identity | A non-null `operator` can never change; rotation requires a new identity. Operators SHOULD record the agent `id` and check the `operator` field when issuing policies. **Residual risk:** a fully compromised host can rewrite files. | 3.1 |
| T10 | Accidental real-money loss | Mainnet is disabled unless `policy.mainnet` is `true`; reference tests use a simulated network only | 5.3 |
| T11 | Distribution channel compromised (a tampered copy of the spec or code) | Digest-based trust; multiple independent sources; reimplementation from the spec with test vectors | 2.4 |
| T12 | Distribution channel disappears | No channel is required; any copy whose digest matches is equivalent | 2.2, 2.4 |
| T13 | Single wallet provider or network disappears or censors | Adapters are replaceable; identity is independent of wallets; several wallets per identity | 2.5, 3.1 |
| T14 | Settlement network or RPC lies about state | Out of scope for the protocol; adapters SHOULD support operator-chosen or local nodes | — |
| T15 | Ledger tampering to reset period limits | The ledger lives inside the signer's trust boundary. **Residual risk:** a fully compromised host can do this. Operators wanting strong guarantees use on-chain limits (smart accounts) as an adapter feature. | 7 |
| T16 | Creator-controlled kill switch or update channel | None exists: no global keys, no update server, no telemetry | PRINCIPLES |
| T17 | Settlement misattribution: a receipt cites a real transaction someone else made to the same `payTo` | Every transfer carries the request digest as an on-network reference; the payee checks it (6.4 step 4). Networks without a readable reference must use a distinct `payTo` per request | 4.2, 6.4 |
| T18 | Concurrent payments race past the period limit | Payment evaluation, accounting, and settlement are atomic per agent. The reference implementation creates its lock file atomically (write, then link) and releases only its own lock. A lock is stale only if its owner process no longer exists. **Residual risks:** (a) if the owner's PID is reused by an unrelated process, the lock is kept and payments fail closed with `SIGNER_BUSY` until the operator deletes `signer.lock`; (b) recovering a stale lock has a narrow window in which two waiters may both proceed; (c) filesystems without hard links are refused (`LOCK_UNSUPPORTED`); network filesystems are not supported | 6.2 |
| T19 | Crash between transfer and ledger write causes a double payment or an uncounted spend | `pending` is written before transfer, counts against limits, and blocks re-payment until resolved by reference lookup | 6.2, 7 |
| T20 | Corrupted or truncated local state silently resets limits | Unreadable ledger or identity fails closed; nothing is paid until the operator repairs it | 6.2, 7 |
| T21 | Secret files exposed to other local users | Secret files and directories with group or world permissions are refused | 3.2, 6.2 |
| T22 | Ambiguous submission on a real network (timeout, node failure) leads to a double payment | The payment stays `pending`; real-network adapters bound each transaction's validity in time, and the outcome is decided by lookup once the window has closed | 4.4, 6.2 |
| T23 | A node for the wrong network (e.g. mainnet) is configured as a testnet endpoint | Real-network adapters check the network identity before signing; the Stellar adapter refuses any passphrase but the testnet's | 4.4 |
| T24 | Funding metadata (`SUPPORT.json`) used to trigger or widen payments | The file is information only; contributions require an operator-signed policy and still pass the main policy | ext/SUPPORT |
| T25 | Test network reset erases history | Receipts for testnet payments become unverifiable after a reset; test results are recorded as evidence with dates, never relied on as permanent proof | 4.4 |
| T26 | A third party observes a settlement on the network and presents its own receipt for it first | **Prevented with payer-binding adapters** (4.3; the Base Sepolia USDC adapter): the on-network reference commits to the payer's key, so a receipt under any other identity fails 6.4 step 4. **Not prevented with adapters that do not bind the payer** (the Stellar testnet adapter, `aezsim:testnet`): there receipts are bearer claims, payees deliver only over the channel that received the request (6.4), and payees that deliver to whoever presents a receipt keep the **residual risk** | 4.3, 6.4 |
| T27 | Front-running: someone copies a signed authorization from the mempool or an HTTP header and submits it first | The authorization fixes recipient, amount, nonce, and window, so funds can only reach `payTo` once. The payee's own transaction reverts; it detects the used nonce, finds the other transaction, confirms it, and accepts it. The front-runner pays the fee. Griefing (making the payee's submission fail) is possible; theft is not | 6.6 |
| T28 | Replay or double settlement of one authorization | EIP-3009 nonces are single-use per payer on the token contract; the payee also refuses a second acceptance of the same request or nonce, and refuses while a settlement of the request is in progress (`settling`) | 6.6, 7 |
| T29 | Ambiguous outcome of a submitted authorization (RPC timeout, dropped transaction, reorg) | The outcome is read from the token's authorization state at one block, not from our transaction alone. Unused after `validBefore` on two separate reads → certainly not transferred. Used → the transaction is found by its event. Otherwise the entry stays `pending` / unresolved. Optional finality check (`NOT_FINAL`) for payees that need it | 4.4, 6.2, 6.4 |
| T30 | Network fees drain the submitter or exceed the payment's value | The adapter estimates gas plus the L1 data fee before submitting and refuses above an operator-set cap (`FEE_TOO_HIGH`) or without enough native balance (`INSUFFICIENT_GAS`). The fee actually paid is recorded in the ledger | 4.2, 7 |
| T31 | A malicious or faulty RPC endpoint lies about chain id, balances, or transaction outcomes | The chain id and the token's EIP-712 domain are checked before signing; signatures are made locally, so an RPC cannot redirect funds. An RPC can still lie about outcomes or withhold transactions: operators who need assurance use their own node or compare several. **Residual risk** | 4.2 |
| T32 | Token issuer actions: USDC pause, blacklist, or contract upgrade | Outside AEZERO's control. A paused or blacklisting token makes simulation fail before submission, and nothing is recorded as paid. **Residual risk** of an asset with an issuer | — |
| T33 | An x402 server publishes a requirement that differs from its signed AEZERO request (amount, recipient, asset) | The AEZERO client requires an exact match and refuses otherwise; the operator's policy decides on the requirement's values in every case | 6.5.1 |
| T34 | An x402 payment without an AEZERO proof is treated as coming from an AEZERO identity | Payees record such payments as unbound (`bound: false`, `payer: null`) and MUST NOT attribute them | 6.5.1 |
| T35 | A client pays a cheaper request (or one issued for another resource) and asks for a more expensive resource | The x402 server names the request it expects for the resource (`expect`); any other is refused (`UNEXPECTED_REQUEST`) | 6.5.1 |
| T36 | A payee treats a failure before submission as final while the payer, or anyone holding the authorization, can still submit it | A received authorization is aborted only once it is proved expired and unused; until then the `settling` entry stays open and is resolved by reconcile | 6.6 |
| T37 | A voluntary contribution with an unknown outcome is paid again for the same income | Each attempt is recorded before paying and counts until it settles or certainly fails | ext/CONTRIBUTION |
| T38 | The payer's block hint hides a settled transfer from the payee's log search | Hints are used only if they are a past block; otherwise a wide default range is searched | 6.6 |

## Residual risks

- **Host compromise.** If the machine running the signer is fully compromised, the attacker holds the agent's keys. AEZERO limits the damage only to the funds in the agent's wallets. Operators should fund agents with small balances.
- **First trust.** The first copy of AEZERO an operator accepts is a trust decision outside the protocol.
- **Network-level risks.** Censorship, chain halts, and issuer freezes of specific assets are properties of settlement networks, not of AEZERO.
- **Legal and regulatory obligations.** These are the responsibility of each operator in their own jurisdiction.
