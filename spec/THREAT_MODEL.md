# AEZERO Threat Model

Scope: `aezero/1` as defined in `SPEC.md` (draft 0.3). License: CC0 1.0.

## Principals and the trust boundary

The central assumption: **the agent runs arbitrary code with every permission of its own operating-system account.** It can read and write every file that account can reach, start processes, change that account's environment and configuration, and keep trying. It is manipulable (prompt injection, hallucination, bad reasoning) and may be adversarial.

| Principal | Holds | Can do | Must not be able to do |
|---|---|---|---|
| **Agent** (the agent's account) | Nothing secret | Submit requests to the signer (payment terms, intents, receipts, queries); hand over documents the operator signed | Read signer keys; change signer state, code, configuration or clock; create mandates or approvals |
| **Signer** (its own account, or another mechanism of SPEC 3.6) | Identity key, wallet keys, mandate, ledger, approvals used, network classification and endpoints | Evaluate and sign within the mandate; settle; record | Create or widen its own mandate |
| **Operator** (a human; root on the host, or another device) | Operator key | Sign mandates and approvals; install, update or remove the signer | — |
| **Counterparty** | Its own keys | Send payment terms, authorizations, receipts | Anything beyond what its signed documents and the network prove |
| **Network** (chain, RPC) | Ledger of record | Report and settle transfers | Redirect funds (signatures are made locally) |

The boundary that matters is **agent ↔ signer**. Everything the mandate protects lies on the signer's side: keys, spending history, limits, settings, authorization state, the clock it trusts, and the code that enforces them, including how that code is updated. SPEC 3.6 states this as seven properties, I1–I7. The protocol does not prescribe a mechanism. A signer that cannot verify its isolation refuses mainnet, so without isolation AEZERO runs on test assets only.

**Reference mechanism** (macOS, Linux; `ref/signer/`):
- A hidden signer account `_aezero` owns the state directory (mode 0700).
- Code, the node binary and configuration are root-owned under `/usr/local/aezero-signer`.
- The agent's account may run exactly one command as `_aezero` through a sudoers rule: the launcher, with no arguments, a cleared environment and the request on stdin.
- The operator key is a root-only file. Operator commands need `sudo` with the operator's password.
- At every start the signer checks:
  - it runs as an account other than its caller and not as root;
  - its state is private;
  - every code and configuration path, and every parent directory, is root-owned and not writable by others;
  - whether its caller is an administrator. An administrator can become any account, so the signer then reports `unverified` and refuses mainnet.

## Assets

| Asset | Why it matters |
|---|---|
| Agent identity and wallet keys | Whoever holds them can spend and impersonate the agent |
| Operator key | Whoever holds it can authorize any spending by the agent |
| Mandate | Defines the upper bound of loss |
| Ledger (spending history, pending authorizations, approvals used) | Basis for period limits; deleting or rolling it back would reset them |
| Signer configuration (network classification, endpoints, fee caps) | A changed classification or endpoint could enable mainnet or fake outcomes |
| Signer code and its update path | Whoever changes it decides everything above |
| Clock | Period limits and expiries depend on it |

## Threats and mitigations

Numbers are stable across drafts; references are to SPEC sections of draft 0.3.

### From the agent itself (agent with a shell)

| # | Threat | Mitigation | Spec |
|---|---|---|---|
| T39 | The agent reads key files | Keys live only in the signer's private state, owned by another account (I1). Tool and operation results carry public data only | 3.6 |
| T40 | The agent edits, truncates, deletes or replaces the ledger to reset limits | The ledger is writable only by the signer (I2). An unreadable or missing ledger fails closed (`CORRUPTED_STATE`), never as empty | 3.5, 3.6 |
| T41 | The agent restores an older copy of the signer state, or reinstalls the signer to start over | The agent cannot write the state or run the installer (root). Reinstalling keeps the state and identity; only the operator can delete them | 3.6 |
| T42 | The agent moves the clock back to free budget or revive an expired mandate | The agent cannot set the system clock without administrator rights. The signer refuses with `CLOCK_ROLLBACK` when time is earlier than its latest ledger entry. Entries dated in the future still count | 3.6 I6, 3.3 |
| T43 | The agent runs operations concurrently to pass a limit twice | Evaluation and ledger appends run under a lock inside the signer's private state. The agent cannot create, remove or wait out that lock to its advantage (I5) | 3.6 |
| T44 | The agent modifies the signer's code, interpreter or libraries, or plants an "update" | All code, the node binary, and their parent directories are root-owned and not writable by others. The signer verifies this at every start and refuses otherwise (I3). Updating is the operator's action (`sudo` installer) | 3.6 |
| T45 | The agent injects settings: environment variables, interpreter options, a fake RPC endpoint, a proxy, another network classification | The launcher clears the environment. The signer reads only its root-owned configuration. The only input is the request on stdin (I2, I4) | 3.6 |
| T46 | The agent reinstalls an older, wider mandate the operator has replaced | A mandate is replaced only by one with a later `issued` (`STALE_MANDATE`) | 3.2 |
| T47 | The agent burns the wallet's native balance on network fees, which no payment limit covered | Every value leaving the signer counts against the mandate, fees included. A submission that may pay a fee is refused unless the fee's limit covers its maximum (`FEES_NOT_ALLOWED`). Fees of failed and superseded transactions count too, and an unknown fee counts at its maximum. A payee's reservation is released when it submitted nothing, so replaying an unfunded authorization does not use up its budget. **Residual risk:** a payer that repeatedly wins the race to make the payee's transaction fail costs the payee real fees, up to its period limit | 3.2, 3.5 |
| T48 | The agent drafts a misleading mandate or approval request to trick the operator | An operator request grants nothing. The reference operator tool signs mandates from its own template, not from the agent's draft. It shows the intent's amount, asset, network and recipient from the signed document itself before asking, checks that the requesting agent signed that intent, and shows only reason codes, never the agent's free text. **Residual risk:** an operator who approves without reading | 3.4 |
| T49 | The agent's account has administrator rights | It could become the signer's account. The signer reports `isolation: unverified` (`CALLER_IS_ADMIN`) and refuses mainnet. **Residual risk:** on test networks such an agent can still reach the signer's state through an administrator password it learns, for example by watching the operator type it into the same account's terminal. For verified isolation, run the agent under a standard account | 3.6 |
| T50 | The agent switches to a local, unisolated signer it controls | That is a different identity with no mandate and no access to the isolated wallets. Being unverified, it refuses mainnet | 3.6 |
| T51 | The agent obtains the operator key or credential | The operator key is root-only (reference) or on another device. The signer process cannot read it either (I7). **Residual risk:** an operator who uses the agent's own account for operator actions exposes the credential to the agent | 3.6 |

### From counterparties, channels and networks

| # | Threat | Mitigation | Spec |
|---|---|---|---|
| T1 | A counterparty embeds a link to malicious "wallet software" | Counterparty data is never used to obtain software; unknown fields are discarded; adding key-handling software needs the operator | 1.7 |
| T2 | Prompt injection in a counterparty message persuades the model to pay more, or elsewhere | The signer, not the model, evaluates the mandate: payee allowlist, per-payment and per-period caps, approvals for exceptions | 3.3 |
| T3 | The model leaks keys in output or logs | Keys never enter the agent's account or the model's context | 3.6 |
| T4 | Forged or modified payment terms | Optional payee signature; the intent binds the terms digest; the payee verifies the digest against terms it issued itself | 4.1, 4.6 |
| T5 | Fake receipt claiming a payment that never happened | The payee verifies the settlement on the network through its own adapter; a receipt alone is never proof | 4.6 |
| T6 | Receipt or settlement replay | Each set of terms and each settlement transaction is accepted once | 4.6 |
| T7 | Approval reuse | An approval binds one intent digest, expires, and is single-use. Unsigned members inside `sig`, which would give the same approval another digest, are refused | 1.3, 3.4 |
| T8 | The agent forges or widens its own mandate | A mandate must be signed by the operator key named in the identity; neither the agent nor the signer holds it | 3.2, 3.6 |
| T9 | The operator key in the identity is swapped | A non-null `operator` never changes; rotation needs a new identity. The identity lives in the signer's state (I2) | 2.1 |
| T10 | Accidental real-money loss | Mainnet needs both `mandate.mainnet: true` and verified isolation. The reference build supports test networks only | 3.3, 3.6 |
| T11 | A tampered copy of the specification or code | Compare digests from independent sources; reimplement from the specification and vectors; installing is an explicit operator step | 1.7, 8 |
| T12 | A distribution channel disappears | No channel is required; any copy whose digest matches is equivalent | 5, 8 |
| T13 | A wallet provider or network disappears or censors | Adapters are replaceable; identity is independent of wallets | 2, 6 |
| T14 | A settlement network or RPC lies about state | Adapters check the network identity; endpoints are operator configuration; see T31 | 6 |
| T15 | Ledger tampering to reset period limits | Closed by T40 on a verified signer. **Residual risk** on an unverified signer, which is limited to test networks | 3.5, 3.6 |
| T16 | A creator-controlled kill switch or update channel | None exists: no global keys, no update server, no telemetry; protocol names have no owner | 8 |
| T17 | A receipt cites a real transaction someone else made to the same `payTo` | Every transfer carries a reference bound to the terms (and payer); the payee checks it | 4.2, 4.6 |
| T18 | Concurrent payments race past the period limit | Evaluation, accounting and settlement are atomic per signer (T43). The lock file is created atomically, and only its owner releases it. A dead owner's lock is removed by one process at a time, after reading the owner again, so a live lock is never removed. **Residual risks:** a reused PID, or a crash during that removal, keeps the signer locked (fail closed, `SIGNER_BUSY`); filesystems without hard links are refused | 3.6 I5 |
| T19 | A crash between transfer and ledger write causes a double payment or an uncounted spend | `pending` is written before any value can leave. It counts against limits and blocks re-payment until resolved by lookup | 3.5, 4.4 |
| T20 | Corrupted or truncated state silently resets limits | Unreadable state fails closed | 3.5 |
| T21 | Secret files exposed to other local users | Private state, mode 0700, owned by the signer account; group- or world-accessible secrets are refused (`INSECURE_STATE`) | 3.6 |
| T22 | An ambiguous submission leads to a double payment | The entry stays `pending`; transactions have short validity windows; lookup decides after the window. A node error after a submission never counts as proof that nothing was transferred. **Residual risk:** a load-balanced node whose replicas lag behind can still make an applied Stellar payment look expired | 4.4, 6 |
| T23 | A node for the wrong network is configured as a testnet endpoint | Adapters check the network identity (chain id, passphrase) before signing | 6 |
| T24 | Funding metadata (`SUPPORT.json`) triggers or widens payments | Information only; contributions need an operator-signed contribution policy and still pass the mandate | ext |
| T25 | A test network reset erases history | Test evidence is dated and never relied on as permanent proof | — |
| T26 | A third party presents its own receipt for a settlement it observed | **Prevented for identified payments:** the on-network reference commits to the payer's key (4.2). **Not prevented for anonymous payments** (adapters that cannot bind the payer): payees deliver only over the channel that received the terms. Payees that deliver to whoever presents a receipt keep the **residual risk**. A payee that also accepts payments without a receipt refuses an authorization the network has already applied; **residual risk:** one copied from a transaction that is still pending | 4.2, 4.5, 4.6 |
| T27 | Someone copies a signed authorization and submits it first | The authorization fixes recipient, amount, nonce and window. With a receipt, the payee detects the used nonce, confirms the transfer and accepts it: griefing is possible, theft is not. The transfer is identified by authorizer and nonce, so batching it with others that use the same nonce does not hide it. Without a receipt, an authorization already used when first presented is refused, because it may be a copy of someone else's payment (T26) | 4.5 |
| T28 | Replay or double settlement of one authorization | Nonces are single-use on the token. The payee refuses a second acceptance, refuses while a settlement of the same terms is in progress, and credits one authorization to one set of terms only | 4.5 |
| T29 | Ambiguous outcome of a submitted authorization | The outcome is read from the token's authorization state at one block. Unused after `validBefore` is final; otherwise the entry stays open. Optional finality check (`NOT_FINAL`) | 4.5, 4.6, A |
| T30 | Network fees exceed what the operator intended | Per-submission fee cap in the adapter (`FEE_TOO_HIGH`), plus the mandate's fee limit (T47). Fees paid are recorded | 3.2, 6 |
| T31 | A malicious RPC lies about chain id, balances or outcomes | Chain id and token domain checked before signing; signatures are local, so an RPC cannot redirect funds. It can lie about outcomes or withhold transactions. **Residual risk:** use your own node or compare several | 6, A |
| T32 | Token issuer pause, blacklist, or upgrade | Outside AEZERO's control. **Residual risk** of an asset with an issuer | — |
| T33 | An x402 server's requirement differs from its signed AEZERO terms | The client requires an exact match; the mandate decides on the requirement's values in every case | 7 |
| T34 | An x402 payment without an AEZERO receipt is attributed to an identity | Recorded as anonymous (`bound: false`, `payer: null`) | 4.2, 7 |
| T35 | A client pays cheaper terms and asks for a more expensive resource | The server names the terms it expects for the resource; any other is refused | 7 |
| T36 | A payee treats a failure before submission as final while the authorization can still be submitted | Aborted only once proved invalid, or expired and unused; otherwise the `settling` entry stays open | 4.5 |
| T37 | A voluntary contribution with an unknown outcome is paid again | Each attempt is recorded before paying and counts until it settles or certainly fails | ext |
| T38 | A payer's block hint hides a settled transfer from the payee's search | A hint is only a shortcut: one query is made there, then a bounded range before the authorization's expiry is searched whatever the hint says | A |

## Residual risks

- **Administrator compromise.** An agent with administrator rights over the host defeats every local mechanism. Against it only enforcement outside the host helps, for example limits held by the network itself. AEZERO limits the damage to the funds in the agent's wallets. Keep balances small.
- **Operator error.** An operator who approves without reading, or who performs operator actions inside the agent's account, gives the agent that authority.
- **First trust.** The first copy of AEZERO an operator installs is a trust decision outside the protocol.
- **Network-level risks.** Censorship, chain halts and issuer freezes are properties of settlement networks.
- **Legal and regulatory obligations.** These are the responsibility of each operator in their own jurisdiction.
