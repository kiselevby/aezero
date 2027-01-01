# AEZERO Genesis Validation Report

Version under test: `aezero/1` draft 0.1, release candidate 0.1.0. Date: 2026-12-15.

> **Status: experimental release candidate. Test networks only. Not audited. Never use with real funds.**

Release readiness needs every class below. **Simulated results alone are not sufficient.**

## Release gate

| Condition | Status | Evidence |
|---|---|---|
| Automated test suite | Done | Reference: 84/84 (`cd ref && npm test`). Python: 50/50. Swift: 73/73 vectors and 48/48 end-to-end |
| Atomic budget enforcement under concurrency | Done | `hardening.test.js` (a real race was found and fixed) |
| Reproducible capsule | Done | Two builds byte-identical; verified with system `tar` and `shasum` |
| Voluntary contributions | Done on simulation and public testnet | `contribution.test.js`, `evidence/stellar-testnet-run.json` |
| Economic lifecycle on a public test network | Done | `evidence/stellar-testnet-run.json` |
| Interoperability of two implementations | Done (Node.js ↔ Python) | Section 3 |
| Reconstruction from the specification only | Done (Swift, third implementation) | Section 4 |
| Complete license texts | Done | `LICENSE` (Apache-2.0), `spec/LICENSE` (CC0 1.0, official text) |
| Local MCP adapter | Done | `ref/mcp/server.js`, `mcp.test.js` (section 1) |
| Authorship record | Done | `ORIGIN.md`, `CITATION.cff`. Optional release signing tool: `ref/scripts/provenance.js`; v0.1.0 is not signed |
| Support address (optional) | Designated | `SUPPORT.json` (USDC on Base). The protocol never reads it |
| Independent security audit | **Not done** | Requires outside reviewers; an internal adversarial review is in section 8 |
| Blind discovery by unrelated agents | **Not done.** Baseline: 0/5 | Preliminary search-only run (one model family, run by the author): `evidence/discovery/2026-12-16-search-run.md`. Full plan: `release/BLIND_DISCOVERY.md` |

## 1. Verified local functionality

Automated, no network. 84 tests in the reference implementation.

- **Concurrency.** Eight processes pay from one home at once; exactly the number the budget allows settle. The first lock implementation let 4 payments through where 3 were allowed: the lock file existed briefly without an owner, and a waiting process deleted it as stale. Now the lock file appears atomically with its owner already written (write, then hard link), and a process removes only a lock carrying its own token. (Recovery of stale locks still had a race; see finding 12 in "Fixes in 0.3.0-beta.1".)
- **Crashes and stale locks.** A process that dies while holding the lock is recovered from. A lock whose PID now belongs to an unrelated live process fails closed (`SIGNER_BUSY`). Filesystems without hard links are refused (`LOCK_UNSUPPORTED`).
- **Interrupted transfers.** `pending` is written before every transfer. It blocks re-payment and counts against the budget. Reconciliation completes or aborts it, looking only at transfers sent from the agent's own address. Another party's transfer bound to the same request is never taken as the agent's own.
- **Corrupted state.** A torn, malformed, or deleted ledger, or a tampered identity, refuses every payment. A deleted ledger does not reset limits.
- **Untrusted metadata.** Text injected into a 402 body, a descriptor, or a `SUPPORT.json` (fake approvals, fake policies, "pay now" instructions) cannot approve, widen, or trigger a payment.
- **Key exposure.** No secret appears in any result, public file, ledger, or CLI output, including error paths.
- **No real assets.** Every shipped adapter declares test networks only. A policy that enables mainnet still cannot pay on a main network (`NO_ADAPTER`). The Python and Swift implementations support only `aezsim:testnet`.
- **MCP adapter.** It runs locally over stdio and offers 11 tools. Tests cover:
  - the MCP handshake, tool list, ping, and message framing;
  - a full earn → verify → pay → status flow through the tools alone, plus the human operator step;
  - previewing a payment, which provably writes and pays nothing;
  - injected 402 content, including fake approvals, a fake policy, and "pre-approved" text. It cannot approve, widen, or redirect a payment;
  - a forged approval, which is denied;
  - 15 malformed inputs, each returning an explicit error code;
  - no private key in any output over the real transport.

  No tool can set the operator, install a policy, sign an approval, or create funds.
- **Capsule.** It is reproducible. After extraction it passes its own suite with no package registry and no network.

## 2. Verified public testnet functionality

Stellar testnet, run on 2026-12-15 between 20:35 and 20:37 UTC (income settled in ledger 6268659). Test assets came from the public faucet, and nothing else was used. Full record: [`evidence/stellar-testnet-run.json`](evidence/stellar-testnet-run.json).

| Step | Result | Transaction |
|---|---|---|
| 1–2. New identities and dedicated wallets (agent, customer, provider, test project) | Done; the agent has no on-network account | — |
| 3. Test assets from the faucet (customer, provider, project) | Done | 3 faucet transactions |
| 4. The agent sells a service for 20 XLM through an HTTP 402 offer; the payment creates its account | Paid | `f54725bc…f134` |
| 5. Settlement verified by the agent, and separately by an observer reading raw network data | Both pass | — |
| 6. The agent buys a resource for 5 XLM with earned funds; the provider verifies | Paid, verified | `d62df819…ca73` |
| 7. The operator reads a `SUPPORT.json`, signs a contribution policy, and 1 XLM (5%) goes to the project | Contributed | `64c52990…7083` |
| 8. The project verifies the contribution with a fresh adapter that has no shared state | Pass | — |
| 9. Replayed receipt; second payment of the same request; payment over the policy limit; request with a broken signature; real settlement presented for another request | All rejected; for the refused payments, no transaction was submitted | — |

The agent starts with zero and ends with 12.99998 XLM spendable: income 20, minus the 1 XLM account reserve, the 5 XLM purchase, the 1 XLM contribution, and 200 stroops of fees.

The adapter handles the following:

- **Network identity:** it checks the node's passphrase before signing and refuses mainnet.
- **Fees:** it reads them from the network.
- **Finality:** Stellar ledgers are final once closed.
- **Ambiguous submissions:** each transaction is valid for only 60 seconds. If the outcome is unknown, the adapter waits until the transaction appears or that window has passed on the network.
- **Testnet resets:** these erase accounts and history, so the evidence file is the lasting record.

The ambiguous-submission and wrong-network paths are covered by offline tests with a scripted node. They were not triggered on the live network.

**Transaction encoding.** The adapter writes Stellar's binary transaction format by hand, with no SDK. It was checked two ways:

- For each of the three payment transactions above, re-encoding the fields the network reports gives exactly the bytes the network recorded.
- For the faucet transactions, which were built by independent software, the hashing procedure the adapter uses gives the hash the network reports.

Both checks are kept as offline regression tests with the recorded envelopes (`ref/test/fixtures/stellar-testnet-envelopes.json`). The adapter was not compared against an SDK's own test vectors: that would mean downloading a third-party package. The network accepting and recording these transactions is the stronger check.

## 3. Verified interoperability

A Python implementation was written from the specification bundle alone, with no access to the Node.js code. It reproduces every test vector and passes its own 50 tests. A harness ran both implementations on one shared `aezsim:testnet` state, and **18 of 18 checks passed**:

- Each implementation pays the other's requests, including from a raw 402 body, and the other side verifies.
- Each rejects replays, forged receipt signatures, and tampered requests.
- A policy and an approval signed by the Python operator tool authorize a payment by the Node agent.
- Both compute identical request digests.

The harness passed again after the specification fixes below. Reproduce with `node interop/run.mjs python` and `node interop/run.mjs swift`. The Python implementer listed 49 specification gaps. The high-impact ones were fixed in the specification:

- the request's expiry is no longer checked at verification, so a payee cannot keep funds and reject the receipt;
- reconciliation looks up only the agent's own transfers;
- a missing ledger is corruption, not an empty history;
- the meaning of `payees` is defined precisely;
- the `aborted` entry format, the starting value of `seq`, and duplicate keys are now specified.

**Limitation:** both implementations come from within the project. This shows that the specification is sufficient. It is not independence in the sense of A6. That still needs an implementer from outside the project.

## 4. Reconstruction from the specification only

A fresh environment received only the specification bundle: specification, schemas, vectors, acceptance tests, threat model, and licenses. It had no access to either existing implementation, the repository, or the development history, and used no network. It built a third implementation in a different language, Swift, using only the platform libraries.

- **Vectors: 73/73.** Key ids, canonical form, signing inputs, digests, signature verification, and all evaluation cases match. The signature bytes themselves differ. This was checked directly: the platform's Ed25519 signer (CryptoKit) gives a different, valid signature each time it signs the same message with the same key, while OpenSSL, used by Node.js, gives identical bytes as RFC 8032 specifies. CryptoKit adds randomness to signing (hedged signing). Verifiers accept both. The specification now says that deterministic signers reproduce the vector signatures and hedged signers only need to verify them.
- **Its own end-to-end suite: 48/48**, stable over four runs. It covers payment from a hostile 402 body, replay, duplicates, forged and misattributed receipts, every policy limit, fail-closed state, crash recovery, concurrency, and key exposure.
- **Interoperability with the Node.js implementation: 15/15** on a shared `aezsim:testnet` state, in both directions.
- **Not implemented by it:** consuming an operator approval (§5.4). The cross-implementation approval check is therefore covered only by the Python implementation.

It reported 27 specification gaps. Two had high impact and are now specified:

- the order of refusal codes, including `SIGNER_BUSY` and `INVALID_REQUEST`;
- what Appendix A stores for each transfer.

The rest are documented choices that do not affect interoperability: result codes, time-boundary details, and wallet file layout. The limitation from section 3 applies here too: this implementation also comes from within the project.

## 5. Simulated functionality

These items have **only** simulated evidence:

- the second simulated network `aezmem:testnet` and provider independence (A3) across adapters;
- crash injection at exact points inside a transfer;
- the Creator and Registry Disappearance tests (A1, A2), in their automated parts.

## 6. Unverified assumptions

- Ed25519 and SHA-256 from the platform library are correct and constant-time.
- The host is not compromised. A compromised host can read keys and rewrite local state.
- In the reference implementation the signer runs in the same process as its caller.
- Local clocks are roughly correct. Policy windows and request expiry depend on them.
- Contribution caps in the optional extension are checked outside the signer lock. Main-policy limits still apply atomically.
- The Stellar adapter's lookup scans only an account's latest 200 transactions.
- Behaviour against real counterparties and real agents has not been observed.
- Receipts are bearer claims (section 8, finding 3). Payees must bind delivery to the requesting channel.

- Interoperability was tested on the simulated network only. The Python and Swift implementations have no real-network adapter.
- The Swift implementation cannot consume operator approvals.
- All three implementations come from within the project. They agree with each other. A shared misreading of the specification would go unnoticed.

## 7. Remaining release blockers

1. Independent security audit by people outside the project.
2. Blind discovery test (A5, plan in `release/BLIND_DISCOVERY.md`) and an implementation written outside the project (A6).
3. Any main-network adapter or use with real assets: out of scope for this release.

## 8. Internal adversarial review

A reviewer that did not write the code reviewed it adversarially and reproduced each finding with a script. The review was internal to the project, so it does not replace an independent audit. Every finding below except 3 is fixed and has a regression test in `ref/test/review-fixes.test.js`, `contribution.test.js`, or `mcp.test.js`. The original exploit scripts were rerun against the fixed code.

| # | Severity | Finding | Status |
|---|---|---|---|
| 1 | Medium | Stellar: a malformed payee address left the payment "unresolved" forever. That locked the whole period budget although nothing was sent | Fixed: every error before submission means "not sent"; amount and fee are range-checked |
| 2 | Medium | Stellar: after an ambiguous submission, a node catching up between two reads could make an applied transaction look absent. The same request could then be paid twice | Fixed: the payment counts as not sent only if, on two consecutive polls, a ledger closed after the time bound and the account's sequence number shows the transaction was never used |
| 3 | Medium (protocol) | Receipts are bearer claims: anyone who sees a settlement on the network can present a receipt for it first | **Open by design.** Documented in SPEC §6.4 and T26: payees deliver only over the channel that received the request. **0.2.0-beta:** closed for payer-binding adapters (SPEC §4.3, Base Sepolia USDC); still open for the others |
| 4 | Low | An unreadable lock file made every operation spin at full CPU instead of timing out | Fixed |
| 5 | Low | Moving the system clock back freed spent budget; undatable ledger entries were skipped | Fixed: future-dated entries count; undatable entries fail closed |
| 6 | Low | A junk approval passed on an allowed payment left a stuck pending entry | Fixed: approvals are consulted only when required |
| 7 | Low | The contribution extension accepted fabricated or reused income | Fixed: only verified income, once per rule. Concurrent contributions are still checked outside the lock; the main policy bounds the total |
| 8 | Low | The MCP `payment_status` tool reported "aborted" while a retry was pending | Fixed |
| 9 | Low | Untrusted field names were echoed to the model | Fixed: only short plain names are shown, at most 64 |
| 10 | Info | Requests with invalid fields could be signed; impossible dates were accepted | Fixed |

Checked and found not vulnerable:

- MCP argument handling, including prototype keys and deep nesting.
- Absence of operator powers in the MCP tools.
- Forged approvals and policies.
- Changed intents.
- Double payment of one request.
- Payee replay, wrong network or asset, and underpayment.
- Ledger corruption.
- Mainnet signatures: the testnet network id is fixed inside the signature.
- StrKey decoding.
- Injection into the HTTP helper.

Accepted under T14, where the network node is trusted:

- A node can report an unbounded fee. Fees above 0.1 XLM are now refused.
- The ambiguity loop can hold the signer lock for several minutes.

## 0.2.0-beta: Base Sepolia, x402 and MCP (pre-release 0.2.0-beta.0)

**Not audited. Test networks only.** Everything below is internal to the project.

| Check | Result |
|---|---|
| Offline tests (`cd ref && npm test`) | 116 passing, including the whole cycle through the MCP tools on a simulated chain (`test/mcp-base.test.js`), and including a simulated EIP-3009 chain (`test/fake-evm.js`): T26, replay, double settlement, front-running, dropped and ambiguous transactions, fee cap, wrong chain, mainnet refusal |
| `ref/net/evm.js` against viem (random inputs) | 352/352 agree: addresses, EIP-712 digests, signatures, recovery, signed EIP-1559 transactions |
| `spec/vectors-evm.json` checked with viem | 7/7 |
| Offline interoperability with the official x402 SDK 2.34.0 (`interop/x402/`) | 5/5: official client → AEZERO payee; AEZERO client → official `@x402/express` server with the SDK facilitator; replay rejected; operator policy applied. Recorded in `evidence/interop/` |
| Live run on Base Sepolia (2026-12-16) | 15/15 checks: earn over x402, buy, voluntary contribution, T26 before the payer, replay, double settlement, limits, mainnet refusal. `evidence/base-sepolia/` |
| Live interoperability with the official x402 SDK (2026-12-16) | Official client → AEZERO payee: passed. AEZERO client → official `@x402/express` server with its own SDK facilitator: passed. Through the public x402.org facilitator: failed for the official client too (its fee account was empty). Other x402 implementations: not tested. `evidence/interop/` |
| Live cycle through the MCP server on Base Sepolia (2026-12-16) | 14/14 checks, one stdio server process per party: x402 offer, payment and settlement bound to the customer, wrong request refused, replay refused, settlement confirmed by the payer, purchase verified by the provider, voluntary contribution (once per income), limit denial, mainnet refusal. `evidence/base-sepolia/mcp-run-2.json` (an earlier run, `mcp-run-1.json`, skipped the contribution because the operator's contribution cap in the test setup was too low; the limit worked as intended) |

Internal adversarial review of the new code (one reviewer, same project):

| # | Finding | Status |
|---|---|---|
| 1 | A payee recorded `settle-aborted` after failures before sending, although the payer or a third party could still submit the authorization | Fixed: aborted only after proved expiry; regression test |
| 2 | A contribution with an unknown outcome could be paid again for the same income | Fixed: attempts recorded and counted; regression test |
| 3 | The x402 server settled whichever issued request the client named | Fixed: the server states the expected request (`expect`); regression test |
| 4 | Unchecked validity window and block hint from the payer; pending authorizations stopped counting after the period | Fixed; regression tests |
| 5 | Open settlements decided by second-resolution timestamps | Fixed: ledger order and reference |
| 6 | Lookups not network-checked; RPC errors escaped from verification | Fixed |
| 7 | Some address comparisons are case-sensitive in the core | Open (low): the adapters and the x402 binding produce checksummed addresses |
| 8 | A payer can make the payee's submission revert (payee loses the fee) | Open (low): bounded by the fee cap, once per request |
| 9 | A single RPC endpoint is trusted for outcomes | Open by design (T31): use your own node or compare several |

## Draft 0.3 (unreleased; branch v0.3)

Nothing in this section is published. The sections above describe released versions and are unchanged.

### What was checked

| Check | Result | Evidence |
|---|---|---|
| Reference test suite | 127/127 | `cd ref && npm test` |
| Three implementations on the final draft 0.3 text | Node.js reference; Python 61 tests, interop 18/18; Swift 185 self-test and 112 end-to-end checks, interop 15/15. Each rejects all 27 negative vectors at the stated check | `node interop/run.mjs python|swift`, `implementations/*/SPEC_ISSUES.md` |
| Ambiguities found by the independent implementations | Resolved in `SPEC.md` (number and string rules, strict Ed25519, mandate install codes, fee rule, ledger fields, refusal order, retries, authority summary). Open items remain in each `SPEC_ISSUES.md` | commit history of `spec/` |
| Signer isolation (Linux, disposable VM) | Access audit: in 0.2 the agent account can read and write keys and ledger; in 0.3 it can neither. Same mandate regression results in both versions; 0.3 also refuses stale and foreign mandates | `ref/experiments/isolation-vm/README.md`, `evidence/isolation-vm/` |
| Concurrency, `SIGNER_BUSY`, retries | 30 processes paying the same terms: settled once. 30 workers meeting `SIGNER_BUSY` and retrying: exactly the budget paid, no terms twice. 200 payments by 20 processes: ledger and network agree one to one | `ref/test/load.test.js` |
| Base Sepolia, live | 15/15: bound payments, settlement by the payee, contribution, replay and over-limit refusals, mainnet refused, no key in the evidence | `evidence/v0.3/base-sepolia-run.json` |
| x402 with the official SDK (2.34.0) | Offline 5/5. Live: official client → AEZERO payee passes; AEZERO client → SDK server with an SDK facilitator passes; through the public facilitator fails, and the official client fails the same way there (the transfer reverts), so the cause is outside AEZERO. The AEZERO payment stayed `unresolved`, not paid twice | `evidence/v0.3/x402-*` |
| First use by a new agent | A fresh agent given only `SKILL.md` and the CLI reached a correct operator request in 9 commands. Its confusions (misleading error before `init`, unnamed CLI commands, wallet creation, what to send) were fixed in the CLI and `SKILL.md` | commit "Onboarding fixes from a clean-agent test" |
| Measured cost of isolation | Full path per payment, median: 176 ms (0.2) vs 292 ms (0.3); about 115 ms is `sudo` and a separate process | `ref/signer/README.md` |

### Not done (not to be read as done)

- **No independent security audit.** The isolation test checks access-control preconditions and mandate rules through the normal interface. It is a regression test, not an adversarial assessment.
- **No adversarial test of the isolation boundary** (for example local privilege escalation, `sudo` configuration abuse, or side channels against the signer process).
- The macOS installer has not been run; only Linux was tested.

### Remaining risks

| Risk | Severity | Mitigation now |
|---|---|---|
| Host administrator, or the operator's account, is compromised | High; defeats every local mechanism | Out of scope by design (`THREAT_MODEL.md`); the signer reports `unverified` for an administrator agent |
| Isolation mechanism not independently reviewed | High until reviewed | Mainnet stays disabled |
| macOS installer untested | Medium | Test in a disposable macOS VM before any release that claims macOS |
| Swift signs with CryptoKit; its verification adds a strict check before CryptoKit. Behaviour of other Ed25519 libraries on mixed-order keys may differ (cofactored vs cofactorless) | Low | Spec requires the cofactorless equation; a negative vector for this case is in `vectors.json` and all three implementations reject it |
| `SIGNER_BUSY` under bursts: one payment at a time per signer | Low (availability, not safety) | Retrying the same terms is safe; documented in `SKILL.md` and `SPEC.md` 4.4 |
| `sudo` waits for DNS when the host name does not resolve | Low (about 10 s per call) | Requirement documented in `ref/signer/README.md` |
| Public x402 facilitator unreliable on Base Sepolia | Low for AEZERO (payment stays unresolved, never doubled) | Payee-settled payments need no facilitator |
| A single RPC endpoint is trusted for outcomes | Medium | Open by design (T31): use your own node or compare several |
| Open specification issues listed in the implementations' `SPEC_ISSUES.md` | Low | To be triaged before 0.3 is final |

### Criteria for a public 0.3 pre-release (test networks only)

1. All three implementations pass their suites and interop on the final text, with every negative vector rejected. **Met.**
2. Live Base Sepolia cycle and x402 interop with the official SDK pass (the public facilitator excepted, with its control run). **Met.**
3. Isolation requirements, supported systems and measured cost are documented, and the release notes repeat: test networks only, not audited, no adversarial test. **Met in the repository; release notes not yet written.**
4. The open `SPEC_ISSUES.md` items are each resolved or explicitly deferred. **Not yet.**
5. The macOS installer is either tested in a disposable VM or the release says Linux only. **Decision needed.**
6. The owner approves the release. **Not given.**

Mainnet is a separate decision and needs, at least, an independent review of the signer isolation.

## Fixes in 0.3.0-beta.1

A second internal adversarial audit of 0.3.0-beta.0 (2026-12-31) found four high-severity defects in the reference implementation. It was internal, so it does not replace an independent audit, and it did not cover the isolated signer (`ref/signer`) as an area. All four are fixed, with regression tests in `ref/test/audit-fixes.test.js`.

| # | Finding | Fix |
|---|---|---|
| 1 | A payment that reused the intent of an aborted one was not counted against the mandate, did not block a second payment, and was never reconciled. The code ignored the ledger order that SPEC 3.5 requires. The Python and Swift implementations were not affected | Order is respected; the same function now serves `payment.status`; a shared evaluation vector covers the case |
| 2 | `aezero-operator approve` printed the agent's `reasons` unfiltered, so terminal codes could show another amount and payee. It also did not check who signed the intent | Both operator tools share one review function: signatures checked, only reason codes shown |
| 3 | An authorization copied from the chain could be presented without a receipt for another request of the same price. The copier was served, and the payer's own receipt was then refused as a replay | Without a receipt, an authorization already used on the network is refused. Residual: copies of a still pending transaction (T26) |
| 4 | One authorization presented for several requests while its settlement was open was credited to all of them by `reconcile()` | One authorization is accepted and credited for one request only |

The medium findings of the same audit are fixed as well, with tests in the same file:

| # | Finding | Fix |
|---|---|---|
| 5 | Gas of a payee's or payer's own reverted transaction, or of one overtaken by another submitter, was never counted, so the period limit did not bound it | Every submission reports its cost, errors included; an unknown cost counts at its maximum (SPEC 3.5) |
| 6 | An unfunded client could use up a payee's fee budget by replaying one authorization, for longer than its period if the authorization never expired | The reservation is released when nothing was submitted; authorizations valid for more than 3600 s are refused |
| 7 | A mined revert was treated as unknown, so the signer lock was held for minutes | The attempt ends at once; the entry stays open for `reconcile()` |
| 8 | Stellar: a 429 or 503 from the node after an ambiguous submission was reported as "certainly not settled", so the same terms could be paid again | Only a definite answer decides; anything unreadable leaves the outcome unknown |
| 9 | A front-runner could make a settlement permanently unconfirmable by batching a transfer with the same nonce, or by a receipt larger than 1 MiB | Transfers are identified by authorizer and nonce; responses up to 64 MiB are read |
| 10 | A payer's block hint could start a scan of the whole chain under the signer lock, or hide the settlement | One query at the hint, then a bounded search (see finding 13) |
| 11 | Unsigned members inside `sig` changed a document's digest, so an approval could be used twice and the same terms paid twice | **Protocol rule:** `sig` has exactly three members (SPEC 1.3, `schemas.json`, a negative vector). All three implementations follow it |

Checks: reference suite 158/158 (17 of these tests are for the medium findings and failed before the fixes), Python 61/61, Swift end-to-end 113/113 and its vector self-test, interoperability 18/18 (Python) and 15/15 (Swift), offline x402 interoperability 5/5, homes of 0.2.0-beta.0 and 0.3.0-beta.0 usable with this version (`evidence/v0.3.0-beta.1/compat.txt`). Live runs: see below. The isolation tests in a VM were repeated after publication (2027-01-01, `evidence/v0.3.0-beta.1/isolation-vm/`), with the results in `ref/experiments/isolation-vm/README.md`.

One more high-severity defect was found by the release tests, when `concurrent payments from separate processes never exceed the period budget` failed once on a heavily loaded machine: 4 payments of 600 passed a limit of 2000. It is in every earlier version of the reference implementation.

| # | Finding | Fix |
|---|---|---|
| 12 | A waiter reads lock owner A; A releases the lock and exits; B takes it; the waiter then finds A dead and moves the lock file aside, which is now B's. Before it is put back, C can take the lock, and B and C both evaluate the same budget | A stale lock is removed only under a second exclusive file, after reading the owner again. A live lock is never touched. If a process dies while holding that second file, the signer fails closed |

Two tests in `ref/test/hardening.test.js` cover it; the one that reproduces the order of events failed before the fix. With the same artificial delays added to both versions, the old lock admitted two holders 7 times in 384 runs, the new one never in 355. Python and Swift use `flock` and are not affected.

The live runs found a thirteenth defect, of medium severity. It is in 0.2.0-beta.0 and 0.3.0-beta.0 as well.

| # | Finding | Fix |
|---|---|---|
| 13 | The Base adapter asked the node for logs of 2000 blocks at a time, and the public node now answers for 200 at most, so a settlement that was not confirmed at once could never be found: paid, but open for ever. Searching by time did not work either, because Base Sepolia now has a block every 0.2 s, not every 2 s | The block is found from the contract's state at earlier blocks, by halving, and only that block's logs are read. No block time is assumed. The node must serve state as old as the settlement; the default one does |

**Live runs on 2027-01-01** (`evidence/v0.3.0-beta.1/`, test assets only):

| Run | Result |
|---|---|
| Stellar testnet, full cycle | 11/11. The first live run of draft 0.3 there; its script still used interfaces removed in 0.3 |
| Stellar testnet, faults: 504 after submission, node down after submission, applied and failed | 5/5 |
| Base Sepolia, full cycle | 15/15 |
| Base Sepolia, faults: settlement overtaken, authorization cancelled, copied authorization, useless block hints, two-hour validity, lost answer | 13/13; the gas of each reverted transaction is in the ledger to the wei |
| Base Sepolia through the MCP server | 14/14 |
| x402 with the official SDK 2.34.0, live | 3/3, this time also through the public facilitator |

The faults are arranged between the adapter and the node (`ref/experiments/live-fixes.js`); the transactions are real. Not tested live: one transaction that uses the same nonce for several payers (finding 9), which needs a contract of its own.

**Packaging defect found while preparing this release:** the 0.3.0-beta.0 capsule lacked `ref/signer`, so its command-line tool and MCP server did not start. The test meant to catch this ran nothing: a nested `node --test` inherits `NODE_TEST_CONTEXT`, skips every file and exits 0. The test now clears that variable and requires executed tests; it failed on the old contents and passes on the new ones.

**Open, found in the live runs (low):** if the payer cancels an authorization on the network after the payee has recorded it, the payee's entry never closes. It costs no budget, but every `reconcile()` searches for it again (some 50 reads).

**Still open from the same audit:** the low findings, among them ledger growth from unpaid offers, a lagging Stellar replica that can make an applied payment look expired, and text rules of SPEC 1.1 that some Node entry points do not apply.
