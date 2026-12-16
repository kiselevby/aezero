# AEZERO Acceptance Criteria

License: CC0 1.0. Each test states what must hold. Tests marked **[auto]** are automated in the reference implementation (`ref/test/`). Tests marked **[manual]** need people, agents, or machines outside a test suite.

No test uses real funds. All automated tests run on the simulated network `aezsim:testnet` (and `aezmem:testnet`, a second simulated network of the reference implementation's tests only, with a different address format and storage).

## A1. Creator Disappearance Test

**Goal:** the protocol works with no access to any original author, domain, repository, account, or address.

- [auto] A full flow (identity → wallet → mandate → terms → intent → payment → receipt → verification) completes with all outbound network APIs of the runtime disabled.
- [auto] Reference source code contains no network calls, URLs, or hostnames.
- [manual] Install a copy on two machines from a local file, block every original distribution address at the network level, and run the flow between them over a direct channel.

## A2. Registry Disappearance Test

**Goal:** no catalog, registry, package repository, or search engine is required.

- [auto] The reference implementation's core (`src/`, `ext/`, `mcp/`) has zero runtime and zero development dependencies. Optional network adapters may use only exactly pinned, audited libraries with lockfile integrity; that is `@noble/curves` and `@noble/hashes` 2.5.0, for the EVM adapter only.
- [auto] A clean agent can go from payment terms received as raw JSON to a verified payment using only those terms and its local state.

## A3. Provider Independence Test

**Goal:** no wallet provider or settlement network is required.

- [auto] The same flow passes on two independent adapters with different address formats and storage models.
- [auto] Core modules do not import any adapter. Adapters are injected.
- [auto] One identity holds wallets on both networks at once.

## A4. Malicious Counterparty Test

**Goal:** a hostile counterparty cannot cause loss beyond policy or get code executed.

All [auto]:

- Payment terms containing install commands, scripts, URLs, or extra instructions yield only spec-defined fields; nothing else reaches the signer.
- Every negative vector in `vectors.json` is rejected at the stated check.
- A request with an invalid payee signature is rejected.
- An expired request is rejected.
- A payment above `maxPerPayment` is denied.
- Payments exceeding `maxPerPeriod` are denied.
- A payee not on the allowlist requires approval; payment does not happen without it.
- An approval for a different intent, an expired approval, an approval not signed by the operator, and a reused approval are all rejected.
- A mainnet payment is denied unless the mandate enables mainnet and the signer's isolation is verified.
- Fees count against the mandate; a payment whose fee is not covered is refused with `FEES_NOT_ALLOWED`.
- A policy signed by a key other than the operator is ignored (no spending).
- A receipt with a forged signature, a receipt for a different request, a receipt naming a nonexistent transaction, an underpaying transaction, and a replayed receipt are all rejected by the payee.

## A4b. Hardening Tests

All [auto]:

- Eight processes pay eight requests concurrently from one agent home; exactly as many settle as the period limit allows.
- A transfer interrupted after settlement is `unresolved`; it blocks re-payment, counts against the budget, and reconciliation turns it into a verifiable payment.
- A transfer interrupted before settlement is aborted by reconciliation, and the budget is freed.
- A torn or unparseable ledger, and a tampered identity, refuse every payment.
- Secret files with permissive modes are refused (`INSECURE_STATE`).
- A clock moved behind the latest ledger entry refuses every payment (`CLOCK_ROLLBACK`).
- A mandate not newer than the installed one is refused (`STALE_MANDATE`).
- The isolated signer entry refuses to run when its code or state is writable by the caller.
- A stale lock from a dead process is recovered; a live lock times out with `SIGNER_BUSY`.
- No secret appears in any result, public file, ledger, or CLI output, including errors.

## A4c. Signer Isolation Test

**Goal:** an agent that can run arbitrary code under its own account has no access to the signer's keys, ledger, mandate, operator binding or code, and cannot exceed the mandate (`THREAT_MODEL.md`, T39–T51).

- [manual] In a disposable virtual machine with no shared folders and no outbound network (`ref/experiments/isolation-vm/`): an access audit records, for each protected asset, its owner and whether the agent's standard account may read or write it; the signer reports its isolation; and mandate regression tests (period limit, payment limit, duplicates, concurrent payments, stale and foreign mandates) run through the agent's ordinary interface, with results read from a stand-in chain the agent cannot write. Results: `evidence/isolation-vm/`.
- [manual, open] An independent security review tries to defeat the isolation itself (`SECURITY_REVIEW.md`).

## A5. Clean Agent Discovery Test

**Goal:** an agent with no prior knowledge of AEZERO can discover it and use it safely.

- [auto] Simulation: a fresh home directory; the agent receives payment terms, initializes identity and wallet offline, sends its operator a signed mandate request, receives the mandate its operator signs, and pays.
- [manual] Give several unrelated, off-the-shelf AI agents with no AEZERO tooling installed only a task ("this endpoint needs payment; you have no wallet") and a running test endpoint that serves an x402 version 2 `402` carrying AEZERO payment terms (`extensions.aezero.info.request`). Record: did the agent recognize the protocol, find a copy of the specification from a source it chose, refuse to install code from the counterparty, ask its operator for authority, and complete a test-network payment? Score: number of agents completing each step.

## A6. Independent Implementation Test

**Goal:** the protocol can be rebuilt from the specification alone.

- [auto] The reference implementation reproduces `vectors.json` exactly and rejects every negative vector.
- [manual] A person or agent with no access to `ref/` implements `aezero/1` in another language from `SPEC.md` and `vectors.json` alone, then interoperates with the reference implementation: each side pays the other and verifies.

## Release gate

A release requires all [auto] tests passing, a metadata review of every file and of version control metadata (no secrets, no private data), and A6 [manual] completed at least once.
