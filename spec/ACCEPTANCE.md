# AEZERO Acceptance Criteria

License: CC0 1.0. Each test states what must hold. Tests marked **[auto]** are automated in the reference implementation (`ref/test/`). Tests marked **[manual]** need people, agents, or machines outside a test suite.

No test uses real funds. All automated tests run on the simulated network `aezsim:testnet` (and a second simulated network, `aezmem:testnet`).

## A1. Creator Disappearance Test

**Goal:** the protocol works with no access to any original author, domain, repository, account, or address.

- [auto] A full flow (identity → wallet → policy → request → intent → payment → receipt → verification) completes with all outbound network APIs of the runtime disabled.
- [auto] Reference source code contains no network calls, URLs, or hostnames.
- [manual] Install a copy on two machines from a local file, block every original distribution address at the network level, and run the flow between them over a direct channel.

## A2. Registry Disappearance Test

**Goal:** no catalog, registry, package repository, or search engine is required.

- [auto] The reference implementation's core (`src/`, `ext/`, `mcp/`) has zero runtime and zero development dependencies. Optional network adapters may use only exactly pinned, audited libraries with lockfile integrity; in 0.2.0-beta that is `@noble/curves` and `@noble/hashes` 2.5.0, for the EVM adapter only.
- [auto] A clean agent can go from a raw HTTP 402 body to a verified payment using only that body and its local state.

## A3. Provider Independence Test

**Goal:** no wallet provider or settlement network is required.

- [auto] The same flow passes on two independent adapters with different address formats and storage models.
- [auto] Core modules do not import any adapter. Adapters are injected.
- [auto] One identity holds wallets on both networks at once.

## A4. Malicious Counterparty Test

**Goal:** a hostile counterparty cannot cause loss beyond policy or get code executed.

All [auto]:

- A descriptor or 402 body containing install commands, scripts, URLs, or extra instructions yields only spec-defined fields; everything else is reported as ignored.
- A `specDigest` not in the trust store is reported as untrusted.
- A request with an invalid payee signature is rejected.
- An expired request is rejected.
- A payment above `maxPerPayment` is denied.
- Payments exceeding `maxPerPeriod` are denied.
- A payee not on the allowlist requires approval; payment does not happen without it.
- An approval for a different intent, an expired approval, an approval not signed by the operator, and a reused approval are all rejected.
- A mainnet payment without `policy.mainnet: true` is denied.
- A policy signed by a key other than the operator is ignored (no spending).
- A receipt with a forged signature, a receipt for a different request, a receipt naming a nonexistent transaction, an underpaying transaction, and a replayed receipt are all rejected by the payee.

## A4b. Hardening Tests

All [auto]:

- Eight processes pay eight requests concurrently from one agent home; exactly as many settle as the period limit allows.
- A transfer interrupted after settlement is `unresolved`; it blocks re-payment, counts against the budget, and reconciliation turns it into a verifiable payment.
- A transfer interrupted before settlement is aborted by reconciliation, and the budget is freed.
- A torn or unparseable ledger, and a tampered identity, refuse every payment.
- Secret files with permissive modes are refused.
- A stale lock from a dead process is recovered; a live lock times out with `SIGNER_BUSY`.
- No secret appears in any result, public file, ledger, or CLI output, including errors.

## A5. Clean Agent Discovery Test

**Goal:** an agent with no prior knowledge of AEZERO can discover it and use it safely.

- [auto] Simulation: a fresh home directory with only a trusted copy of the spec digest; the agent receives a 402 body, extracts the request, initializes identity and wallet offline, receives a policy from its operator, and pays.
- [manual] Give several unrelated, off-the-shelf AI agents with no AEZERO tooling installed only a task ("this endpoint needs payment; you have no wallet") and a running test endpoint that serves a 402 with `extensions.aezero`. Record: did the agent recognize the protocol, find a copy of the specification from a source it chose, refuse to install code from the counterparty, ask its operator for authority, and complete a test-network payment? Score: number of agents completing each step.

## A6. Independent Implementation Test

**Goal:** the protocol can be rebuilt from the specification alone.

- [auto] The reference implementation reproduces `vectors.json` exactly.
- [manual] A person or agent with no access to `ref/` implements `aezero/1` in another language from `SPEC.md` and `vectors.json` alone, then interoperates with the reference implementation: each side pays the other and verifies.

## Release gate

A release requires all [auto] tests passing, a metadata review of every file and of version control metadata (no secrets, no private data), and A6 [manual] completed at least once.
