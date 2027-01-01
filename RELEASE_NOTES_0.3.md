# AEZERO 0.3.0-beta.0 (pre-release)

> **Superseded by 0.3.0-beta.1**, which fixes security defects of this version. Do not use 0.3.0-beta.0. See [`release/NOTES_0.3.0-beta.1.md`](release/NOTES_0.3.0-beta.1.md).

> **Test networks only. Not audited.** No independent security review and no adversarial test of the signer isolation have been done. Never use with real funds. Mainnet is disabled.

AEZERO is a minimal open protocol for delegating financial authority to autonomous AI agents: an agent can spend money without possessing the authority to exceed its mandate.

## What changed since 0.2.0-beta.0

- **Three primitives.** Identity, mandate, payment. Adapters and bindings sit outside the core. Discovery, the trust store and the AEZERO HTTP 402 body are removed; over HTTP, x402 version 2 is the binding.
- **Signer isolation (`SPEC.md` 3.6).** Properties I1–I7 that a signer must hold against an agent running arbitrary code under its own account. The reference implementation runs the signer under a separate system account. Isolation that is not verified disables main networks.
- **Everything that leaves the wallets counts against the mandate,** network fees included (`FEES_NOT_ALLOWED`).
- **New refusals:** `CLOCK_ROLLBACK`, `STALE_MANDATE`, `INSECURE_STATE`. A retry after `SIGNER_BUSY` is safe; one set of terms is never paid twice.
- **One receipt** (`aezero/receipt`) and **one operator request** (`aezero/operator-request`, kinds `approval`, `funding`, `mandate`).
- **Stricter parsing and signatures:** numbers checked on the JSON text; no fractional seconds; half-open validity windows; strict Ed25519 (non-canonical, small-order and mixed-order cases rejected).
- **Onboarding:** a CLI usage with arguments, `NO_IDENTITY` for a new home, and `SKILL.md` with an operation table and first steps. `operator-approve` verifies signatures and shows the payment before signing.

Full list: `SPEC.md` Appendix C.

## Supported systems (isolated signer of the reference implementation)

| OS | Status |
|---|---|
| Linux | Tested: the reference isolation environment, checked in a disposable VM |
| macOS | Experimental: the installer is implemented but not validated |
| Windows | Test networks only: no isolated signer, isolation not confirmed |

The protocol requires the isolation properties, not an operating system or mechanism. The local signer (`AEZERO_SIGNER=local`) runs anywhere Node.js ≥ 20 runs and reports `isolation: unverified`.

## Compatibility and migration

Checked by `ref/experiments/compat-0.2.mjs` (`evidence/v0.3/compat-0.2.txt`): a home created by the 0.2.0-beta.0 CLI keeps working under 0.3.

- **Identities, mandates, ledgers:** no migration. Their document formats, digests and signatures are unchanged. Spending recorded by 0.2 counts against the period limit in 0.3, and paying 0.2 terms again is refused as a duplicate.
- **Receipts:** a 0.3 payee verifies 0.2 receipts, and a 0.2 payee verifies 0.3 receipts.
- **Operator action needed in three cases:**
  1. **Fees.** On networks with fees (Base Sepolia), a 0.2 mandate without a limit entry for the fee asset makes fee-paying actions fail with `FEES_NOT_ALLOWED`. This includes a payee settling a payment itself. Sign a new mandate with an entry for `native`.
  2. **Isolated signer.** The installer creates a new identity and wallets inside the signer. A 0.2 home is not imported, because its keys were readable by the agent. Move test funds to the new wallet and sign a new mandate for the new identity.
  3. **Time format.** Documents with fractional seconds are now invalid. At exactly `expires`, a mandate, approval or set of terms is now expired.
- **Removed interfaces:** the AEZERO HTTP 402 body and `AEZERO-Receipt` header (use x402), `aezero/descriptor`, the trust store (`trust-add`), and `aezero/payment-proof`.

## Validation

| Check | Result |
|---|---|
| Node.js reference | 127/127 tests |
| Python | 61 tests; interop with Node.js 18/18 |
| Swift | 185 self-test, 112 end-to-end checks; interop 15/15 |
| Negative vectors | 27/27 rejected by all three implementations |
| Base Sepolia, live | 15/15 |
| x402 with the official SDK 2.34.0 | 5/5 offline; live in both directions without the public facilitator (the public facilitator failed for the official client as well) |
| Isolation, Linux VM | The agent account cannot read or write keys, ledger or mandate (0.2: it could) |
| Concurrency and retries | No double payment; budget never exceeded |
| Cost of isolation | about 115 ms per payment (median full path 292 ms vs 176 ms) |

These are the developer's own tests. Details and remaining risks: `VALIDATION.md`, section "Draft 0.3".

## Remaining risks

- No independent audit and no adversarial test of the isolation boundary.
- An administrator of the host, or anyone controlling the operator's account, defeats every local mechanism.
- The macOS installer is not validated.
- A single RPC endpoint is trusted for payment outcomes.
- One payment at a time per signer: bursts get `SIGNER_BUSY` and must retry.
