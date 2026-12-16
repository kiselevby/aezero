# x402 interoperability evidence (0.2.0-beta, unreleased)

Counterparty software: the official x402 TypeScript SDK 2.34.0 (`@x402/core`, `@x402/evm`, `@x402/fetch` and `@x402/express`) with viem 2.58.13. AEZERO does not depend on it. Harness: `interop/x402/`.

## Offline (`x402-offline-2026-12-15.json`): 5/5

These runs use a simulated chain. They show that message formats, signatures and checks agree with the SDK. See `interop/x402/README.md`.

## Live on Base Sepolia (`x402-live-2026-12-16.json`), 2026-12-16

| | Client | Server | Result | Transaction |
|---|---|---|---|---|
| L1 | official `@x402/fetch` + `@x402/evm` (viem account) | AEZERO payee, which settles the payment itself with no facilitator | **Passed.** The payee's USDC went from 1410000 to 1420000 | `0x201138e7f9231fcab465099833daf088056994bf9e4ef6d92ab7edf236e28a3c` |
| L2 | AEZERO agent | official `@x402/express` using the public facilitator `https://x402.org/facilitator` | **Failed, on the facilitator's side.** See below | — |
| L3 | AEZERO agent | official `@x402/express` running the official SDK facilitator itself (its operator pays the fee) | **Passed.** `payTo` USDC went from 500000 to 510000 | `0xaa2d13893f9a1c2e9f82d6ba277310dbe930b896cfe6711f7f5e4fb24601b55f` |

**L2 diagnosis.** The public facilitator returned `invalid_exact_evm_transaction_failed`: its `transferWithAuthorization` transaction reverted. We checked this with a control run (`interop/x402/control-public-facilitator.mjs`): the **official** `@x402/fetch` client, paying the same server through the same facilitator, failed the same way, twice.

At that time the facilitator's sending account (`0xd407e409E34E0b9afb99EcCeb609bDbcD5e7f1bf`) held 0x3b177e50dd wei. That is about 0.00000025 ETH, less than one settlement on Base Sepolia costs (about 0.0000005–0.0000006 ETH in our runs). A simulation of the same AEZERO authorization through `eth_call` succeeded. The failed authorizations were never used, and no funds moved: the payer resolved them as expired after their window closed.

**What this shows:** a payment signed by AEZERO is accepted and settled on Base Sepolia by the official SDK's verification and settlement code (L3). An official x402 client can pay an AEZERO payee (L1). The public test facilitator could not be checked on that day, for any client.

**What it does not show:** other x402 implementations (other languages, other facilitators), and mainnet.
