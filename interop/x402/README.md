# x402 interoperability harness (development only)

This folder checks AEZERO against the official x402 TypeScript SDK. It is not part of any
published package, and nothing in `ref/` depends on it.

Pinned versions: `@x402/core`, `@x402/evm`, `@x402/fetch` and `@x402/express` 2.34.0,
`express` 5.3.0, `viem` 2.58.13. Install with `npm ci --ignore-scripts`.

## What it runs

`node run.mjs` starts three local processes and runs five scenarios:

- `chain-server.mjs`: a local JSON-RPC stand-in for Base Sepolia with a USDC (EIP-3009)
  contract. It is the same simulation the offline tests use (`ref/test/fake-evm.js`).
- `aezero-server.mjs`: a paid resource served by an AEZERO payee. The payee settles
  payments itself; there is no facilitator.
- `x402-server.mjs`: a paid resource built only with the official SDK (`@x402/express`), and
  a local SDK facilitator (`@x402/core` + `@x402/evm`) with a viem signer.

| Scenario | Client | Server |
|---|---|---|
| A | official `@x402/fetch` + `@x402/evm` (viem account) | AEZERO payee |
| B | AEZERO agent (`ref/net/x402.js`) | official `@x402/express` + SDK facilitator |
| C | AEZERO agent | AEZERO payee, payment bound to the payer identity |
| D | replay of an official client's `PAYMENT-SIGNATURE` | AEZERO payee (rejected) |
| E | AEZERO agent over its operator's limit | official SDK server (refused before signing) |

`crosscheck-evm.mjs` compares `ref/net/evm.js` with viem on random inputs: addresses,
EIP-712 digests, signatures, recovery, and signed EIP-1559 transactions.

## Limits

These runs are offline. The chain is a simulation, not Base Sepolia, so they show that
the message formats, signatures and checks agree with the SDK. They do not show behaviour
on a live network. Recorded results are in `evidence/interop/`.
