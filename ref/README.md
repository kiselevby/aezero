# AEZERO reference implementation

A minimal implementation of `aezero/1` for Node.js ≥ 20. The core (`src/`, `ext/`, `mcp/`) has zero dependencies; the optional EVM adapter in `net/` uses `@noble/curves` and `@noble/hashes`, pinned exactly. It exists to make the specification testable, not to be a product.

```sh
npm test               # acceptance tests (no network access, no real funds)
npm run vectors        # regenerate ../spec/vectors.json
npm run capsule        # build ../dist/aezero-capsule-<version>.tar (reproducible)
```

## Modules

| File | Role |
|---|---|
| `src/canonical.js`, `src/crypto.js` | Canonical JSON, Ed25519, SHA-256 digests |
| `src/documents.js` | Schemas; sanitizing and validating untrusted input |
| `src/home.js`, `src/identity.js`, `src/trust.js` | Local home, identity, trust store |
| `src/authority.js` | Policies, intent evaluation, approvals |
| `src/discovery.js` | 402 bodies and descriptors |
| `src/agent.js` | `Signer` (pays) and `Payee` (requests and verifies) |
| `src/adapters/` | Two simulated test networks; they move no real value |
| `src/cli.js` | Minimal command-line interface |
| `ext/contribution.js`, `ext/support.js` | Optional: voluntary contributions and `SUPPORT.json` reading |
| `net/stellar.js`, `net/http-sync.js` | Optional: public Stellar testnet adapter (test assets only; refuses other networks) |
| `net/base-usdc.js`, `net/evm.js` | Optional: USDC on Base Sepolia via EIP-3009, with payer binding (SPEC §4.3). Refuses Base mainnet. `evm.js` uses `@noble/curves` and `@noble/hashes` |
| `net/x402.js` | Optional: x402 v2 binding (`exact` scheme) for AEZERO clients and payees (SPEC §6.5.1). No facilitator required |
| `mcp/server.js` | Optional: local MCP adapter (stdio). See below |
| `experiments/bootstrap.js` | Economic cycle on a simulated network |
| `experiments/stellar-testnet.js` | The same cycle on the public Stellar testnet (needs network access) |

The `Signer` is the boundary between a language model and keys: its methods return public data only. In this reference implementation the boundary is a module, not a separate process. Production signers should run in a separate process or device.

## CLI walk-through (simulated network)

```sh
export AEZERO_HOME=/tmp/aezero-agent
node src/cli.js init
node src/cli.js wallet aezsim:testnet
node src/cli.js operator-keygen /tmp/operator.key       # operator side
node src/cli.js set-operator <operator id>
node src/cli.js operator-policy /tmp/operator.key policy-fields.json > $AEZERO_HOME/policy.json
node src/cli.js sim-mint <wallet address> 1000           # test faucet
node src/cli.js pay request.json                         # a request or a 402 body
```

## Base Sepolia USDC and x402 (optional, 0.2.0-beta)

```js
import { Signer, Payee } from './src/index.js';
import { createBaseUsdc } from './net/base-usdc.js';
import { fetchPaid, paymentRequired, settlePayment } from './net/x402.js';

const base = createBaseUsdc({ rpc: 'https://sepolia.base.org', maxFeeWei: 50_000_000_000_000n });
const signer = new Signer({ home, adapters: [base] });
signer.createWallet('eip155:84532');            // key stays under secrets/
const r = fetchPaid({ signer, url });           // pays an x402 server under the operator's policy
```

- **Payer settles** (`signer.pay(request)`): the payer submits and pays the network fee in test ETH.
- **Payee settles** (`signer.pay(request, { settle: 'payee' })`, and every x402 payment): the payer only signs; the payee submits with `payee.acceptAuthorization(...)` and pays the fee. The payer needs test USDC only.
- Fees are capped by `maxFeeWei` (gas and the L1 data fee) and recorded in the ledger.
- An ambiguous submission stays `pending` until the authorization is either found on the chain or has expired unused; `signer.reconcile()` resolves it.
- The RPC endpoint is your choice; the public default is rate limited.

Offline tests: `test/base-usdc.test.js`, `test/x402.test.js` (a simulated chain, `test/fake-evm.js`). Interoperability with the official x402 SDK: `interop/x402/`.

## MCP adapter (optional)

`node mcp/server.js` (or the `aezero-mcp` binary) serves AEZERO to MCP clients over stdio. It is local only: no hosted server, no telemetry, no accounts. The protocol core does not depend on it.

| Tool | Effect |
|---|---|
| `identity_init`, `identity_get` | Create or read the agent's identity |
| `wallet_create`, `wallet_balance` | Create a test-network wallet; read balances |
| `authority_check` | Policy summary and remaining limits |
| `payment_prepare` | Parse an untrusted offer and evaluate it; writes and pays nothing |
| `payment_pay` | Pay within policy; returns `approval-required` when the operator must decide |
| `payment_status` | Ledger status of a request; optionally reconcile interrupted payments |
| `payment_request`, `payment_verify` | Earn: issue a request; verify a received payment |
| `support_discover` | Read a `SUPPORT.json` into drafts; information only |
| `x402_offer`, `x402_settle` | 0.2.0-beta. Earn over x402: issue a `PAYMENT-REQUIRED` header; verify the expected request and settle a received `PAYMENT-SIGNATURE` (the agent pays the capped fee) |
| `x402_pay`, `x402_complete` | 0.2.0-beta. Pay an x402 server within policy: sign a bound authorization; then confirm the server's settlement on the chain |
| `contribution_apply` | 0.2.0-beta. Apply the operator-signed voluntary contribution policy to one verified income; nothing without that policy |

Base Sepolia and the `x402_*` tools are enabled only with `AEZERO_BASE_SEPOLIA=1` (optional `AEZERO_BASE_RPC`, `AEZERO_BASE_MAX_FEE_WEI`). Base mainnet is refused. A live run of the whole cycle through MCP: `experiments/mcp-base-sepolia.js`, evidence in `evidence/base-sepolia/`.

No tool sets the operator, installs a policy, signs an approval, or creates funds. Those remain with the human operator (`src/cli.js operator-*`, with a key kept outside the agent's home). Tool errors are returned as `{ "error": { "code": ... } }` with `isError: true`. Registry metadata: `release/mcp-registry/`.
