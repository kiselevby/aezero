# AEZERO reference implementation

A minimal implementation of `aezero/1` for Node.js ≥ 20. The core (`src/`, `signer/`, `ext/`, `mcp/`) has zero dependencies; the optional EVM adapter in `net/` uses `@noble/curves` and `@noble/hashes`, pinned exactly. It exists to make the specification testable, not to be a product.

```sh
npm test               # acceptance tests (no network access, no real funds)
npm run vectors        # regenerate ../spec/vectors.json
npm run capsule        # build ../dist/aezero-capsule-<version>.tar (reproducible)
```

## Modules

| File | Role |
|---|---|
| `src/canonical.js`, `src/crypto.js` | Canonical JSON, Ed25519, SHA-256 digests |
| `src/documents.js` | Schemas; parsing and validating untrusted input (duplicate keys, surrogates, non-integers refused) |
| `src/home.js`, `src/identity.js` | Signer state directory; identity |
| `src/authority.js` | Mandates, intent evaluation, fees, approvals |
| `src/agent.js` | `Signer` (pays, under a lock, with clock-rollback and stale-mandate checks) and `Payee` (terms and verification) |
| `src/adapters/` | Two simulated test networks; they move no real value |
| `src/cli.js` | Command-line interface; agent commands go through the signer client |
| `signer/` | The signer as a service: one entry (`service.js`), the client the agent uses (`client.js`), the isolated entry (`main.js`), isolation checks (`isolation.js`), the installer, operator commands, and the default mandate |
| `ext/contribution.js`, `ext/support.js` | Optional: voluntary contributions and `SUPPORT.json` reading |
| `net/stellar.js`, `net/http-sync.js` | Optional: public Stellar testnet adapter (test assets only; refuses other networks) |
| `net/base-usdc.js`, `net/evm.js` | Optional: USDC on Base Sepolia via EIP-3009, with payer binding (SPEC 4.2, Appendix A). Refuses Base mainnet. `evm.js` uses `@noble/curves` and `@noble/hashes` |
| `net/x402.js` | Optional: x402 version 2 binding (`exact` scheme) for AEZERO clients and payees (SPEC 7). No facilitator required |
| `mcp/server.js` | Optional: local MCP adapter (stdio). See below |
| `experiments/` | Economic cycles on simulated and public test networks; the adversarial test environment |

## The signer boundary (SPEC 3.6)

The agent never holds keys, the ledger or the mandate: it asks the signer, which returns public data only. Where the signer runs decides what that boundary is worth:

- **Isolated** (`sudo node signer/install.js`): the signer runs as a separate hidden account (`_aezero`) that owns its state; its code is owned by root; the agent's account may invoke one fixed entry and nothing else; the operator key is readable by root only. Isolation is reported `verified` when the agent's account is a standard one, and `unverified` when it is an administrator (which could undo all of this). Remove it with `sudo node signer/uninstall.js`.
- **Local** (`AEZERO_SIGNER=local`, or no isolated signer installed): the signer runs inside the agent's process, in a directory the agent can write. Isolation is `unverified`. Fine for tests; main networks are refused.

## First run (isolated signer, test networks)

```sh
sudo node signer/install.js --base-sepolia   # 1. install; prints the default mandate
                                             # 2. confirm it (y)
                                             # 3. fund the printed address from a test faucet
```

Then the agent uses `node src/cli.js authority`, `pay`, `request`, `verify` or the MCP server. Operator commands: `sudo /usr/local/aezero-signer/bin/aezero-operator status | mandate [days] | approve <file>`.

## CLI walk-through (local signer, simulated network)

```sh
export AEZERO_SIGNER=local AEZERO_HOME=/tmp/aezero-agent
node src/cli.js init
node src/cli.js wallet aezsim:testnet
node src/cli.js operator-keygen /tmp/operator.key            # operator side
node src/cli.js set-operator <operator id>
node src/cli.js mandate-request > /tmp/mandate-request.json  # agent asks
node src/cli.js operator-sign /tmp/operator.key /tmp/mandate-request.json > /tmp/mandate.json
node src/cli.js mandate-install /tmp/mandate.json
node src/cli.js sim-mint <wallet address> 1000               # test faucet
node src/cli.js pay terms.json
```

## Base Sepolia USDC and x402 (optional)

```js
import { Signer, Payee } from './src/index.js';
import { createBaseUsdc } from './net/base-usdc.js';
import { fetchPaid, paymentRequired, settlePayment } from './net/x402.js';

const base = createBaseUsdc({ rpc: 'https://sepolia.base.org', maxFeeWei: 50_000_000_000_000n });
const signer = new Signer({ home, adapters: [base] });
signer.createWallet('eip155:84532');            // key stays under secrets/
const r = fetchPaid({ signer, url });           // pays an x402 server under the mandate
```

- **Payer settles** (`signer.pay(request)`): the payer submits and pays the network fee in test ETH.
- **Payee settles** (`signer.pay(request, { settle: 'payee' })`, and every x402 payment): the payer only signs; the payee submits with `payee.acceptAuthorization(...)` and pays the fee. The payer needs test USDC only.
- Fees are capped by `maxFeeWei` (gas and the L1 data fee), recorded in the ledger, and count against the mandate: without a `native` limit for fees, a payment that may cost a fee is refused (`FEES_NOT_ALLOWED`).
- An ambiguous submission stays `pending` until the authorization is either found on the chain or has expired unused; `signer.reconcile()` resolves it.
- The RPC endpoint is your choice; the public default is rate limited. It must serve contract state at earlier blocks: `reconcile()` uses it to find a settlement.

Offline tests: `test/base-usdc.test.js`, `test/x402.test.js` (a simulated chain, `test/fake-evm.js`). Interoperability with the official x402 SDK: `interop/x402/`.

## MCP adapter (optional)

`node mcp/server.js` (or the `aezero-mcp` binary) serves AEZERO to MCP clients over stdio. It is local only: no hosted server, no telemetry, no accounts. The protocol core does not depend on it.

| Tool | Effect |
|---|---|
| `identity_init`, `identity_get` | Create or read the agent's identity |
| `wallet_create`, `wallet_balance` | Create a test-network wallet; read balances |
| `authority_check` | Mandate summary, remaining limits, signer isolation |
| `mandate_request` | A signed operator request for a new mandate (the operator signs it, not the agent) |
| `mandate_install` | Install a mandate the operator signed; refused unless newer than the current one |
| `payment_prepare` | Parse an untrusted offer and evaluate it; writes and pays nothing |
| `payment_pay` | Pay within the mandate; returns `approval-required` with a signed operator request when the operator must decide |
| `payment_status` | Ledger status of a request; optionally reconcile interrupted payments |
| `payment_request`, `payment_verify` | Earn: issue a request; verify a received payment |
| `support_discover` | Read a `SUPPORT.json` into drafts; information only |
| `x402_offer`, `x402_settle` | Earn over x402: issue a `PAYMENT-REQUIRED` header; verify the expected request and settle a received `PAYMENT-SIGNATURE` (the agent pays the capped fee) |
| `x402_pay`, `x402_complete` | Pay an x402 server within the mandate: sign a bound authorization; then confirm the server's settlement on the chain |
| `contribution_apply` | Apply the operator-signed voluntary contribution policy to one verified income; nothing without that policy |

Base Sepolia and the `x402_*` tools are enabled only with `AEZERO_BASE_SEPOLIA=1` (optional `AEZERO_BASE_RPC`, `AEZERO_BASE_MAX_FEE_WEI`). Base mainnet is refused. A live run of the whole cycle through MCP: `experiments/mcp-base-sepolia.js`, evidence in `evidence/base-sepolia/`.

The MCP server is a client of the signer: with an isolated signer installed it calls it through the fixed entry. No tool sets the operator, signs a mandate or an approval, or creates funds. Those remain with the human operator (`aezero-operator`, or `src/cli.js operator-*` with a key kept outside the agent's reach). Tool errors are returned as `{ "error": { "code": ... } }` with `isError: true`. Registry metadata: `release/mcp-registry/`.
