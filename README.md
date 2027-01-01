# AEZERO — Autonomous Economy Zero

A minimal open protocol for delegating financial authority to autonomous AI agents safely: an agent can spend money without possessing the authority to exceed its mandate.

No servers. No accounts. No token. No custody. No owner.

> **0.3.0-beta.1 (pre-release, draft 0.3): test networks only. Not audited: no independent security review and no adversarial test of the signer isolation have been done. Never use with real funds.** It fixes security defects of 0.3.0-beta.0, which should no longer be used. The Node.js versions 0.1.1 and 0.2.0-beta.0 have a high-severity defect too: parallel payments can exceed the period limit ([release notes](release/NOTES_0.3.0-beta.1.md), finding 12). `npm install aezero` still installs 0.1.1, so ask for `aezero@beta`.

| Primitive | What it defines |
|---|---|
| Identity | A persistent, locally controlled Ed25519 identity, its operator, and its wallets |
| Mandate | What the agent may spend, signed by its operator and enforced by a signer the agent cannot change |
| Payment | Payment terms, one receipt format, and verification on the network |

Adapters connect any settlement network; bindings carry payments over a transport. The HTTP binding is x402 version 2. Neither is part of the core.

The signer holds the keys, the ledger and the mandate. In the reference implementation it runs under its own operating-system account, which an agent with a shell cannot read or change (`spec/SPEC.md` 3.6, `spec/THREAT_MODEL.md`). First run is three operator actions: install, confirm the default test mandate, fund from a faucet.

## Use it to

- **Delegate spending without handing over the keys.** The operator signs a mandate (limits per payment and per period, payees, approval thresholds, networks). A signer the agent cannot read or change enforces it, so a prompt-injected or faulty agent still cannot exceed it.
- **Approve exceptions one at a time.** Payments above a threshold or to unknown payees come back to the operator as a signed request; an approval covers exactly one payment.
- **Give an agent its own wallet.** The agent creates a test-network wallet locally; no account, API key or custody provider.
- **Receive and verify payments.** The agent issues a payment request (optionally as an HTTP 402 response) and verifies the receipt against the network.
- **Keep a persistent economic identity.** An Ed25519 identity that stays the same across sessions and is controlled locally.
- **Let an operator limit spending.** Operator-signed policies (per-payment and per-period limits, payee allowlists, approval thresholds) are enforced outside the model.

## Quick start

```sh
npx aezero@beta mcp     # local MCP server (stdio)
npx aezero@beta --help  # CLI
pip install aezero      # Python implementation (CLI: aezero-py)
```

MCP client configuration:

```json
{"mcpServers": {"aezero": {"command": "npx", "args": ["-y", "aezero@beta", "mcp"]}}}
```

Tools: `identity_init`, `identity_get`, `wallet_create`, `wallet_balance`, `authority_check`, `payment_prepare`, `payment_pay`, `payment_status`, `payment_request`, `payment_verify`, `support_discover`. Listed in the MCP Registry as `io.github.kiselevby/aezero`.

**0.2.0-beta (pre-release, Base Sepolia only):** `npx aezero@beta mcp` with `AEZERO_BASE_SEPOLIA=1` adds USDC on Base Sepolia and the x402 tools `x402_offer`, `x402_settle`, `x402_pay`, `x402_complete`, plus `contribution_apply`. `npm install aezero` still installs 0.1.1, which has a known defect (see above).

## x402 interoperability (0.2.0-beta, tested scope)

Tested on Base Sepolia on 2026-12-16 against the official x402 TypeScript SDK 2.34.0, with test assets only ([`evidence/interop/`](evidence/interop/)):

| Direction | Result |
|---|---|
| Official x402 client (`@x402/fetch`) pays an AEZERO agent, which settles itself with no facilitator | Passed |
| AEZERO agent pays an official `@x402/express` server that runs the SDK facilitator itself | Passed |
| AEZERO agent pays an official server through the public facilitator `x402.org` | Not verified: the facilitator failed for the official client too that day |
| Other x402 implementations and facilitators; any main network | Not tested |

AEZERO is not a full x402 implementation and does not claim full compatibility. It supports the `exact` scheme with EIP-3009 USDC on Base Sepolia only.

## How it differs from related approaches

| Approach | What it covers | What it needs |
|---|---|---|
| AEZERO | Identity, wallet, operator policy and payments as one local protocol | Nothing hosted; test networks only today; not audited |
| x402 | Pay-per-request over HTTP 402 with stablecoins; widely adopted | A facilitator for verification and settlement; identity and spending policy out of scope |
| L402 (Lightning) | Pay-per-request over HTTP 402 with Lightning | Your own Lightning node and channel liquidity |
| `did:key` and other DIDs | A self-certifying identifier | No wallet, payment or policy layer |
| Hosted agent wallets | Wallets with provider-side spending controls | An account with the provider, which holds or gates the keys |

AEZERO's HTTP 402 binding is compatible with the x402 `extensions` object; it is not an x402 implementation.

## Contents

- [`PRINCIPLES.md`](PRINCIPLES.md): design goal and rules
- [`spec/SPEC.md`](spec/SPEC.md): the protocol (`aezero/1`, draft)
- [`spec/THREAT_MODEL.md`](spec/THREAT_MODEL.md): threats, mitigations, residual risks
- [`spec/ACCEPTANCE.md`](spec/ACCEPTANCE.md): acceptance tests
- [`spec/SKILL.md`](spec/SKILL.md): instructions for AI agents
- [`spec/schemas.json`](spec/schemas.json): machine-readable document schemas
- [`spec/vectors.json`](spec/vectors.json): test vectors for independent implementations
- [`spec/DISTRIBUTION.md`](spec/DISTRIBUTION.md): capsule format, verification, and protocol discovery
- [`spec/SECURITY_REVIEW.md`](spec/SECURITY_REVIEW.md): checklist for independent reviewers
- [`spec/ext/CONTRIBUTION.md`](spec/ext/CONTRIBUTION.md), [`spec/ext/SUPPORT.md`](spec/ext/SUPPORT.md): optional extensions for voluntary support of open-source projects
- [`ref/`](ref/): minimal reference implementation (Node.js ≥ 20; the core has zero dependencies) with a CLI, a library API, and an optional local MCP adapter (`ref/mcp/`), optional extensions (`ref/ext/`), optional Stellar testnet and Base Sepolia USDC adapters and an optional x402 binding (`ref/net/`), and experiments (`ref/experiments/`)
- [`implementations/`](implementations/): two further implementations (Python, Swift), each written from the specification alone
- [`interop/`](interop/): cross-implementation test harness, and a development-only harness against the official x402 SDK (`interop/x402/`)
- [`evidence/`](evidence/): recorded results of the public test network run
- [`SECURITY.md`](SECURITY.md): security boundary, known limitations, reporting
- [`release/`](release/): publication sequence and checklist, provenance and support templates, blind discovery test plan, artifact build script
- [`VALIDATION.md`](VALIDATION.md): validation report

## Status

> **Experimental release candidate. Test networks only. Not audited. Never use with real funds.** No adapter for any main network is included, and the shipped adapters refuse main networks.
>
> **Known limitation:** receipts are bearer claims. Anyone who observes a settlement can present a receipt for it first. Payees must deliver only over the channel that received the request. This mitigates the problem but does not solve it. See [`SECURITY.md`](SECURITY.md).
>
> **0.2.0-beta (pre-release, Base Sepolia only):** an optional USDC adapter binds each payment to the payer's identity key, which closes the limitation above for payments made through it. Other adapters keep the limitation. Not audited; see [`VALIDATION.md`](VALIDATION.md) for open findings.

Implemented networks: two simulated test networks, the public Stellar test network, and Base Sepolia USDC (0.2.0-beta) (optional adapters, test assets only). See [`VALIDATION.md`](VALIDATION.md).

**0.3.0-beta (pre-release, test networks only; current: 0.3.0-beta.1):** three primitives (identity, mandate, payment); an isolated signer that holds keys, ledger and mandate outside the agent's account; fees count against the mandate; strict signature and JSON rules; x402 version 2 as the HTTP binding. Operating systems for the isolated signer: Linux tested (in a disposable VM), macOS experimental (installer not validated), Windows test networks only (no isolated signer). The protocol itself requires the isolation properties, not an operating system. Details and remaining risks: [`VALIDATION.md`](VALIDATION.md) ("Draft 0.3"), [`ref/signer/README.md`](ref/signer/README.md), [`RELEASE_NOTES_0.3.md`](RELEASE_NOTES_0.3.md), [`release/NOTES_0.3.0-beta.1.md`](release/NOTES_0.3.0-beta.1.md).

## Implementing AEZERO

Read `spec/SPEC.md`, then make your implementation reproduce `spec/vectors.json`. You do not need the reference implementation.

## Support

AEZERO is free and has no mandatory fees. Voluntary support: USDC on Base to `0xdF3FFfA694DaeaEBd99601D71969cf86F1970A6C` (also in [`SUPPORT.json`](SUPPORT.json)). The address is public; the protocol never reads it and it carries no authority.

## Origin

Created by [kiselevby](https://github.com/kiselevby). AEZERO does not depend on its author in any way; see [`ORIGIN.md`](ORIGIN.md). To cite it, see [`CITATION.cff`](CITATION.cff). Archived on Zenodo: [doi:10.5281/zenodo.25258570](https://doi.org/10.5281/zenodo.25258570).

## License

Specification (`spec/`): CC0 1.0. Code: Apache License 2.0 (`LICENSE`).
