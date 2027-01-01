# Security

## Boundary of this release

**AEZERO 0.1.x is experimental. Use it on test networks only. It has not been audited by anyone outside the project. Never use it with real funds.**

**AEZERO 0.2.0-beta (pre-release 0.2.0-beta.0) is also test networks only and also unaudited.** It adds an optional adapter for USDC on Base Sepolia and an optional x402 binding. The adapter refuses Base mainnet, and a test checks this.

**AEZERO 0.3.0-beta (pre-releases 0.3.0-beta.0 and 0.3.0-beta.1) is also test networks only and also unaudited.** Use 0.3.0-beta.1: 0.3.0-beta.0 has known defects that can exceed the mandate, pay twice, or mislead the operator (`VALIDATION.md`, "Fixes in 0.3.0-beta.1"). It adds an isolated signer: keys, ledger and mandate are held by a separate system account that the agent cannot read or write, and the agent reaches it through one entry (`spec/SPEC.md` 3.6, `ref/signer/README.md`). This isolation was checked only by an internal access audit and regression tests in a disposable Linux VM. It has had no independent review and no adversarial test. Only Linux was tested; the macOS installer is experimental. Main networks stay refused until, at least, an independent review of the signer isolation.

- No adapter for any main network is included. The included adapters refuse main networks, and a test checks this.
- The included Stellar adapter refuses any network but the Stellar test network. It checks the node's network passphrase, and the testnet network id is fixed inside every signature.
- All reviews so far, including an adversarial one, were internal to the project. See `VALIDATION.md`.

## Known limitation: receipts are bearer claims

A receipt says "I paid". It is signed by whoever presents it, and nothing ties it to the account that actually sent the settlement. Anyone who sees a settlement on the public network can present a valid receipt for it before the real payer does, and receive the service instead.

**What payees must do:** deliver only over the channel that received the request, for example the same HTTP connection or a session bound to the request when it was issued. Never treat `receipt.payer` as proof of who paid.

**This mitigates the problem; it does not solve it.** A payee that delivers to whoever presents a receipt first is exposed. A protocol-level fix, binding a request to an expected payer, is left for a future version. Details: `spec/SPEC.md` §6.4 and `spec/THREAT_MODEL.md` T26.

**Status in 0.2.0-beta:** payments made through a payer-binding adapter (SPEC §4.3), currently the Base Sepolia USDC adapter, are bound to the payer's identity key on the network, so a receipt presented under any other identity fails verification. The limitation above still applies in full to the Stellar testnet adapter, to `aezsim:testnet`, and to x402 payments received without an AEZERO payment proof.

## Known limitation: payments without a receipt

A payee that accepts plain x402 payments (no AEZERO receipt) cannot tell who presents an authorization. It refuses one that the network has already applied. It cannot recognise one copied from a transaction that is still pending. A payee that needs that protection accepts only payments with a receipt (`allowUnbound: false`).

## Other residual risks

See `spec/THREAT_MODEL.md` (residual risks) and `VALIDATION.md` (sections 6–8). In short:

- A compromised host can read keys.
- The reference signer runs in the same process as its caller. This holds for 0.1.x, 0.2.0-beta, and the local mode of 0.3 (`AEZERO_SIGNER=local`). The isolated signer of 0.3 runs under its own account; it is reported as `verified` only for an agent under a standard account, and an agent with administrator rights defeats it.
- 0.3 isolated signer: `sudo` resolves the host's name on every call, so broken name resolution slows every payment (it still fails safe). See `VALIDATION.md`, "Draft 0.3", for the remaining risks.
- Before 0.3.0-beta.1, recovering a stale lock had a race that could let parallel payments exceed the period limit. This affects 0.1.x and 0.2.0-beta as well.
- Testnet resets erase the history needed to check older receipts.
- Base Sepolia adapter (0.2.0-beta): an RPC endpoint can lie about outcomes or withhold transactions; USDC has an issuer that can pause or blacklist; signed authorizations can be front-run (griefing, not theft). See T27–T34.
- The Base adapter depends on two external libraries, `@noble/curves` and `@noble/hashes` 2.5.0, pinned exactly with lockfile integrity. The protocol core still has no dependencies.

## Reporting a vulnerability

Report privately through the source repository's private advisory feature, if the host offers one, or by opening an issue that contains no exploit details and asks for a private channel. Do not put exploit details in public issues.
