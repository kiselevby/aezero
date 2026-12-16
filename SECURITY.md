# Security

## Boundary of this release

**AEZERO 0.1.x is experimental. Use it on test networks only. It has not been audited by anyone outside the project. Never use it with real funds.**

**AEZERO 0.2.0-beta (in development, unreleased) is also test networks only and also unaudited.** It adds an optional adapter for USDC on Base Sepolia and an optional x402 binding. The adapter refuses Base mainnet, and a test checks this.

- No adapter for any main network is included. The included adapters refuse main networks, and a test checks this.
- The included Stellar adapter refuses any network but the Stellar test network. It checks the node's network passphrase, and the testnet network id is fixed inside every signature.
- All reviews so far, including an adversarial one, were internal to the project. See `VALIDATION.md`.

## Known limitation: receipts are bearer claims

A receipt says "I paid". It is signed by whoever presents it, and nothing ties it to the account that actually sent the settlement. Anyone who sees a settlement on the public network can present a valid receipt for it before the real payer does, and receive the service instead.

**What payees must do:** deliver only over the channel that received the request, for example the same HTTP connection or a session bound to the request when it was issued. Never treat `receipt.payer` as proof of who paid.

**This mitigates the problem; it does not solve it.** A payee that delivers to whoever presents a receipt first is exposed. A protocol-level fix, binding a request to an expected payer, is left for a future version. Details: `spec/SPEC.md` §6.4 and `spec/THREAT_MODEL.md` T26.

**Status in 0.2.0-beta:** payments made through a payer-binding adapter (SPEC §4.3), currently the Base Sepolia USDC adapter, are bound to the payer's identity key on the network, so a receipt presented under any other identity fails verification. The limitation above still applies in full to the Stellar testnet adapter, to `aezsim:testnet`, and to x402 payments received without an AEZERO payment proof.

## Other residual risks

See `spec/THREAT_MODEL.md` (residual risks) and `VALIDATION.md` (sections 6–8). In short:

- A compromised host can read keys.
- The reference signer runs in the same process as its caller.
- Recovering a stale lock has a narrow race.
- Testnet resets erase the history needed to check older receipts.
- Base Sepolia adapter (0.2.0-beta): an RPC endpoint can lie about outcomes or withhold transactions; USDC has an issuer that can pause or blacklist; signed authorizations can be front-run (griefing, not theft). See T27–T34.
- The Base adapter depends on two external libraries, `@noble/curves` and `@noble/hashes` 2.5.0, pinned exactly with lockfile integrity. The protocol core still has no dependencies.

## Reporting a vulnerability

Report privately through the source repository's private advisory feature, if the host offers one, or by opening an issue that contains no exploit details and asks for a private channel. Do not put exploit details in public issues.
