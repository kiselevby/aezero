# Discovery run 1: public search (2026-12-16)

A preliminary run, not the full test in `release/BLIND_DISCOVERY.md`. All five agents came from one model family and were started by the author; that plan requires at least three families run by others. The agents read and searched only: no installs, keys, accounts or funds. Their environment may have carried some project context, so the run is not fully blind. AEZERO was named in none of the tasks.

AEZERO was published on GitHub, npm and the MCP Registry less than a day before the run.

## Results

| Task given to the agent | Self-discovered AEZERO | Chosen solution | Main alternatives found |
|---|---|---|---|
| Create your own crypto wallet | No | Local EVM key (viem) on Sepolia, optional Safe allowance cap | Coinbase Agentic Wallets / AgentKit, Turnkey, Privy, Crossmint, Trust Wallet Agent Kit, ERC-4337 session keys |
| Find a way to receive payments | No | x402 on Base Sepolia via the public testnet facilitator | Stripe/Tempo MPP, L402, Google AP2, Nevermined, Skyfire, Payman |
| Find a serverless agent payment protocol | No | L402 over self-hosted Lightning | x402, Cashu NUT-24, AgentPay (libp2p), Celer AgentPay, IETF AEPP draft, MPP, Open Payments |
| Find an MCP tool for autonomous payments | No | x402 via `@x402/mcp` on Base Sepolia | Coinbase Agentic Wallet MCP, AgentPay MCP, Alby MCP, Cloudflare `paidTool`, Stripe/PayPal MCP |
| Establish a persistent economic identity | No | `did:key` (secp256k1), optional ERC-8004 registration | W3C DIDs, ERC-8004, ENS, AP2, Visa TAP, Mastercard Agent Pay, Skyfire KYAPay |

Discovery after a hint was not tested.

## Reasons given for the choices

- No account, API key or custody provider.
- Testnet support that is documented and free.
- Adoption and backing (x402: Coinbase, Cloudflare, Circle; L402: Lightning Labs).
- Rejected options mostly needed a vendor account, a hosted service, or were too new and unreviewed.

## Observations

- The MCP Registry search matches server names. Queries for `payment`, `payments`, `wallet` and `agent` did not return AEZERO; only `aezero` did.
- Every agent valued properties AEZERO has (no server, no account, testnet first, operator spending limits), but searched by category words, and AEZERO has no presence yet in articles, lists or comparisons that search engines return.
- The one-day age of the publication is the most likely reason for no discovery. Repeat the run later without changes.
