# Base Sepolia runs (0.2.0-beta, unreleased)

Network: Base Sepolia, `eip155:84532`, chain id 84532. Test USDC `0x036CbD53842c5426634e7929541eC2318f3dCF7e`.
**Test assets only.** Test USDC came from the public Circle faucet. Test ETH came from the Superchain faucet through a separate, empty account created for testnets. No real funds were used. The project's support address took no part.

Run by the author on 2026-12-16 with `node ref/experiments/base-sepolia.js run`. Every check below reads the public chain through the RPC endpoint `https://sepolia.base.org`. Each transaction can be looked up in any Base Sepolia block explorer.

## Parties (test keys only)

| Party | Identity | Address |
|---|---|---|
| customer (the only party funded from outside) | `aez:ed25519:kOut3thrUqsSp52FBbvQp7nwEAo0oxOuibZZMiZ7k1s` | `0x3418AD9A1e1620b5d34c092A1c0B656C9fa727aC` |
| agent (starts with nothing and earns) | `aez:ed25519:HUIENlXRpf3CZ3RCl2-SYCJvxdIM24dSewOdqfndKQs` | `0x99420a1909eD90c56AE90d97c8cF9C9950ad5944` |
| provider | `aez:ed25519:L7mbhHvzcAq194kG2z2ppLINv2TsFZYVhS-jxDDUUi0` | `0x0C4aDCaD9aEC54C6483c5700d591A6Cb7DbA89AB` |
| test project (stands in for an open-source project) | `aez:ed25519:Y_ifP_6TlBYvnfDqixjgRi6Ok_sLcLOrRDdEq0PCF68` | `0x5e04e8603DA58B4F55612Eb238373bf1317F99af` |

## Run 2 (`run-2.json`): 15/15 checks passed

| Step | Transaction | Who paid the fee |
|---|---|---|
| The customer buys a service from the agent over x402. The agent settles. | `0x799209bb740396de1d39304d06a32155f199724bd4fed8f9dced3851b1d8e368` | agent: 514415046485 wei (about 0.0000005 ETH) |
| The agent buys a resource from the provider. The agent settles. | `0x0f7072e101914c2b1ba7eb88da5bef59713425377c748d6fdc7b712ad4b7cdfa` | agent |
| The agent makes a voluntary contribution (5% of income) to the test project | `0x14b7a47d9ec645019bb1f93ec3687514333f12c8abcac55a5deb68b19b682a92` | agent |

Checks:
- The income is bound to the customer's identity key.
- The receipt of an observer who saw the settlement on the chain, presented **before** the real payer, is rejected with `SETTLEMENT_NOT_FOUND` (T26).
- Replay and double settlement are rejected.
- A request paid once cannot be paid again.
- The provider verifies the payment and its binding to the agent.
- The project verifies the contribution with a fresh adapter.
- A payment over the limit is denied, and no transaction is sent.
- A request with a broken payee signature is refused.
- A real settlement cited for another request is rejected.
- The adapter refuses Base mainnet.
- No private key appears in the evidence.

The observer checks read raw transaction receipts and logs: the recipient, the amount, and that the EIP-3009 nonce equals `keccak256("aezero/1 eip3009 nonce" || request digest || payer key)`.

## Run 1 (`run-1.json`): 14/14 checks passed

This is the same cycle, done first. In this run the T26 check was tested only **after** payment, where replay protection rejects it. Run 2 added the check before the payer, which is the actual T26 scenario.

## Through the MCP server (`mcp-run-2.json`): 14/14 checks passed

The same parties, driven only through the local MCP server (`ref/experiments/mcp-base-sepolia.js`, one stdio server process per party, `AEZERO_BASE_SEPOLIA=1`). The only step outside MCP is the operator signing the contribution policy.

| Step | Transaction |
|---|---|
| The customer pays the agent over x402 (`x402_pay`). The agent settles (`x402_settle`) | `0x46c332ac1750c10d7aaa0d75b6ccbc6f969376de18b09e382d645b470467e5c0` |
| The agent buys from the provider (`payment_pay`). The provider verifies (`payment_verify`) | `0xec1b31f77485f3486c698861fc7e84d6e4e7b5d5b03c40752382147c938a20a7` |
| Voluntary contribution, 5% of the income (`contribution_apply`) | `0xb5db88be7bd0cd0f43f2ba353c3b020afafd3f9cc984dddb34747b81a22d48f7` |

`mcp-run-1.json` is an earlier attempt: 13/14. The contribution was skipped with `OVER_CONTRIBUTION_LIMIT`, because the cap the test operator signed was lower than the amount already contributed that day. The limit behaved as intended. The cap was raised for run 2.

## Not shown here

- Behaviour under real network congestion, chain reorganisations, or a lying RPC endpoint (T29, T31).
- Mainnet. The adapter refuses it, and nothing in this release is meant for real funds.
