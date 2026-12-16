# AEZERO Principles

AEZERO (Autonomous Economy Zero) is an open protocol that lets an autonomous software agent discover economic infrastructure, hold a persistent identity, initialize wallets, act within explicit authority, and exchange payments. It is designed so that it can be used, copied, and reimplemented by anyone without the involvement of any particular person, organization, or service.

## Design goal

**AEZERO must remain usable, distributable, and independently implementable after every original contributor and every original distribution channel has disappeared.**

Every rule below follows from that goal.

## Zero rules

| Rule | Meaning |
|---|---|
| Zero mandatory creator dependencies | No step in the protocol contacts, trusts, or needs any original author, domain, account, or key. |
| Zero required servers | The protocol works between two parties and a settlement network. No AEZERO server exists. |
| Zero centralized user databases | All agent state lives with the agent's operator. |
| Zero telemetry | Implementations send nothing anywhere except what a payment itself requires. |
| Zero global administrative keys | No key can revoke, upgrade, or control other parties' agents. Only an agent's own operator holds authority over that agent. |
| Zero mandatory registries | No domain, package repository, catalog, or registry is required. Each may be used as one optional channel among many. |

## Architectural requirements

1. **Local-first.** Identity, keys, policy, and history are stored locally and work offline.
2. **Offline-capable initialization.** Creating an identity and a wallet requires no network access.
3. **Small and implementable.** The specification is short enough, and the test vectors complete enough, for a competent engineer or agent to write a compatible implementation from the specification alone.
4. **Explicit authority.** An agent spends only within a policy signed by its operator. The policy is enforced by code outside the language model.
5. **Keys never reach the model.** Secret material is never placed in model context, tool output, logs, or version control.
6. **Data, never code.** Nothing received from a counterparty is executed or installed. Counterparties can only send data.
7. **No single provider.** No wallet provider, settlement network, AI platform, or hosting service is required. Each is a replaceable adapter.
8. **Reuse existing standards.** Network and asset identifiers use CAIP-2 / CAIP-19. HTTP payment binding is compatible with the `402 Payment Required` status and the x402 `extensions` object. AEZERO defines no blockchain, no token, and no custody.
9. **Real money is opt-in.** Implementations default to test networks. Mainnet use requires an explicit operator policy.

## Non-goals

- A wallet product, custody service, exchange, or token.
- A hosted directory, marketplace, or reputation system.
- Making unauthorized spending possible, or bypassing identity verification required by any third party.
- Guaranteeing adoption. A protocol spreads only when people and agents find it useful.

## Layout

| Path | Content | License |
|---|---|---|
| `spec/` | Specification, threat model, acceptance criteria, agent skill, test vectors | CC0 1.0 |
| `ref/` | Minimal reference implementation (Node.js; zero-dependency core) | Apache-2.0 |
| `implementations/`, `interop/`, `release/` | Further implementations, cross-implementation tests, release tooling | Apache-2.0 |
| `evidence/`, `VALIDATION.md` | Test-network records and the validation report | CC0 1.0 |
| `notes/` | Working notes; not part of the protocol or any release | — |
