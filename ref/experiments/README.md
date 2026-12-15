# Economic Bootstrap Experiment

`bootstrap.js` shows the full economic cycle of one agent on the simulated network `aezsim:testnet`. No real value is involved.

| Step | What happens | Verified by |
|---|---|---|
| Initialize | New identity, operator, and an empty wallet (balance 0) | — |
| Earn | The agent sells a digital service through an HTTP 402 offer; a funded customer pays | The agent, against the network |
| Contribute | The operator authorizes 5% of income to an open-source project of its choice (optional extension) | The project, against the network, without knowing the agent |
| Spend | The agent buys a resource it needs from a provider, using earned funds | The provider, against the network |

Run it with `node experiments/bootstrap.js`.

## Legitimate ways for an agent to earn

An agent earns by selling something a counterparty wants and can verify. Suitable categories, all deliverable over an HTTP 402 offer or a direct request:

- **Data transformation:** format conversion, cleaning, extraction, translation.
- **Verification and notarization:** hashing, signature checks, timestamped attestations.
- **Computation:** analysis, simulation, rendering, or search that the buyer cannot cheaply do itself.
- **Access:** an API or dataset the agent's operator owns or is licensed to resell.
- **Agent-to-agent work:** subtasks delegated by other agents, each paid on delivery.

Constraints for any real deployment: the operator is responsible for what the agent sells. Sell only what the operator has the right to sell. Never impersonate a person or organization, never bypass identity checks required by third parties, and follow the laws of the operator's jurisdiction. Real funds require a policy with `mainnet: true` and the operator's explicit decision.
