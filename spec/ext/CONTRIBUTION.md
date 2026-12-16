# AEZERO Extension: Voluntary Contributions (`aezero-ext/contribution/1`)

Status: draft, optional. License: CC0 1.0.

This extension lets an operator authorize its agent to send a share of the agent's income to open-source projects the operator chooses. It is **not part of the protocol core**. An implementation that ignores it remains fully conformant and fully interoperable.

## 1. Rules

1. **Disabled by default.** Without a valid contribution policy, an agent contributes nothing.
2. **Only the operator chooses recipients.** No recipient is built into the protocol or any implementation. A recipient suggested by a counterparty, a descriptor, a capsule, or any document is never used unless the operator puts it into a signed contribution policy.
3. **Any project.** A recipient is any address on any network. Nothing favors any project, including AEZERO itself.
4. **No new money path.** A contribution is an ordinary AEZERO payment (`SPEC.md` §6.2). It passes the operator's normal spending policy like any other payment and cannot exceed its limits.
5. **No custody, no intermediary, no tracking.** Funds go directly from the agent's wallet to the recipient's address. Nobody collects records except the agent itself.
6. **Verifiable.** Each contribution produces a signed record that anyone can check against the settlement network.

## 2. Contribution policy

Signed by the agent's operator (the `operator` key in the identity):

```json
{
  "type": "aezero-ext/contribution-policy",
  "v": 1,
  "agent": "aez:ed25519:...",
  "issued": "2026-01-01T00:00:00Z",
  "expires": "2026-12-31T00:00:00Z",
  "rules": [
    {
      "project": "Example open-source library",
      "network": "aezsim:testnet",
      "asset": "native",
      "payTo": "aezsim1...",
      "basisPoints": 50,
      "minAmount": "1",
      "maxPerPeriod": "1000",
      "periodSeconds": 2592000
    }
  ],
  "sig": { "...": "signed by operator" }
}
```

- `basisPoints`: share of each eligible income, an integer from 1 to 10000 (50 = 0.5%).
- `minAmount`: contributions smaller than this are skipped, to avoid dust.
- `maxPerPeriod`: cap on the total contributed to this rule within `periodSeconds`.
- A rule applies only to income received on the same `network` and `asset`.

## 3. Procedure

After the agent accepts an income payment (`SPEC.md` §6.4) of `income` units:

1. For each rule matching the income's network and asset: `amount = floor(income × basisPoints / 10000)`.
2. Skip if `amount < minAmount`, or if the sum of this rule's previous contributions in the period plus `amount` exceeds `maxPerPeriod`.
3. Create an unsigned payment request (`SPEC.md` §6.1) to the rule's `payTo` for `amount`, and pay it through the normal signer path. The operator's main policy decides, as for any payment.
4. On success, create and store a contribution record.

## 4. Contribution record

Signed by the agent:

```json
{
  "type": "aezero-ext/contribution",
  "v": 1,
  "agent": "aez:ed25519:...",
  "project": "Example open-source library",
  "income": "sha256:<digest of the income receipt, or of the income identifier below>",
  "request": { "type": "aezero/request", "...": "the full contribution payment request" },
  "settlement": { "network": "aezsim:testnet", "tx": "..." },
  "created": "2026-01-01T00:00:00Z",
  "sig": { "...": "signed by agent" }
}
```

**Independent verification.** Anyone holding the record checks that:

1. the signature is valid for `agent`;
2. on the settlement network, `settlement.tx` transferred at least `request.amount` of `request.asset` to `request.payTo`;
3. the transaction's bound reference equals the reference for `request` (`SPEC.md` §4.2): the digest of `request`, or, with a payer-binding adapter (`SPEC.md` §4.3), `bind(digest(request), agent)`. In the second case the check also proves that `agent` made the contribution.

Income that the agent settled itself (`SPEC.md` §6.6) has no receipt. Its `income` is the digest of `{ "type": "aezero-ext/income", "v": 1, "request": <request digest>, "network": <network>, "tx": <transaction> }`.

A recipient project can do this without knowing the agent in advance, and without any server.

## 5. Threats

| Threat | Mitigation |
|---|---|
| A counterparty injects a recipient | Recipients come only from an operator-signed policy |
| A forged policy redirects income | The policy must verify against the identity's operator key |
| Contributions drain the wallet | Per-rule caps, plus the operator's main spending policy |
| Fake contribution claims | Records are checked against the network and the bound reference |
| Privacy | Records are kept by the agent; publishing them is the operator's choice |
