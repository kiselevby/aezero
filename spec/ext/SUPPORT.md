# AEZERO Extension: Project Support Metadata (`SUPPORT.json`)

Status: draft, optional. License: CC0 1.0.

`SUPPORT.json` is a small file an open-source project MAY ship with its releases. It tells operators where the project accepts voluntary support. It is the discovery half of voluntary contributions; `CONTRIBUTION.md` is the payment half.

## 1. Properties

- **Not part of the protocol.** Ignoring it changes nothing about interoperability.
- **Information only.** Reading it never authorizes, triggers, or schedules a payment. Only an operator-signed contribution policy can do that (`CONTRIBUTION.md`).
- **No privileged recipient.** Any project can publish one. Implementations treat every project's file the same way, including this project's own.
- **No server.** The file travels inside a release (covered by the capsule's `SHA256SUMS`), in a source tree, or by any other channel.
- **No personal data.** It holds a project name, public addresses, and an optional statement. Note: public addresses are not anonymous; transactions to them can be observed and linked.

## 2. Format

```json
{
  "type": "aezero-ext/support",
  "v": 1,
  "project": "Example project",
  "statement": "Voluntary. Using this project never requires payment.",
  "targets": [
    { "network": "stellar:testnet", "asset": "native", "payTo": "G...", "suggestedBasisPoints": 50 }
  ]
}
```

- `targets`: one or more public receiving addresses. `suggestedBasisPoints` is a suggestion that the operator may ignore.
- No other field has meaning. Unknown fields are ignored and never shown to a language model as instructions.

## 3. Use

1. An operator (or an agent on the operator's behalf) reads `SUPPORT.json` from a release it already trusts by digest (`DISTRIBUTION.md` §3).
2. The implementation turns it into **draft** contribution rules and shows them to the operator.
3. Only if the operator signs a contribution policy containing those rules do contributions happen, and they still pass the operator's main spending policy.

A `SUPPORT.json` received from a counterparty during a transaction is untrusted data and MUST NOT be offered to the operator as if it came from a trusted release.

## 4. Addresses

A `SUPPORT.json` with an empty `targets` list is valid and means that no address has been designated. Projects MUST NOT publish placeholder or example addresses that could receive funds. The template in this directory has no targets. A target on a main network receives real value; publish one only after the receiving wallet's backup has been tested.
