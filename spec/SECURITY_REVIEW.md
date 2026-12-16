# AEZERO Independent Security Review Checklist

License: CC0 1.0. For reviewers who did not write the specification or the reference implementation. Record a finding, or "checked, no finding", for every item. Do not mark a section complete from documentation alone: read the code and run the tests.

## 1. Specification

- [ ] Every document type has an unambiguous signer (`SPEC.md` 1.3) and verifiers check it.
- [ ] The signature input excludes only `sig`; unknown fields are covered.
- [ ] Canonical form is unambiguous for every allowed value (compare with RFC 8785).
- [ ] The evaluation order (3.3) cannot be bypassed by any intent, terms, or approval content; fees (3.2, 3.5) cannot be used to spend beyond the mandate.
- [ ] Every negative vector in `vectors.json` is rejected, and no other malformed input you construct is accepted.
- [ ] An approval cannot be reused, transferred to another intent, or used to override `deny`.
- [ ] Payee verification (4.6) cannot be satisfied by a receipt without a real, bound, sufficient settlement.
- [ ] Atomicity requirements (3.5, 4.4, 4.6) close every double-spend and replay window you can construct.
- [ ] Fail-closed rules (3.5) cover every local file an attacker could truncate or corrupt.
- [ ] Signer isolation requirements I1–I7 (3.6) hold against an agent that runs arbitrary code under its own account (`THREAT_MODEL.md` T39–T51), and isolation is reported as `verified` only when they are checked.
- [ ] Counterparty data never adds trust (1.7, `DISTRIBUTION.md`).
- [ ] No mechanism gives any party authority over another operator's agent (no global keys).

## 2. Reference implementation

- [ ] Core (`src/`, `signer/`, `mcp/`, `ext/`) has zero dependencies; only `node:` built-ins.
- [ ] The isolated signer (`signer/`): the installer, the single entry, the sudo rule, file ownership and modes, and `checkIsolation` match 3.6; the agent cannot reach the signer's state, code, operator key or another entry.
- [ ] No network code in `ref/src/` outside adapters; adapters use only operator-configured endpoints.
- [ ] Secret files: created with mode 0600 in a 0700 directory; never overwritten; refused if permissive.
- [ ] No secret material in return values, errors, logs, ledgers, public files, or CLI output.
- [ ] `Signer` methods return public data only; nothing exposes `privateKey` or seeds.
- [ ] Lock acquisition, stale-lock recovery, and timeouts cannot be abused to run two payments at once.
- [ ] `pending` is written before every transfer; `reconcile` never aborts a transfer whose outcome is unknown.
- [ ] All amount arithmetic uses arbitrary-precision integers.
- [ ] Untrusted input passes through `parse()` before use; signatures and digests use the raw document.
- [ ] Time comparisons use the injected clock consistently; expiry edges behave as specified.

## 3. Adapters

- [ ] Every transfer binds the request digest as an on-network reference.
- [ ] `confirm` reads the network, never data supplied by the payer.
- [ ] `settled: false` is reported only when no transfer can have happened.
- [ ] `lookupIsFinal` is true only for networks where absence is provable.
- [ ] Testnet or mainnet classification is correct; unknown means mainnet.

## 4. Distribution

- [ ] The capsule rebuilds byte-identically from the source tree.
- [ ] `SHA256SUMS` covers every file, including `MANIFEST.json`.
- [ ] Documentation clearly separates integrity from authenticity.
- [ ] License texts are complete.
- [ ] No file, path, or archive metadata contains private data: personal e-mail addresses, local paths, credentials.

## 5. Tests

- [ ] All automated acceptance tests pass on a clean machine without network access.
- [ ] Each test labeled [auto] in `ACCEPTANCE.md` actually asserts what the label claims.
- [ ] A second, independent implementation interoperates (payer and payee in both directions).
