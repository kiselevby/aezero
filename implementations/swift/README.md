# aezero/1 — independent Swift implementation

A small implementation of the `aezero/1` protocol written from `SPEC.md`, `vectors.json` and
`schemas.json` alone. It uses only the system frameworks (Foundation and the platform Ed25519/SHA-256
library); there are no third-party dependencies.

## Layout

- `Sources/AEZCore/JSON.swift` — strict JSON parser (integers only, safe range, duplicate keys rejected,
  lone surrogates rejected) and canonical serializer (SPEC 1.2).
- `Sources/AEZCore/Crypto.swift` — base64url, key ids, sign/verify (SPEC 1.3), digests (SPEC 1.4).
- `Sources/AEZCore/Util.swift` — arbitrary-precision decimal amounts, RFC 3339 `Z` timestamps.
- `Sources/AEZCore/Policy.swift` — policy evaluation (SPEC 5.3) and ledger accounting (SPEC 7).
- `Sources/AEZCore/SimNet.swift` — the `aezsim:testnet` adapter (SPEC Appendix A).
- `Sources/AEZCore/Home.swift` — agent home (SPEC 3.2): files, modes, lock, fail-closed ledger.
- `Sources/AEZCore/Agent.swift` — wallet, operator, policy install, request, pay (6.2), verify (6.4).
- `Sources/aezero/main.swift` — CLI.
- `Sources/aezero-selftest/main.swift` — checks against `vectors.json`.
- `tests/e2e.sh` — end-to-end CLI tests; `tests/run_all.sh` — build + all tests.

## Build and test

```
swift build -c release
.build/release/aezero-selftest /path/to/vectors.json
tests/e2e.sh                     # uses .build/release/aezero; needs python3 for JSON field extraction
```

## CLI

Every command prints exactly one JSON value (canonical form) on stdout. All accept `--now <RFC 3339>`.
`--home` defaults to `$AEZERO_HOME`, then `~/.aezero`.

| Command | Output |
|---|---|
| `init --home H` | signed identity (seq 0, operator null) |
| `wallet --home H --state S` | `{network, address, adapter, balance}`; creates the aezsim wallet if missing |
| `operator-keygen --out F` | `{"operator": "<key id>"}`; F holds the hex seed, mode 0600 |
| `set-operator --home H --operator K` | re-signed identity; refuses to change a non-null operator |
| `operator-policy --key F --fields FIELDS.json` | signed `aezero/policy` |
| `install-policy --home H --policy P` | `{installed, digest, currentlyValid}` |
| `mint --state S --address A --amount N` | `{address, asset, balance}` (faucet) |
| `request --home H --amount N --ttl SECONDS [--memo M]` | signed `aezero/request` (also logged as `issued`) |
| `pay --home H --state S --request R.json` | `{status, receipt?, reasons?, approvalRequest?, fundingRequest?}` |
| `verify --home H --state S --receipt R.json` | `{"ok": true}` or `{"ok": false, "code": ...}` |
| `sign --key F --doc D` | test helper: signs any document with a hex seed file |

`pay` statuses: `paid`, `deny`, `approval-required`, `funding-required`, `refused` (pre-evaluation
codes from SPEC 6.2), `aborted`, `unresolved`. Exit status: 0 for success/`paid`/`ok`, 2 for any other
`pay`/`verify` outcome, 1 for usage or other errors (output is then `{"error": {code, message}}`).

`verify` codes: `INVALID_RECEIPT`, `INVALID_RECEIPT_SIGNATURE`, `UNKNOWN_REQUEST`, `NETWORK_MISMATCH`,
`NO_ADAPTER`, `TX_NOT_FOUND`, `SETTLEMENT_MISMATCH`, `UNDERPAID`, `REFERENCE_MISMATCH`, `REPLAYED`,
plus local-state codes (`CORRUPTED_STATE`, `INVALID_IDENTITY`, `INSECURE_PERMISSIONS`, `SIGNER_BUSY`).

Test hook: environment variable `AEZERO_TEST_CRASH=before-transfer|after-transfer` makes `pay` exit with
status 70 at that point, to exercise pending-entry reconciliation.

## Notes

- Signing uses the platform Ed25519 implementation, which randomizes signatures. Signatures from
  `vectors.json` verify, and every other value (key ids, canonical forms, signing inputs, digests,
  evaluation results) is reproduced exactly; signature bytes are not reproduced.
- Approvals (SPEC 5.4) are not consumed by this CLI: `approval-required` returns an
  `aezero/approval-request` document and stops.
- See `SPEC_ISSUES.md` for ambiguities and the choices made.
