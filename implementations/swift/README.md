# aezero/1 — independent Swift implementation

A small implementation of the `aezero/1` protocol written from `SPEC.md`, `vectors.json` and
`schemas.json` alone. It uses only the system frameworks (Foundation and the platform Ed25519/SHA-256
library); there are no third-party dependencies.

## Layout

Targets `aezero/1`, specification draft 0.3.

- `Sources/AEZCore/JSON.swift` — strict JSON parser (integers only, safe range, duplicate keys rejected,
  lone surrogates rejected) and canonical serializer (SPEC 1.1, 1.2).
- `Sources/AEZCore/Schema.swift` — field validation for every document type (`schemas.json`); patterns are
  full-string matches, checked without a regular-expression engine.
- `Sources/AEZCore/Crypto.swift` — strict base64url, key ids, verification with `S < L` and canonical public
  keys (SPEC 1.3), digests (SPEC 1.4).
- `Sources/AEZCore/Ed25519.swift` — deterministic RFC 8032 signing, so signatures reproduce the vectors.
- `Sources/AEZCore/Util.swift` — arbitrary-precision decimal amounts, `YYYY-MM-DDTHH:MM:SSZ` timestamps.
- `Sources/AEZCore/Policy.swift` — mandate evaluation (SPEC 3.3), ledger accounting with fees (SPEC 3.5),
  the fee rule (SPEC 3.2).
- `Sources/AEZCore/SimNet.swift` — the `aezsim:testnet` adapter (SPEC Appendix B).
- `Sources/AEZCore/Home.swift` — signer state: files, modes, lock, fail-closed ledger, clock check.
- `Sources/AEZCore/Agent.swift` — wallet, operator, mandate install, operator requests, payment terms,
  pay (4.4), verify (4.6), status.
- `Sources/aezero/main.swift` — CLI.
- `Sources/aezero-selftest/main.swift` — checks against `vectors.json`, positive and negative.
- `tests/e2e.sh` — offline end-to-end CLI tests; `tests/run_all.sh` — build + all tests.

## Build and test

```
swift build -c release
tests/run_all.sh                 # defaults to ../../spec/vectors.json; needs python3 for JSON field extraction
```

## Isolation

This is a local, unisolated signer: it runs in the caller's own operating-system account, keeps its state
in a directory that account can write, and accepts `--now` for tests. It cannot hold the properties of
SPEC 3.6, so it always reports `isolation: "unverified"` (`status` command), and evaluation refuses every
network classified `mainnet` whatever the mandate says. Use it with test assets only. The only network it
has an adapter for is `aezsim:testnet`.

## CLI

Every command prints exactly one JSON value (canonical form) on stdout. All accept `--now <time>`.
`--home` defaults to `$AEZERO_HOME`, then `~/.aezero`.

| Command | Output |
|---|---|
| `init --home H` | signed identity (seq 0, operator null) |
| `status --home H` | `{id, operator, isolation, isolationChecks, networks, mandate, ...}` |
| `wallet --home H --state S` | `{network, address, adapter, balance}`; creates the aezsim wallet if missing |
| `operator-keygen --out F` | `{"operator": "<key id>"}`; F holds the hex seed, mode 0600 |
| `set-operator --home H --operator K` | re-signed identity; refuses to change a non-null operator |
| `operator-policy --key F --fields FIELDS.json` | signed `aezero/policy` |
| `install-policy --home H --policy P` | `{installed, digest, currentlyValid}`; `STALE_MANDATE` unless current and newer |
| `mandate-request --home H --fields FIELDS.json` | `aezero/operator-request` of kind `mandate` |
| `mint --state S --address A --amount N` | `{address, asset, balance}` (faucet) |
| `request --home H --amount N --ttl SECONDS [--memo M]` | signed `aezero/request` (also logged as `issued`) |
| `pay --home H --state S --request R.json` | `{status, receipt?, reasons?, intent?, operatorRequest?}` |
| `verify --home H --state S --receipt R.json` | `{ok: true, bound, request, tx}` or `{ok: false, code, detail}` |
| `check --doc D [--type T] [--operator K]` | `{ok: true, type, digest}` or `{ok: false, stage: parse\|signature}` |
| `sign --key F --doc D` | test helper: signs any document with a hex seed file |

`pay` takes a plain `aezero/request` document (the AEZERO 402 body of draft 0.2 is no longer accepted).
Statuses: `paid`, `deny`, `approval-required` (with the signed `intent` and an operator request of kind
`approval`), `funding-required` (operator request of kind `funding`, amount = shortfall), `refused`
(codes of the SPEC 4.4 table, in its order), `aborted`, `unresolved`. Exit status: 0 for success/`paid`/`ok`,
2 for any other `pay`/`verify`/`check` outcome, 1 for usage or other errors (output `{"error": {code, message}}`).

`verify` codes are those of SPEC 4.6 (`INVALID_RECEIPT`, `UNKNOWN_REQUEST`, `NOT_SETTLED`, `WRONG_REFERENCE`,
`REPLAY`) plus `NO_ADAPTER` and local-state codes (`SIGNER_BUSY`, `CORRUPTED_STATE`, `INVALID_IDENTITY`,
`INSECURE_STATE`, `CLOCK_ROLLBACK`); `detail` names the failed check. Payments on `aezsim:testnet` are
anonymous (`bound: false`): the receipt's `payer` is not proof of who paid.

Test hook: environment variable `AEZERO_TEST_CRASH=before-transfer|after-transfer` makes `pay` exit with
status 70 at that point, to exercise pending-entry reconciliation.

## Notes

- Signatures are produced by an RFC 8032 implementation in this package and checked with the platform
  verifier before use; they reproduce `vectors.json` byte for byte. That signer is not constant time.
- Approvals (SPEC 3.4) are not consumed by this CLI: `approval-required` returns an operator request and stops.
- No network fees exist on `aezsim:testnet`; ledger `payment` and `received` entries record a zero fee, and
  the fee rule of SPEC 3.2 is exercised by the self-test.
- See `SPEC_ISSUES.md` for ambiguities and the choices made.
