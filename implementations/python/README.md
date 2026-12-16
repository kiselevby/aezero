# aezero/1 — Python implementation

An implementation of `aezero/1` (draft 0.3) written from the specification bundle alone, without access to the reference implementation. It supports the simulated network `aezsim:testnet` only.

The signer is local and not isolated (SPEC 3.6): it runs in the caller's account, reports `isolation: "unverified"` (`aezero_cli.py status`), and refuses every mainnet network whatever the mandate says.

> Experimental. Test networks only. Not audited. Never use with real funds.

Requirements: Python ≥ 3.10 and the `cryptography` package (for Ed25519).

```sh
python3 -m unittest discover -s tests     # uses ../../spec/vectors.json, or $AEZERO_SPEC
python3 aezero_cli.py --help
```

`SPEC_ISSUES.md` lists the specification gaps found while implementing and the choices made.
