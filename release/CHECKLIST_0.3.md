# Release checklist — AEZERO 0.3.0-beta.0 (pre-release, test networks only)

**Published 2026-12-16** (section D). Every step marked **Owner** needs the owner's explicit approval and the owner's own accounts and credentials. Mainnet stays disabled.

## A. Prepared and verified locally

| # | Item | Status |
|---|---|---|
| A1 | `SPEC_ISSUES.md` of both implementations triaged: material items resolved in `SPEC.md`, the rest documented | Done |
| A2 | Spec, schemas, vectors and implementations agree: Node.js 127/127; Python 61 tests, interop 18/18; Swift 185 + 112, interop 15/15; 27/27 negative vectors in all three; `vectors.json` regenerates byte-identical; EVM cross-checks 7/7 and 352/352 | Done |
| A3 | Compatibility with 0.2.0-beta.0: no migration of identities, mandates, ledgers or receipts; operator actions listed in `RELEASE_NOTES_0.3.md` | Done |
| A4 | Base Sepolia live 15/15; x402 offline 5/5, live without the public facilitator | Done |
| A5 | OS status stated: Linux tested, macOS experimental, Windows test networks only; protocol OS-independent | Done |
| A6 | Description centred on delegating financial authority: `README.md`, `ref/package.json`, `server.json`, `pyproject.toml`, `CITATION.cff`, `.zenodo.json` | Done |
| A7 | Versions: npm and MCP Registry `0.3.0-beta.0`; PyPI `0.3.0b0` | Done |
| A8 | Warnings kept: test networks only, not audited, no adversarial isolation test, never real funds; published 0.1.1 and 0.2.0-beta.0 descriptions unchanged | Done |
| A9 | Artifacts reproducible: two builds give the same SHA-256 for capsule, review archive and npm tarball (`release/build-artifacts.sh`); the Python wheel builds byte-identically with `SOURCE_DATE_EPOCH` | Done |
| A10 | No secret, private path or author's personal data in tracked files or in the npm tarball | Done |

Hashes from the commit being released are written by `sh release/build-artifacts.sh <dir>` into `<dir>/SHA256SUMS`. Rebuild on the exact release commit; hashes from any earlier commit do not apply.

## B. Publication (each step: Owner)

1. **Final commit.** Re-run A2 and A9 on the release commit. Record `SHA256SUMS`.
2. **GitHub.** Push branch `v0.3`, merge into `main`, tag `v0.3.0-beta.0`. Create a **pre-release** (not "latest") with `RELEASE_NOTES_0.3.md` as its text. Attach the capsule, review archive, npm tarball, wheel and `SHA256SUMS`.
3. **npm.** `cd ref && npm publish --tag beta`. `latest` stays 0.1.1. Check that `npm view aezero dist-tags` shows `beta: 0.3.0-beta.0`, and that the published tarball's SHA-256 matches `SHA256SUMS`.
4. **PyPI.** Upload the wheel (and an sdist, if built) for `0.3.0b0`. A pre-release version is not installed by plain `pip install aezero`; 0.1.1 stays the default.
5. **MCP Registry.** Publish `release/mcp-registry/server.json` (`io.github.kiselevby/aezero`, `0.3.0-beta.0`) after the npm package is live.
6. **Zenodo.** New version of the existing record from the GitHub release, with metadata from `.zenodo.json`. Afterwards, add the new version DOI to `CITATION.cff` in a follow-up commit.
7. **After publishing.** Install from each registry in a clean directory, run `aezero authority` with `AEZERO_SIGNER=local`, and check that the shown version and the warnings are correct.

## C. Not part of this release (stated in the notes)

- Independent security audit; adversarial test of the isolation boundary.
- Validation of the macOS installer.
- Any main network, real funds, or connection to the project support wallet.
- New features.

## D. Publication record (2026-12-16)

| Channel | Result | Check |
|---|---|---|
| GitHub | pre-release `v0.3.0-beta.0` on `5fdd4fd`; earlier tags and releases unchanged | assets re-downloaded; all four match `SHA256SUMS` |
| npm | `aezero@0.3.0-beta.0`, tag `beta`; `latest` stays 0.1.1 | registry tarball SHA-256 equals `SHA256SUMS`; clean install runs |
| PyPI | `aezero 0.3.0b0` (pre-release); plain `pip install aezero` still gives 0.1.1 | PyPI SHA-256 equals `SHA256SUMS`; clean install runs |
| MCP Registry | `io.github.kiselevby/aezero` 0.3.0-beta.0, active, latest | published with `mcp-publisher` 1.8.33, checksum and Sigstore signature checked |
| Zenodo | version DOI 10.5281/zenodo.25305155; concept DOI 10.5281/zenodo.25258570 | resolves |
| Software Heritage | save request 2770070 succeeded | — |

After this release the core is frozen. Development resumes only on: a vulnerability, independent developer feedback, a real integration, a compatibility or performance problem, or an opportunity for an independent audit.
