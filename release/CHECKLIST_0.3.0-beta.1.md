# Release checklist — AEZERO 0.3.0-beta.1 (pre-release, test networks only)

**Published on 2027-01-01** with the owner's approval; the record is in section C. Mainnet stays disabled.

## A. Prepared and verified locally

| # | Item | Status |
|---|---|---|
| A1 | Versions: npm and MCP Registry `0.3.0-beta.1`; PyPI `0.3.0b1`; `CITATION.cff` | Done |
| A2 | Suites: Node.js 158/158; Python 61, interop 18/18; Swift 187 + 113, interop 15/15; 28/28 negative vectors; `vectors.json` regenerates byte-identical; EVM cross-checks 7/7 and 352/352; x402 offline 5/5 | Done |
| A3 | Homes of 0.2.0-beta.0 and 0.3.0-beta.0 work with this version (`ref/experiments/compat-0.2.mjs`) | Done |
| A4 | The extracted capsule runs its own tests, its command-line tool and its MCP server | Done |
| A5 | Live runs on Base Sepolia, the Stellar testnet and with the x402 SDK, faults included (`evidence/v0.3.0-beta.1/`) | Done |
| A6 | Isolation tests and a repeated installation in a disposable VM | Done on 2027-01-01, after publication (`evidence/v0.3.0-beta.1/isolation-vm/`) |

Artifacts: `sh release/build-artifacts.sh <dir>` on the release commit, and the wheel with `SOURCE_DATE_EPOCH=$(git log -1 --format=%ct) python3 -m pip wheel implementations/python --no-deps --no-build-isolation -w <dir>`. Two builds must give the same SHA-256.

## B. Publication (each step: Owner)

The commits describe the defects of 0.3.0-beta.0. Do steps 1–4 in one sitting, and do not push the branch earlier.

1. **Date.** If the release day is not 2027-01-01, change `date-released` in `CITATION.cff`, commit, and rebuild.
2. **npm.** `npm publish <dir>/aezero-0.3.0-beta.1.tgz --tag beta --access public`. `latest` stays 0.1.1.
3. **PyPI.** Upload the wheel `aezero-0.3.0b1-py3-none-any.whl`.
4. **GitHub.** Push the release commit to `v0.3` and `main`, tag `v0.3.0-beta.1`, and create a **pre-release** (not "latest") with `release/NOTES_0.3.0-beta.1.md` as its text. Attach the capsule, review archive, npm tarball, wheel and `SHA256SUMS`. This also creates the Zenodo version.
5. **MCP Registry.** Publish `release/mcp-registry/server.json` after the npm package is live.
6. **Withdraw 0.3.0-beta.0.** `npm deprecate aezero@0.3.0-beta.0 "Security defects; use 0.3.0-beta.1"`; yank `0.3.0b0` on PyPI; decide about npm 0.1.1 (`latest`) and 0.2.0-beta.0, which have finding 12 too (Python 0.1.1 does not), and 0.2.0-beta.0 also 13; add a warning to the GitHub release of 0.3.0-beta.0. Optional: a GitHub security advisory.
7. **After publishing.** Compare the SHA-256 of every published file with `SHA256SUMS`, install from each registry in a clean directory, and add the version DOI to `CITATION.cff`.

## C. Publication record (2027-01-01)

| Channel | Result | Check |
|---|---|---|
| npm | `aezero@0.3.0-beta.1`, tag `beta`; `latest` stays 0.1.1 | registry integrity (SHA-512) equals the local tarball; clean install starts the command-line tool and the MCP server |
| PyPI | `aezero 0.3.0b1` (pre-release) | PyPI SHA-256 equals `SHA256SUMS`; clean install imports and starts `aezero-py` |
| GitHub | pre-release `v0.3.0-beta.1` on `f3223f7`; earlier tags unchanged | assets re-downloaded; all four match `SHA256SUMS` |
| MCP Registry | `io.github.kiselevby/aezero` 0.3.0-beta.1, active, latest | published with `mcp-publisher` 1.8.67, checksum checked |
| Zenodo | version DOI 10.5281/zenodo.25866185; concept DOI 10.5281/zenodo.25258570 | listed by the Zenodo API |
| Earlier versions | npm 0.1.1, 0.2.0-beta.0 and 0.3.0-beta.0 deprecated; PyPI 0.3.0b0 yanked; warning added to the GitHub release of 0.3.0-beta.0. Nothing was deleted | read back from the registries |

A6 was done after publication, with the package from the npm registry. Found, not fixed in this version: the installer fails from a project-local `npm install` (it expects `@noble` inside the package directory), and running it again with `--yes` replaces the operator's mandate with the default one. Both are fixed in the repository after this release (`evidence/installer-fix/`); no published version contains the fixes.
