# Publication Sequence and Checklist — AEZERO v0.1.0 (experimental)

Level 1 source hosting is done for v0.1.0: https://github.com/kiselevby/aezero. The remaining channels are not published yet.

## 0. Rules for every channel

- **No channel is a runtime dependency.** The software never contacts any repository, registry, or mirror (enforced for the core by `ref/test/disappearance.test.js`).
- **Same bytes everywhere.** Every channel carries the same capsule (same SHA-256). Every release note states its digest.
- **Authorship:** public, as `kiselevby` (`ORIGIN.md`, `CITATION.cff`). Commits use the account's no-reply address and UTC dates. Never include: personal e-mail addresses, other companies or products, or the tools used during development.
- **Truthful status.** Every release note states: *experimental, test networks only, not audited, never use with real funds; receipts are bearer claims (see SECURITY.md).*
- **Integrity is not authenticity** (`spec/DISTRIBUTION.md`). The optional provenance statement shows the author key's holder vouched for the bytes. It does not show the bytes are safe.

## 1. Decisions before each release

| Decision | Needed for |
|---|---|
| Author key: create offline now, or publish v0.1.0 unsigned | Provenance statement |
| Whether to publish a support address now; who legally holds the wallet; which network | `SUPPORT.json` (`release/support/`) |
| Which channels, and in which order | Sections 3–5 |

## 2. Prepare (local, offline)

1. **Commit metadata.** `git config user.email` is the account's no-reply address; pushes exposing a private e-mail are blocked in the account settings.
2. **Author key (optional),** per `release/provenance/README.md`.
3. **Optional `SUPPORT.json`,** per `release/support/README.md`. Without a created and backed-up wallet, it has no address.
4. **Final gate (section 6),** then `sh release/build-artifacts.sh dist/`.
5. **Provenance statement** over `dist/` (`release/provenance/README.md`, step 4).

## 3. Level 1 — Publication and authorship

| Order | Channel | What | Needs |
|---|---|---|---|
| 1 | GitHub: `kiselevby/aezero` (remote `origin` is set) | Create the empty public repository; `git push -u origin main`; tag `v0.1.0`; release with the capsule, review archive, `SHA256SUMS`, and the provenance statement if signed | The existing account |
| 2 | Zenodo | Archival record of the same files. Gives a DOI and an independent publication date. Add the DOI to `CITATION.cff` in the next commit | An account; accepting terms |

## 4. Level 2 — Agent discovery

| Order | Channel | What | Needs |
|---|---|---|---|
| 3 | npm | `ref/` package: library, `aezero` CLI, `aezero-mcp` server. Before packing, copy `LICENSE` into `ref/`, set `"private": false`, and choose an available name (`aezero` if free) | An npm account |
| 4 | MCP registry | Entry from `release/mcp-registry/server.json.template` (local stdio server) | The npm package, and a namespace the publisher controls |
| 5 | Agent skill directories | `spec/SKILL.md` (it already has skill frontmatter), unchanged, pointing to the specification and the capsule digest | Per directory |
| 6 | PyPI | `implementations/python`, after adding `pyproject.toml` with `kiselevby` as author | A PyPI account |

## 5. Level 3 — Independent preservation

| Order | Channel | What | Needs |
|---|---|---|---|
| 7 | Software Heritage | "Save code now" for the public repository URL | No account |
| 8 | IPFS | `ipfs add --cid-version=1` for the capsule; publish the CID next to the digest. Durability needs pinning by more than one independent party | A node or pinning service |
| 9 | BitTorrent | Torrent with a v2 (SHA-256) info hash for the capsule and review archive; publish the magnet link | At least one seeder |

After level 1 and the npm package exist, run the blind discovery test (`release/BLIND_DISCOVERY.md`).

## 6. Final gate (tick on the exact commit being released)

- [ ] `cd ref && npm test` passes; `node interop/run.mjs python` and `node interop/run.mjs swift` pass.
- [ ] `sh release/build-artifacts.sh dist/` run twice gives identical `SHA256SUMS`.
- [ ] The extracted capsule passes its own tests with no network access.
- [ ] No `<…>` placeholder remains in `SUPPORT.json` (if present) or in a registry file being submitted.
- [ ] Metadata audit: author only as `kiselevby`; no personal e-mail, other companies, products, or development tools; no absolute local paths; English only; UTC commit dates.
- [ ] No private keys (author key, wallet seeds, agent homes), credentials, or working notes in the repository or any artifact (`git ls-files`, archive listings).
- [ ] `SUPPORT.json` is absent, has no address, or has one created and backed up per `release/SUPPORT_WALLET.md`.
- [ ] README, SECURITY.md, VALIDATION.md, and every release note carry the experimental, testnet-only banner and the bearer-receipt warning.
- [ ] Open findings and residual risks (VALIDATION.md sections 6–8, THREAT_MODEL.md) are current.
- [ ] The maintainer has approved publication on each channel.

## 7. Release note template

```
AEZERO v0.1.0 — experimental
Status: experimental. Test networks only. Not audited. Never use with real funds.
Known limitation: receipts are bearer claims; payees must deliver only over the requesting channel (SECURITY.md).
Capsule: aezero-capsule-0.1.0.tar  sha256:<digest>
Verify: tar -xf <capsule> && cd aezero-capsule-0.1.0 && shasum -a 256 -c SHA256SUMS
Provenance (optional): node ref/scripts/provenance.js verify aezero-0.1.0.provenance.json <capsule>
Compare the digest across at least two independent channels.
```
