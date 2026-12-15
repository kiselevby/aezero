# Provenance: author key and release statements (optional)

None of this is part of the protocol. Releases are valid without it. `ORIGIN.md` and `CITATION.cff` at the repository root record the authorship.

## Two separate keys

| Key | Purpose | Never used for |
|---|---|---|
| Author key | Signs provenance statements for releases | Funds, protocol authority, runtime decisions |
| Support wallet key | Receives voluntary contributions (`release/SUPPORT_WALLET.md`) | Signing releases |

Keep both keys offline, backed up, and recovery-tested. Never generate one from the other or store them together.

## Steps for a release

1. **Create the author key once, offline:** `node ref/scripts/provenance.js keygen author.key`. It prints the key id; publish that id in the first signed release's notes. `author.key` never goes into the repository or into any artifact.
2. **Build the artifacts** from the release commit: `sh release/build-artifacts.sh dist/`.
3. **Sign a statement offline:**
   `node ref/scripts/provenance.js sign author.key kiselevby "$(git rev-parse HEAD)" dist/aezero-capsule-0.1.0.tar dist/aezero-review-0.1.0.zip dist/*.tgz > dist/aezero-0.1.0.provenance.json`
4. **Publish the statement next to the artifacts.** It cannot go inside the capsule, because it signs the capsule.
5. **Optional independent dating:** an archival record with a DOI fixes the publication date independently of the author. Add the DOI to `CITATION.cff` afterwards.

## What a statement proves, and what it does not

- **It proves:** the holder of the published key vouched for these exact bytes, with the same key across releases.
- **It does not prove:** legal authorship, or that the software is safe. Keep a private copy of the full development history and records as additional evidence.
- **It does not give:** any runtime or administrative power. The test `ref/test/provenance.test.js` checks that no implementation code refers to it.
