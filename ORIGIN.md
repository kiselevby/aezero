# Origin

AEZERO (Autonomous Economy Zero) was created by **kiselevby** (https://github.com/kiselevby). Development began in December 2026. The first public release is v0.1.0 (experimental). The original source repository is https://github.com/kiselevby/aezero.

## Independence from the author

AEZERO is designed so that nothing in it depends on its author:

- No part of the protocol, and no implementation, contacts, trusts, or needs the author, the author's accounts, repositories, domains, servers, or keys.
- The author holds no administrative key. Nobody can revoke, upgrade, block, or control the protocol or any agent that uses it.
- The specification is in the public domain (CC0 1.0) and the code is under Apache-2.0. Anyone may implement, fork, mirror, and publish AEZERO without permission.
- If the original repository disappears, any copy of the capsule with a matching digest is equally valid (`spec/DISTRIBUTION.md`).

## Release signatures (optional)

Releases may be accompanied by a provenance statement (`ref/scripts/provenance.js`). It is signed by an author key kept offline and lists the SHA-256 digest of every released artifact. The key id is published with the first signed release.

A valid statement shows that the holder of that key vouched for those exact bytes. It does not show that the software is safe. The key has no runtime or administrative role: no implementation reads it.

## Support

Support is optional and voluntary. It is described in `SUPPORT.json`, if present. Using AEZERO never requires payment. The support wallet is separate from the author key.
