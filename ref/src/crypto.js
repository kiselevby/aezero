/** Keys, signatures, and digests (SPEC §1.3, §1.4, §1.6). Node built-ins only. */
import {
  createHash, createPrivateKey, createPublicKey, randomBytes,
  sign as ed25519Sign, verify as ed25519Verify,
} from 'node:crypto';
import { canonicalize } from './canonical.js';

export const KEY_PREFIX = 'aez:ed25519:';
const PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
const SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

/** Builds a key pair from a 32-byte Ed25519 seed. */
export function keyFromSeed(seed) {
  const s = Buffer.from(seed);
  if (s.length !== 32) throw new TypeError('Ed25519 seed must be 32 bytes');
  const privateKey = createPrivateKey({ key: Buffer.concat([PKCS8_PREFIX, s]), format: 'der', type: 'pkcs8' });
  const publicKey = createPublicKey(privateKey).export({ format: 'der', type: 'spki' }).subarray(SPKI_PREFIX.length);
  return Object.freeze({ seed: s, publicKey, privateKey, id: KEY_PREFIX + publicKey.toString('base64url') });
}

export function generateKey() {
  return keyFromSeed(randomBytes(32));
}

const P = 2n ** 255n - 19n;
// y values (sign bit cleared) of the small-order points (SPEC 1.3): 0, 1, p - 1, and the two of order 8.
const SMALL_ORDER_Y = new Set([0n, 1n, P - 1n,
  BigInt('0x05fc536d880238b13933c6d305acdfd5f098eff289f4c345b027b2c28f95e826'),
  BigInt('0x7a03ac9277fdc74ec6cc392cfa53202a0f67100d760b3cba4fd84d3d706a17c7')]);

/** True if 32 bytes are a canonical encoding of a point not of small order (SPEC 1.3). */
export function isStrictPoint(bytes) {
  if (bytes.length !== 32) return false;
  const le = Buffer.from(bytes);
  le[31] &= 0x7f;
  const y = BigInt(`0x${Buffer.from(le).reverse().toString('hex')}`);
  return y < P && !SMALL_ORDER_Y.has(y);
}

/** Decodes an `aez:ed25519:` identifier into a public KeyObject; throws if malformed. */
export function publicKeyFromId(id) {
  if (typeof id !== 'string' || !id.startsWith(KEY_PREFIX)) throw new TypeError('not an aez:ed25519 key id');
  const enc = id.slice(KEY_PREFIX.length);
  const raw = Buffer.from(enc, 'base64url');
  if (raw.length !== 32 || raw.toString('base64url') !== enc) throw new TypeError('malformed key id');
  if (!isStrictPoint(raw)) throw new TypeError('non-canonical or small-order key');
  return createPublicKey({ key: Buffer.concat([SPKI_PREFIX, raw]), format: 'der', type: 'spki' });
}

/** Canonical bytes covered by a signature: the document without `sig`. */
export function signingInput(doc) {
  const { sig: _ignored, ...body } = doc;
  return Buffer.from(canonicalize(body), 'utf8');
}

/** Returns a copy of `doc` signed by `key` (any existing `sig` is replaced). */
export function signDoc(doc, key) {
  const { sig: _ignored, ...body } = doc;
  const value = ed25519Sign(null, signingInput(body), key.privateKey).toString('base64url');
  return { ...body, sig: { alg: 'ed25519', key: key.id, value } };
}

/** True if `doc.sig` is a valid Ed25519 signature, optionally by `expectedKey`. Never throws. */
export function verifyDoc(doc, expectedKey) {
  try {
    const sig = doc?.sig;
    if (!sig || sig.alg !== 'ed25519' || typeof sig.value !== 'string') return false;
    // Other members would not be covered by the signature but would change the digest (SPEC §1.3).
    if (Object.keys(sig).length !== 3) return false;
    if (expectedKey !== undefined && sig.key !== expectedKey) return false;
    const signature = Buffer.from(sig.value, 'base64url');
    if (signature.length !== 64 || signature.toString('base64url') !== sig.value) return false;
    if (!isStrictPoint(signature.subarray(0, 32))) return false;
    const s = BigInt(`0x${Buffer.from(signature.subarray(32)).reverse().toString('hex')}`);
    if (s >= 2n ** 252n + 27742317777372353535851937790883648493n) return false;
    return ed25519Verify(null, signingInput(doc), publicKeyFromId(sig.key), signature);
  } catch {
    return false;
  }
}

/** `sha256:` digest of a document's canonical form, including `sig`. */
export function digest(doc) {
  return digestBytes(Buffer.from(canonicalize(doc), 'utf8'));
}

/** `sha256:` digest of raw bytes (for files such as a copy of the specification). */
export function digestBytes(bytes) {
  return `sha256:${createHash('sha256').update(bytes).digest('hex')}`;
}

export function randomId() {
  return randomBytes(16).toString('base64url');
}
