/**
 * EVM primitives for the optional Base / USDC adapter. Not imported by the protocol core.
 *
 * Cryptography comes only from @noble/curves (secp256k1) and @noble/hashes (keccak-256),
 * pinned to exact audited versions. This file only encodes data: EIP-55 addresses,
 * EIP-712 hashes for one fixed struct (EIP-3009 TransferWithAuthorization), fixed-type
 * ABI calls, RLP, and EIP-1559 transactions.
 */
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { publicKeyFromId } from '../src/crypto.js';

const enc = new TextEncoder();

export const keccak = (bytes) => Buffer.from(keccak_256(bytes instanceof Uint8Array ? bytes : enc.encode(bytes)));
export const hex = (bytes) => `0x${Buffer.from(bytes).toString('hex')}`;

export function fromHex(value, length) {
  if (typeof value !== 'string' || !/^0x([0-9a-fA-F]{2})*$/.test(value)) throw new TypeError('invalid hex');
  const out = Buffer.from(value.slice(2), 'hex');
  if (length !== undefined && out.length !== length) throw new TypeError(`expected ${length} bytes`);
  return out;
}

// --- Addresses ------------------------------------------------------------------------

/** EIP-55 checksummed address; throws on anything that is not 20 bytes of hex. */
export function checksumAddress(address) {
  if (typeof address !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(address)) throw new TypeError('invalid address');
  const lower = address.slice(2).toLowerCase();
  const h = keccak(lower).toString('hex');
  let out = '0x';
  for (let i = 0; i < 40; i++) out += parseInt(h[i], 16) >= 8 ? lower[i].toUpperCase() : lower[i];
  return out;
}

/** Accepts all-lowercase, all-uppercase, or correctly checksummed input (EIP-55). */
export function parseAddress(address) {
  const sum = checksumAddress(address);
  const body = address.slice(2);
  const mixed = body !== body.toLowerCase() && body !== body.toUpperCase();
  if (mixed && address !== sum) throw new TypeError('bad address checksum');
  return sum;
}

export const sameAddress = (a, b) => {
  try { return checksumAddress(a) === checksumAddress(b); } catch { return false; }
};

export function addressFromPublicKey(publicKey) {
  const uncompressed = secp256k1.Point.fromBytes(publicKey).toBytes(false);
  return checksumAddress(hex(keccak(uncompressed.subarray(1)).subarray(12)));
}

// --- Keys and signatures --------------------------------------------------------------

export function generateSecretKey() {
  return Buffer.from(secp256k1.utils.randomSecretKey());
}

export function addressOf(secretKey) {
  return addressFromPublicKey(secp256k1.getPublicKey(secretKey, true));
}

/** Signs a 32-byte digest. Returns { r, s, yParity } (low-s, as Ethereum requires). */
export function signDigest(digest32, secretKey) {
  const sig = secp256k1.sign(digest32, secretKey, { prehash: false, format: 'recovered' });
  return { yParity: sig[0], r: Buffer.from(sig.subarray(1, 33)), s: Buffer.from(sig.subarray(33, 65)) };
}

const N_HALF = secp256k1.Point.CURVE().n >> 1n;

/**
 * Recovers the signer address of a 65-byte r||s||v signature over a digest.
 * Rejects high-s and v other than 27/28 (or 0/1), so a signature has one valid form.
 */
export function recoverAddress(digest32, signature65) {
  const sig = fromHex(signature65, 65);
  const v = sig[64];
  const recovery = v >= 27 ? v - 27 : v;
  if (recovery !== 0 && recovery !== 1) throw new TypeError('invalid signature v');
  if (BigInt(hex(sig.subarray(32, 64))) > N_HALF) throw new TypeError('non-canonical signature s');
  const recovered = Buffer.concat([Buffer.from([recovery]), sig.subarray(0, 64)]);
  return addressFromPublicKey(secp256k1.recoverPublicKey(recovered, digest32, { prehash: false }));
}

export const signatureHex = ({ r, s, yParity }) => hex(Buffer.concat([r, s, Buffer.from([27 + yParity])]));

// --- ABI (static types only) ----------------------------------------------------------

export function word(value) {
  const n = BigInt(value);
  if (n < 0n || n >= 1n << 256n) throw new RangeError('uint256 out of range');
  return Buffer.from(n.toString(16).padStart(64, '0'), 'hex');
}
const addressWord = (a) => Buffer.concat([Buffer.alloc(12), fromHex(checksumAddress(a), 20)]);
export const selector = (signature) => keccak(signature).subarray(0, 4);

export const SELECTORS = Object.freeze({
  transferWithAuthorization: selector('transferWithAuthorization(address,address,uint256,uint256,uint256,bytes32,uint8,bytes32,bytes32)'),
  authorizationState: selector('authorizationState(address,bytes32)'),
  balanceOf: selector('balanceOf(address)'),
  getL1Fee: selector('getL1Fee(bytes)'),
});

export const TOPICS = Object.freeze({
  transfer: hex(keccak('Transfer(address,address,uint256)')),
  authorizationUsed: hex(keccak('AuthorizationUsed(address,bytes32)')),
});

export function encodeTransferWithAuthorization(auth, signature65) {
  const sig = fromHex(signature65, 65);
  const v = sig[64] < 27 ? sig[64] + 27 : sig[64];
  return hex(Buffer.concat([
    SELECTORS.transferWithAuthorization,
    addressWord(auth.from), addressWord(auth.to), word(auth.value), word(auth.validAfter), word(auth.validBefore),
    fromHex(auth.nonce, 32), word(v), sig.subarray(0, 32), sig.subarray(32, 64),
  ]));
}

export const encodeAuthorizationState = (authorizer, nonce) => hex(Buffer.concat([SELECTORS.authorizationState, addressWord(authorizer), fromHex(nonce, 32)]));
export const encodeBalanceOf = (owner) => hex(Buffer.concat([SELECTORS.balanceOf, addressWord(owner)]));

export function encodeGetL1Fee(data) {
  const bytes = fromHex(data);
  const padded = Buffer.concat([bytes, Buffer.alloc((32 - (bytes.length % 32)) % 32)]);
  return hex(Buffer.concat([SELECTORS.getL1Fee, word(32), word(bytes.length), padded]));
}

// --- EIP-712: EIP-3009 TransferWithAuthorization --------------------------------------

const DOMAIN_TYPEHASH = keccak('EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)');
export const TRANSFER_WITH_AUTHORIZATION_TYPEHASH = keccak(
  'TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)',
);

export function domainSeparator({ name, version, chainId, verifyingContract }) {
  return keccak(Buffer.concat([DOMAIN_TYPEHASH, keccak(name), keccak(version), word(chainId), addressWord(verifyingContract)]));
}

/** EIP-712 digest that the payer signs for USDC `transferWithAuthorization`. */
export function authorizationDigest(domain, auth) {
  const struct = keccak(Buffer.concat([
    TRANSFER_WITH_AUTHORIZATION_TYPEHASH,
    addressWord(auth.from), addressWord(auth.to), word(auth.value), word(auth.validAfter), word(auth.validBefore),
    fromHex(auth.nonce, 32),
  ]));
  return keccak(Buffer.concat([Buffer.from([0x19, 0x01]), domainSeparator(domain), struct]));
}

// --- Binding a payment to a request and a payer ----------------------------------------

const BINDING_TAG = 'aezero/1 eip3009 nonce';

/**
 * The EIP-3009 nonce for a payment of request `requestDigest` by identity `payerId`:
 * keccak256(tag || request digest (32 bytes) || payer Ed25519 public key (32 bytes)).
 * Anyone can recompute it; only the payer's wallet can sign an authorization carrying it.
 */
export function bindingNonce(requestDigest, payerId) {
  if (!/^sha256:[0-9a-f]{64}$/.test(requestDigest ?? '')) throw new TypeError('invalid request digest');
  const pub = publicKeyFromId(payerId).export({ format: 'der', type: 'spki' }).subarray(-32);
  return hex(keccak(Buffer.concat([enc.encode(BINDING_TAG), Buffer.from(requestDigest.slice(7), 'hex'), pub])));
}

// --- RLP and EIP-1559 transactions ----------------------------------------------------

const intBytes = (value) => {
  const n = BigInt(value);
  if (n < 0n) throw new RangeError('negative integer');
  if (n === 0n) return Buffer.alloc(0);
  let h = n.toString(16);
  if (h.length % 2) h = `0${h}`;
  return Buffer.from(h, 'hex');
};

function rlpLength(len, offset) {
  if (len < 56) return Buffer.from([offset + len]);
  const l = intBytes(len);
  return Buffer.concat([Buffer.from([offset + 55 + l.length]), l]);
}

export function rlp(item) {
  if (Array.isArray(item)) {
    const body = Buffer.concat(item.map(rlp));
    return Buffer.concat([rlpLength(body.length, 0xc0), body]);
  }
  const bytes = Buffer.from(item);
  if (bytes.length === 1 && bytes[0] < 0x80) return bytes;
  return Buffer.concat([rlpLength(bytes.length, 0x80), bytes]);
}

/** Signs an EIP-1559 (type 2) contract call. Returns { raw, hash } as 0x-hex. */
export function signTransaction(tx, secretKey) {
  const fields = [
    intBytes(tx.chainId), intBytes(tx.nonce), intBytes(tx.maxPriorityFeePerGas), intBytes(tx.maxFeePerGas),
    intBytes(tx.gas), fromHex(checksumAddress(tx.to), 20), intBytes(tx.value ?? 0), fromHex(tx.data), [],
  ];
  const unsigned = Buffer.concat([Buffer.from([2]), rlp(fields)]);
  const { r, s, yParity } = signDigest(keccak(unsigned), secretKey);
  const raw = Buffer.concat([Buffer.from([2]), rlp([...fields, intBytes(yParity), intBytes(BigInt(hex(r))), intBytes(BigInt(hex(s)))])]);
  return { raw: hex(raw), hash: hex(keccak(raw)) };
}
