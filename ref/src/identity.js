/** Persistent agent identity (SPEC §3). */
import fs from 'node:fs';
import { keyFromSeed, generateKey, signDoc, verifyDoc } from './crypto.js';
import { parse, isoTime } from './documents.js';
import { ProtocolError } from './errors.js';

const KEY_FILE = 'identity.key';

/** Creates a new identity offline. Returns the public identity document only. */
export function createIdentity(home, { now = new Date(), operator = null, seed } = {}) {
  home.ensure();
  if (home.exists('identity.json')) throw new ProtocolError('IDENTITY_EXISTS');
  const key = seed ? keyFromSeed(seed) : generateKey();
  home.writeSecret(KEY_FILE, key.seed.toString('hex'));
  const doc = signDoc({
    type: 'aezero/identity', v: 1, id: key.id, seq: 0, created: isoTime(now), operator, wallets: [],
  }, key);
  home.writeJson('identity.json', doc);
  if (!home.exists('ledger.jsonl')) fs.writeFileSync(home.file('ledger.jsonl'), '', { mode: 0o600 });
  return doc;
}

/** Loads and verifies the identity document. */
export function loadIdentity(home) {
  const raw = home.readJson('identity.json');
  if (!raw) throw new ProtocolError('NO_IDENTITY');
  const { doc } = parse('aezero/identity', raw);
  if (!verifyDoc(raw, doc.id)) throw new ProtocolError('INVALID_IDENTITY', 'bad self-signature');
  return raw;
}

/** Signer-internal: the identity key. Never return this to a model. */
export function loadIdentityKey(home) {
  const key = keyFromSeed(Buffer.from(home.readSecret(KEY_FILE).trim(), 'hex'));
  if (key.id !== loadIdentity(home).id) throw new ProtocolError('INVALID_IDENTITY', 'key mismatch');
  return key;
}

function update(home, mutate) {
  const key = loadIdentityKey(home);
  const current = loadIdentity(home);
  const next = mutate(structuredClone(current));
  next.seq = current.seq + 1;
  const signed = signDoc(next, key);
  home.writeJson('identity.json', signed);
  return signed;
}

/**
 * Sets the operator key. Only allowed while no operator is set: rotating a
 * non-null operator requires a new identity (THREAT_MODEL T9).
 */
export function setOperator(home, operator) {
  return update(home, (doc) => {
    if (doc.operator !== null) throw new ProtocolError('OPERATOR_LOCKED');
    doc.operator = operator;
    return doc;
  });
}

export function addWallet(home, wallet) {
  return update(home, (doc) => {
    if (doc.wallets.some((w) => w.network === wallet.network)) throw new ProtocolError('WALLET_EXISTS', wallet.network);
    doc.wallets.push({ network: wallet.network, address: wallet.address, adapter: wallet.adapter });
    return doc;
  });
}
