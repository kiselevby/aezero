/** Local trust store (SPEC §2.4). Only the operator adds entries. */
import { parse } from './documents.js';
import { ProtocolError } from './errors.js';

const EMPTY = { type: 'aezero/trust', v: 1, artifacts: [] };

export function loadTrust(home) {
  const raw = home.readJson('trust.json');
  return raw ? parse('aezero/trust', raw).doc : structuredClone(EMPTY);
}

/** Operator action. Never call this because a counterparty referenced a digest. */
export function addTrusted(home, { digest, kind, note }) {
  const trust = loadTrust(home);
  if (!trust.artifacts.some((a) => a.digest === digest)) {
    trust.artifacts.push(note ? { digest, kind, note } : { digest, kind });
  }
  parse('aezero/trust', trust);
  home.ensure().writeJson('trust.json', trust);
  return trust;
}

export function isTrusted(trust, digest) {
  return trust.artifacts.some((a) => a.digest === digest);
}

export function requireTrusted(trust, digest) {
  if (!isTrusted(trust, digest)) throw new ProtocolError('UNTRUSTED_ARTIFACT', digest);
}
