/**
 * Discovery (SPEC §2). Everything here handles untrusted counterparty input and returns
 * only spec-defined data. Nothing is fetched, installed, or executed.
 */
import { parse } from './documents.js';
import { verifyDoc } from './crypto.js';
import { isTrusted } from './trust.js';
import { ProtocolError } from './errors.js';

function asObject(input) {
  if (typeof input !== 'string') return input;
  try { return JSON.parse(input); } catch { throw new ProtocolError('INVALID_DOCUMENT', 'not JSON'); }
}

/**
 * Extracts an AEZERO payment request from an HTTP 402 body (SPEC §6.5).
 * Returns `{ request, raw, ignored, payeeSignature }`, where `payeeSignature` is
 * 'valid', 'invalid', or 'absent'. Throws if no usable request is present.
 */
export function extractFrom402(body) {
  const obj = asObject(body);
  const member = obj?.extensions?.aezero;
  if (!member || typeof member !== 'object') throw new ProtocolError('NO_AEZERO_REQUEST');
  if (member.protocol !== 'aezero/1') throw new ProtocolError('UNSUPPORTED_PROTOCOL', String(member.protocol));
  const ignored = Object.keys(member)
    .filter((k) => k !== 'protocol' && k !== 'request')
    .map((k) => `extensions.aezero.${k}`);
  const { doc, raw, ignored: inner } = parse('aezero/request', member.request);
  return { request: doc, raw, ignored: [...ignored, ...inner.map((p) => p.replace('$', 'extensions.aezero.request'))], payeeSignature: payeeSignature(raw, doc) };
}

/** Signature status of a request: a request naming a payee must be signed by it. */
export function payeeSignature(raw, doc) {
  if (doc.payee === undefined) return raw.sig ? 'invalid' : 'absent';
  return verifyDoc(raw, doc.payee) ? 'valid' : 'invalid';
}

/**
 * Parses a descriptor. `specDigest` is reported as 'trusted' only if it is already in
 * the local trust store; a counterparty's claim never adds trust.
 */
export function parseDescriptor(input, trust) {
  const { doc, raw, ignored } = parse('aezero/descriptor', asObject(input));
  let signature = 'absent';
  if (doc.identity !== undefined) signature = verifyDoc(raw, doc.identity) ? 'valid' : 'invalid';
  let spec = 'absent';
  if (doc.specDigest !== undefined) spec = trust && isTrusted(trust, doc.specDigest) ? 'trusted' : 'untrusted';
  return { descriptor: doc, raw, ignored, signature, spec };
}

/** SPEC §2.5: counterparty networks ∩ local adapters ∩ policy networks. */
export function chooseNetworks(accepts, adapters, policyNetworks) {
  const local = new Set(adapters.flatMap((a) => a.networks.map((n) => n.network)));
  const allowed = new Set(policyNetworks ?? []);
  return accepts.filter((a) => local.has(a.network) && allowed.has(a.network));
}
