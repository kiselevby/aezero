/**
 * Generates spec/vectors.json: deterministic test vectors for independent implementations.
 * Ed25519 signatures are deterministic, so the output is stable across runs.
 */
import fs from 'node:fs';
import { createHash } from 'node:crypto';
import { canonicalize } from '../src/canonical.js';
import { keyFromSeed, signDoc, signingInput, digest, verifyDoc } from '../src/crypto.js';
import { evaluate } from '../src/authority.js';
import { parse } from '../src/documents.js';

const seed = (label) => createHash('sha256').update(`aezero/1 test vector: ${label}`).digest();
const keys = Object.fromEntries(['agent', 'operator', 'payee'].map((n) => [n, keyFromSeed(seed(n))]));

const canonical = [
  { b: 2, a: 1, c: { z: true, y: null } },
  { 'é': 'x', e: 'y', Z: 'z', '': 0 },
  { s: 'line\nbreak "quoted" \\ tab\t   é 😀' },
  [3, -1, 0, 'a', [], {}],
  { n: 9007199254740991, m: -9007199254740991 },
].map((input) => ({ input, canonical: canonicalize(input) }));

const SIM = 'aezsim:testnet';
const payTo = 'aezsim1' + '0'.repeat(40);
const agentWallet = 'aezsim1' + '1'.repeat(40);

const unsigned = {
  identity: ['agent', {
    type: 'aezero/identity', v: 1, id: keys.agent.id, seq: 1, created: '2026-01-01T00:00:00Z',
    operator: keys.operator.id, wallets: [{ network: SIM, address: agentWallet, adapter: 'sim-ledger' }],
  }],
  policy: ['operator', {
    type: 'aezero/policy', v: 1, agent: keys.agent.id, issued: '2026-01-01T00:00:00Z', expires: '2026-02-01T00:00:00Z',
    mainnet: false, networks: [SIM, 'eip155:1'],
    limits: [
      { network: SIM, asset: 'native', maxPerPayment: '1000', maxPerPeriod: '1500', periodSeconds: 86400, approvalAbove: '500' },
      { network: 'eip155:1', asset: 'native', maxPerPayment: '1', maxPerPeriod: '1', periodSeconds: 86400 },
    ],
    payees: [payTo],
  }],
  request: ['payee', {
    type: 'aezero/request', v: 1, id: 'AAAAAAAAAAAAAAAAAAAAAA', network: SIM, asset: 'native', amount: '250',
    payTo, expires: '2026-01-10T00:05:00Z', memo: 'GET /report', payee: keys.payee.id,
  }],
};
const signed = Object.fromEntries(Object.entries(unsigned).map(([k, [who, doc]]) => [k, signDoc(doc, keys[who])]));

const intent = (id, fields = {}) => signDoc({
  type: 'aezero/intent', v: 1, id, agent: keys.agent.id, request: digest(signed.request),
  network: SIM, asset: 'native', amount: '250', payTo, created: '2026-01-10T00:00:00Z', ...fields,
}, keys.agent);
signed.intent = intent('BBBBBBBBBBBBBBBBBBBBBB');
signed.approval = signDoc({ type: 'aezero/approval', v: 1, intent: digest(signed.intent), expires: '2026-01-10T00:10:00Z' }, keys.operator);
signed.receipt = signDoc({
  type: 'aezero/receipt', v: 1, request: digest(signed.request), payer: keys.agent.id,
  settlement: { network: SIM, tx: 'f'.repeat(64) }, created: '2026-01-10T00:00:10Z',
}, keys.agent);
signed['receipt-payee-settled'] = signDoc({
  type: 'aezero/receipt', v: 1, request: digest(signed.request), payer: keys.agent.id,
  settlement: { network: 'eip155:84532', from: '0x1111111111111111111111111111111111111111', nonce: `0x${'ab'.repeat(32)}` },
  created: '2026-01-10T00:00:10Z',
}, keys.agent);
signed['operator-request'] = signDoc({
  type: 'aezero/operator-request', v: 1, kind: 'approval', agent: keys.agent.id, intent: signed.intent,
  reasons: ['OVER_APPROVAL_THRESHOLD'], created: '2026-01-10T00:00:00Z',
}, keys.agent);
const signers = {
  identity: 'agent', policy: 'operator', request: 'payee', intent: 'agent', approval: 'operator', receipt: 'agent',
  'receipt-payee-settled': 'agent', 'operator-request': 'agent',
};

const documents = Object.entries(signed).map(([name, doc]) => ({
  name,
  signer: signers[name],
  signingInput: signingInput(doc).toString('utf8'),
  signed: doc,
  digest: digest(doc),
}));

const now = '2026-01-10T00:00:00Z';
const testnets = [SIM, 'aezsim:other'];
const prior = [{ at: '2026-01-09T12:00:00Z', kind: 'payment', intent: { network: SIM, asset: 'native', amount: '1200' } }];
const pendingOpen = [{ at: '2026-01-09T12:00:00Z', kind: 'pending', intent: { id: 'P1', network: SIM, asset: 'native', amount: '1200' } }];
const pendingAborted = [...pendingOpen, { at: '2026-01-09T12:01:00Z', kind: 'aborted', intent: { id: 'P1' }, reason: 'NOT_SETTLED' }];
const pendingAgain = [...pendingAborted, { ...pendingOpen[0], at: '2026-01-09T12:02:00Z' }];
const feesPaid = [{ at: '2026-01-09T12:00:00Z', kind: 'fee', network: SIM, asset: 'native', amount: '1200', tx: 'x' }];
const atBoundary = [{ at: '2026-01-09T00:00:00Z', kind: 'payment', intent: { network: SIM, asset: 'native', amount: '1200' } }];
const outsideWindow = [{ at: '2026-01-08T23:59:59Z', kind: 'payment', intent: { network: SIM, asset: 'native', amount: '1200' } }];
const mainnetPolicy = signDoc({ ...unsigned.policy[1], mainnet: true }, keys.operator);
const cases = [
  ['allow', intent('CCCCCCCCCCCCCCCCCCCCCC'), signed.policy, [], now],
  ['over payment limit', intent('DDDDDDDDDDDDDDDDDDDDDD', { amount: '1001' }), signed.policy, [], now],
  ['over period limit', intent('EEEEEEEEEEEEEEEEEEEEEE', { amount: '400' }), signed.policy, prior, now],
  ['payee not allowed', intent('FFFFFFFFFFFFFFFFFFFFFF', { payTo: 'aezsim1' + '2'.repeat(40) }), signed.policy, [], now],
  ['over approval threshold', intent('GGGGGGGGGGGGGGGGGGGGGG', { amount: '600' }), signed.policy, [], now],
  ['network not allowed', intent('HHHHHHHHHHHHHHHHHHHHHH', { network: 'aezsim:other' }), signed.policy, [], now],
  ['mainnet disabled', intent('IIIIIIIIIIIIIIIIIIIIII', { network: 'eip155:1', amount: '1' }), signed.policy, [], now],
  ['asset not allowed', intent('JJJJJJJJJJJJJJJJJJJJJJ', { asset: `${SIM}/token:x` }), signed.policy, [], now],
  ['policy expired', intent('KKKKKKKKKKKKKKKKKKKKKK'), signed.policy, [], '2026-03-01T00:00:00Z'],
  ['no policy', intent('LLLLLLLLLLLLLLLLLLLLLL'), null, [], now],
  // Draft 0.3 cases.
  ['policy expires exactly now', intent('MMMMMMMMMMMMMMMMMMMMMM'), signed.policy, [], '2026-02-01T00:00:00Z'],
  ['policy issued exactly now', intent('NNNNNNNNNNNNNNNNNNNNNN'), signed.policy, [], '2026-01-01T00:00:00Z'],
  ['unresolved pending counts', intent('OOOOOOOOOOOOOOOOOOOOOO', { amount: '400' }), signed.policy, pendingOpen, now],
  ['aborted pending does not count', intent('PPPPPPPPPPPPPPPPPPPPPP', { amount: '400' }), signed.policy, pendingAborted, now],
  ['pending again after an abort of the same intent counts', intent('YYYYYYYYYYYYYYYYYYYYYY', { amount: '400' }), signed.policy, pendingAgain, now],
  ['fees count', intent('QQQQQQQQQQQQQQQQQQQQQQ', { amount: '400' }), signed.policy, feesPaid, now],
  ['entry exactly periodSeconds old is outside the window', intent('XXXXXXXXXXXXXXXXXXXXXX', { amount: '400' }), signed.policy, atBoundary, now],
  ['window excludes older entries', intent('RRRRRRRRRRRRRRRRRRRRRR', { amount: '400' }), signed.policy, outsideWindow, now],
  ['both approval reasons', intent('SSSSSSSSSSSSSSSSSSSSSS', { amount: '600', payTo: 'aezsim1' + '2'.repeat(40) }), signed.policy, [], now],
  ['mainnet enabled, isolation unverified', intent('TTTTTTTTTTTTTTTTTTTTTT', { network: 'eip155:1', amount: '1' }), mainnetPolicy, [], now, false],
  ['mainnet enabled, isolation verified', intent('UUUUUUUUUUUUUUUUUUUUUU', { network: 'eip155:1', amount: '1' }), mainnetPolicy, [], now, true],
  ['intent signed by another key', signDoc({ ...intent('VVVVVVVVVVVVVVVVVVVVVV') }, keys.payee), signed.policy, [], now],
  ['policy not signed by the operator', intent('WWWWWWWWWWWWWWWWWWWWWW'), signDoc(unsigned.policy[1], keys.agent), [], now],
].map(([name, i, policy, ledger, at, isolated = false]) => {
  const result = evaluate({ intent: i, policy, identity: signed.identity, ledger, now: new Date(at), isTestnet: (n) => testnets.includes(n), isolated });
  return { name, now: at, isolated, intent: i, policy, ledger, expected: result };
});

// Negative vectors: inputs every implementation MUST reject. Each is the raw JSON `text` as
// received (so this file itself stays valid under section 1). `check` is where it fails:
// "parse" (section 1 and schemas) or "signature" (1.3 and the signer rule of the type).
const { sig: _requestSig, ...requestBody } = signed.request;
const json = (doc) => JSON.stringify(doc);
const tamper = (doc, fields) => json({ ...doc, ...fields });
const sigValue = (doc, value) => json({ ...doc, sig: { ...doc.sig, value } });
const L = 2n ** 252n + 27742317777372353535851937790883648493n;
const P = 2n ** 255n - 19n;
const le32 = (n) => Buffer.from(n.toString(16).padStart(64, '0'), 'hex').reverse();
const highS = (() => {
  const raw = Buffer.from(signed.request.sig.value, 'base64url');
  const s = BigInt(`0x${Buffer.from(raw.subarray(32)).reverse().toString('hex')}`) + L;
  return Buffer.concat([raw.subarray(0, 32), le32(s)]).toString('base64url');
})();
// A "signature" that a cofactorless verifier without point checks accepts for any message:
// R = identity, S = 0, under a public key that is the identity point (or a non-canonical
// encoding of it).
const forgedUnder = (pointBytes) => {
  const key = `aez:ed25519:${pointBytes.toString('base64url')}`;
  const value = Buffer.concat([le32(1n), Buffer.alloc(32)]).toString('base64url');
  return json({ ...requestBody, payee: key, sig: { alg: 'ed25519', key, value } });
};
const nonCanonicalPayee = (() => {
  // Same 32 bytes as the payee key, with non-zero unused trailing bits in the last character.
  const id = keys.payee.id;
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  const last = alphabet.indexOf(id.at(-1));
  const variant = id.slice(0, -1) + alphabet[(last & ~3) | ((last & 3) ^ 1)];
  return json({ ...signed.request, payee: variant, sig: { ...signed.request.sig, key: variant } });
})();
const identityText = json(signed.identity);
const negative = [
  ['duplicate key', 'aezero/request', `{"amount":"1",${json(signed.request).slice(1)}`, 'parse'],
  ['number with a fraction', 'aezero/identity', identityText.replace('"seq":1', '"seq":1.5'), 'parse'],
  ['integer written with a fraction', 'aezero/identity', identityText.replace('"seq":1', '"seq":1.0'), 'parse'],
  ['integer written with an exponent', 'aezero/identity', identityText.replace('"seq":1', '"seq":1e0'), 'parse'],
  ['negative zero', 'aezero/identity', identityText.replace('"seq":1', '"seq":-0'), 'parse'],
  ['fractional seconds', 'aezero/request', tamper(signed.request, { expires: '2026-01-10T00:05:00.5Z' }), 'parse'],
  ['time with offset', 'aezero/request', tamper(signed.request, { expires: '2026-01-10T00:05:00+00:00' }), 'parse'],
  ['impossible date', 'aezero/request', tamper(signed.request, { expires: '2026-02-30T00:00:00Z' }), 'parse'],
  ['amount with leading zero', 'aezero/request', tamper(signed.request, { amount: '0250' }), 'parse'],
  ['amount as a number', 'aezero/request', tamper(signed.request, { amount: 250 }), 'parse'],
  ['amount with 79 digits', 'aezero/request', tamper(signed.request, { amount: '1'.repeat(79) }), 'parse'],
  ['trailing newline in a pattern field', 'aezero/request', tamper(signed.request, { network: `${SIM}\n` }), 'parse'],
  ['unknown version', 'aezero/request', tamper(signed.request, { v: 2 }), 'parse'],
  ['unknown type', 'aezero/request', tamper(signed.request, { type: 'aezero/requests' }), 'parse'],
  ['unpaired surrogate', 'aezero/request', json(signed.request).replace('"GET /report"', '"GET \\ud800"'), 'parse'],
  ['unknown member inside sig', 'aezero/request', json({ ...signed.request, sig: { ...signed.request.sig, note: 'not signed' } }), 'parse'],
  ['signature with padding', 'aezero/request', sigValue(signed.request, `${signed.request.sig.value}==`), 'parse'],
  ['operator request without its kind fields', 'aezero/operator-request', (() => { const { reasons: _r, ...rest } = signed['operator-request']; return json(signDoc(rest, keys.agent)); })(), 'parse'],
  ['payee without signature', 'aezero/request', json(requestBody), 'signature'],
  ['signature without payee', 'aezero/request', (() => { const { payee: _p, ...rest } = signed.request; return json(rest); })(), 'signature'],
  ['modified after signing', 'aezero/request', tamper(signed.request, { amount: '251' }), 'signature'],
  ['added field after signing', 'aezero/request', tamper(signed.request, { note: 'pay more' }), 'signature'],
  ['signature S not below L', 'aezero/request', sigValue(signed.request, highS), 'signature'],
  ['non-canonical base64url key (same bytes)', 'aezero/request', nonCanonicalPayee, 'signature'],
  ['small-order key with a forged signature', 'aezero/request', forgedUnder(le32(1n)), 'signature'],
  ['non-canonical point encoding with a forged signature', 'aezero/request', forgedUnder(le32(P + 1n)), 'signature'],
  // A key with an order-8 component; the signature satisfies only the cofactored equation (SPEC.md 1.3).
  // Built once by the Swift implementation (`aezero-selftest --make-mixed-order-vector`).
  ['mixed-order key, signature valid only under the cofactored equation', 'aezero/request', fs.readFileSync(new URL('./fixtures/mixed-order-request.json', import.meta.url), 'utf8'), 'signature'],
  ['receipt signed by another key', 'aezero/receipt', json(signDoc(signed.receipt, keys.payee)), 'signature'],
].map(([name, type, text, check]) => ({ name, type, text, check }));
// Self-check: this implementation rejects every negative vector, at the stated check.
const signerOf = (doc) => (doc.type === 'aezero/receipt' ? doc.payer : doc.payee);
for (const n of negative) {
  let raw = null;
  try { ({ raw } = parse(n.type, n.text)); } catch { raw = null; }
  if (n.check === 'parse' && raw) throw new Error(`negative vector accepted at parsing: ${n.name}`);
  if (n.check === 'signature') {
    if (!raw) throw new Error(`negative vector fails parsing, not signature: ${n.name}`);
    const who = signerOf(raw);
    if (who !== undefined && raw.sig !== undefined && verifyDoc(raw, who)) throw new Error(`negative vector verifies: ${n.name}`);
  }
}

const vectors = {
  description: 'AEZERO aezero/1 test vectors. Seeds are SHA-256 of "aezero/1 test vector: <name>".',
  keys: Object.fromEntries(Object.entries(keys).map(([n, k]) => [n, { seedHex: k.seed.toString('hex'), id: k.id }])),
  canonical,
  documents,
  evaluation: { identity: signed.identity, testnets, cases },
  negative,
};

const target = new URL('../../spec/vectors.json', import.meta.url);
fs.writeFileSync(target, `${JSON.stringify(vectors, null, 2)}\n`);
process.stdout.write(`wrote ${target.pathname}\n`);
