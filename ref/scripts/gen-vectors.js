/**
 * Generates spec/vectors.json: deterministic test vectors for independent implementations.
 * Ed25519 signatures are deterministic, so the output is stable across runs.
 */
import fs from 'node:fs';
import { createHash } from 'node:crypto';
import { canonicalize } from '../src/canonical.js';
import { keyFromSeed, signDoc, signingInput, digest } from '../src/crypto.js';
import { evaluate } from '../src/authority.js';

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
const signers = { identity: 'agent', policy: 'operator', request: 'payee', intent: 'agent', approval: 'operator', receipt: 'agent' };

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
].map(([name, i, policy, ledger, at]) => {
  const result = evaluate({ intent: i, policy, identity: signed.identity, ledger, now: new Date(at), isTestnet: (n) => testnets.includes(n) });
  return { name, now: at, intent: i, policy, ledger, expected: result };
});

const vectors = {
  description: 'AEZERO aezero/1 test vectors. Seeds are SHA-256 of "aezero/1 test vector: <name>".',
  keys: Object.fromEntries(Object.entries(keys).map(([n, k]) => [n, { seedHex: k.seed.toString('hex'), id: k.id }])),
  canonical,
  documents,
  evaluation: { identity: signed.identity, testnets, cases },
};

const target = new URL('../../spec/vectors.json', import.meta.url);
fs.writeFileSync(target, `${JSON.stringify(vectors, null, 2)}\n`);
process.stdout.write(`wrote ${target.pathname}\n`);
