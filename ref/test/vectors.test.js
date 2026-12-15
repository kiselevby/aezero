// A6 Independent Implementation Test (automated part): reproduce spec/vectors.json.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { canonicalize, keyFromSeed, signDoc, verifyDoc, digest, evaluate } from '../src/index.js';
import { signingInput } from '../src/crypto.js';

const vectors = JSON.parse(fs.readFileSync(new URL('../../spec/vectors.json', import.meta.url), 'utf8'));
const keys = Object.fromEntries(Object.entries(vectors.keys).map(([n, k]) => [n, keyFromSeed(Buffer.from(k.seedHex, 'hex'))]));

test('key ids derive from seeds', () => {
  for (const [name, k] of Object.entries(vectors.keys)) assert.equal(keys[name].id, k.id);
});

test('canonical forms', () => {
  for (const c of vectors.canonical) assert.equal(canonicalize(c.input), c.canonical);
});

test('documents: signing input, signature, digest', () => {
  for (const d of vectors.documents) {
    assert.equal(signingInput(d.signed).toString('utf8'), d.signingInput, d.name);
    const { sig, ...body } = d.signed;
    assert.deepEqual(signDoc(body, keys[d.signer]), d.signed, d.name);
    assert.ok(verifyDoc(d.signed, keys[d.signer].id), d.name);
    assert.equal(digest(d.signed), d.digest, d.name);
  }
});

test('policy evaluation order', () => {
  const { identity, testnets, cases } = vectors.evaluation;
  for (const c of cases) {
    const result = evaluate({
      intent: c.intent, policy: c.policy, identity, ledger: c.ledger, now: new Date(c.now),
      isTestnet: (n) => testnets.includes(n),
    });
    assert.deepEqual(result, c.expected, c.name);
  }
});

test('canonicalization rejects non-integers', () => {
  assert.throws(() => canonicalize({ a: 1.5 }));
  assert.throws(() => canonicalize({ a: 2 ** 60 }));
  assert.throws(() => canonicalize({ a: undefined }));
});
