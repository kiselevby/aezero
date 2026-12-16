// A6 Independent Implementation Test (automated part): reproduce spec/vectors.json.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { canonicalize, keyFromSeed, signDoc, verifyDoc, digest, evaluate, parse } from '../src/index.js';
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
      isTestnet: (n) => testnets.includes(n), isolated: c.isolated,
    });
    assert.deepEqual(result, c.expected, c.name);
  }
});

test('canonicalization rejects non-integers', () => {
  assert.throws(() => canonicalize({ a: 1.5 }));
  assert.throws(() => canonicalize({ a: 2 ** 60 }));
  assert.throws(() => canonicalize({ a: undefined }));
});

test('negative vectors are rejected at the stated check', () => {
  assert.ok(vectors.negative.length >= 26);
  for (const n of vectors.negative) {
    assert.equal(typeof n.text, 'string', n.name);
    let raw = null;
    try { ({ raw } = parse(n.type, n.text)); } catch { raw = null; }
    if (n.check === 'parse') {
      assert.equal(raw, null, n.name);
    } else {
      assert.ok(raw, `${n.name} parses`);
      const signer = raw.type === 'aezero/receipt' ? raw.payer : raw.payee;
      const valid = signer !== undefined && raw.sig !== undefined && verifyDoc(raw, signer);
      assert.equal(valid, false, n.name);
    }
  }
});
