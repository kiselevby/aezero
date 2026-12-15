// The machine-readable schemas (spec/schemas.json) agree with the documents this implementation produces.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { setup, simAdapters, SIM_NETWORK } from './helpers.js';
import { createApproval } from '../src/index.js';

const schema = JSON.parse(fs.readFileSync(new URL('../../spec/schemas.json', import.meta.url), 'utf8'));
const vectors = JSON.parse(fs.readFileSync(new URL('../../spec/vectors.json', import.meta.url), 'utf8'));

/** Minimal validator for the JSON Schema subset used by spec/schemas.json. */
function check(s, v, path = '$') {
  if (s.$ref) return check(schema.$defs[s.$ref.split('/').pop()], v, path);
  if (s.oneOf) {
    const ok = s.oneOf.filter((alt) => { try { check(alt, v, path); return true; } catch { return false; } });
    if (ok.length !== 1) throw new Error(`${path}: oneOf matched ${ok.length}`);
    return;
  }
  if ('const' in s && v !== s.const) throw new Error(`${path}: expected ${s.const}`);
  const t = s.type;
  if (t === 'string' && typeof v !== 'string') throw new Error(`${path}: not a string`);
  if (t === 'integer' && !Number.isSafeInteger(v)) throw new Error(`${path}: not an integer`);
  if (t === 'boolean' && typeof v !== 'boolean') throw new Error(`${path}: not a boolean`);
  if (t === 'null' && v !== null) throw new Error(`${path}: not null`);
  if (t === 'array' && !Array.isArray(v)) throw new Error(`${path}: not an array`);
  if (t === 'object' && (v === null || typeof v !== 'object' || Array.isArray(v))) throw new Error(`${path}: not an object`);
  if (s.pattern && !new RegExp(s.pattern).test(v)) throw new Error(`${path}: pattern`);
  if (s.minLength !== undefined && v.length < s.minLength) throw new Error(`${path}: too short`);
  if (s.maxLength !== undefined && v.length > s.maxLength) throw new Error(`${path}: too long`);
  if (s.minimum !== undefined && v < s.minimum) throw new Error(`${path}: below minimum`);
  if (s.maxItems !== undefined && v.length > s.maxItems) throw new Error(`${path}: too many items`);
  for (const r of s.required ?? []) if (!(r in v)) throw new Error(`${path}: missing ${r}`);
  for (const [k, sub] of Object.entries(s.properties ?? {})) if (k in v) check(sub, v[k], `${path}.${k}`);
  if (s.items) v.forEach((item, i) => check(s.items, item, `${path}[${i}]`));
}

const byType = (doc) => check(schema.$defs[doc.type.slice('aezero/'.length)], doc);

test('test vector documents match the schemas', () => {
  for (const d of vectors.documents) byType(d.signed);
  for (const c of vectors.evaluation.cases) {
    byType(c.intent);
    if (c.policy) byType(c.policy);
  }
});

test('documents from a full payment flow match the schemas', () => {
  const env = setup({ adapters: simAdapters(), networks: [SIM_NETWORK], policy: { payees: [] } });
  const request = env.payee.request({ network: SIM_NETWORK, amount: '100', memo: 'm' });
  const pending = env.signer.pay(request);
  const { intent } = pending.approvalRequest;
  const approval = createApproval(env.operator, intent, { expires: Date.parse('2026-01-10T00:10:00Z') });
  const paid = env.signer.pay(request, { intent, approval });
  const broke = env.signer.pay(env.payee.request({ network: SIM_NETWORK, amount: '100' }), {});
  for (const doc of [request, pending.approvalRequest, intent, approval, paid.receipt, env.signer.identity(),
    env.buyerHome.readJson('policy.json')]) byType(doc);
  assert.ok(broke.status);
});

test('schemas reject malformed documents', () => {
  const request = vectors.documents.find((d) => d.name === 'request').signed;
  for (const bad of [{ ...request, amount: '1.5' }, { ...request, amount: 10 }, { ...request, network: 'X' }, { ...request, v: 2 }]) {
    assert.throws(() => byType(bad));
  }
});
