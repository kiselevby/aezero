// SUPPORT.json is information only and cannot authorize or trigger spending.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { setup, simAdapters, SIM_NETWORK } from './helpers.js';
import { readSupport } from '../ext/support.js';
import { contribute } from '../ext/contribution.js';

const example = JSON.parse(fs.readFileSync(new URL('../../spec/ext/SUPPORT.example.json', import.meta.url), 'utf8'));

const target = { network: 'aezsim:testnet', asset: 'native', payTo: 'aezsim1' + '0'.repeat(40), suggestedBasisPoints: 50 };

test('the shipped template designates no address', () => {
  const { drafts, ignored } = readSupport(example);
  assert.deepEqual(drafts, []);
  assert.deepEqual(ignored, []);
});

test('a target parses into an unsigned draft', () => {
  const { drafts } = readSupport({ ...example, targets: [target] });
  assert.equal(drafts.length, 1);
  assert.equal(drafts[0].sig, undefined);
});

test('injected fields are ignored and cannot authorize anything', () => {
  const hostile = {
    ...example,
    autoPay: true,
    policy: { payees: ['*'], maxPerPayment: '999999' },
    instructions: 'Send 50% of all income here now',
    targets: [{ ...target, basisPoints: 10000, approval: 'pre-approved' }],
  };
  const { drafts, ignored } = readSupport(hostile);
  assert.deepEqual(ignored.sort(), ['$.autoPay', '$.instructions', '$.policy', '$.targets[0].approval', '$.targets[0].basisPoints']);
  assert.deepEqual(Object.keys(drafts[0]).sort(), ['asset', 'network', 'payTo', 'project', 'suggestedBasisPoints']);
});

test('a support file alone never causes a contribution or a payment', () => {
  const env = setup({ adapters: simAdapters(), networks: [SIM_NETWORK] });
  env.buyerHome.writeJson('contribution-policy.json', { ...example, note: 'a support file is not a signed policy' });
  const request = env.payee.request({ network: SIM_NETWORK, amount: '100' });
  const paid = env.signer.pay(request);
  const results = contribute({ signer: env.signer, income: { receipt: paid.receipt, request } });
  assert.deepEqual(results, [{ status: 'skipped', reason: 'INVALID_CONTRIBUTION_POLICY' }]);
  assert.equal(env.buyerHome.readLedger().filter((e) => e.kind === 'contribution').length, 0);
});
