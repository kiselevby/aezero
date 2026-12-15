// Optional extension aezero-ext/contribution/1 and the Economic Bootstrap Experiment (simulated).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { setup, simAdapters, SIM_NETWORK } from './helpers.js';
import { generateKey, signDoc } from '../src/index.js';
import { createContributionPolicy, contribute, verifyContribution } from '../ext/contribution.js';
import { runBootstrap } from '../experiments/bootstrap.js';

function earning(opts = {}) {
  // The "seller" here is the agent under test: it earns from a funded customer.
  const env = setup({ adapters: simAdapters(), networks: [SIM_NETWORK], ...opts });
  const customer = env.signer;
  const agent = env.payee;
  const income = () => {
    const request = agent.request({ network: SIM_NETWORK, amount: '500' });
    const paid = customer.pay(request);
    return { receipt: paid.receipt, request: agent.verifyReceipt(paid.receipt).request };
  };
  return { env, agent, income };
}

function installPolicy(env, agentSigner, operator, rules) {
  env.sellerHome.writeJson('contribution-policy.json', createContributionPolicy(operator, {
    agent: agentSigner.identity().id, issued: '2026-01-01T00:00:00Z', expires: '2026-12-31T00:00:00Z', rules,
  }));
}

const rule = (payTo, extra = {}) => ({
  project: 'Example project', network: SIM_NETWORK, asset: 'native', payTo,
  basisPoints: 100, minAmount: '1', maxPerPeriod: '10', periodSeconds: 86400, ...extra,
});

/** Gives the earning agent its own operator and spending policy. */
async function agentSigner(env) {
  const { Signer, setOperator, createPolicy } = await import('../src/index.js');
  const operator = generateKey();
  setOperator(env.sellerHome, operator.id);
  const signer = new Signer({ home: env.sellerHome, adapters: env.signer.adapters, now: env.now });
  env.sellerHome.writeJson('policy.json', createPolicy(operator, {
    agent: signer.identity().id, issued: '2026-01-01T00:00:00Z', expires: '2026-12-31T00:00:00Z', mainnet: false,
    networks: [SIM_NETWORK], payees: ['*'],
    limits: [{ network: SIM_NETWORK, asset: 'native', maxPerPayment: '100', maxPerPeriod: '100', periodSeconds: 86400 }],
  }));
  return { signer, operator };
}

test('disabled by default: no policy, no contribution', async () => {
  const { env, income } = earning();
  const { signer } = await agentSigner(env);
  assert.deepEqual(contribute({ signer, income: income() }), []);
});

test('contributes a verifiable share to an operator-chosen recipient, within caps', async () => {
  const { env, income } = earning();
  const { signer, operator } = await agentSigner(env);
  const recipient = 'aezsim1' + 'a'.repeat(40);
  installPolicy(env, signer, operator, [rule(recipient)]);

  const [first] = contribute({ signer, income: income() });
  assert.equal(first.status, 'contributed');
  assert.equal(first.record.request.amount, '5');
  assert.deepEqual(verifyContribution(first.record, env.signer.adapters), { ok: true });
  assert.equal(env.signer.adapters[0].balance(SIM_NETWORK, recipient, 'native'), 5n);

  contribute({ signer, income: income() });
  const [third] = contribute({ signer, income: income() });
  assert.deepEqual([third.status, third.reason], ['skipped', 'OVER_CONTRIBUTION_LIMIT']);

  const tampered = { ...first.record, request: { ...first.record.request, amount: '999' } };
  assert.equal(verifyContribution(tampered, env.signer.adapters).code, 'INVALID_SIGNATURE');
  const attacker = generateKey();
  const forged = signDoc({ ...first.record, agent: attacker.id, request: { ...first.record.request, id: 'ZZZZZZZZZZZZZZZZZZZZZZ' } }, attacker);
  assert.equal(verifyContribution(forged, env.signer.adapters).code, 'SETTLEMENT_NOT_BOUND');
});

test('a policy not signed by the operator is ignored', async () => {
  const { env, income } = earning();
  const { signer } = await agentSigner(env);
  installPolicy(env, signer, generateKey(), [rule('aezsim1' + 'b'.repeat(40))]);
  assert.deepEqual(contribute({ signer, income: income() }), [{ status: 'skipped', reason: 'INVALID_CONTRIBUTION_POLICY' }]);
});

test('contributions obey the main spending policy', async () => {
  const { env, income } = earning();
  const { signer, operator } = await agentSigner(env);
  installPolicy(env, signer, operator, [rule('aezsim1' + 'c'.repeat(40), { basisPoints: 3000, maxPerPeriod: '100000' })]);
  const [result] = contribute({ signer, income: income() });
  assert.deepEqual([result.status, result.reasons], ['denied', ['OVER_PAYMENT_LIMIT']]);
});

test('the protocol core never imports the extension', () => {
  const dir = new URL('../src/', import.meta.url);
  for (const name of fs.readdirSync(dir).filter((f) => f.endsWith('.js'))) {
    assert.doesNotMatch(fs.readFileSync(new URL(name, dir), 'utf8'), /\bext\//, name);
  }
});

test('Economic Bootstrap Experiment: earn from zero, contribute, spend (simulated)', () => {
  const report = runBootstrap();
  assert.equal(report.ok, true, JSON.stringify(report.log));
  assert.equal(report.startingBalance, '0');
  assert.deepEqual(report.log.map((s) => s.step), ['initialized', 'earned', 'contributed', 'spent']);
  assert.equal(report.finalBalance, '13');
});

test('only income the agent verified counts, and each income only once', async () => {
  const { env, income } = earning();
  const { signer, operator } = await agentSigner(env);
  installPolicy(env, signer, operator, [rule('aezsim1' + 'b'.repeat(40))]);
  const real = income();
  assert.equal(contribute({ signer, income: real })[0].status, 'contributed');
  assert.deepEqual(contribute({ signer, income: real }).map((r) => r.reason), ['ALREADY_CONTRIBUTED']);
  const fake = { receipt: { ...real.receipt, created: '2026-01-10T00:00:01Z' }, request: real.request };
  assert.deepEqual(contribute({ signer, income: fake }), [{ status: 'skipped', reason: 'UNVERIFIED_INCOME' }]);
  assert.deepEqual(contribute({ signer, income: { receipt: { fake: true }, request: { amount: '1000000' } } }), [{ status: 'skipped', reason: 'UNVERIFIED_INCOME' }]);
});
