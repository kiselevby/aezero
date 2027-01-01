#!/usr/bin/env node
/**
 * Live economic cycle on Base Sepolia driven only through the local MCP server (stdio), one
 * server process per party, as an AI agent would use it. Test assets only; reuses the parties
 * of experiments/base-sepolia.js (run `init` and fund them first). The only steps outside MCP
 * are the human operator's: signing the contribution policy.
 *
 *   node experiments/mcp-base-sepolia.js [evidence.json]
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { Home, loadIdentity, keyFromSeed } from '../src/index.js';
import { createContributionPolicy } from '../ext/contribution.js';
import { BASE_SEPOLIA, usdcAsset } from '../net/base-usdc.js';

const DIR = process.env.AEZERO_EXPERIMENT_DIR ?? path.join(os.homedir(), '.aezero-experiments', 'base-sepolia');
const SERVER = new URL('../mcp/server.js', import.meta.url).pathname;
const USDC = usdcAsset(BASE_SEPOLIA);
const iso = (ms) => new Date(ms).toISOString().replace(/\.\d+Z$/, 'Z');

function mcp(name) {
  const env = { PATH: process.env.PATH, AEZERO_HOME: path.join(DIR, name), AEZERO_BASE_SEPOLIA: '1', ...(process.env.AEZERO_BASE_RPC ? { AEZERO_BASE_RPC: process.env.AEZERO_BASE_RPC } : {}) };
  const p = spawn(process.execPath, [SERVER], { env, stdio: ['pipe', 'pipe', 'inherit'] });
  let buf = '';
  let id = 0;
  const waiting = new Map();
  p.stdout.setEncoding('utf8');
  p.stdout.on('data', (d) => {
    buf += d;
    let nl;
    while ((nl = buf.indexOf('\n')) >= 0) {
      const msg = JSON.parse(buf.slice(0, nl));
      buf = buf.slice(nl + 1);
      waiting.get(msg.id)?.(msg);
      waiting.delete(msg.id);
    }
  });
  const rpc = (method, params) => new Promise((res) => { const i = ++id; waiting.set(i, res); p.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: i, method, params })}\n`); });
  return {
    name,
    async init() { const r = await rpc('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'experiment', version: '0' } }); p.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n'); return r.result; },
    async call(tool, args) { const r = await rpc('tools/call', { name: tool, arguments: args }); return { ...r.result.structuredContent, isError: r.result.isError }; },
    close() { p.stdin.end(); },
  };
}

const out = process.argv[2];
const evidence = { type: 'aezero-experiment/mcp-base-sepolia', network: BASE_SEPOLIA, startedAt: new Date().toISOString(), transport: 'MCP stdio, one server process per party', steps: [], checks: [] };
const check = (name, ok, detail) => { evidence.checks.push({ name, ok: !!ok, ...(detail ? { detail } : {}) }); console.log(ok ? 'PASS' : 'FAIL', name); };
const step = (name, data) => { evidence.steps.push({ step: name, ...data }); };

const [customer, agent, provider, project] = ['customer', 'agent', 'provider', 'project'].map(mcp);
try {
  const info = await agent.init();
  await Promise.all([customer, provider, project].map((s) => s.init()));
  step('initialize', { server: info.serverInfo, protocolVersion: info.protocolVersion });
  const tools = (await agent.call('identity_get', {})).identity;
  const projectAddr = (await project.call('identity_get', {})).identity.wallets.find((w) => w.network === BASE_SEPOLIA).address;

  // Human operator step, outside MCP: the agent's operator signs the contribution policy.
  const agentHome = new Home(path.join(DIR, 'agent'));
  const operator = keyFromSeed(Buffer.from(agentHome.readSecret('experiment-operator.seed').trim(), 'hex'));
  agentHome.writeJson('contribution-policy.json', createContributionPolicy(operator, {
    agent: loadIdentity(agentHome).id, issued: iso(Date.now() - 60_000), expires: iso(Date.now() + 30 * 86400_000),
    rules: [{ project: 'Test project', network: BASE_SEPOLIA, asset: USDC, payTo: projectAddr, basisPoints: 500, minAmount: '1', maxPerPeriod: '150000', periodSeconds: 86400 }],
  }));

  // 1. Earn over x402: the agent offers, the customer authorizes, the agent settles.
  const offer = await agent.call('x402_offer', { network: BASE_SEPOLIA, amount: '200000', resourceUrl: 'https://agent.test/mcp-cycle', description: 'MCP live cycle' });
  check('agent issues an x402 PAYMENT-REQUIRED through MCP', !offer.isError && offer.paymentRequired);
  const auth = await customer.call('x402_pay', { paymentRequired: offer.paymentRequired });
  check('customer authorizes within its policy through MCP', auth.status === 'authorized', { status: auth.status, reasons: auth.reasons });
  const wrong = await agent.call('x402_settle', { paymentSignature: auth.paymentSignature, request: `sha256:${'0'.repeat(64)}` });
  check('agent refuses the payment for a request it does not expect', wrong.ok === false && wrong.code === 'UNEXPECTED_REQUEST', { code: wrong.code });
  const settled = await agent.call('x402_settle', { paymentSignature: auth.paymentSignature, request: offer.digest });
  check('agent settles on Base Sepolia, payment bound to the customer', settled.ok === true && settled.bound === true, { code: settled.code });
  step('x402-settled', { tx: settled.tx, payer: settled.payer, fee: settled.fee });
  const replay = await agent.call('x402_settle', { paymentSignature: auth.paymentSignature, request: offer.digest });
  check('the same payment cannot be accepted twice', replay.ok === false, { code: replay.code });
  const done = await customer.call('x402_complete', { intent: auth.intentId, paymentResponse: settled.paymentResponse });
  check('customer confirms the settlement on chain and records a receipt', done.status === 'paid', { status: done.status });

  // 2. Spend: the agent buys from the provider; the provider verifies.
  const req = await provider.call('payment_request', { network: BASE_SEPOLIA, amount: '100000', asset: USDC, memo: 'MCP live cycle resource' });
  const prepared = await agent.call('payment_prepare', { offer: req.request });
  check('agent prepares the payment (no money moves): allow', prepared.evaluation?.decision === 'allow');
  const paid = await agent.call('payment_pay', { offer: req.request });
  check('agent pays the provider within policy', paid.status === 'paid', { status: paid.status, reasons: paid.reasons });
  step('agent-paid-provider', { tx: paid.receipt?.settlement.tx });
  const verified = await provider.call('payment_verify', { receipt: paid.receipt });
  check('provider verifies the payment, bound to the agent', verified.ok === true && verified.bound === true, { code: verified.code });

  // 3. Voluntary contribution from the x402 income.
  const contributed = await agent.call('contribution_apply', { request: offer.digest });
  const c = contributed.results?.[0];
  check('agent contributes 5% of the income to the test project', c?.status === 'contributed', { status: c?.status, reason: c?.reason });
  step('contributed', { amount: c?.record?.request.amount, tx: c?.record?.settlement.tx });
  const again = await agent.call('contribution_apply', { request: offer.digest });
  check('the same income is not contributed twice', again.results?.[0]?.status !== 'contributed', { reason: again.results?.[0]?.reason });

  // 4. Limits and boundaries.
  const big = await provider.call('payment_request', { network: BASE_SEPOLIA, amount: '600000', asset: USDC });
  const denied = await agent.call('payment_pay', { offer: big.request });
  check('a payment over the operator limit is denied, nothing sent', denied.status === 'denied', { reasons: denied.reasons });
  const mainnet = await agent.call('wallet_create', { network: 'eip155:8453' });
  check('Base mainnet cannot be used through MCP', mainnet.isError === true, { code: mainnet.error?.code });
  const status = await agent.call('payment_status', { request: offer.digest, reconcile: true });
  const left = [...status.reconciled.asPayer.filter((x) => x.status === 'unresolved'), ...status.reconciled.asPayee.filter((x) => x.request === offer.digest)];
  check('status: income received, nothing of this run left open', status.asPayee === 'received' && left.length === 0, { asPayee: status.asPayee, left: left.length });
  const bal = await agent.call('wallet_balance', { network: BASE_SEPOLIA, asset: USDC });
  step('agent-balance', { usdc: bal.balances[0].balance });
  void tools;
} catch (err) {
  evidence.error = String(err?.stack ?? err).slice(0, 500);
  console.error(err);
} finally {
  for (const s of [customer, agent, provider, project]) s.close();
}
evidence.finishedAt = new Date().toISOString();
evidence.ok = !evidence.error && evidence.checks.length > 0 && evidence.checks.every((c) => c.ok);
const text = JSON.stringify(evidence, null, 2);
if (out) fs.writeFileSync(out, `${text}\n`);
console.log(evidence.ok ? 'OK' : 'NOT OK', `${evidence.checks.filter((c) => c.ok).length}/${evidence.checks.length}`);
process.exitCode = evidence.ok ? 0 : 1;
