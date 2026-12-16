// The economic cycle on (simulated) Base Sepolia through MCP tools only, plus the human
// operator steps outside MCP: earn over x402, spend, verify, voluntary contribution.
import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { tmpDir } from './helpers.js';
import { createContext, handle } from '../mcp/server.js';
import { generateKey, setOperator, createPolicy } from '../src/index.js';
import { createBaseUsdc, BASE_SEPOLIA, usdcAsset } from '../net/base-usdc.js';
import { createContributionPolicy } from '../ext/contribution.js';
import { createFakeChain } from './fake-evm.js';

const USDC = usdcAsset(BASE_SEPOLIA);
let id = 1;
async function call(ctx, name, args) {
  const res = await handle(ctx, { jsonrpc: '2.0', id: id++, method: 'tools/call', params: { name, arguments: args } });
  return { ...res.result.structuredContent, isError: res.result.isError };
}
const iso = (ms) => new Date(ms).toISOString().replace(/\.\d+Z$/, 'Z');

async function world() {
  const chain = createFakeChain({ start: Math.floor(Date.now() / 1000), advancePerRead: 1 });
  const adapter = createBaseUsdc({ http: chain.http, now: chain.now, pollMs: 0 });
  const dir = tmpDir();
  const ctx = async (name) => {
    const c = await createContext({ AEZERO_SIGNER: 'local', AEZERO_HOME: path.join(dir, name) }, { extraAdapters: [adapter], now: () => new Date(chain.now()) });
    await call(c, 'identity_init', {});
    const w = await call(c, 'wallet_create', { network: BASE_SEPOLIA });
    return { ...c, address: w.wallet.address };
  };
  const customer = await ctx('customer');
  const agent = await ctx('agent');
  const provider = await ctx('provider');
  const project = await ctx('project');
  // Human operator steps, outside MCP. Every mandate covers the network fees its agent pays.
  const fees = { network: BASE_SEPOLIA, asset: 'native', maxPerPayment: '0', maxPerPeriod: '2000000000000000', periodSeconds: 86400 };
  const operate = (c, limits) => {
    const op = generateKey();
    const identity = setOperator(c.home, op.id);
    c.home.writeJson('policy.json', createPolicy(op, {
      agent: identity.id, issued: iso(Date.now() - 86400_000), expires: iso(Date.now() + 86400_000), mainnet: false,
      networks: [BASE_SEPOLIA], payees: limits ? ['*'] : [],
      limits: limits ? [{ network: BASE_SEPOLIA, asset: USDC, periodSeconds: 86400, ...limits }, fees] : [fees],
    }));
    return { op, identity };
  };
  operate(customer, { maxPerPayment: '1500000', maxPerPeriod: '3000000' });
  const agentOp = operate(agent, { maxPerPayment: '500000', maxPerPeriod: '1000000' });
  operate(provider);
  agent.home.writeJson('contribution-policy.json', createContributionPolicy(agentOp.op, {
    agent: agentOp.identity.id, issued: iso(Date.now() - 86400_000), expires: iso(Date.now() + 86400_000),
    rules: [{ project: 'Test project', network: BASE_SEPOLIA, asset: USDC, payTo: project.address, basisPoints: 500, minAmount: '1', maxPerPeriod: '100000', periodSeconds: 2592000 }],
  }));
  chain.mint(customer.address, 2_000_000n, 0n); // test faucet; the customer holds no ETH
  chain.mint(agent.address, 0n, 10n ** 16n); // the operator gives the agent test ETH for fees
  return { chain, customer, agent, provider, project };
}

test('MCP: earn over x402, spend, verify, contribute on Base (simulated chain)', async () => {
  const { chain, customer, agent, provider, project } = await world();

  // Earn: the agent offers a resource over x402; the customer pays through its own MCP server.
  const offer = await call(agent, 'x402_offer', { network: BASE_SEPOLIA, amount: '1000000', resourceUrl: 'https://agent.test/notarize' });
  assert.equal(offer.isError, false);
  const auth = await call(customer, 'x402_pay', { paymentRequired: offer.paymentRequired });
  assert.equal(auth.status, 'authorized');
  assert.equal(chain.usdcOf(agent.address), 0n, 'signing moves nothing');
  const wrong = await call(agent, 'x402_settle', { paymentSignature: auth.paymentSignature, request: `sha256:${'0'.repeat(64)}` });
  assert.equal(wrong.code, 'UNEXPECTED_REQUEST');
  const settled = await call(agent, 'x402_settle', { paymentSignature: auth.paymentSignature, request: offer.digest });
  assert.equal(settled.ok, true);
  assert.equal(settled.bound, true);
  assert.equal(chain.usdcOf(agent.address), 1_000_000n);
  assert.equal((await call(agent, 'x402_settle', { paymentSignature: auth.paymentSignature, request: offer.digest })).code, 'REPLAY');
  const done = await call(customer, 'x402_complete', { intent: auth.intentId, paymentResponse: settled.paymentResponse });
  assert.equal(done.status, 'paid');

  // Spend: the agent buys from a provider (payer settles), the provider verifies.
  const req = await call(provider, 'payment_request', { network: BASE_SEPOLIA, amount: '250000', asset: USDC, memo: 'dataset' });
  const prepared = await call(agent, 'payment_prepare', { offer: req.request });
  assert.equal(prepared.evaluation.decision, 'allow');
  const paid = await call(agent, 'payment_pay', { offer: req.request });
  assert.equal(paid.status, 'paid');
  const verified = await call(provider, 'payment_verify', { receipt: paid.receipt });
  assert.equal(verified.ok, true);
  assert.equal(verified.bound, true);

  // Voluntary contribution from the x402 income, under the operator's contribution policy.
  const contributed = await call(agent, 'contribution_apply', { request: offer.digest });
  assert.equal(contributed.results[0].status, 'contributed');
  assert.equal(chain.usdcOf(project.address), 50_000n);
  assert.equal((await call(agent, 'contribution_apply', { request: offer.digest })).results[0].reason, 'ALREADY_CONTRIBUTED');

  // Limits hold through MCP; status and balances read back.
  const big = await call(provider, 'payment_request', { network: BASE_SEPOLIA, amount: '750000', asset: USDC });
  assert.deepEqual((await call(agent, 'payment_pay', { offer: big.request })).reasons, ['OVER_PAYMENT_LIMIT']);
  const status = await call(agent, 'payment_status', { request: offer.digest, reconcile: true });
  assert.equal(status.asPayee, 'received');
  const bal = await call(agent, 'wallet_balance', { network: BASE_SEPOLIA, asset: USDC });
  assert.equal(bal.balances[0].balance, String(1_000_000 - 250_000 - 50_000));
});

test('MCP: x402 tools are refused when no EVM test network is enabled, and mainnet cannot be enabled', async () => {
  const c = await createContext({ AEZERO_SIGNER: 'local', AEZERO_HOME: path.join(tmpDir(), 'plain') });
  assert.equal((await call(c, 'x402_pay', { paymentRequired: 'e30=' })).error.code, 'X402_DISABLED');
  assert.ok(!c.adapters.some((a) => a.networks.some((n) => n.network === 'eip155:8453')));
  const b = await createContext({ AEZERO_SIGNER: 'local', AEZERO_HOME: path.join(tmpDir(), 'base'), AEZERO_BASE_SEPOLIA: '1' });
  assert.deepEqual(b.adapters.flatMap((a) => a.networks.map((n) => n.network)).filter((n) => n.startsWith('eip155:')), ['eip155:84532']);
  assert.equal((await call(b, 'wallet_create', { network: 'eip155:8453' })).isError, true);
});
