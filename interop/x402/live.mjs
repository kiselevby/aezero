// Development only: live x402 interoperability on Base Sepolia (test network, test USDC).
// Run after `node ref/experiments/base-sepolia.js run`, which funds the agent with test ETH.
//   L1: the official @x402/fetch client pays an AEZERO payee (the agent), which settles itself.
//   L2: an AEZERO agent (the customer) pays a server built with @x402/express that uses the
//       public x402.org facilitator (that server's own choice).
//   L3: the same, but the server runs the official SDK facilitator itself on Base Sepolia
//       (its operator pays the network fee; funded here with a little test ETH).
// Usage: node live.mjs [evidence.json]
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import assert from 'node:assert/strict';
import { wrapFetchWithPaymentFromConfig, decodePaymentResponseHeader } from '@x402/fetch';
import { ExactEvmScheme as ExactEvmClient } from '@x402/evm/exact/client';
import { privateKeyToAccount, generatePrivateKey } from 'viem/accounts';
import { Home, Signer, loadIdentity, randomId } from '../../ref/src/index.js';
import { createBaseUsdc, BASE_SEPOLIA, usdcAsset } from '../../ref/net/base-usdc.js';
import { fetchPaid } from '../../ref/net/x402.js';
import * as evm from '../../ref/net/evm.js';
import { httpSync } from '../../ref/net/http-sync.js';

const DIR = process.env.AEZERO_EXPERIMENT_DIR ?? path.join(os.homedir(), '.aezero-experiments', 'base-sepolia');
const FACILITATOR = process.env.FACILITATOR_URL ?? 'https://x402.org/facilitator';
const adapter = createBaseUsdc({ rpc: process.env.AEZERO_BASE_RPC });
const usdcOf = (a) => adapter.balance(BASE_SEPOLIA, a, usdcAsset(BASE_SEPOLIA)).toString();
const walletOf = (name) => loadIdentity(new Home(path.join(DIR, name))).wallets.find((w) => w.network === BASE_SEPOLIA).address;
const procs = [];
function start(file, env) {
  return new Promise((resolve, reject) => {
    const p = spawn(process.execPath, [file], { env: { ...process.env, ...env }, stdio: ['ignore', 'pipe', 'inherit'] });
    procs.push(p);
    let buf = '';
    p.stdout.on('data', (d) => { buf += d; const m = /READY (.*)\n/.exec(buf); if (m) resolve(JSON.parse(m[1])); });
    p.on('exit', (code) => reject(new Error(`${file} exited ${code}`)));
  });
}
const evidence = { network: BASE_SEPOLIA, sdk: '2.34.0', facilitator: FACILITATOR, startedAt: new Date().toISOString(), results: [] };
const record = async (name, fn) => {
  try { evidence.results.push({ name, ok: true, ...(await fn()) }); } catch (err) { evidence.results.push({ name, ok: false, error: String(err?.message ?? err) }); }
};

try {
  const customerHome = new Home(path.join(DIR, 'customer'));
  const customer = new Signer({ home: customerHome, adapters: [adapter] });

  // A throwaway account for the official client, funded with 0.03 test USDC by the customer.
  const account = privateKeyToAccount(generatePrivateKey());
  const fund = customer.pay({
    type: 'aezero/request', v: 1, id: randomId(), network: BASE_SEPOLIA, asset: usdcAsset(BASE_SEPOLIA),
    amount: '30000', payTo: account.address, expires: new Date(Date.now() + 600000).toISOString().replace(/\.\d+Z$/, 'Z'),
  });
  evidence.funding = { status: fund.status, reasons: fund.reasons, tx: fund.receipt?.settlement.tx, account: account.address };
  assert.equal(fund.status, 'paid', JSON.stringify(fund));

  await record('L1: official @x402/fetch client -> AEZERO payee, live, no facilitator', async () => {
    const aez = await start('aezero-server.mjs', { CHAIN_URL: process.env.AEZERO_BASE_RPC ?? 'https://sepolia.base.org', AEZERO_HOME: path.join(DIR, 'agent') });
    const before = usdcOf(aez.payTo);
    const pay = wrapFetchWithPaymentFromConfig(fetch, { schemes: [{ network: BASE_SEPOLIA, client: new ExactEvmClient(account) }] });
    const res = await pay(`${aez.url}/report`);
    const body = await res.json();
    assert.equal(res.status, 200, JSON.stringify(body));
    const settlement = decodePaymentResponseHeader(res.headers.get('PAYMENT-RESPONSE'));
    assert.equal(settlement.success, true);
    return { status: res.status, settlement, payeeUsdcBefore: before, payeeUsdcAfter: usdcOf(aez.payTo), bound: body.bound };
  });

  await record(`L2: AEZERO client -> @x402/express server with the public facilitator (${FACILITATOR})`, async () => {
    const payTo = walletOf('provider');
    const sdk = await start('x402-server.mjs', { FACILITATOR_URL: FACILITATOR, PAY_TO: payTo, CHAIN_URL: process.env.AEZERO_BASE_RPC ?? 'https://sepolia.base.org' });
    const before = usdcOf(payTo);
    const r = fetchPaid({ signer: customer, url: `${sdk.url}/weather` });
    assert.equal(r.http.status, 200, JSON.stringify({ status: r.status, reasons: r.reasons, body: r.http.body }));
    assert.equal(r.status, 'paid', JSON.stringify(r));
    return { status: r.http.status, settlement: r.response, payToUsdcBefore: before, payToUsdcAfter: usdcOf(payTo), receipt: r.receipt?.settlement };
  });
  await record('L3: AEZERO client -> @x402/express server running the official SDK facilitator itself, live', async () => {
    const rpc = process.env.AEZERO_BASE_RPC ?? 'https://sepolia.base.org';
    const facilitatorKey = generatePrivateKey();
    const facilitator = privateKeyToAccount(facilitatorKey).address;
    // The customer sends 0.0002 test ETH to the server operator's facilitator key for fees.
    const call = (method, params) => httpSync(rpc, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) }).body.result;
    const key = evm.fromHex(customerHome.readSecret('wallets/eip155-84532.key').trim(), 32);
    const from = evm.addressOf(key);
    const block = call('eth_getBlockByNumber', ['latest', false]);
    const tip = BigInt(call('eth_maxPriorityFeePerGas', []));
    const { raw, hash } = evm.signTransaction({ chainId: 84532, nonce: BigInt(call('eth_getTransactionCount', [from, 'pending'])), maxPriorityFeePerGas: tip, maxFeePerGas: BigInt(block.baseFeePerGas) * 2n + tip, gas: 21000n, to: facilitator, value: 200_000_000_000_000n, data: '0x' }, key);
    call('eth_sendRawTransaction', [raw]);
    for (let i = 0; i < 30 && !call('eth_getTransactionReceipt', [hash]); i++) await new Promise((r) => setTimeout(r, 2000));
    const payTo = walletOf('provider');
    const sdk = await start('x402-server.mjs', { FACILITATOR_KEY: facilitatorKey, PAY_TO: payTo, CHAIN_URL: rpc });
    const before = usdcOf(payTo);
    const r = fetchPaid({ signer: customer, url: `${sdk.url}/weather` });
    assert.equal(r.http.status, 200, JSON.stringify({ status: r.status, response: r.response }));
    assert.equal(r.status, 'paid', JSON.stringify(r));
    return { status: r.http.status, gasFundingTx: hash, settlement: r.response, payToUsdcBefore: before, payToUsdcAfter: usdcOf(payTo), receipt: r.receipt?.settlement };
  });
} catch (err) {
  evidence.error = String(err?.message ?? err);
} finally {
  for (const p of procs) p.kill();
}
evidence.finishedAt = new Date().toISOString();
evidence.ok = !evidence.error && evidence.results.length === 3 && evidence.results.every((r) => r.ok);
const text = JSON.stringify(evidence, null, 2);
if (process.argv[2]) fs.writeFileSync(process.argv[2], `${text}\n`);
console.log(text);
process.exit(evidence.ok ? 0 : 1);
