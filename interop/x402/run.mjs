// Development only: two-way interoperability between AEZERO and the official x402 SDK,
// on a local chain stand-in (offline). Usage: node run.mjs [--json]
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import assert from 'node:assert/strict';
import { wrapFetchWithPaymentFromConfig, decodePaymentResponseHeader } from '@x402/fetch';
import { ExactEvmScheme as ExactEvmClient } from '@x402/evm/exact/client';
import { privateKeyToAccount, generatePrivateKey } from 'viem/accounts';
import { Home, createIdentity, setOperator, generateKey, createPolicy, Signer } from '../../ref/src/index.js';
import { createBaseUsdc, BASE_SEPOLIA, usdcAsset } from '../../ref/net/base-usdc.js';
import { fetchPaid, decodeHeader } from '../../ref/net/x402.js';

const procs = [];
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'aezero-interop-'));
function start(file, env = {}) {
  return new Promise((resolve, reject) => {
    const p = spawn(process.execPath, [file], { env: { ...process.env, ...env }, stdio: ['ignore', 'pipe', 'inherit'] });
    procs.push(p);
    let buf = '';
    p.stdout.on('data', (d) => {
      buf += d;
      const m = /READY (.*)\n/.exec(buf);
      if (m) resolve(JSON.parse(m[1]));
    });
    p.on('exit', (code) => reject(new Error(`${file} exited ${code}`)));
  });
}
async function post(url, body) {
  try { return await (await fetch(url, { method: 'POST', body: JSON.stringify(body) })).json(); } catch (err) {
    // An idle keep-alive socket may have been closed while a synchronous AEZERO call blocked this process.
    if (err?.cause?.code !== 'UND_ERR_SOCKET' && err?.cause?.code !== 'ECONNRESET') throw err;
    return (await fetch(url, { method: 'POST', body: JSON.stringify(body) })).json();
  }
}
const results = [];
const record = (name, fn) => fn().then((evidence) => results.push({ name, ok: true, evidence }), (err) => results.push({ name, ok: false, error: String(err?.stack ?? err) }));

try {
  const chain = await start('chain-server.mjs');
  const env = { CHAIN_URL: chain.url };
  const aez = await start('aezero-server.mjs', { ...env, AEZERO_HOME: path.join(tmp, 'aezero-payee') });
  const sdk = await start('x402-server.mjs', env);
  await post(`${chain.url}/admin/mint`, { address: aez.payTo, eth: String(10n ** 16n) });
  await post(`${chain.url}/admin/mint`, { address: sdk.facilitator, eth: String(10n ** 16n) });

  // A. The official x402 client (@x402/fetch + @x402/evm) pays an AEZERO payee.
  await record('A: official @x402/fetch client -> AEZERO payee (no facilitator)', async () => {
    const account = privateKeyToAccount(generatePrivateKey());
    await post(`${chain.url}/admin/mint`, { address: account.address, usdc: '1000000' });
    const pay = wrapFetchWithPaymentFromConfig(fetch, { schemes: [{ network: 'eip155:84532', client: new ExactEvmClient(account) }] });
    const res = await pay(`${aez.url}/report`);
    const body = await res.json();
    assert.equal(res.status, 200, JSON.stringify(body));
    const settlement = decodePaymentResponseHeader(res.headers.get('PAYMENT-RESPONSE'));
    assert.equal(settlement.success, true);
    const bal = await post(`${chain.url}/admin/balances`, { addresses: [account.address, aez.payTo] });
    assert.equal(bal[aez.payTo].usdc, '10000');
    assert.equal(bal[account.address].usdc, '990000');
    assert.equal(bal[account.address].eth, '0');
    assert.equal(body.bound, false, 'a plain x402 payer is recorded as unbound');
    return { status: res.status, settlement, balances: bal, payerHadEth: false };
  });

  // B. An AEZERO agent pays a server built with the official SDK (@x402/express, SDK facilitator).
  const operator = generateKey();
  const home = new Home(path.join(tmp, 'aezero-buyer'));
  const id = createIdentity(home);
  setOperator(home, operator.id);
  const adapter = createBaseUsdc({ rpc: chain.url, pollMs: 250 });
  const signer = new Signer({ home, adapters: [adapter] });
  const buyer = signer.createWallet(BASE_SEPOLIA);
  await post(`${chain.url}/admin/mint`, { address: buyer.address, usdc: '1000000' });
  const day = 86400_000;
  const iso = (ms) => new Date(ms).toISOString().replace(/\.\d+Z$/, 'Z');
  home.writeJson('policy.json', createPolicy(operator, {
    agent: id.id, issued: iso(Date.now() - day), expires: iso(Date.now() + day), mainnet: false, networks: [BASE_SEPOLIA],
    limits: [{ network: BASE_SEPOLIA, asset: usdcAsset(BASE_SEPOLIA), maxPerPayment: '50000', maxPerPeriod: '100000', periodSeconds: 86400 }],
    payees: ['*'],
  }));

  await record('B: AEZERO client -> official @x402/express server (SDK facilitator)', async () => {
    const r = fetchPaid({ signer, url: `${sdk.url}/weather` });
    assert.equal(r.http.status, 200, JSON.stringify(r.http.body ?? r));
    assert.equal(r.status, 'paid', JSON.stringify(r));
    assert.deepEqual(r.http.body, { weather: 'sunny' });
    const bal = await post(`${chain.url}/admin/balances`, { addresses: [buyer.address, sdk.payTo] });
    assert.equal(bal[sdk.payTo].usdc, '10000');
    assert.equal(bal[buyer.address].eth, '0');
    const entry = home.readLedger().find((e) => e.kind === 'payment');
    assert.ok(entry?.receipt, 'AEZERO receipt recorded');
    return { status: r.http.status, settlement: r.response, balances: bal, aezeroReceipt: entry.receipt.settlement };
  });

  await record('C: AEZERO client -> AEZERO payee over HTTP, bound to the payer identity', async () => {
    const r = fetchPaid({ signer, url: `${aez.url}/report` });
    assert.equal(r.status, 'paid', JSON.stringify(r));
    assert.equal(r.http.body.bound, true);
    assert.equal(r.http.body.payer, id.id);
    return { status: r.http.status, payer: r.http.body.payer, bound: true, settlement: r.response };
  });

  await record('D: the AEZERO payee rejects a replayed official-client PAYMENT-SIGNATURE', async () => {
    const account = privateKeyToAccount(generatePrivateKey());
    await post(`${chain.url}/admin/mint`, { address: account.address, usdc: '1000000' });
    let captured;
    const spy = async (input, init) => {
      const req = new Request(input, init);
      if (req.headers.get('PAYMENT-SIGNATURE')) captured = req.headers.get('PAYMENT-SIGNATURE');
      return fetch(req);
    };
    const pay = wrapFetchWithPaymentFromConfig(spy, { schemes: [{ network: 'eip155:84532', client: new ExactEvmClient(account) }] });
    assert.equal((await pay(`${aez.url}/report`)).status, 200);
    const again = await fetch(`${aez.url}/report`, { headers: { 'PAYMENT-SIGNATURE': captured } });
    assert.equal(again.status, 402);
    const resp = decodeHeader(again.headers.get('PAYMENT-RESPONSE'));
    assert.equal(resp.errorReason, 'REPLAY');
    const bal = await post(`${chain.url}/admin/balances`, { addresses: [account.address] });
    assert.equal(bal[account.address].usdc, '990000');
    return { replayStatus: again.status, errorReason: resp.errorReason };
  });

  await record('E: the operator policy applies to an official SDK server: over-limit price is refused before signing', async () => {
    const tight = new Home(path.join(tmp, 'aezero-tight'));
    const tid = createIdentity(tight);
    setOperator(tight, operator.id);
    const ts = new Signer({ home: tight, adapters: [adapter] });
    ts.createWallet(BASE_SEPOLIA);
    tight.writeJson('policy.json', createPolicy(operator, {
      agent: tid.id, issued: iso(Date.now() - day), expires: iso(Date.now() + day), mainnet: false, networks: [BASE_SEPOLIA],
      limits: [{ network: BASE_SEPOLIA, asset: usdcAsset(BASE_SEPOLIA), maxPerPayment: '5000', maxPerPeriod: '5000', periodSeconds: 86400 }],
      payees: ['*'],
    }));
    const r = fetchPaid({ signer: ts, url: `${sdk.url}/weather` });
    assert.equal(r.status, 'denied');
    assert.deepEqual(r.reasons, ['OVER_PAYMENT_LIMIT']);
    return { status: r.status, reasons: r.reasons };
  });
} finally {
  for (const p of procs) p.kill();
}

const pass = results.filter((r) => r.ok).length;
for (const r of results) console.log(`${r.ok ? 'ok  ' : 'FAIL'} ${r.name}${r.ok ? '' : `\n${r.error}`}`);
console.log(`\n${pass}/${results.length} passed`);
if (process.argv.includes('--json')) fs.writeFileSync('last-run.json', JSON.stringify({ when: new Date().toISOString(), sdk: '2.34.0', results }, null, 2));
process.exit(pass === results.length ? 0 : 1);
