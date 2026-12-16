// Development only: a paid HTTP resource served by an AEZERO payee, speaking x402 v2.
// It settles payments itself (no facilitator), on the chain at CHAIN_URL.
import http from 'node:http';
import fs from 'node:fs';
import { Home, createIdentity, loadIdentity, setOperator, generateKey, createPolicy, Payee } from '../../ref/src/index.js';
import { createBaseUsdc, BASE_SEPOLIA, usdcAsset } from '../../ref/net/base-usdc.js';
import { paymentRequired, settlePayment } from '../../ref/net/x402.js';

const adapter = createBaseUsdc({ rpc: process.env.CHAIN_URL, pollMs: 250 });
const home = new Home(process.env.AEZERO_HOME);
if (!fs.existsSync(home.file('identity.json'))) {
  // The payee settles, so it pays network fees: draft 0.3 counts them against its mandate.
  const operator = generateKey();
  const identity = createIdentity(home);
  setOperator(home, operator.id);
  const iso = (ms) => new Date(ms).toISOString().replace(/\.\d+Z$/, 'Z');
  home.writeJson('policy.json', createPolicy(operator, {
    agent: identity.id, issued: iso(Date.now() - 60000), expires: iso(Date.now() + 86400000), mainnet: false, networks: [BASE_SEPOLIA],
    limits: [{ network: BASE_SEPOLIA, asset: 'native', maxPerPayment: '10000000000000000', maxPerPeriod: '10000000000000000', periodSeconds: 86400 }],
    payees: ['*'],
  }));
}
const payee = new Payee({ home, adapters: [adapter] });
const wallet = loadIdentity(home).wallets?.find((w) => w.network === BASE_SEPOLIA) ?? payee.createWallet(BASE_SEPOLIA);
const PRICE = process.env.PRICE ?? '10000';

const server = http.createServer((req, res) => {
  const url = `http://${req.headers.host}${req.url}`;
  const sig = req.headers['payment-signature'];
  if (!sig) {
    const request = payee.request({ network: BASE_SEPOLIA, asset: usdcAsset(BASE_SEPOLIA), amount: PRICE, memo: `GET ${req.url}` });
    const pr = paymentRequired({ request, adapter, resourceUrl: url, description: 'AEZERO interop resource' });
    res.writeHead(402, { 'content-type': 'application/json', 'PAYMENT-REQUIRED': Buffer.from(JSON.stringify(pr)).toString('base64') });
    res.end(JSON.stringify({}));
    return;
  }
  const r = settlePayment({ payee, header: sig, expect: (request) => request.memo === `GET ${req.url}` && request.amount === PRICE });
  res.writeHead(r.ok ? 200 : 402, { 'content-type': 'application/json', 'PAYMENT-RESPONSE': r.header });
  res.end(JSON.stringify(r.ok ? { data: 'paid content', payer: r.payer, bound: r.bound } : { error: r.code }));
});
server.listen(0, '127.0.0.1', () => console.log(`READY ${JSON.stringify({ url: `http://127.0.0.1:${server.address().port}`, payTo: wallet.address })}`));
