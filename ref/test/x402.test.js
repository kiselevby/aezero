// Offline tests of the x402 v2 binding between AEZERO clients and payees on a simulated chain.
import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { Home, createIdentity, setOperator, generateKey, createPolicy, Signer, Payee } from '../src/index.js';
import { createBaseUsdc, BASE_SEPOLIA, usdcAsset } from '../net/base-usdc.js';
import { paymentRequired, payRequirement, settlePayment, fetchPaid, decodeHeader, encodeHeader } from '../net/x402.js';
import * as evm from '../net/evm.js';
import { createFakeChain } from './fake-evm.js';
import { tmpDir } from './helpers.js';

const USDC = usdcAsset(BASE_SEPOLIA);

function world({ payees = ['*'] } = {}) {
  const chain = createFakeChain();
  const adapter = createBaseUsdc({ http: chain.http, now: chain.now, pollMs: 0 });
  const now = () => new Date(chain.now());
  const operator = generateKey();
  const buyerHome = new Home(path.join(tmpDir(), 'buyer'));
  const sellerHome = new Home(path.join(tmpDir(), 'seller'));
  const id = createIdentity(buyerHome, { now: now() });
  setOperator(buyerHome, operator.id);
  const sellerId = createIdentity(sellerHome, { now: now() });
  setOperator(sellerHome, operator.id);
  const signer = new Signer({ home: buyerHome, adapters: [adapter], now });
  const payee = new Payee({ home: sellerHome, adapters: [adapter], now });
  const bw = signer.createWallet(BASE_SEPOLIA);
  const sw = payee.createWallet(BASE_SEPOLIA);
  chain.mint(bw.address, 5_000_000n, 0n); // the buyer holds USDC only, no ETH
  chain.mint(sw.address, 0n, 10n ** 16n);
  const t = chain.now();
  buyerHome.writeJson('policy.json', createPolicy(operator, {
    agent: id.id, issued: new Date(t - 86400_000).toISOString().replace(/\.\d+Z$/, 'Z'),
    expires: new Date(t + 86400_000 * 30).toISOString().replace(/\.\d+Z$/, 'Z'),
    mainnet: false, networks: [BASE_SEPOLIA],
    limits: [{ network: BASE_SEPOLIA, asset: USDC, maxPerPayment: '2000000', maxPerPeriod: '3000000', periodSeconds: 86400 }],
    payees,
  }));
  // The seller settles payments itself: its mandate covers the network fees it pays.
  sellerHome.writeJson('policy.json', createPolicy(operator, {
    agent: sellerId.id, issued: new Date(t - 86400_000).toISOString().replace(/\.\d+Z$/, 'Z'),
    expires: new Date(t + 86400_000 * 30).toISOString().replace(/\.\d+Z$/, 'Z'),
    mainnet: false, networks: [BASE_SEPOLIA],
    limits: [{ network: BASE_SEPOLIA, asset: 'native', maxPerPayment: '0', maxPerPeriod: '10000000000000000', periodSeconds: 86400 }],
    payees: [],
  }));

  // A paid HTTP resource served by the AEZERO payee.
  const server = (url, { headers = {} } = {}) => {
    const sig = headers['PAYMENT-SIGNATURE'];
    if (!sig) {
      const request = payee.request({ network: BASE_SEPOLIA, asset: USDC, amount: '1000000', memo: url });
      return { status: 402, body: {}, headers: { 'payment-required': encodeHeader(paymentRequired({ request, adapter, resourceUrl: url })) } };
    }
    const r = settlePayment({ payee, header: sig, expect: (req) => req.memo === url && req.amount === '1000000' });
    if (!r.ok) return { status: 402, body: { error: r.code }, headers: { 'payment-response': r.header } };
    return { status: 200, body: { report: 'paid content' }, headers: { 'payment-response': r.header } };
  };
  return { chain, adapter, signer, payee, bw, sw, server, buyerHome, sellerHome, id };
}

test('AEZERO client pays an AEZERO payee over x402: bound, settled by the payee, receipt recorded', () => {
  const w = world();
  const r = fetchPaid({ signer: w.signer, url: 'https://seller.test/report', http: w.server });
  assert.equal(r.http.status, 200);
  assert.equal(r.status, 'paid');
  assert.equal(r.response.success, true);
  assert.equal(w.chain.usdcOf(w.sw.address), 1_000_000n);
  assert.equal(w.chain.ethOf(w.bw.address), 0n, 'the payer needed no ETH');
  const received = w.sellerHome.readLedger().find((e) => e.kind === 'received');
  assert.equal(received.bound, true);
  assert.equal(received.payer, w.id.id);
  assert.ok(BigInt(received.fee.amount) > 0n);
});

test('the payload is a standard x402 v2 exact/EIP-3009 payload', () => {
  const w = world();
  const first = w.server('https://seller.test/a');
  const pr = decodeHeader(first.headers['payment-required']);
  assert.equal(pr.x402Version, 2);
  assert.equal(pr.accepts[0].scheme, 'exact');
  assert.equal(pr.accepts[0].extra.name, 'USDC');
  const paid = payRequirement({ signer: w.signer, paymentRequired: pr });
  const p = decodeHeader(paid.header);
  assert.deepEqual(Object.keys(p.payload.authorization).sort(), ['from', 'nonce', 'to', 'validAfter', 'validBefore', 'value']);
  assert.match(p.payload.signature, /^0x[0-9a-f]{130}$/);
  assert.equal(p.accepted.payTo, pr.accepts[0].payTo);
  assert.equal(p.extensions.aezero.info.request.payTo, pr.accepts[0].payTo, 'server extension echoed');
  assert.ok(p.extensions.aezero.info.receipt, 'receipt added');
  const domain = { ...w.adapter.domain };
  assert.equal(evm.recoverAddress(evm.authorizationDigest(domain, p.payload.authorization), p.payload.signature), w.bw.address);
});

test('the operator policy applies to x402 payments: over-limit is denied, unknown payees need approval', () => {
  const w = world({ payees: ['0x0000000000000000000000000000000000000001'] });
  const r = fetchPaid({ signer: w.signer, url: 'https://seller.test/r', http: w.server });
  assert.equal(r.status, 'approval-required');
  assert.equal(w.chain.usdcOf(w.sw.address), 0n);
  const big = world();
  const pr = decodeHeader(big.server('https://seller.test/r').headers['payment-required']);
  pr.accepts[0].amount = '9000000';
  pr.extensions.aezero.info.request = { ...pr.extensions.aezero.info.request, amount: '9000000' };
  assert.deepEqual(payRequirement({ signer: big.signer, paymentRequired: pr }).reasons, ['INVALID_REQUEST_SIGNATURE'], 'a modified signed request fails its signature');
  const plain = { x402Version: 2, resource: { url: 'https://other.test/x' }, accepts: [{ ...pr.accepts[0], amount: '2500000', extra: { name: 'USDC', version: '2' } }] };
  const denied = payRequirement({ signer: big.signer, paymentRequired: plain });
  assert.equal(denied.status, 'denied');
  assert.deepEqual(denied.reasons, ['OVER_PAYMENT_LIMIT']);
});

test('a requirement that does not match the signed AEZERO request is refused', () => {
  const w = world();
  const pr = decodeHeader(w.server('https://seller.test/r').headers['payment-required']);
  pr.accepts[0].payTo = '0x000000000000000000000000000000000000dEaD';
  assert.deepEqual(payRequirement({ signer: w.signer, paymentRequired: pr }).reasons, ['REQUIREMENT_MISMATCH']);
});

test('a plain x402 server (no AEZERO extension) can be paid; the payment is still policy-checked and recorded', () => {
  const w = world();
  const pr = {
    x402Version: 2, resource: { url: 'https://other.test/data' },
    accepts: [{ scheme: 'exact', network: BASE_SEPOLIA, amount: '250000', asset: w.adapter.domain.verifyingContract, payTo: w.sw.address, maxTimeoutSeconds: 60, extra: { name: 'USDC', version: '2' } }],
  };
  const paid = payRequirement({ signer: w.signer, paymentRequired: pr });
  assert.equal(paid.status, 'authorized');
  assert.equal(paid.payload.extensions, undefined, 'no unsolicited extensions');
  assert.ok(w.buyerHome.readLedger().some((e) => e.kind === 'pending' && e.intent.amount === '250000'));
});

test('a tampered or replayed PAYMENT-SIGNATURE is rejected without moving funds twice', () => {
  const w = world();
  const pr = decodeHeader(w.server('https://seller.test/r').headers['payment-required']);
  const paid = payRequirement({ signer: w.signer, paymentRequired: pr });
  const tampered = decodeHeader(paid.header);
  tampered.payload.authorization.to = w.bw.address;
  assert.equal(settlePayment({ payee: w.payee, header: encodeHeader(tampered), expect: pr.accepts[0].extra.aezeroRequest }).code, 'INVALID_AUTHORIZATION');
  assert.equal(settlePayment({ payee: w.payee, header: paid.header, expect: pr.accepts[0].extra.aezeroRequest }).ok, true);
  assert.equal(settlePayment({ payee: w.payee, header: paid.header, expect: pr.accepts[0].extra.aezeroRequest }).code, 'REPLAY');
  assert.equal(w.chain.usdcOf(w.sw.address), 1_000_000n);
  assert.equal(settlePayment({ payee: w.payee, header: 'not base64!', expect: pr.accepts[0].extra.aezeroRequest }).code, 'INVALID_PAYLOAD');
});

test('the server decides which request pays for a resource: a cheaper request for another resource is rejected', () => {
  const w = world();
  const cheap = w.payee.request({ network: BASE_SEPOLIA, asset: USDC, amount: '1000', memo: 'https://seller.test/cheap' });
  const pr = paymentRequired({ request: cheap, adapter: w.adapter, resourceUrl: 'https://seller.test/cheap' });
  const paid = payRequirement({ signer: w.signer, paymentRequired: pr });
  assert.equal(paid.status, 'authorized');
  const r = w.server('https://seller.test/report', { headers: { 'PAYMENT-SIGNATURE': paid.header } });
  assert.equal(r.status, 402);
  assert.equal(decodeHeader(r.headers['payment-response']).errorReason, 'UNEXPECTED_REQUEST');
  assert.equal(settlePayment({ payee: w.payee, header: paid.header }).code, 'EXPECTATION_REQUIRED');
  assert.equal(w.chain.usdcOf(w.sw.address), 0n);
});
