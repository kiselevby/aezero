// Offline tests of the optional Base Sepolia USDC adapter against a simulated EIP-3009 chain.
import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import {
  Home, createIdentity, setOperator, generateKey, createPolicy, Signer, Payee, signDoc,
} from '../src/index.js';
import { createBaseUsdc, BASE_SEPOLIA, usdcAsset } from '../net/base-usdc.js';
import * as evm from '../net/evm.js';
import { createFakeChain } from './fake-evm.js';
import { tmpDir } from './helpers.js';

const USDC = usdcAsset(BASE_SEPOLIA);
const FEES = { network: BASE_SEPOLIA, asset: 'native', maxPerPayment: '0', maxPerPeriod: '10000000000000000', periodSeconds: 86400 };

function world({ adapterOptions = {}, usdc = 10_000_000n, eth = 10n ** 16n, sellerEth = 10n ** 16n, limits = {} } = {}) {
  const chain = createFakeChain();
  const adapter = createBaseUsdc({ http: chain.http, now: chain.now, pollMs: 0, ...adapterOptions });
  const now = () => new Date(chain.now());
  const operator = generateKey();
  const buyerHome = new Home(path.join(tmpDir(), 'buyer'));
  const sellerHome = new Home(path.join(tmpDir(), 'seller'));
  const buyerId = createIdentity(buyerHome, { now: now() });
  setOperator(buyerHome, operator.id);
  const sellerId = createIdentity(sellerHome, { now: now() });
  setOperator(sellerHome, operator.id);
  const signer = new Signer({ home: buyerHome, adapters: [adapter], now });
  const payee = new Payee({ home: sellerHome, adapters: [adapter], now });
  const buyerWallet = signer.createWallet(BASE_SEPOLIA);
  const sellerWallet = payee.createWallet(BASE_SEPOLIA);
  chain.mint(buyerWallet.address, usdc, eth);
  chain.mint(sellerWallet.address, 0n, sellerEth);
  const t = new Date(chain.now());
  buyerHome.writeJson('policy.json', createPolicy(operator, {
    agent: buyerId.id, issued: new Date(t.getTime() - 86400_000).toISOString().replace(/\.\d+Z$/, 'Z'),
    expires: new Date(t.getTime() + 30 * 86400_000).toISOString().replace(/\.\d+Z$/, 'Z'),
    mainnet: false, networks: [BASE_SEPOLIA],
    limits: [{ network: BASE_SEPOLIA, asset: USDC, maxPerPayment: '5000000', maxPerPeriod: '8000000', periodSeconds: 86400, ...limits }, FEES],
    payees: ['*'],
  }));
  // Settling received payments pays network fees: the seller's mandate covers fees only.
  sellerHome.writeJson('policy.json', createPolicy(operator, {
    agent: sellerId.id, issued: new Date(t.getTime() - 86400_000).toISOString().replace(/\.\d+Z$/, 'Z'),
    expires: new Date(t.getTime() + 30 * 86400_000).toISOString().replace(/\.\d+Z$/, 'Z'),
    mainnet: false, networks: [BASE_SEPOLIA], limits: [FEES], payees: [],
  }));
  return { chain, adapter, signer, payee, buyerWallet, sellerWallet, buyerId, buyerHome, sellerHome, operator };
}

const ask = (payee, value = '1500000') => payee.request({ network: BASE_SEPOLIA, asset: USDC, amount: value, memo: 'GET /report' });

test('payer settles: funds move once, the receipt verifies, the fee is recorded', () => {
  const w = world();
  const request = ask(w.payee);
  const paid = w.signer.pay(request);
  assert.equal(paid.status, 'paid');
  assert.equal(w.chain.usdcOf(w.sellerWallet.address), 1_500_000n);
  assert.equal(w.chain.usdcOf(w.buyerWallet.address), 8_500_000n);
  const entry = w.buyerHome.readLedger().find((e) => e.kind === 'payment');
  assert.equal(entry.fee.asset, 'native');
  assert.ok(BigInt(entry.fee.amount) > 0n);
  const v = w.payee.verifyReceipt(paid.receipt);
  assert.equal(v.ok, true);
  assert.equal(v.bound, true);
  assert.equal(v.payer, w.buyerId.id);
});

test('T26 closed: an observer cannot claim a payment it saw on the chain, before or after the payer', () => {
  const w = world();
  const request = ask(w.payee);
  const paid = w.signer.pay(request);
  const thief = generateKey();
  const stolen = signDoc({ ...paid.receipt, payer: thief.id }, thief);
  assert.equal(w.payee.verifyReceipt(stolen).ok, false);
  assert.equal(w.payee.verifyReceipt(stolen).code, 'NOT_SETTLED');
  const genuine = w.payee.verifyReceipt(paid.receipt);
  assert.equal(genuine.ok, true);
  assert.equal(w.payee.verifyReceipt(stolen).ok, false);
});

test('the binding nonce commits to the request and the payer key', () => {
  const w = world();
  const request = ask(w.payee);
  w.signer.pay(request);
  const tx = w.buyerHome.readLedger().find((e) => e.kind === 'payment').settlement.tx;
  const transfer = w.adapter.confirm({ network: BASE_SEPOLIA, tx });
  const digestOf = w.buyerHome.readLedger().find((e) => e.kind === 'payment').intent.request;
  assert.equal(transfer.reference, evm.bindingNonce(digestOf, w.buyerId.id));
  assert.notEqual(transfer.reference, evm.bindingNonce(digestOf, generateKey().id));
});

test('payee settles (x402 flow): authorization, receipt, settlement, completion', () => {
  const w = world({ eth: 0n });
  const request = ask(w.payee);
  const auth = w.signer.pay(request, { settle: 'payee' });
  assert.equal(auth.status, 'authorized');
  assert.equal(w.chain.usdcOf(w.sellerWallet.address), 0n, 'signing moves nothing');
  const accepted = w.payee.acceptAuthorization({ request: auth.intent.request, payment: auth.payment, receipt: auth.receipt });
  assert.equal(accepted.ok, true);
  assert.equal(accepted.bound, true);
  assert.equal(accepted.payer, w.buyerId.id);
  assert.equal(w.chain.usdcOf(w.sellerWallet.address), 1_500_000n);
  assert.ok(w.chain.ethOf(w.sellerWallet.address) < 10n ** 16n, 'the payee paid the network fee');
  const done = w.signer.complete({ intent: auth.intent.id, tx: accepted.tx });
  assert.equal(done.status, 'paid');
  assert.equal(w.signer.pay(request).status, 'refused');
});

test('an authorization counts against the budget until it settles or expires', () => {
  const w = world({ limits: { maxPerPeriod: '2000000' } });
  const a = w.signer.pay(ask(w.payee), { settle: 'payee' });
  assert.equal(a.status, 'authorized');
  const b = w.signer.pay(ask(w.payee), { settle: 'payee' });
  assert.equal(b.status, 'denied');
  assert.deepEqual(b.reasons, ['OVER_PERIOD_LIMIT']);
  w.chain.advance(600); // the first authorization expires unused
  const r = w.signer.reconcile();
  assert.equal(r[0].status, 'aborted');
  assert.equal(w.signer.pay(ask(w.payee), { settle: 'payee' }).status, 'authorized');
});

test('a plain x402 payment (no AEZERO receipt) is accepted only when allowed, and is marked unbound', () => {
  const w = world();
  const request = ask(w.payee);
  const auth = w.signer.pay(request, { settle: 'payee' });
  assert.equal(w.payee.acceptAuthorization({ request: auth.intent.request, payment: auth.payment }).code, 'RECEIPT_REQUIRED');
  const r = w.payee.acceptAuthorization({ request: auth.intent.request, payment: auth.payment, allowUnbound: true });
  assert.equal(r.ok, true);
  assert.equal(r.bound, false);
  assert.equal(r.payer, null);
});

test('a receipt by another identity, or for another request, is rejected', () => {
  const w = world();
  const r1 = ask(w.payee);
  const r2 = ask(w.payee);
  const auth = w.signer.pay(r1, { settle: 'payee' });
  const thief = generateKey();
  const forged = signDoc({ ...auth.receipt, payer: thief.id }, thief);
  assert.equal(w.payee.acceptAuthorization({ request: auth.intent.request, payment: auth.payment, receipt: forged }).code, 'WRONG_REFERENCE');
  const other = w.payee.acceptAuthorization({ request: w.signer.preview(r2).request, payment: auth.payment, receipt: auth.receipt });
  assert.equal(other.code, 'RECEIPT_MISMATCH');
});

test('replay and double settlement: one authorization pays once', () => {
  const w = world();
  const request = ask(w.payee);
  const auth = w.signer.pay(request, { settle: 'payee' });
  const args = { request: auth.intent.request, payment: auth.payment, receipt: auth.receipt };
  assert.equal(w.payee.acceptAuthorization(args).ok, true);
  assert.equal(w.payee.acceptAuthorization(args).code, 'REPLAY');
  assert.equal(w.chain.usdcOf(w.sellerWallet.address), 1_500_000n);
  const done = w.signer.complete({ intent: auth.intent.id, tx: w.sellerHome.readLedger().find((e) => e.kind === 'received').tx });
  assert.equal(w.payee.verifyReceipt(done.receipt).code, 'REPLAY');
});

test('front-running: a third party submits the copied authorization first; the payee still gets paid once', () => {
  const w = world();
  const request = ask(w.payee);
  const auth = w.signer.pay(request, { settle: 'payee' });
  w.chain.state.holdSends = true;
  w.chain.state.onReceiptQuery = () => {
    w.chain.submitAs(evm.generateSecretKey(), evm.encodeTransferWithAuthorization(auth.payment.authorization, auth.payment.signature));
    w.chain.state.holdSends = false;
    w.chain.mine(); // the payee's own transaction now reverts: the nonce is used
  };
  const r = w.payee.acceptAuthorization({ request: auth.intent.request, payment: auth.payment, receipt: auth.receipt });
  assert.equal(r.ok, true);
  assert.equal(w.chain.usdcOf(w.sellerWallet.address), 1_500_000n);
  assert.equal(w.chain.usdcOf(w.buyerWallet.address), 8_500_000n);
});

test('an authorization already used by someone else before submission is recognised, not resubmitted', () => {
  const w = world();
  const auth = w.signer.pay(ask(w.payee), { settle: 'payee' });
  w.chain.submitAs(evm.generateSecretKey(), evm.encodeTransferWithAuthorization(auth.payment.authorization, auth.payment.signature));
  const sent = w.chain.state.sent.length;
  const r = w.payee.acceptAuthorization({ request: auth.intent.request, payment: auth.payment, receipt: auth.receipt });
  assert.equal(r.ok, true);
  assert.equal(w.chain.state.sent.length, sent);
});

test('a dropped transaction becomes definite once the authorization expires: nothing moved, budget freed', () => {
  const w = world();
  w.chain.state.dropSends = true;
  const r = w.signer.pay(ask(w.payee));
  assert.equal(r.status, 'refused');
  assert.deepEqual(r.reasons, ['TRANSFER_EXPIRED']);
  assert.ok(w.buyerHome.readLedger().some((e) => e.kind === 'aborted'));
  w.chain.state.dropSends = false;
  assert.equal(w.signer.pay(ask(w.payee)).status, 'paid');
});

test('an unknown outcome stays pending and is resolved by reconcile', () => {
  const w = world();
  w.chain.state.holdSends = true;
  w.chain.state.offlineAfterSend = true;
  const r = w.signer.pay(ask(w.payee));
  assert.equal(r.status, 'unresolved');
  w.chain.state.offline = false;
  w.chain.state.offlineAfterSend = false;
  w.chain.mine();
  const rec = w.signer.reconcile();
  assert.equal(rec[0].status, 'paid');
  assert.equal(w.payee.verifyReceipt(rec[0].receipt).ok, true);
});

test('the payee rejects expired, underpaying, or misdirected authorizations before submitting', () => {
  const w = world();
  const request = ask(w.payee);
  const auth = w.signer.pay(request, { settle: 'payee', validSeconds: 30 });
  w.chain.advance(60);
  const sent = w.chain.state.sent.length;
  assert.equal(w.payee.acceptAuthorization({ request: auth.intent.request, payment: auth.payment, receipt: auth.receipt }).code, 'AUTHORIZATION_EXPIRED');
  const tampered = { ...auth.payment, authorization: { ...auth.payment.authorization, value: '1' } };
  assert.equal(w.payee.acceptAuthorization({ request: auth.intent.request, payment: tampered, receipt: auth.receipt }).code, 'INVALID_AUTHORIZATION');
  assert.equal(w.chain.state.sent.length, sent);
});

test('network fees are capped; a payer without gas is told so; nothing moves', () => {
  const capped = world({ adapterOptions: { maxFeeWei: 1n } });
  assert.deepEqual(capped.signer.pay(ask(capped.payee)).reasons, ['FEE_TOO_HIGH']);
  const broke = world({ eth: 0n });
  assert.deepEqual(broke.signer.pay(ask(broke.payee)).reasons, ['INSUFFICIENT_GAS']);
  assert.equal(broke.chain.usdcOf(broke.sellerWallet.address), 0n);
});

test('refuses to sign on a node that reports another chain', () => {
  const w = world();
  const http = (url, opts) => {
    const body = JSON.parse(opts.body);
    if (body.method === 'eth_chainId') return { status: 200, body: { jsonrpc: '2.0', id: body.id, result: '0x2105' } };
    return w.chain.http(url, opts);
  };
  const wrong = createBaseUsdc({ http, now: w.chain.now, pollMs: 0 });
  const signer = new Signer({ home: w.buyerHome, adapters: [wrong], now: () => new Date(w.chain.now()) });
  assert.deepEqual(signer.pay(ask(w.payee)).reasons, ['WRONG_NETWORK']);
  assert.equal(w.chain.state.sent.length, 0);
});

test('this beta refuses Base mainnet', () => {
  assert.throws(() => createBaseUsdc({ network: 'eip155:8453' }), /UNSUPPORTED_NETWORK/);
});

test('payer settles, outcome unknown, the transaction never lands: reconcile proves it expired and frees the budget', () => {
  const w = world();
  w.chain.state.dropSends = true;
  w.chain.state.offlineAfterSend = true;
  const r = w.signer.pay(ask(w.payee));
  assert.equal(r.status, 'unresolved');
  w.chain.state.offline = false;
  w.chain.state.offlineAfterSend = false;
  assert.equal(w.signer.reconcile()[0].status, 'unresolved', 'still inside the validity window');
  w.chain.advance(600);
  assert.equal(w.signer.reconcile()[0].status, 'aborted');
  assert.equal(w.chain.usdcOf(w.sellerWallet.address), 0n);
  w.chain.state.dropSends = false;
  assert.equal(w.signer.pay(ask(w.payee)).status, 'paid');
});

test('payee settlement interrupted: payee reconcile records the income once it lands, or aborts after expiry', () => {
  const w = world();
  const auth = w.signer.pay(ask(w.payee), { settle: 'payee' });
  w.chain.state.holdSends = true;
  w.chain.state.offlineAfterSend = true;
  const r = w.payee.acceptAuthorization({ request: auth.intent.request, payment: auth.payment, receipt: auth.receipt });
  assert.equal(r.code, 'SETTLEMENT_UNRESOLVED');
  w.chain.state.offline = false;
  w.chain.state.offlineAfterSend = false;
  assert.ok(w.sellerHome.readLedger().some((e) => e.kind === 'settling'), 'the attempt stays open');
  assert.equal(w.sellerHome.readLedger().some((e) => e.kind === 'settle-aborted'), false, 'never aborted while uncertain');
  w.chain.state.holdSends = false;
  w.chain.mine();
  const [rec] = w.payee.reconcile();
  assert.equal(rec.status, 'received');
  const entry = w.sellerHome.readLedger().find((e) => e.kind === 'received');
  assert.equal(entry.payer, w.buyerId.id);
  assert.equal(w.signer.reconcile()[0].status, 'paid');

  const b = w.signer.pay(ask(w.payee), { settle: 'payee' });
  w.chain.state.dropSends = true;
  w.chain.state.offlineAfterSend = true;
  assert.equal(w.payee.acceptAuthorization({ request: b.intent.request, payment: b.payment, receipt: b.receipt }).code, 'SETTLEMENT_UNRESOLVED');
  w.chain.state.offline = false;
  w.chain.advance(600);
  assert.equal(w.payee.reconcile()[0].status, 'aborted');
});

test('review fixes: a shared authorization that fails before sending is not aborted; a third party can still settle it', () => {
  const w = world({ sellerEth: 0n });
  const auth = w.signer.pay(ask(w.payee), { settle: 'payee' });
  const r = w.payee.acceptAuthorization({ request: auth.intent.request, payment: auth.payment, receipt: auth.receipt });
  assert.equal(r.code, 'SETTLEMENT_UNRESOLVED');
  assert.equal(r.reason, 'INSUFFICIENT_GAS');
  assert.equal(w.sellerHome.readLedger().some((e) => e.kind === 'settle-aborted'), false);
  w.chain.submitAs(evm.generateSecretKey(), evm.encodeTransferWithAuthorization(auth.payment.authorization, auth.payment.signature));
  assert.equal(w.payee.reconcile()[0].status, 'received');
  assert.equal(w.chain.usdcOf(w.sellerWallet.address), 1_500_000n);
});

test('review fixes: validity must be 10..3600 seconds; a pending authorization counts until it expires', () => {
  const w = world({ limits: { maxPerPeriod: '2000000', periodSeconds: 60 } });
  assert.deepEqual(w.signer.pay(ask(w.payee), { settle: 'payee', validSeconds: '99999' }).reasons, ['INVALID_VALIDITY']);
  assert.deepEqual(w.signer.pay(ask(w.payee), { settle: 'payee', validSeconds: 5 }).reasons, ['INVALID_VALIDITY']);
  assert.equal(w.signer.pay(ask(w.payee), { settle: 'payee', validSeconds: 600 }).status, 'authorized');
  w.chain.advance(120); // the period has passed, but the authorization is still valid
  assert.deepEqual(w.signer.pay(ask(w.payee), { settle: 'payee' }).reasons, ['OVER_PERIOD_LIMIT']);
});

test('review fixes: a bogus block hint from the payer cannot hide a settled transfer', () => {
  const w = world();
  const auth = w.signer.pay(ask(w.payee), { settle: 'payee' });
  w.chain.submitAs(evm.generateSecretKey(), evm.encodeTransferWithAuthorization(auth.payment.authorization, auth.payment.signature));
  for (const blockHint of ['999999999999', 'abc', '-5']) {
    const payment = { ...auth.payment, blockHint };
    const home = w.sellerHome;
    const before = home.readLedger().length;
    const r = w.payee.acceptAuthorization({ request: auth.intent.request, payment, receipt: auth.receipt });
    assert.ok(r.ok || r.code === 'REPLAY', `${blockHint}: ${r.code}`);
    assert.ok(home.readLedger().length >= before);
  }
  assert.equal(w.sellerHome.readLedger().filter((e) => e.kind === 'received').length, 1);
});

test('review fixes: an unresolved contribution is not paid again for the same income', async () => {
  const { createContributionPolicy, contribute } = await import('../ext/contribution.js');
  const w = world();
  const request = ask(w.payee, '2000000');
  // The seller earns, then contributes 10% to a project; the first attempt has an unknown outcome.
  const auth = w.signer.pay(request, { settle: 'payee' });
  const got = w.payee.acceptAuthorization({ request: auth.intent.request, payment: auth.payment, receipt: auth.receipt });
  assert.equal(got.ok, true);
  const project = evm.addressOf(evm.generateSecretKey());
  const t = w.chain.now();
  const iso = (ms) => new Date(ms).toISOString().replace(/\.\d+Z$/, 'Z');
  const sellerSigner = new Signer({ home: w.sellerHome, adapters: [w.adapter], now: () => new Date(w.chain.now()) });
  const op = w.operator;
  w.sellerHome.writeJson('policy.json', createPolicy(op, {
    agent: sellerSigner.identity().id, issued: iso(t - 86400_000), expires: iso(t + 86400_000), mainnet: false, networks: [BASE_SEPOLIA],
    limits: [{ network: BASE_SEPOLIA, asset: USDC, maxPerPayment: '1000000', maxPerPeriod: '1000000', periodSeconds: 86400 }, FEES], payees: ['*'],
  }));
  w.sellerHome.writeJson('contribution-policy.json', createContributionPolicy(op, {
    agent: sellerSigner.identity().id, issued: iso(t - 86400_000), expires: iso(t + 86400_000),
    rules: [{ project: 'P', network: BASE_SEPOLIA, asset: USDC, payTo: project, basisPoints: 1000, minAmount: '1', maxPerPeriod: '1000000', periodSeconds: 86400 }],
  }));
  const income = { request: w.payee.issuedRequest(auth.intent.request), tx: got.tx };
  w.chain.state.holdSends = true;
  w.chain.state.offlineAfterSend = true;
  const [first] = contribute({ signer: sellerSigner, income });
  assert.equal(first.status, 'unresolved');
  w.chain.state.offline = false;
  w.chain.state.offlineAfterSend = false;
  w.chain.state.holdSends = false;
  w.chain.mine();
  const [second] = contribute({ signer: sellerSigner, income });
  assert.equal(second.reason, 'ALREADY_CONTRIBUTED');
  assert.equal(w.chain.usdcOf(project), 200_000n);
});

test('fees count against the mandate: no fee limit, no submission; fees cannot drain the wallet', () => {
  // A payee whose mandate does not cover fees does not submit, so it pays nothing.
  const w = world();
  w.sellerHome.writeJson('policy.json', createPolicy(w.operator, {
    agent: w.payee.identity().id, issued: w.buyerHome.readJson('policy.json').issued, expires: w.buyerHome.readJson('policy.json').expires,
    mainnet: false, networks: [BASE_SEPOLIA], limits: [], payees: [],
  }));
  const auth = w.signer.pay(ask(w.payee), { settle: 'payee' });
  const sent = w.chain.state.sent ?? null;
  assert.equal(w.payee.acceptAuthorization({ request: auth.intent.request, payment: auth.payment, receipt: auth.receipt }).code, 'FEES_NOT_ALLOWED');
  assert.equal(w.chain.usdcOf(w.sellerWallet.address), 0n);
  assert.equal(w.chain.state.sent ?? null, sent);

  // A payer keeps paying until the next submission's maximum fee no longer fits: never beyond.
  const v = world({ adapterOptions: { maxFeeWei: 1_000_000_000_000n } });
  const cap = 3_000_000_000_000n;
  const policy = v.buyerHome.readJson('policy.json');
  v.buyerHome.writeJson('policy.json', createPolicy(v.operator, {
    ...Object.fromEntries(Object.entries(policy).filter(([k]) => !['sig', 'type', 'v'].includes(k))),
    limits: [policy.limits[0], { network: BASE_SEPOLIA, asset: 'native', maxPerPayment: '0', maxPerPeriod: cap.toString(), periodSeconds: 86400 }],
  }));
  let last;
  for (let i = 0; i < 60 && (!last || last.status === 'paid'); i++) last = v.signer.pay(ask(v.payee, '1000'));
  assert.deepEqual(last.reasons, ['FEES_NOT_ALLOWED'], JSON.stringify({ status: last.status, fees: v.signer.authority().policy.limits[1] }));
  const fees = v.signer.authority().policy.limits.find((l) => l.asset === 'native');
  assert.ok(BigInt(fees.spentInPeriod) <= cap);
  assert.ok(BigInt(fees.spentInPeriod) > 0n, 'fees paid are counted');
});
