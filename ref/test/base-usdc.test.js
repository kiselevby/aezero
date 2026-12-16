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

function world({ adapterOptions = {}, usdc = 10_000_000n, eth = 10n ** 16n, sellerEth = 10n ** 16n, limits = {} } = {}) {
  const chain = createFakeChain();
  const adapter = createBaseUsdc({ http: chain.http, now: chain.now, pollMs: 0, ...adapterOptions });
  const now = () => new Date(chain.now());
  const operator = generateKey();
  const buyerHome = new Home(path.join(tmpDir(), 'buyer'));
  const sellerHome = new Home(path.join(tmpDir(), 'seller'));
  const buyerId = createIdentity(buyerHome, { now: now() });
  setOperator(buyerHome, operator.id);
  createIdentity(sellerHome, { now: now() });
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
    limits: [{ network: BASE_SEPOLIA, asset: USDC, maxPerPayment: '5000000', maxPerPeriod: '8000000', periodSeconds: 86400, ...limits }],
    payees: ['*'],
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
  assert.equal(w.payee.verifyReceipt(stolen).code, 'SETTLEMENT_NOT_FOUND');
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

test('payee settles (x402 flow): authorization, proof, settlement, completion', () => {
  const w = world({ eth: 0n });
  const request = ask(w.payee);
  const auth = w.signer.pay(request, { settle: 'payee' });
  assert.equal(auth.status, 'authorized');
  assert.equal(w.chain.usdcOf(w.sellerWallet.address), 0n, 'signing moves nothing');
  const accepted = w.payee.acceptAuthorization({ request: auth.intent.request, payment: auth.payment, proof: auth.proof });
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

test('a plain x402 payment (no AEZERO proof) is accepted only when allowed, and is marked unbound', () => {
  const w = world();
  const request = ask(w.payee);
  const auth = w.signer.pay(request, { settle: 'payee' });
  assert.equal(w.payee.acceptAuthorization({ request: auth.intent.request, payment: auth.payment }).code, 'PROOF_REQUIRED');
  const r = w.payee.acceptAuthorization({ request: auth.intent.request, payment: auth.payment, allowUnbound: true });
  assert.equal(r.ok, true);
  assert.equal(r.bound, false);
  assert.equal(r.payer, null);
});

test('a proof by another identity, or for another request, is rejected', () => {
  const w = world();
  const r1 = ask(w.payee);
  const r2 = ask(w.payee);
  const auth = w.signer.pay(r1, { settle: 'payee' });
  const thief = generateKey();
  const forged = signDoc({ ...auth.proof, payer: thief.id }, thief);
  assert.equal(w.payee.acceptAuthorization({ request: auth.intent.request, payment: auth.payment, proof: forged }).code, 'SETTLEMENT_NOT_BOUND');
  const other = w.payee.acceptAuthorization({ request: w.signer.preview(r2).request, payment: auth.payment, proof: auth.proof });
  assert.equal(other.code, 'PROOF_MISMATCH');
});

test('replay and double settlement: one authorization pays once', () => {
  const w = world();
  const request = ask(w.payee);
  const auth = w.signer.pay(request, { settle: 'payee' });
  const args = { request: auth.intent.request, payment: auth.payment, proof: auth.proof };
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
  const r = w.payee.acceptAuthorization({ request: auth.intent.request, payment: auth.payment, proof: auth.proof });
  assert.equal(r.ok, true);
  assert.equal(w.chain.usdcOf(w.sellerWallet.address), 1_500_000n);
  assert.equal(w.chain.usdcOf(w.buyerWallet.address), 8_500_000n);
});

test('an authorization already used by someone else before submission is recognised, not resubmitted', () => {
  const w = world();
  const auth = w.signer.pay(ask(w.payee), { settle: 'payee' });
  w.chain.submitAs(evm.generateSecretKey(), evm.encodeTransferWithAuthorization(auth.payment.authorization, auth.payment.signature));
  const sent = w.chain.state.sent.length;
  const r = w.payee.acceptAuthorization({ request: auth.intent.request, payment: auth.payment, proof: auth.proof });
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
  assert.equal(w.payee.acceptAuthorization({ request: auth.intent.request, payment: auth.payment, proof: auth.proof }).code, 'AUTHORIZATION_EXPIRED');
  const tampered = { ...auth.payment, authorization: { ...auth.payment.authorization, value: '1' } };
  assert.equal(w.payee.acceptAuthorization({ request: auth.intent.request, payment: tampered, proof: auth.proof }).code, 'INVALID_AUTHORIZATION');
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
  const r = w.payee.acceptAuthorization({ request: auth.intent.request, payment: auth.payment, proof: auth.proof });
  assert.equal(r.code, 'SETTLEMENT_UNRESOLVED');
  w.chain.state.offline = false;
  w.chain.state.offlineAfterSend = false;
  assert.equal(w.payee.acceptAuthorization({ request: auth.intent.request, payment: auth.payment, proof: auth.proof }).code, 'PAYMENT_PENDING');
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
  assert.equal(w.payee.acceptAuthorization({ request: b.intent.request, payment: b.payment, proof: b.proof }).code, 'SETTLEMENT_UNRESOLVED');
  w.chain.state.offline = false;
  w.chain.advance(600);
  assert.equal(w.payee.reconcile()[0].status, 'aborted');
});
