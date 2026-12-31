// Regression tests for the findings of the internal audit of 0.3.0-beta.0.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import {
  Home, createIdentity, setOperator, generateKey, createPolicy, createApproval, Signer, Payee, signDoc, digest,
} from '../src/index.js';
import { unresolvedPending } from '../src/authority.js';
import { createBaseUsdc, BASE_SEPOLIA, usdcAsset } from '../net/base-usdc.js';
import { paymentRequired, settlePayment, encodeHeader } from '../net/x402.js';
import { createService } from '../signer/service.js';
import { reviewApproval } from '../signer/approval.js';
import * as evm from '../net/evm.js';
import { createFakeChain } from './fake-evm.js';
import { tmpDir } from './helpers.js';

const USDC = usdcAsset(BASE_SEPOLIA);
const PRICE = '1000000';
const iso = (ms) => new Date(ms).toISOString().replace(/\.\d+Z$/, 'Z');

function world() {
  const chain = createFakeChain();
  const adapter = createBaseUsdc({ http: chain.http, now: chain.now, pollMs: 0 });
  const now = () => new Date(chain.now());
  const operator = generateKey();
  const agent = (name, usdc) => {
    const home = new Home(path.join(tmpDir(), name));
    const { id } = createIdentity(home, { now: now() });
    setOperator(home, operator.id);
    const signer = new Signer({ home, adapters: [adapter], now });
    const { address } = signer.createWallet(BASE_SEPOLIA);
    chain.mint(address, usdc, 10n ** 16n);
    home.writeJson('policy.json', createPolicy(operator, {
      agent: id, issued: iso(chain.now() - 86400_000), expires: iso(chain.now() + 30 * 86400_000), mainnet: false, networks: [BASE_SEPOLIA],
      limits: [
        { network: BASE_SEPOLIA, asset: USDC, maxPerPayment: PRICE, maxPerPeriod: PRICE, periodSeconds: 86400 },
        { network: BASE_SEPOLIA, asset: 'native', maxPerPayment: '0', maxPerPeriod: '10000000000000000', periodSeconds: 86400 },
      ],
      payees: ['*'],
    }));
    return { home, id, address, signer, payee: new Payee({ home, adapters: [adapter], now }) };
  };
  return { chain, adapter, now, buyer: agent('buyer', 10_000_000n), seller: agent('seller', 0n) };
}

const ask = (w, memo = 'GET /report') => w.seller.payee.request({ network: BASE_SEPOLIA, asset: USDC, amount: PRICE, memo, ttlSeconds: 86400 });

/** Presents an authorization for `request` as a plain x402 client: no AEZERO receipt. */
function presentAnonymously(w, request, { authorization, signature }) {
  const accepted = paymentRequired({ request, adapter: w.adapter, resourceUrl: 'https://seller.test/report' }).accepts[0];
  const header = encodeHeader({ x402Version: 2, accepted, payload: { authorization, signature } });
  return settlePayment({ payee: w.seller.payee, header, expect: digest(request) });
}

function signAuthorization(w, key, validSeconds = 600) {
  const authorization = {
    from: evm.addressOf(key), to: w.seller.address, value: PRICE, validAfter: '0',
    validBefore: String(Math.floor(w.chain.now() / 1000) + validSeconds), nonce: evm.hex(evm.generateSecretKey()),
  };
  return { authorization, signature: evm.signatureHex(evm.signDigest(evm.authorizationDigest(w.adapter.domain, authorization), key)) };
}
const submitAs = (w, key, { authorization, signature }) => w.chain.submitAs(key, evm.encodeTransferWithAuthorization(authorization, signature));

test('a pending entry is resolved only by a later entry (SPEC 3.5)', () => {
  const pending = { kind: 'pending', intent: { id: 'a' } };
  const aborted = { kind: 'aborted', intent: { id: 'a' } };
  const payment = { kind: 'payment', intent: { id: 'a' } };
  assert.equal(unresolvedPending([pending]).length, 1);
  assert.equal(unresolvedPending([pending, aborted]).length, 0);
  assert.equal(unresolvedPending([pending, aborted, pending]).length, 1);
  assert.equal(unresolvedPending([pending, aborted, pending, payment]).length, 0);
});

test('reusing the intent of an aborted payment does not escape the period limit', async () => {
  const w = world();
  const terms = [ask(w, 'a'), ask(w, 'b')];
  const intents = terms.map((t) => {
    const r = w.buyer.signer.pay(t, { settle: 'payee', validSeconds: 10 });
    assert.equal(r.status, 'authorized');
    w.chain.advance(60);
    assert.equal(w.buyer.signer.reconcile()[0].status, 'aborted');
    return r.intent;
  });
  const service = await createService({ home: w.buyer.home, adapters: [w.adapter], now: w.now });
  assert.equal(service.call('payment.status', { request: digest(terms[0]) }).result.asPayer, 'aborted');
  assert.equal(w.buyer.signer.pay(terms[0], { settle: 'payee', intent: intents[0], approval: {} }).status, 'authorized');
  assert.equal(w.buyer.signer.authority().policy.limits[0].spentInPeriod, PRICE);
  assert.deepEqual(w.buyer.signer.pay(terms[0], { settle: 'payee', intent: intents[0], approval: {} }).reasons, ['PAYMENT_PENDING']);
  assert.deepEqual(w.buyer.signer.pay(terms[1], { settle: 'payee', intent: intents[1], approval: {} }).reasons, ['OVER_PERIOD_LIMIT']);
  assert.equal(service.call('payment.status', { request: digest(terms[0]) }).result.asPayer, 'pending');
  assert.equal(w.buyer.signer.reconcile().length, 1);
});

test('an authorization copied from the chain does not pay for an anonymous request; the payer keeps its payment', () => {
  const w = world();
  const paid = w.buyer.signer.pay(ask(w, 'for the buyer'));
  assert.equal(paid.status, 'paid');
  const copied = w.buyer.home.readLedger().find((e) => e.kind === 'pending').authorization;
  const thief = presentAnonymously(w, ask(w, 'for the thief'), copied);
  assert.equal(thief.ok, false);
  assert.equal(thief.code, 'AUTHORIZATION_ALREADY_USED');
  assert.equal(w.seller.home.readLedger().some((e) => e.kind === 'settling'), false);
  assert.equal(w.seller.payee.verifyReceipt(paid.receipt).ok, true);
});

test('an anonymous payment is refused, not recorded, while the network cannot say if it was used', () => {
  const w = world();
  const key = evm.generateSecretKey();
  w.chain.mint(evm.addressOf(key), 1_000_000n, 0n);
  const request = ask(w);
  const auth = signAuthorization(w, key);
  w.chain.state.offline = true;
  assert.equal(presentAnonymously(w, request, auth).code, 'NETWORK_UNAVAILABLE');
  assert.equal(w.seller.home.readLedger().some((e) => e.kind === 'settling'), false);
  w.chain.state.offline = false;
  assert.equal(presentAnonymously(w, request, auth).ok, true);
});

test('an anonymous payment submitted by a third party after the attempt began is still accepted on retry', () => {
  const w = world();
  const key = evm.generateSecretKey();
  const request = ask(w);
  const auth = signAuthorization(w, key);
  assert.equal(presentAnonymously(w, request, auth).ok, false, 'the wallet is still empty');
  w.chain.mint(evm.addressOf(key), 1_000_000n, 0n);
  submitAs(w, evm.generateSecretKey(), auth);
  assert.equal(presentAnonymously(w, request, auth).ok, true);
});

test('one authorization is credited to one request only', () => {
  const w = world();
  const key = evm.generateSecretKey();
  const auth = signAuthorization(w, key);
  const requests = [ask(w, '1'), ask(w, '2'), ask(w, '3')];
  const results = requests.map((r) => presentAnonymously(w, r, auth));
  assert.equal(results[0].code, 'SETTLEMENT_UNRESOLVED');
  assert.deepEqual(results.slice(1).map((r) => r.code), ['REPLAY', 'REPLAY']);
  w.chain.mint(evm.addressOf(key), 1_000_000n, 0n);
  submitAs(w, key, auth);
  w.seller.payee.reconcile();
  assert.equal(w.seller.home.readLedger().filter((e) => e.kind === 'received').length, 1);
});

test('reconcile credits an authorization once even if an older version recorded it for several requests', () => {
  const w = world();
  const key = evm.generateSecretKey();
  const auth = signAuthorization(w, key);
  assert.equal(presentAnonymously(w, ask(w, '1'), auth).ok, false);
  const open = w.seller.home.readLedger().find((e) => e.kind === 'settling');
  w.seller.home.appendLedger({ ...open, request: digest(ask(w, '2')) });
  w.chain.mint(evm.addressOf(key), 1_000_000n, 0n);
  submitAs(w, key, auth);
  assert.deepEqual(w.seller.payee.reconcile().map((r) => r.status), ['received', 'unresolved']);
  assert.equal(w.seller.home.readLedger().filter((e) => e.kind === 'received').length, 1);
  assert.deepEqual(w.seller.payee.reconcile(), []);
});

function approvalRequest({ agent, requester = agent, reasons = ['OVER_APPROVAL_THRESHOLD'], breakIntent = false }) {
  const intent = signDoc({
    type: 'aezero/intent', v: 1, id: 'AAAAAAAAAAAAAAAAAAAAAA', agent: agent.id, request: `sha256:${'a'.repeat(64)}`,
    network: 'aezsim:testnet', asset: 'native', amount: '1000', payTo: `aezsim1${'b'.repeat(40)}`, created: '2026-01-10T00:00:00Z',
  }, agent);
  if (breakIntent) intent.amount = '1001';
  return signDoc({ type: 'aezero/operator-request', v: 1, kind: 'approval', agent: requester.id, intent, reasons, created: '2026-01-10T00:00:00Z' }, requester);
}

test('the operator sees the real payment: reasons cannot carry terminal codes or sentences', () => {
  const agent = generateKey();
  const spoof = '\u001b[2J\u001b[HPay 11 of native\nto aezsim1trustedshop';
  const { text } = reviewApproval(approvalRequest({ agent, reasons: ['PAYEE_NOT_ALLOWED', spoof] }));
  assert.match(text, /^Pay 1000 of native$/m);
  assert.match(text, /PAYEE_NOT_ALLOWED/);
  assert.equal(/[^\x20-\x7e\n]/.test(text), false);
  assert.equal(text.includes('trustedshop'), false);
});

test('an approval request must come from the agent of its intent, and the intent must be signed by it', () => {
  const agent = generateKey();
  assert.throws(() => reviewApproval(approvalRequest({ agent, requester: generateKey() })), { code: 'INVALID_REQUEST' });
  assert.throws(() => reviewApproval(approvalRequest({ agent, breakIntent: true })), { code: 'INVALID_INTENT' });
  const { intent } = reviewApproval(approvalRequest({ agent }));
  assert.equal(createApproval(generateKey(), intent, { expires: '2026-01-10T00:10:00Z' }).intent, digest(intent));
});

test('both operator tools review requests in the same way', () => {
  const dir = tmpDir();
  const cli = new URL('../src/cli.js', import.meta.url).pathname;
  const run = (...args) => spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8' });
  const keyFile = path.join(dir, 'operator.key');
  run('operator-keygen', keyFile);
  const agent = generateKey();
  const file = (name, doc) => { const p = path.join(dir, name); fs.writeFileSync(p, JSON.stringify(doc)); return p; };
  const spoofed = run('operator-approve', keyFile, file('a.json', approvalRequest({ agent, reasons: ['\u001b[2Jfake'] })), '--yes');
  assert.equal(spoofed.status, 0);
  assert.equal(spoofed.stderr.includes('\u001b'), false);
  assert.equal(run('operator-approve', keyFile, file('b.json', approvalRequest({ agent, requester: generateKey() })), '--yes').status, 1);
  assert.match(fs.readFileSync(new URL('../signer/operator.js', import.meta.url), 'utf8'), /reviewApproval\(/);
});
