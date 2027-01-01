// Regression tests for the findings of the internal audit of 0.3.0-beta.0.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import {
  Home, createIdentity, setOperator, generateKey, createPolicy, createApproval, Signer, Payee, signDoc, digest,
  parse, verifyDoc,
} from '../src/index.js';
import { unresolvedPending, checkApproval } from '../src/authority.js';
import { createBaseUsdc, BASE_SEPOLIA, usdcAsset } from '../net/base-usdc.js';
import { createStellarTestnet } from '../net/stellar.js';
import { httpSync } from '../net/http-sync.js';
import { paymentRequired, settlePayment, encodeHeader } from '../net/x402.js';
import { createService } from '../signer/service.js';
import { reviewApproval } from '../signer/approval.js';
import * as evm from '../net/evm.js';
import { createFakeChain } from './fake-evm.js';
import { tmpDir } from './helpers.js';

const USDC = usdcAsset(BASE_SEPOLIA);
const PRICE = '1000000';
const iso = (ms) => new Date(ms).toISOString().replace(/\.\d+Z$/, 'Z');

function world(chainOptions) {
  const chain = createFakeChain(chainOptions);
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

// --- Medium findings ------------------------------------------------------------------

const nativeSpent = (agent) => agent.signer.authority().policy.limits.find((l) => l.asset === 'native').spentInPeriod;
const START_ETH = 10n ** 16n;
const burned = (w, agent) => (START_ETH - w.chain.ethOf(agent.address)).toString();
const MAX_FEE = 50_000_000_000_000n;
const drain = (w, address) => w.chain.state.usdc.set(evm.checksumAddress(address), 0n);
const payAsPayee = (w, request = ask(w), validSeconds = 600) => {
  const auth = w.buyer.signer.pay(request, { settle: 'payee', validSeconds });
  assert.equal(auth.status, 'authorized');
  return { request: digest(request), payment: auth.payment, receipt: auth.receipt };
};

test('a payee counts the fee of its own reverted transaction, at once and after the authorization expires', () => {
  const w = world();
  const offer = payAsPayee(w);
  w.chain.state.beforeExecute = () => drain(w, w.buyer.address);
  const r = w.seller.payee.acceptAuthorization(offer);
  assert.equal(r.ok, false);
  assert.notEqual(burned(w, w.seller), '0');
  assert.equal(nativeSpent(w.seller), burned(w, w.seller));
  w.chain.advance(700);
  assert.equal(w.seller.payee.reconcile()[0].status, 'aborted');
  assert.equal(nativeSpent(w.seller), burned(w, w.seller));
});

test('a mined revert ends the settlement attempt instead of polling until the authorization expires', () => {
  const w = world();
  const offer = payAsPayee(w, ask(w), 3600);
  w.chain.state.beforeExecute = () => drain(w, w.buyer.address);
  assert.equal(w.seller.payee.acceptAuthorization(offer).code, 'SETTLEMENT_UNRESOLVED');
  assert.ok(w.chain.state.calls.filter((m) => m === 'eth_getTransactionReceipt').length <= 3);
  assert.equal(w.seller.home.readLedger().some((e) => e.kind === 'settle-aborted'), false, 'it may still be submitted by others');
});

test('a payee that lost the race to another submitter still counts its own reverted transaction', () => {
  const w = world();
  const offer = payAsPayee(w);
  w.chain.state.beforeExecute = () => submitAs(w, evm.generateSecretKey(), offer.payment);
  const r = w.seller.payee.acceptAuthorization(offer);
  assert.equal(r.ok, true);
  assert.equal(r.fee.amount, burned(w, w.seller));
  assert.equal(nativeSpent(w.seller), burned(w, w.seller));
});

test('the fee is counted when the node shows the transfer before the receipt, and bounded if it never shows it', () => {
  for (const hiddenReads of [1, Infinity]) {
    const w = world();
    const offer = payAsPayee(w);
    let hidden = 0;
    let own = null;
    const http = (url, options) => {
      const { method, params } = JSON.parse(options.body);
      const res = w.chain.http(url, options);
      if (method === 'eth_sendRawTransaction') own = res.body.result;
      if (method === 'eth_getTransactionReceipt' && params[0] === own && hidden < hiddenReads) { hidden++; res.body.result = null; }
      return res;
    };
    const adapter = createBaseUsdc({ http, now: w.chain.now, pollMs: 0 });
    new Payee({ home: w.seller.home, adapters: [adapter], now: w.now }).acceptAuthorization(offer);
    const counted = BigInt(nativeSpent(w.seller));
    if (hiddenReads === 1) assert.equal(counted.toString(), burned(w, w.seller));
    else assert.ok(counted >= BigInt(burned(w, w.seller)) && counted < MAX_FEE, `${counted}`);
  }
});

test('a payer counts the fee of its own reverted payment', () => {
  const w = world();
  w.chain.state.beforeExecute = () => drain(w, w.buyer.address);
  assert.equal(w.buyer.signer.pay(ask(w)).status, 'unresolved');
  assert.equal(nativeSpent(w.buyer), burned(w, w.buyer));
  w.chain.advance(700);
  assert.equal(w.buyer.signer.reconcile()[0].status, 'aborted');
  assert.equal(nativeSpent(w.buyer), burned(w, w.buyer));
});

test('an attempt interrupted before its fee was known counts the maximum fee once resolved', () => {
  const w = world();
  // Submitted, then interrupted: only the entries written before remain.
  const real = w.adapter.settle;
  w.adapter.settle = (...args) => { real(...args); throw new Error('killed'); };
  assert.equal(w.buyer.signer.pay(ask(w)).status, 'unresolved');
  w.adapter.settle = real;
  w.chain.advance(700);
  assert.equal(nativeSpent(w.buyer), MAX_FEE.toString());
  assert.equal(w.buyer.signer.reconcile()[0].status, 'paid');
  assert.equal(nativeSpent(w.buyer), MAX_FEE.toString());
  assert.equal(w.buyer.signer.reconcile().length, 0);

  const w2 = world();
  const offer = payAsPayee(w2);
  const settle = w2.adapter.settle;
  w2.adapter.settle = (...args) => { settle(...args); throw new Error('killed'); };
  assert.equal(w2.seller.payee.acceptAuthorization(offer).ok, false);
  w2.adapter.settle = settle;
  assert.equal(w2.seller.payee.reconcile()[0].status, 'received');
  assert.equal(nativeSpent(w2.seller), MAX_FEE.toString());
});

test('a settled payment that cannot be confirmed yet does not lose its fee', () => {
  const w = world();
  const offer = payAsPayee(w);
  const { confirm } = w.adapter;
  w.adapter.confirm = () => null;
  assert.equal(w.seller.payee.acceptAuthorization(offer).code, 'SETTLEMENT_UNRESOLVED');
  w.adapter.confirm = confirm;
  assert.equal(w.seller.payee.reconcile()[0].status, 'received');
  assert.equal(nativeSpent(w.seller), burned(w, w.seller));
});

test('replaying an unfunded authorization does not use up the fee budget of the payee', () => {
  const w = world({ advancePerRead: 0 }); // the authorization stays valid throughout
  const poor = evm.generateSecretKey();
  const request = ask(w);
  const auth = signAuthorization(w, poor);
  // 10^16 wei per period at a 5 * 10^13 cap: 200 reservations would fill it.
  for (let i = 0; i < 210; i++) assert.equal(presentAnonymously(w, request, auth).code, 'SETTLEMENT_UNRESOLVED');
  assert.equal(nativeSpent(w.seller), '0');
  assert.equal(burned(w, w.seller), '0');
  assert.equal(w.seller.payee.acceptAuthorization(payAsPayee(w)).ok, true);
  assert.deepEqual(w.seller.payee.reconcile().map((r) => r.status), ['unresolved'], 'one attempt, however often it was retried');
});

test('an authorization valid for more than an hour is refused before anything is recorded', () => {
  const w = world();
  const key = evm.generateSecretKey();
  w.chain.mint(evm.addressOf(key), 1_000_000n, 0n);
  assert.equal(presentAnonymously(w, ask(w), signAuthorization(w, key, 3700)).code, 'VALIDITY_TOO_LONG');
  assert.equal(w.seller.home.readLedger().some((e) => e.kind === 'settling'), false);
  assert.equal(presentAnonymously(w, ask(w), signAuthorization(w, key, 3600)).ok, true);
});

/** Merges the attacker's own authorization with the same nonce into the transaction that settled `offer`. */
function batchedSettlement(w, offer, { to, value }) {
  const attacker = evm.generateSecretKey();
  w.chain.mint(evm.addressOf(attacker), value, 0n);
  const own = { ...offer.payment.authorization, from: evm.addressOf(attacker), to, value: value.toString() };
  const signature = evm.signatureHex(evm.signDigest(evm.authorizationDigest(w.adapter.domain, own), attacker));
  const first = submitAs(w, attacker, { authorization: own, signature });
  const second = submitAs(w, attacker, offer.payment);
  second.logs = [...first.logs.map((l) => ({ ...l, transactionHash: second.transactionHash, blockNumber: second.blockNumber })),
    ...second.logs.map((l, i) => ({ ...l, logIndex: `0x${(i + 2).toString(16)}` }))];
  w.chain.state.receipts.delete(first.transactionHash);
  return second.transactionHash;
}

test('a front-runner cannot make a settlement unconfirmable by batching a transfer with the same nonce', () => {
  const w = world();
  const offer = payAsPayee(w);
  const tx = batchedSettlement(w, offer, { to: evm.addressOf(evm.generateSecretKey()), value: 0n });
  const r = w.seller.payee.acceptAuthorization(offer);
  assert.equal(r.ok, true);
  assert.equal(r.from, w.buyer.address);
  const intent = w.buyer.home.readLedger().find((e) => e.kind === 'pending').intent.id;
  const done = w.buyer.signer.complete({ intent, tx });
  assert.equal(done.status, 'paid');

  const w2 = world();
  const offer2 = payAsPayee(w2);
  const tx2 = batchedSettlement(w2, offer2, { to: evm.addressOf(evm.generateSecretKey()), value: 0n });
  const receipt = w2.buyer.signer.complete({ intent: w2.buyer.home.readLedger().find((e) => e.kind === 'pending').intent.id, tx: tx2 }).receipt;
  assert.equal(w2.seller.payee.verifyReceipt(receipt).ok, true, 'a receipt names no trusted sender: the transfer to the payee is found');
});

test('a batched transfer with the same nonce does not pass for the payment itself', () => {
  const w = world();
  const offer = payAsPayee(w);
  const tx = batchedSettlement(w, offer, { to: w.seller.address, value: 5n });
  const reference = offer.payment.authorization.nonce;
  const query = { network: BASE_SEPOLIA, tx, reference };
  assert.equal(w.adapter.confirm(query), null, 'ambiguous without more facts');
  assert.equal(w.adapter.confirm({ ...query, from: w.buyer.address }).amount, PRICE);
  assert.equal(w.adapter.confirm({ ...query, to: w.seller.address, amount: PRICE }).amount, PRICE);
});

test('the HTTP helper reads a response larger than one MiB', () => {
  const dir = tmpDir();
  const server = path.join(dir, 'server.mjs');
  fs.writeFileSync(server, `import http from 'node:http';
const s = http.createServer((_q, r) => r.end(JSON.stringify({ result: 'x'.repeat(3 << 20) })));
s.listen(0, '127.0.0.1', () => process.stdout.write(String(s.address().port)));`);
  const child = spawn(process.execPath, [server], { stdio: ['ignore', 'pipe', 'ignore'] });
  return new Promise((resolve, reject) => {
    child.stdout.once('data', (port) => {
      try {
        const r = httpSync(`http://127.0.0.1:${port}/`);
        assert.equal(r.status, 200);
        assert.equal(r.body.result.length, 3 << 20);
        resolve();
      } catch (err) { reject(err); } finally { child.kill(); }
    });
  });
});

test('a settlement is found long after the fact on a node that serves logs for 200 blocks at a time', () => {
  const w = world({ advancePerRead: 0 });
  w.chain.state.block = 30_000_000n;
  const offer = payAsPayee(w);
  const auth = offer.payment.authorization;
  const r = w.seller.payee.acceptAuthorization(offer);
  assert.ok(r.ok, r.code);
  // Base Sepolia produced a block every 2 s in December 2026 and every 0.2 s in January 2027.
  for (const [blocks, seconds, blockHint] of [[10n, 2, undefined], [18_000n, 3600, '1'], [7_000_000n, 1_400_000, undefined], [500_000n, 1_000_000, '999999999999']]) {
    w.chain.state.block += blocks;
    w.chain.state.time += seconds;
    const before = w.chain.state.calls.length;
    const found = w.adapter.lookup({ network: BASE_SEPOLIA, reference: auth.nonce, from: auth.from, pending: { authorization: { authorization: auth, blockHint } } });
    assert.equal(found?.tx, r.tx, `${blocks} blocks later`);
    assert.ok(w.chain.state.calls.length - before < 70, `${w.chain.state.calls.length - before} calls`);
  }
});

test('a block hint neither triggers a scan of the whole chain nor hides a settlement', () => {
  for (const hint of ['0', 'after', undefined]) {
    const w = world();
    w.chain.state.block = 30_000_000n;
    const offer = payAsPayee(w);
    submitAs(w, evm.generateSecretKey(), offer.payment);
    offer.payment = { ...offer.payment, blockHint: hint === 'after' ? (w.chain.state.block + 1n).toString() : hint };
    w.chain.state.block += 10n;
    w.chain.state.calls.length = 0;
    assert.equal(w.seller.payee.acceptAuthorization(offer).ok, true, `hint ${hint}`);
    assert.ok(w.chain.state.calls.filter((m) => m === 'eth_getLogs').length <= 60, `hint ${hint}`);
  }
});

test('a settlement is found days later, without a usable hint', () => {
  const w = world();
  w.chain.state.block = 30_000_000n;
  const offer = payAsPayee(w);
  offer.payment = { ...offer.payment, blockHint: { not: 'a block' } };
  w.chain.state.dropSends = true;
  const { settle } = w.adapter;
  w.adapter.settle = () => { throw new Error('killed'); };
  assert.equal(w.seller.payee.acceptAuthorization(offer).ok, false);
  w.adapter.settle = settle;
  assert.equal(w.seller.home.readLedger().find((e) => e.kind === 'settling').blockHint, undefined, 'only a block number is stored');
  submitAs(w, evm.generateSecretKey(), offer.payment);
  w.chain.advance(5 * 86400);
  w.chain.state.block += BigInt(5 * 43200);
  assert.equal(w.seller.payee.reconcile()[0].status, 'received');
});

test('no node error after an ambiguous Stellar submission turns it into "not settled"', () => {
  const faults = [{ status: 429, body: {} }, { status: 503, body: {} }, { status: 0, error: 'TimeoutError' }, { status: 200, body: null }, { status: 200, body: {} }];
  const routes = [/\/accounts\//, /\/ledgers/, /\/transactions\/[0-9a-f]{64}$/];
  for (const target of routes) {
    for (const fault of faults) {
      let posted = false;
      const http = (url, { method = 'GET' } = {}) => {
        if (method === 'POST') { posted = true; return { status: 504, body: {} }; }
        if (posted && target.test(url)) return fault;
        if (/\/accounts\//.test(url)) return { status: 200, body: { sequence: posted ? '101' : '100', subentry_count: 0, balances: [{ asset_type: 'native', balance: '50.0' }] } };
        if (/\/ledgers/.test(url)) return { status: 200, body: { _embedded: { records: [{ closed_at: new Date(Date.now() + 3600_000).toISOString() }] } } };
        if (/\/fee_stats/.test(url)) return { status: 200, body: { last_ledger_base_fee: '100' } };
        if (/\/transactions\//.test(url)) return { status: 404, body: {} };
        return { status: 200, body: { network_passphrase: 'Test SDF Network ; September 2015' } };
      };
      const adapter = createStellarTestnet({ http, pollMs: 0 });
      const home = new Home(tmpDir());
      home.ensure();
      const { address } = adapter.createWallet(home, 'stellar:testnet');
      assert.throws(() => adapter.transfer(home, { network: 'stellar:testnet', asset: 'native', amount: '20000000', payTo: address, reference: `sha256:${'ab'.repeat(32)}` }),
        (err) => err.code === 'TRANSFER_UNKNOWN' && err.settled !== false && err.fee?.amount === '100', `${target} ${JSON.stringify(fault)}`);
    }
  }
});

test('a Stellar transaction that was applied and failed still reports its fee', () => {
  const http = (url, { method = 'GET' } = {}) => {
    if (method === 'POST') return { status: 504, body: {} };
    if (/\/accounts\//.test(url)) return { status: 200, body: { sequence: '100', balances: [] } };
    if (/\/fee_stats/.test(url)) return { status: 200, body: { last_ledger_base_fee: '100' } };
    if (/\/transactions\//.test(url)) return { status: 200, body: { successful: false, fee_charged: '100' } };
    return { status: 200, body: { network_passphrase: 'Test SDF Network ; September 2015' } };
  };
  const adapter = createStellarTestnet({ http, pollMs: 0 });
  const home = new Home(tmpDir());
  home.ensure();
  const { address } = adapter.createWallet(home, 'stellar:testnet');
  assert.throws(() => adapter.transfer(home, { network: 'stellar:testnet', asset: 'native', amount: '20000000', payTo: address, reference: `sha256:${'ab'.repeat(32)}` }),
    (err) => err.code === 'TRANSFER_FAILED' && err.settled === false && err.fee.amount === '100');
});

test('a signature object with extra members is refused: they are not signed but would change the digest', () => {
  const key = generateKey();
  const w = world();
  const request = ask(w);
  const variant = { ...request, sig: { ...request.sig, n: 1 } };
  assert.equal(verifyDoc(request, w.seller.id), true);
  assert.equal(verifyDoc(variant, w.seller.id), false);
  assert.throws(() => parse('aezero/request', variant), { code: 'INVALID_DOCUMENT' });
  assert.equal(w.buyer.signer.pay(variant).status, 'refused');
  const intent = approvalRequest({ agent: key }).intent;
  const approval = createApproval(key, intent, { expires: '2026-01-10T00:10:00Z' });
  const again = { ...approval, sig: { ...approval.sig, n: 1 } };
  const check = (a, ledger) => checkApproval({ approval: a, intent, identity: { operator: key.id }, ledger, now: new Date('2026-01-10T00:01:00Z') });
  assert.equal(check(approval, []), null);
  assert.equal(check(again, [{ kind: 'approval-used', approval: digest(approval) }]), 'INVALID_APPROVAL');
});
