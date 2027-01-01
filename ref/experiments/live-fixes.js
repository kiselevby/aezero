/**
 * The fixes of 0.3.0-beta.1 on the public test networks: what the signer does when its own
 * transaction fails, is overtaken, or is sent without an answer. Test assets only.
 *
 * Usage: node experiments/live-fixes.js base|stellar [evidence.json]
 *
 * `base` uses the parties of base-sepolia.js (run that first; the customer needs test ETH).
 * `stellar` creates new accounts from the public faucet. Faults are arranged in the HTTP layer
 * between the adapter and the node; every transaction is real and every check reads the network.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Home, createIdentity, setOperator, generateKey, createPolicy, Signer, Payee, digest } from '../src/index.js';
import { createBaseUsdc, BASE_SEPOLIA, usdcAsset, NETWORKS } from '../net/base-usdc.js';
import { createStellarTestnet, STELLAR_TESTNET } from '../net/stellar.js';
import { httpSync } from '../net/http-sync.js';
import * as evm from '../net/evm.js';
import { parties } from './base-sepolia.js';

const DAY = 86400000;
const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
const time = (ms) => new Date(ms).toISOString().replace(/\.\d+Z$/, 'Z');
const now = () => new Date();

function recorder(network) {
  const evidence = { network, startedAt: time(Date.now()), checks: [] };
  const check = (name, pass, detail = {}) => { evidence.checks.push({ check: name, pass: Boolean(pass), ...detail }); process.stderr.write(`${pass ? 'ok  ' : 'FAIL'} ${name}\n`); };
  return { evidence, check };
}

function base() {
  const { evidence, check } = recorder(BASE_SEPOLIA);
  const rpc = process.env.AEZERO_BASE_RPC ?? NETWORKS[BASE_SEPOLIA].rpc;
  const { usdc, domain: names, chainId } = NETWORKS[BASE_SEPOLIA];
  const domain = { ...names, chainId, verifyingContract: usdc };
  const USDC = usdcAsset(BASE_SEPOLIA);
  const plain = createBaseUsdc({ rpc });
  const { customer, agent, provider } = parties({ adapter: plain });
  const keyOf = (p) => evm.fromHex(p.home.readSecret(`wallets/${BASE_SEPOLIA.replace(':', '-')}.key`).trim(), 32);
  let id = 0;
  const rpcCall = (method, params = []) => {
    const r = httpSync(rpc, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params }), timeoutMs: 30000 });
    if (r.status !== 200 || r.body?.error) throw new Error(`${method}: ${r.body?.error?.message ?? r.status}`);
    return r.body.result;
  };
  const receiptOf = (hash) => {
    for (let i = 0; i < 30; i++) { const r = rpcCall('eth_getTransactionReceipt', [hash]); if (r) return r; sleep(1000); }
    throw new Error(`no receipt for ${hash}`);
  };
  const costOf = (r) => (BigInt(r.gasUsed) * BigInt(r.effectiveGasPrice) + BigInt(r.l1Fee ?? 0)).toString();
  /** A transaction to USDC from the customer's wallet, outside the protocol. */
  const sendAsCustomer = (data) => {
    const key = keyOf(customer);
    const block = rpcCall('eth_getBlockByNumber', ['latest', false]);
    const tip = BigInt(rpcCall('eth_maxPriorityFeePerGas'));
    const { raw, hash } = evm.signTransaction({
      chainId, nonce: BigInt(rpcCall('eth_getTransactionCount', [evm.addressOf(key), 'pending'])), maxPriorityFeePerGas: tip,
      maxFeePerGas: BigInt(block.baseFeePerGas) * 2n + tip, gas: 150000n, to: usdc, value: 0n, data,
    }, key);
    rpcCall('eth_sendRawTransaction', [raw]);
    const r = receiptOf(hash);
    if (r.status !== '0x1') throw new Error('the customer\'s own transaction failed');
    return hash;
  };
  /** HTTP layer that runs `before` once, just before the adapter's transaction is sent. */
  const intercept = (before) => {
    const seen = { calls: 0, sent: null };
    const http = (url, options) => {
      seen.calls += 1;
      const body = JSON.parse(options.body);
      if (body.method === 'eth_sendRawTransaction' && !seen.sent) {
        seen.sent = evm.hex(evm.keccak(evm.fromHex(body.params[0])));
        before?.();
      }
      return httpSync(url, options);
    };
    return { http, seen };
  };
  const payeeWith = (p, http) => new Payee({ home: p.home, adapters: [createBaseUsdc({ rpc, http })], now });
  const offer = (p, amount = '10000') => p.payee.request({ network: BASE_SEPOLIA, asset: USDC, amount, ttlSeconds: 600 });
  const entriesFor = (p, reference) => p.home.readLedger().filter((e) => e.reference === reference);
  const txCount = (p) => Number(BigInt(rpcCall('eth_getTransactionCount', [p.wallet.address, 'latest'])));

  // Finding 5: the payer submits its own authorization first, so the payee's transaction reverts.
  {
    const terms = offer(agent);
    const paid = customer.signer.pay(terms, { settle: 'payee' });
    const auth = paid.payment.authorization;
    let first;
    const { http, seen } = intercept(() => { first = sendAsCustomer(evm.encodeTransferWithAuthorization(auth, paid.payment.signature)); });
    const r = payeeWith(agent, http).acceptAuthorization({ request: digest(terms), payment: paid.payment, receipt: paid.receipt });
    const own = receiptOf(seen.sent);
    const received = entriesFor(agent, auth.nonce).find((e) => e.kind === 'received');
    check('overtaken settlement: the payment is accepted with the transaction that settled it', r.ok && r.tx === first && own.status === '0x0', { code: r.code, settledBy: first, ownReverted: seen.sent });
    check('overtaken settlement: the gas of the reverted transaction is in the ledger, exactly', received?.fee?.amount === costOf(own), { ledger: received?.fee?.amount, network: costOf(own) });
    customer.signer.reconcile();
    // Finding 10: hints that lead nowhere.
    for (const [label, hint] of [['a hint far back', '1'], ['no hint', undefined], ['a hint in the future', '999999999999']]) {
      const c = intercept();
      const found = createBaseUsdc({ rpc, http: c.http }).lookup({ network: BASE_SEPOLIA, reference: auth.nonce, from: auth.from, pending: { authorization: { authorization: auth, blockHint: hint } } });
      check(`finding 10: ${label} does not hide the settlement`, found?.tx === first && c.seen.calls < 70, { rpcCalls: c.seen.calls });
    }
  }

  // Finding 3: a plain x402 payment that is already on the network, presented by someone who copied it.
  {
    const terms = offer(agent);
    const auth = { from: customer.wallet.address, to: agent.wallet.address, value: '10000', validAfter: '0', validBefore: String(Math.floor(Date.now() / 1000) + 600), nonce: evm.hex(evm.generateSecretKey()) };
    const signature = evm.signatureHex(evm.signDigest(evm.authorizationDigest(domain, auth), keyOf(customer)));
    const applied = sendAsCustomer(evm.encodeTransferWithAuthorization(auth, signature));
    const before = txCount(agent);
    const r = agent.payee.acceptAuthorization({ request: digest(terms), payment: { network: BASE_SEPOLIA, authorization: auth, signature }, allowUnbound: true });
    check('finding 3: a copied authorization without a receipt is refused, and nothing is sent', r.code === 'AUTHORIZATION_ALREADY_USED' && txCount(agent) === before, { code: r.code, applied });
  }

  // Finding 10: the oldest settlement in the customer's ledger, found again without a hint.
  {
    const ledger = customer.home.readLedger();
    const payment = ledger.find((e) => e.kind === 'payment');
    const pending = ledger.find((e) => e.kind === 'pending' && e.intent.id === payment.intent.id);
    const auth = pending.authorization.authorization;
    const c = intercept();
    const found = createBaseUsdc({ rpc, http: c.http }).lookup({ network: BASE_SEPOLIA, reference: auth.nonce, from: auth.from, pending: { authorization: { authorization: auth } } });
    check('finding 10: an old settlement is found without a hint', found?.tx === payment.receipt.settlement.tx && c.seen.calls < 70, { settledAt: payment.at, rpcCalls: c.seen.calls });
  }

  // Finding 7: the payer cancels the authorization just before the payee's transaction.
  {
    const terms = offer(agent);
    const paid = customer.signer.pay(terms, { settle: 'payee' });
    const auth = paid.payment.authorization;
    const word = (b) => Buffer.concat([Buffer.alloc(32 - b.length), b]);
    const struct = evm.keccak(Buffer.concat([evm.keccak('CancelAuthorization(address authorizer,bytes32 nonce)'), word(evm.fromHex(auth.from, 20)), evm.fromHex(auth.nonce, 32)]));
    const s = evm.signDigest(evm.keccak(Buffer.concat([Buffer.from([0x19, 0x01]), evm.domainSeparator(domain), struct])), keyOf(customer));
    const cancel = evm.hex(Buffer.concat([evm.selector('cancelAuthorization(address,bytes32,uint8,bytes32,bytes32)'), word(evm.fromHex(auth.from, 20)), evm.fromHex(auth.nonce, 32), word(Buffer.from([27 + s.yParity])), s.r, s.s]));
    let sentAt;
    const { http, seen } = intercept(() => { sendAsCustomer(cancel); sentAt = Date.now(); });
    const r = payeeWith(agent, http).acceptAuthorization({ request: digest(terms), payment: paid.payment, receipt: paid.receipt });
    const seconds = Math.round((Date.now() - sentAt) / 1000);
    const own = receiptOf(seen.sent);
    const entries = entriesFor(agent, auth.nonce);
    const fee = entries.find((e) => e.kind === 'fee');
    check('cancelled authorization: not accepted, and the signer is free again within a minute', !r.ok && own.status === '0x0' && seconds < 60 && !entries.some((e) => e.kind === 'received'), { code: r.code, reason: r.reason, seconds, ownReverted: seen.sent });
    check('cancelled authorization: the gas of the reverted transaction is in the ledger, exactly', fee?.amount === costOf(own), { ledger: fee?.amount, network: costOf(own) });
    const again = reconcileOne(agent.payee, digest(terms));
    check('cancelled authorization: reconcile does not credit it', again !== 'received', { status: again });
  }

  // Finding 6: an authorization that is valid for longer than an hour.
  {
    const terms = offer(agent);
    const auth = { from: customer.wallet.address, to: agent.wallet.address, value: '10000', validAfter: '0', validBefore: String(Math.floor(Date.now() / 1000) + 7200), nonce: evm.hex(evm.keccak(digest(terms))) };
    const signature = evm.signatureHex(evm.signDigest(evm.authorizationDigest(domain, auth), keyOf(customer)));
    const r = agent.payee.acceptAuthorization({ request: digest(terms), payment: { network: BASE_SEPOLIA, authorization: auth, signature }, allowUnbound: true });
    check('finding 6: an authorization valid for two hours is refused before any entry or fee', r.code === 'VALIDITY_TOO_LONG' && entriesFor(agent, auth.nonce).length === 0, { code: r.code });
  }

  // Finding 5, payer side: the node stops answering right after the payment was sent.
  {
    const terms = offer(provider);
    let down = false;
    const http = (url, options) => {
      if (down) return { status: 0, body: null, error: 'unreachable' };
      const r = httpSync(url, options);
      if (JSON.parse(options.body).method === 'eth_sendRawTransaction') { down = true; return { status: 0, body: null, error: 'unreachable' }; }
      return r;
    };
    const cut = new Signer({ home: agent.home, adapters: [createBaseUsdc({ rpc, http, maxPolls: 3, pollMs: 500 })], now });
    const r = cut.pay(terms);
    const fee = agent.home.readLedger().findLast((e) => e.kind === 'fee' && e.intent?.id === r.intent?.id);
    const retry = agent.signer.pay(terms);
    sleep(6000);
    const done = agent.signer.reconcile().find((x) => x.intent === r.intent?.id);
    const verified = done?.receipt ? provider.payee.verifyReceipt(done.receipt) : { ok: false };
    const real = fee?.tx ? costOf(receiptOf(fee.tx)) : null;
    check('lost answer: the payment stays open, its greatest possible fee counts, and the terms cannot be paid again', r.status === 'unresolved' && fee && BigInt(fee.amount) >= BigInt(real) && ['PAYMENT_PENDING', 'DUPLICATE_PAYMENT'].includes(retry.reasons?.[0]), { status: r.status, retry: retry.reasons, feeCounted: fee?.amount, feePaid: real });
    check('lost answer: reconcile finds the payment and the payee accepts it', done?.status === 'paid' && verified.ok && verified.bound, { status: done?.status, code: verified.code, tx: done?.receipt?.settlement.tx });
  }
  return evidence;
}

function reconcileOne(payee, request) {
  return payee.reconcile().find((x) => x.request === request)?.status ?? 'none';
}

function stellar() {
  const { evidence, check } = recorder(STELLAR_TESTNET);
  const horizon = process.env.AEZERO_STELLAR_HORIZON ?? 'https://horizon-testnet.stellar.org';
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aezero-live-'));
  const net = createStellarTestnet({ horizon });
  const party = (name) => {
    const home = new Home(path.join(dir, name));
    const operator = generateKey();
    const identity = createIdentity(home, { now: now() });
    setOperator(home, operator.id);
    const signer = new Signer({ home, adapters: [net], now });
    const wallet = signer.createWallet(STELLAR_TESTNET);
    home.writeJson('policy.json', createPolicy(operator, {
      agent: identity.id, issued: time(Date.now() - DAY), expires: time(Date.now() + DAY), mainnet: false, networks: [STELLAR_TESTNET], payees: ['*'],
      limits: [{ network: STELLAR_TESTNET, asset: 'native', maxPerPayment: '900000000000', maxPerPeriod: '900000000000', periodSeconds: 86400 }],
    }));
    const f = net.fund(wallet.address);
    if (!f.ok) throw new Error(`faucet: HTTP ${f.status}`);
    return { home, signer, wallet, payee: new Payee({ home, adapters: [net], now }) };
  };
  const buyer = party('buyer');
  const seller = party('seller');
  const terms = (amount) => seller.payee.request({ network: STELLAR_TESTNET, amount, ttlSeconds: 600 });
  const signerWith = (http, wrap = (a) => a) => new Signer({ home: buyer.home, adapters: [wrap(createStellarTestnet({ horizon, http, pollMs: 1000 }))], now });
  const isSubmit = (o) => o?.method === 'POST';
  const payments = () => httpSync(`${horizon}/accounts/${buyer.wallet.address}/transactions?limit=200&include_failed=true`).body._embedded.records.filter((t) => t.source_account === buyer.wallet.address);

  // Finding 8: the node applies the transaction but answers 504.
  {
    const t = terms('10000000');
    const r = signerWith((url, o) => { const x = httpSync(url, o); return isSubmit(o) ? { status: 504, body: null } : x; }).pay(t);
    check('504 after submission: the payment is found and reported as paid', r.status === 'paid' && seller.payee.verifyReceipt(r.receipt).ok, { status: r.status, tx: r.receipt?.settlement.tx });
  }
  // Finding 8: after that, every read fails too.
  {
    const t = terms('20000000');
    const before = payments().length;
    let down = false;
    const r = signerWith((url, o) => { if (down) return { status: 503, body: null }; const x = httpSync(url, o); if (isSubmit(o)) { down = true; return { status: 504, body: null }; } return x; }).pay(t);
    const retry = buyer.signer.pay(t);
    const done = buyer.signer.reconcile().find((x) => x.intent === r.intent?.id);
    check('node down after submission: unresolved, not "not paid"', r.status === 'unresolved', { status: r.status, reasons: r.reasons });
    check('node down after submission: paying the same terms again is refused', retry.status === 'refused', { reasons: retry.reasons });
    check('node down after submission: reconcile finds it, and the network has one transaction', done?.status === 'paid' && payments().length === before + 1 && seller.payee.verifyReceipt(done.receipt).ok, { status: done?.status, tx: done?.receipt?.settlement.tx });
  }
  // Finding 5: applied and failed (the balance is not enough), so the network keeps the fee.
  {
    const r = signerWith(httpSync, (a) => ({ ...a, balance: () => 10n ** 15n })).pay(terms('800000000000'));
    const failed = payments().find((t) => t.successful === false);
    const fee = buyer.home.readLedger().findLast((e) => e.kind === 'fee');
    check('applied and failed: refused, and its fee is in the ledger, exactly', r.status === 'refused' && failed && fee?.amount === String(failed.fee_charged), { reasons: r.reasons, tx: failed?.hash, ledger: fee?.amount, network: failed?.fee_charged });
  }
  return evidence;
}

const [which, out] = process.argv.slice(2);
if (!['base', 'stellar'].includes(which)) { process.stderr.write('usage: node experiments/live-fixes.js base|stellar [evidence.json]\n'); process.exit(2); }
const evidence = which === 'base' ? base() : stellar();
evidence.finishedAt = time(Date.now());
evidence.ok = evidence.checks.every((c) => c.pass);
const text = `${JSON.stringify(evidence, null, 2)}\n`;
if (out) fs.writeFileSync(out, text);
process.stdout.write(text);
process.exit(evidence.ok ? 0 : 1);
