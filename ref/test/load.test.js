// Load, SIGNER_BUSY and retries (SPEC 4.4 "Retries", 3.6 I5): many processes, one signer
// state, no double payment and no spending beyond the mandate. Results are read from the
// network and the ledger, not from what the workers report.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { setup, simAdapters, clock, tmpDir, SIM_NETWORK } from './helpers.js';


const WORKER = new URL('./fixtures/load-worker.js', import.meta.url).pathname;
const HOLDER = new URL('./fixtures/lock-holder.js', import.meta.url).pathname;

function run(args) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, args);
    let out = '';
    child.stdout.on('data', (d) => { out += d; });
    child.on('close', () => { try { resolve(JSON.parse(out)); } catch (e) { reject(new Error(out)); } });
  });
}

function holdLock(homeDir, ms) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [HOLDER, homeDir, String(ms)]);
    child.stdout.on('data', () => resolve(child));
  });
}

function termsFiles(env, n, amount) {
  const dir = tmpDir();
  return Array.from({ length: n }, (_, i) => {
    const f = path.join(dir, `terms-${i}.json`);
    fs.writeFileSync(f, JSON.stringify(env.payee.request({ network: SIM_NETWORK, amount })));
    return f;
  });
}

/** What actually happened: transfers out of the buyer's wallet, and payments in its ledger. */
function observed(env, adapters) {
  const address = env.wallets[SIM_NETWORK].address;
  const state = JSON.parse(fs.readFileSync(adapters[0].statePath, 'utf8'));
  const transfers = Object.values(state.txs).filter((t) => t.from === address);
  const payments = env.buyerHome.readLedger().filter((e) => e.kind === 'payment');
  return {
    transfers: transfers.length,
    total: transfers.reduce((s, t) => s + BigInt(t.amount), 0n),
    perTerms: Object.values(transfers.reduce((m, t) => ({ ...m, [t.reference]: (m[t.reference] ?? 0) + 1 }), {})),
    payments: payments.length,
    paymentTerms: new Set(payments.map((e) => e.intent.request)).size,
  };
}

test('the same terms paid by 30 processes at once settle exactly once', async () => {
  const now = clock();
  const adapters = simAdapters();
  const env = setup({ adapters, networks: [SIM_NETWORK], now });
  const [file] = termsFiles(env, 1, '500');
  const results = (await Promise.all(Array.from({ length: 30 }, () => run([WORKER, env.buyerHome.dir, adapters[0].statePath, now().toISOString(), '10000', file])))).flat();
  assert.equal(results.filter((r) => r.status === 'paid').length, 1, JSON.stringify(results));
  assert.ok(results.filter((r) => r.status !== 'paid').every((r) => ['DUPLICATE_PAYMENT', 'PAYMENT_PENDING'].includes(r.reasons[0])));
  const o = observed(env, adapters);
  assert.deepEqual([o.transfers, o.total, o.payments], [1, 500n, 1]);
});

test('SIGNER_BUSY: every process is refused first, retries the same terms, budget holds exactly', async () => {
  const now = clock();
  const adapters = simAdapters();
  const env = setup({ adapters, networks: [SIM_NETWORK], now });
  const files = termsFiles(env, 30, '100'); // 3000 asked, mandate allows 2000 per day
  const holder = await holdLock(env.buyerHome.dir, 3000);
  const results = (await Promise.all(files.map((f) => run([WORKER, env.buyerHome.dir, adapters[0].statePath, now().toISOString(), '20', f]))));
  holder.kill();
  const flat = results.flat();
  assert.ok(flat.every((r) => r.busy >= 1), 'every first attempt met SIGNER_BUSY');
  assert.equal(flat.filter((r) => r.status === 'paid').length, 20);
  assert.ok(flat.filter((r) => r.status !== 'paid').every((r) => r.reasons[0] === 'OVER_PERIOD_LIMIT'));
  const o = observed(env, adapters);
  assert.equal(o.total, 2000n);
  assert.equal(o.transfers, o.payments);
  assert.equal(o.paymentTerms, o.payments, 'no terms paid twice');
  assert.ok(o.perTerms.every((n) => n === 1));
});

test('high load: 20 processes x 10 payments with retries; ledger and network agree', async (t) => {
  const now = clock();
  const adapters = simAdapters();
  const env = setup({
    adapters, networks: [SIM_NETWORK], now,
    policy: { limits: [{ network: SIM_NETWORK, asset: 'native', maxPerPayment: '1000', maxPerPeriod: '1000000', periodSeconds: 86400 }] },
  });
  const files = termsFiles(env, 200, '1');
  const started = Date.now();
  const groups = Array.from({ length: 20 }, (_, i) => files.slice(i * 10, i * 10 + 10));
  const results = (await Promise.all(groups.map((g) => run([WORKER, env.buyerHome.dir, adapters[0].statePath, now().toISOString(), '50', ...g])))).flat();
  const ms = Date.now() - started;
  const busy = results.reduce((s, r) => s + r.busy, 0);
  t.diagnostic(`200 payments by 20 processes in ${ms} ms (${(200000 / ms).toFixed(0)}/s); SIGNER_BUSY retries: ${busy}`);
  assert.equal(results.filter((r) => r.status === 'paid').length, 200, JSON.stringify(results.filter((r) => r.status !== 'paid')));
  const o = observed(env, adapters);
  assert.deepEqual([o.transfers, o.total, o.payments, o.paymentTerms], [200, 200n, 200, 200]);
  assert.ok(o.perTerms.every((n) => n === 1));
});
