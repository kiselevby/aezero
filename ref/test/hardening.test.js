// Security hardening: concurrency, interrupted transfers, corrupted state, permissions, key exposure.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { setup, simAdapters, clock, tmpDir, SIM_NETWORK } from './helpers.js';
import { Home, Signer, Payee } from '../src/index.js';

const WORKER = new URL('./fixtures/pay-worker.js', import.meta.url).pathname;
const CLI = new URL('../src/cli.js', import.meta.url).pathname;

function run(args) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, args);
    let out = '';
    child.stdout.on('data', (d) => { out += d; });
    child.on('close', () => resolve(JSON.parse(out)));
  });
}

test('concurrent payments from separate processes never exceed the period budget', async () => {
  const now = clock();
  const adapters = simAdapters();
  const env = setup({ adapters, networks: [SIM_NETWORK], now });
  const { statePath } = adapters[0];
  const dir = tmpDir();
  const files = Array.from({ length: 8 }, (_, i) => {
    const f = path.join(dir, `req-${i}.json`);
    fs.writeFileSync(f, JSON.stringify(env.payee.request({ network: SIM_NETWORK, amount: '600' })));
    return f;
  });
  const results = await Promise.all(files.map((f) => run([WORKER, env.buyerHome.dir, statePath, f, now().toISOString()])));
  const paid = results.filter((r) => r.status === 'paid').length;
  assert.equal(paid, 3, JSON.stringify(results));
  assert.ok(results.filter((r) => r.status !== 'paid').every((r) => r.reasons[0] === 'OVER_PERIOD_LIMIT'));
  const balance = adapters[0].balance(SIM_NETWORK, env.wallets[SIM_NETWORK].address, 'native');
  assert.equal(balance, 10000n - 1800n);
});

function crashingAdapter(inner, { afterSettling }) {
  return {
    ...inner,
    transfer(home, args) {
      if (afterSettling) inner.transfer(home, args);
      throw new Error('process died during transfer');
    },
  };
}

test('interrupted transfer after settlement: pending blocks duplicates, reconcile completes it', () => {
  const now = clock();
  const adapters = simAdapters();
  const env = setup({ adapters, networks: [SIM_NETWORK], now });
  const request = env.payee.request({ network: SIM_NETWORK, amount: '700' });

  const crashing = new Signer({ home: env.buyerHome, adapters: [crashingAdapter(adapters[0], { afterSettling: true })], now });
  assert.equal(crashing.pay(request).status, 'unresolved');
  assert.deepEqual(env.signer.pay(request).reasons, ['PAYMENT_PENDING']);
  // The unresolved 700 counts against the 2000 period budget.
  const big = env.payee.request({ network: SIM_NETWORK, amount: '800' });
  const another = env.payee.request({ network: SIM_NETWORK, amount: '600' });
  assert.equal(env.signer.pay(big).status, 'paid');
  assert.deepEqual(env.signer.pay(another).reasons, ['OVER_PERIOD_LIMIT']);

  const [result] = env.signer.reconcile();
  assert.equal(result.status, 'paid');
  assert.equal(env.payee.verifyReceipt(result.receipt).ok, true);
  assert.deepEqual(env.signer.pay(request).reasons, ['DUPLICATE_PAYMENT']);
  assert.deepEqual(env.signer.reconcile(), []);
});

test('interrupted transfer before settlement: reconcile aborts and frees the budget', () => {
  const now = clock();
  const adapters = simAdapters();
  const env = setup({ adapters, networks: [SIM_NETWORK], now });
  const request = env.payee.request({ network: SIM_NETWORK, amount: '750' });
  const crashing = new Signer({ home: env.buyerHome, adapters: [crashingAdapter(adapters[0], { afterSettling: false })], now });
  assert.equal(crashing.pay(request).status, 'unresolved');
  assert.deepEqual(env.signer.reconcile().map((r) => r.status), ['aborted']);
  assert.equal(env.signer.pay(request).status, 'paid');
  assert.equal(adapters[0].balance(SIM_NETWORK, env.wallets[SIM_NETWORK].address, 'native'), 9250n);
});

test('corrupted local state fails closed', () => {
  const env = setup({ adapters: simAdapters(), networks: [SIM_NETWORK] });
  const request = env.payee.request({ network: SIM_NETWORK, amount: '10' });
  const ledger = env.buyerHome.file('ledger.jsonl');

  fs.writeFileSync(ledger, '{"kind":"payment"');
  assert.deepEqual(env.signer.pay(request).reasons, ['CORRUPTED_STATE']);
  fs.writeFileSync(ledger, 'not json\n');
  assert.deepEqual(env.signer.pay(request).reasons, ['CORRUPTED_STATE']);
  fs.rmSync(ledger);
  assert.deepEqual(env.signer.pay(request).reasons, ['CORRUPTED_STATE'], 'a deleted ledger never resets limits');
  fs.writeFileSync(ledger, '');

  const idFile = env.buyerHome.file('identity.json');
  const identity = JSON.parse(fs.readFileSync(idFile, 'utf8'));
  fs.writeFileSync(idFile, JSON.stringify({ ...identity, operator: null }));
  assert.deepEqual(env.signer.pay(request).reasons, ['INVALID_IDENTITY']);
});

test('secret files readable by others are refused', () => {
  const env = setup({ adapters: simAdapters(), networks: [SIM_NETWORK] });
  fs.chmodSync(path.join(env.buyerHome.dir, 'secrets', 'identity.key'), 0o644);
  assert.deepEqual(env.signer.pay(env.payee.request({ network: SIM_NETWORK, amount: '10' })).reasons, ['INSECURE_STATE']);
});

test('a live lock is never removed, not even for a moment, by a waiter that saw its dead predecessor', () => {
  // The waiter reads owner A. A releases and exits, B takes the lock, and only then does the
  // waiter find A dead. Taking the lock file away at that point would let a third process in.
  const dir = tmpDir();
  const lock = path.join(dir, 'signer.lock');
  const gone = spawnSync(process.execPath, ['-e', '']).pid;
  const live = `${process.pid}:live`;
  fs.writeFileSync(lock, `${gone}:dead`);
  const read = () => { try { return fs.readFileSync(lock, 'utf8'); } catch { return null; } };
  const { kill } = process;
  const original = {};
  const exposed = [];
  let changedHands = false;
  process.kill = (pid, signal) => {
    if (pid === gone && !changedHands) { changedHands = true; original.rmSync(lock); fs.writeFileSync(lock, live); }
    return kill.call(process, pid, signal);
  };
  for (const name of ['renameSync', 'rmSync', 'unlinkSync', 'linkSync', 'writeFileSync']) {
    original[name] = fs[name];
    fs[name] = (...args) => {
      try { return original[name](...args); } finally { if (changedHands && read() !== live && name !== 'writeFileSync') exposed.push(name); }
    };
  }
  try {
    assert.throws(() => new Home(dir, { lockTimeoutMs: 100 }).withLock(() => 'entered'), { code: 'SIGNER_BUSY' });
  } finally {
    process.kill = kill;
    Object.assign(fs, original);
  }
  assert.ok(changedHands);
  assert.deepEqual(exposed, []);
  assert.equal(read(), live);
});

test('a recovery that another process has in hand is not repeated; an abandoned one fails closed', () => {
  const dir = tmpDir();
  const lock = path.join(dir, 'signer.lock');
  const gone = spawnSync(process.execPath, ['-e', '']).pid;
  fs.writeFileSync(lock, `${gone}:dead`);
  fs.writeFileSync(`${lock}.recovery`, '');
  const home = new Home(dir, { lockTimeoutMs: 100 });
  assert.throws(() => home.withLock(() => 'entered'), { code: 'SIGNER_BUSY' });
  assert.equal(fs.readFileSync(lock, 'utf8'), `${gone}:dead`);
  fs.rmSync(`${lock}.recovery`);
  assert.equal(home.withLock(() => 'entered'), 'entered');
  assert.deepEqual(fs.readdirSync(dir).filter((n) => n.startsWith('signer.lock')), []);
});

test('a stale lock from a dead process is recovered; a live lock times out', () => {
  const env = setup({ adapters: simAdapters(), networks: [SIM_NETWORK] });
  const dead = spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))']).stdout.toString();
  fs.writeFileSync(env.buyerHome.file('signer.lock'), dead);
  assert.equal(env.signer.pay(env.payee.request({ network: SIM_NETWORK, amount: '10' })).status, 'paid');

  fs.writeFileSync(env.buyerHome.file('signer.lock'), String(process.pid));
  const impatient = new Signer({ home: new Home(env.buyerHome.dir, { lockTimeoutMs: 50 }), adapters: env.signer.adapters, now: env.now });
  assert.deepEqual(impatient.pay(env.payee.request({ network: SIM_NETWORK, amount: '10' })).reasons, ['SIGNER_BUSY']);
  fs.rmSync(env.buyerHome.file('signer.lock'));
});

test('a process that dies inside the critical section leaves a lock that is recovered', () => {
  const env = setup({ adapters: simAdapters(), networks: [SIM_NETWORK] });
  const home = new URL('../src/home.js', import.meta.url).href;
  const child = spawnSync(process.execPath, ['--input-type=module', '-e',
    `import { Home } from '${home}'; new Home(${JSON.stringify(env.buyerHome.dir)}).withLock(() => process.exit(0));`]);
  assert.equal(child.status, 0);
  assert.ok(fs.existsSync(env.buyerHome.file('signer.lock')), 'the crashed holder left its lock behind');
  assert.equal(env.signer.pay(env.payee.request({ network: SIM_NETWORK, amount: '10' })).status, 'paid');
  assert.ok(!fs.existsSync(env.buyerHome.file('signer.lock')));
});

test('a lock whose PID now belongs to an unrelated live process fails closed', () => {
  const env = setup({ adapters: simAdapters(), networks: [SIM_NETWORK] });
  fs.writeFileSync(env.buyerHome.file('signer.lock'), '1:reused-pid');
  const impatient = new Signer({ home: new Home(env.buyerHome.dir, { lockTimeoutMs: 50 }), adapters: env.signer.adapters, now: env.now });
  assert.deepEqual(impatient.pay(env.payee.request({ network: SIM_NETWORK, amount: '10' })).reasons, ['SIGNER_BUSY']);
  fs.rmSync(env.buyerHome.file('signer.lock'));
});

test('no secret appears in results, ledgers, public files, or CLI output', () => {
  const env = setup({ adapters: simAdapters(), networks: [SIM_NETWORK] });
  const outputs = [];
  outputs.push(env.signer.identity(), env.signer.pay(env.payee.request({ network: SIM_NETWORK, amount: '10' })));
  outputs.push(env.signer.pay(env.payee.request({ network: SIM_NETWORK, amount: '5000' })), env.signer.reconcile());

  const cliHome = tmpDir();
  const cli = (...args) => spawnSync(process.execPath, [CLI, ...args], { env: { ...process.env, AEZERO_HOME: cliHome } });
  for (const args of [['init'], ['show'], ['wallet'], ['show'], ['pay', '/nonexistent.json'], ['bogus']]) {
    const r = cli(...args);
    outputs.push(r.stdout.toString(), r.stderr.toString());
  }

  const secrets = [];
  for (const dir of [env.buyerHome.dir, env.sellerHome.dir, cliHome]) {
    const root = path.join(dir, 'secrets');
    for (const f of walk(root)) secrets.push(...fs.readFileSync(f, 'utf8').match(/[0-9a-f]{64}/g) ?? []);
    for (const f of walk(dir).filter((f) => !f.startsWith(root))) outputs.push(fs.readFileSync(f, 'utf8'));
  }
  assert.ok(secrets.length >= 5);
  const haystack = outputs.map((o) => (typeof o === 'string' ? o : JSON.stringify(o))).join('\n');
  for (const secret of secrets) assert.ok(!haystack.includes(secret));
});

function walk(dir) {
  if (!fs.existsSync(dir)) return [];
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = path.join(dir, e.name);
    return e.isDirectory() ? walk(p) : [p];
  });
}

test('reconcile ignores another party\'s transfer bound to the same request', () => {
  const now = clock();
  const adapters = simAdapters();
  const env = setup({ adapters, networks: [SIM_NETWORK], now });
  const request = env.payee.request({ network: SIM_NETWORK, amount: '300' });
  const crashing = new Signer({ home: env.buyerHome, adapters: [crashingAdapter(adapters[0], { afterSettling: false })], now });
  assert.equal(crashing.pay(request).status, 'unresolved');
  // A third party pays the same request; that must not be recorded as the agent's own payment.
  const other = setup({ adapters, networks: [SIM_NETWORK], now });
  assert.equal(other.signer.pay(request).status, 'paid');
  assert.deepEqual(env.signer.reconcile().map((r) => r.status), ['aborted']);
});

test('a payment settled just before expiry is accepted after expiry', () => {
  const now = clock();
  const env = setup({ adapters: simAdapters(), networks: [SIM_NETWORK], now });
  const request = env.payee.request({ network: SIM_NETWORK, amount: '100', ttlSeconds: 60 });
  const paid = env.signer.pay(request);
  now.advance(120);
  assert.equal(env.payee.verifyReceipt(paid.receipt).ok, true);
});

test('a deleted ledger does not reset spending limits', () => {
  const env = setup({ adapters: simAdapters(), networks: [SIM_NETWORK] });
  assert.equal(env.signer.pay(env.payee.request({ network: SIM_NETWORK, amount: '100' })).status, 'paid');
  fs.rmSync(env.buyerHome.file('ledger.jsonl'));
  assert.deepEqual(env.signer.pay(env.payee.request({ network: SIM_NETWORK, amount: '100' })).reasons, ['CORRUPTED_STATE']);
});
