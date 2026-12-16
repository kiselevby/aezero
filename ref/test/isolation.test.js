// Signer isolation (SPEC §3.6): the observable checks, and the single entry.
import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { checkIsolation } from '../signer/isolation.js';
import { createService } from '../signer/service.js';
import { setup, simAdapters, SIM_NETWORK } from './helpers.js';

const SIGNER = 260;
const AGENT = 501;

/** A fake filesystem: path -> { uid, mode, dir }. */
function fakeSys(files, { groups = ['staff'], uid = SIGNER } = {}) {
  return {
    uid: () => uid,
    stat: (p) => {
      const f = files[p];
      if (!f) throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' });
      return { uid: f.uid, mode: f.mode, isDirectory: () => Boolean(f.dir) };
    },
    readdir: (p) => Object.keys(files).filter((k) => path.dirname(k) === p && k !== p).map((k) => path.basename(k)),
    groupsOf: () => groups,
  };
}

const layout = (changes = {}) => ({
  '/': { uid: 0, mode: 0o755, dir: true },
  '/usr': { uid: 0, mode: 0o755, dir: true },
  '/usr/local': { uid: 0, mode: 0o755, dir: true },
  '/usr/local/aezero-signer': { uid: 0, mode: 0o755, dir: true },
  '/usr/local/aezero-signer/app': { uid: 0, mode: 0o755, dir: true },
  '/usr/local/aezero-signer/app/main.js': { uid: 0, mode: 0o644 },
  '/usr/local/aezero-signer/config.json': { uid: 0, mode: 0o644 },
  '/usr/local/aezero-signer/bin': { uid: 0, mode: 0o755, dir: true },
  '/usr/local/aezero-signer/bin/node': { uid: 0, mode: 0o755 },
  '/var': { uid: 0, mode: 0o755, dir: true },
  '/var/db': { uid: 0, mode: 0o755, dir: true },
  '/var/db/aezero-signer': { uid: SIGNER, mode: 0o700, dir: true },
  ...changes,
});

const args = {
  code: ['/usr/local/aezero-signer/app', '/usr/local/aezero-signer/config.json', '/usr/local/aezero-signer/bin/node'],
  state: '/var/db/aezero-signer',
  callerUid: String(AGENT),
};

test('a separate account with root-owned code and private state is verified', () => {
  assert.deepEqual(checkIsolation({ ...args, sys: fakeSys(layout()) }), { isolation: 'verified', reasons: [] });
});

test('an administrator caller can become the signer: unverified, so mainnet is refused', () => {
  const r = checkIsolation({ ...args, sys: fakeSys(layout(), { groups: ['staff', 'admin'] }) });
  assert.deepEqual(r, { isolation: 'unverified', reasons: ['CALLER_IS_ADMIN'] });
});

test('code or state the caller could change makes the signer refuse everything', () => {
  const cases = [
    [{ '/usr/local/aezero-signer/app/main.js': { uid: AGENT, mode: 0o644 } }, 'CODE_WRITABLE'],
    [{ '/usr/local/aezero-signer/app/main.js': { uid: 0, mode: 0o666 } }, 'CODE_WRITABLE'],
    [{ '/usr/local': { uid: AGENT, mode: 0o755, dir: true } }, 'CODE_WRITABLE'],
    [{ '/usr/local/aezero-signer/bin/node': { uid: AGENT, mode: 0o755 } }, 'CODE_WRITABLE'],
    [{ '/usr/local/aezero-signer/config.json': { uid: 0, mode: 0o664 } }, 'CODE_WRITABLE'],
    [{ '/var/db/aezero-signer': { uid: SIGNER, mode: 0o750, dir: true } }, 'STATE_NOT_PRIVATE'],
    [{ '/var/db/aezero-signer': { uid: AGENT, mode: 0o700, dir: true } }, 'STATE_NOT_PRIVATE'],
  ];
  for (const [change, reason] of cases) {
    const r = checkIsolation({ ...args, sys: fakeSys(layout(change)) });
    assert.equal(r.isolation, 'insecure', JSON.stringify(change));
    assert.ok(r.reasons.includes(reason), `${JSON.stringify(change)} -> ${r.reasons}`);
  }
});

test('the signer must not run as its caller, as root, or for an unknown caller', () => {
  assert.ok(checkIsolation({ ...args, callerUid: String(SIGNER), sys: fakeSys(layout()) }).reasons.includes('CALLER_IS_SIGNER'));
  assert.ok(checkIsolation({ ...args, callerUid: '', sys: fakeSys(layout()) }).reasons.includes('UNKNOWN_CALLER'));
  assert.ok(checkIsolation({ ...args, callerUid: undefined, sys: fakeSys(layout()) }).reasons.includes('UNKNOWN_CALLER'));
  assert.ok(checkIsolation({ ...args, callerUid: '0', sys: fakeSys(layout()) }).reasons.includes('CALLER_IS_ROOT'));
  assert.ok(checkIsolation({ ...args, sys: fakeSys(layout(), { uid: 0 }) }).reasons.includes('SIGNER_IS_ROOT'));
  assert.ok(checkIsolation({ ...args, state: '/nowhere', sys: fakeSys(layout()) }).reasons.includes('STATE_MISSING'));
});

test('single entry: no operation sets the operator, writes a mandate the operator did not sign, or reveals a secret', async () => {
  const env = setup({ adapters: simAdapters(), networks: [SIM_NETWORK] });
  const service = await createService({ home: env.buyerHome, adapters: env.signer.adapters, now: env.now, allowInit: false });
  assert.deepEqual(service.operations.sort(), [
    'authority', 'contribution.apply', 'identity.get', 'identity.init', 'mandate.install', 'mandate.request',
    'payment.pay', 'payment.prepare', 'payment.request', 'payment.status', 'payment.verify', 'signer.info',
    'wallet.balances', 'wallet.create', 'x402.complete', 'x402.offer', 'x402.pay', 'x402.settle',
  ]);
  for (const op of ['operator.set', 'policy.write', 'ledger.append', 'key.export', '__proto__', 'constructor', 'toString']) {
    assert.equal(service.call(op, {}).error.code, 'UNKNOWN_OPERATION', op);
  }
  assert.equal(service.call('payment.pay', null).error.code, 'INVALID_ARGUMENTS');
  const before = JSON.stringify(env.buyerHome.readJson('policy.json'));
  const forged = { ...env.buyerHome.readJson('policy.json'), issued: '2026-01-09T00:00:00Z' };
  assert.deepEqual(service.call('mandate.install', { policy: forged }).result.reasons, ['INVALID_POLICY']);
  assert.equal(JSON.stringify(env.buyerHome.readJson('policy.json')), before);
  const seed = env.buyerHome.readSecret('identity.key').trim();
  for (const op of service.operations) {
    const r = service.call(op, {});
    assert.ok(!JSON.stringify(r).includes(seed), op);
  }
});

test('the isolated entry refuses everything when it is not actually isolated', async () => {
  const { spawnSync } = await import('node:child_process');
  const fs = await import('node:fs');
  const os = await import('node:os');
  const prefix = fs.mkdtempSync(path.join(os.tmpdir(), 'aezero-prefix-'));
  const pkg = new URL('..', import.meta.url).pathname;
  fs.mkdirSync(path.join(prefix, 'app'));
  for (const part of ['src', 'signer', 'net', 'ext', 'package.json']) fs.cpSync(path.join(pkg, part), path.join(prefix, 'app', part), { recursive: true });
  const state = path.join(prefix, 'state');
  fs.mkdirSync(state, { mode: 0o700 });
  fs.writeFileSync(path.join(prefix, 'config.json'), JSON.stringify({ user: '_aezero', state, networks: { sim: { state: path.join(state, 'sim.json') } } }));
  const r = spawnSync(process.execPath, ['--disable-proto=delete', path.join(prefix, 'app', 'signer', 'main.js')], {
    input: JSON.stringify({ op: 'identity.get', args: {} }), encoding: 'utf8',
    env: { AEZERO_CALLER_UID: String(process.getuid()) },
  });
  const out = JSON.parse(r.stdout);
  assert.equal(out.ok, false);
  assert.equal(out.error.code, 'INSECURE_STATE');
  assert.ok(out.error.reasons.includes('CALLER_IS_SIGNER'));
  assert.ok(out.error.reasons.includes('CODE_WRITABLE'));
  assert.equal(fs.readdirSync(state).length, 0, 'nothing was created');
});
