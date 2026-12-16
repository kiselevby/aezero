// The Base Sepolia experiment, run offline against the simulated chain.
import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { runBaseLifecycle, NEEDS } from '../experiments/base-sepolia.js';
import { createFakeChain } from './fake-evm.js';
import { tmpDir } from './helpers.js';

test('Base Sepolia lifecycle (simulated chain): earn over x402, buy, contribute, all checks pass', () => {
  const chain = createFakeChain({ start: Math.floor(Date.now() / 1000), advancePerRead: 1 });
  const dir = path.join(tmpDir(), 'base');
  const opts = { dir, rpc: 'http://chain.test', http: chain.http, now: () => new Date(chain.now()), pollMs: 0 };
  const first = runBaseLifecycle(opts);
  assert.equal(first.ok, false);
  assert.ok(first.needsFunding);
  chain.mint(first.needsFunding.address, NEEDS.customerUsdc, NEEDS.customerEth);
  const ev = runBaseLifecycle(opts);
  const failed = ev.checks.filter((c) => !c.pass);
  assert.deepEqual(failed, []);
  assert.equal(ev.ok, true);
  assert.equal(ev.parties.agent.end.usdc, String(1_000_000 - 250_000 - 50_000));
  assert.equal(ev.parties.provider.end.usdc, '250000');
  assert.equal(ev.parties.project.end.usdc, '50000');
  assert.ok(ev.fees.length >= 3);
  assert.ok(ev.checks.length >= 12);
});
