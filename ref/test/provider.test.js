// A3 Provider Independence Test.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { setup, bothAdapters, SIM_NETWORK, MEM_NETWORK } from './helpers.js';

test('one identity pays and is paid on two independent adapters', () => {
  const { signer, payee, wallets } = setup({ adapters: bothAdapters(), networks: [SIM_NETWORK, MEM_NETWORK] });
  assert.equal(signer.identity().wallets.length, 2);
  assert.match(wallets[SIM_NETWORK].address, /^aezsim1/);
  assert.match(wallets[MEM_NETWORK].address, /^mem-/);
  for (const network of [SIM_NETWORK, MEM_NETWORK]) {
    const paid = signer.pay(payee.request({ network, amount: '300' }));
    assert.equal(paid.status, 'paid', network);
    assert.equal(paid.receipt.settlement.network, network);
    assert.equal(payee.verifyReceipt(paid.receipt).ok, true, network);
  }
});

test('core modules never import an adapter', () => {
  const dir = new URL('../src/', import.meta.url);
  for (const name of fs.readdirSync(dir).filter((f) => f.endsWith('.js') && f !== 'cli.js')) {
    assert.doesNotMatch(fs.readFileSync(new URL(name, dir), 'utf8'), /adapters\//, name);
  }
});
