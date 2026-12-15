// The experimental release cannot move real assets: no shipped adapter supports a main network.
import test from 'node:test';
import assert from 'node:assert/strict';
import { simAdapters, setup, SIM_NETWORK } from './helpers.js';
import { createMemoryLedger } from '../src/adapters/memory-ledger.js';
import { createStellarTestnet } from '../net/stellar.js';

const shipped = () => [...simAdapters(), createMemoryLedger(), createStellarTestnet({ http: () => ({ status: 0 }) })];

test('every shipped adapter declares test networks only', () => {
  for (const adapter of shipped()) {
    assert.ok(adapter.networks.length > 0);
    for (const n of adapter.networks) assert.equal(n.testnet, true, `${adapter.name}: ${n.network}`);
  }
});

test('a policy that enables mainnet still cannot pay on a main network', () => {
  const env = setup({ adapters: shipped(), networks: [SIM_NETWORK], policy: { mainnet: true, networks: [SIM_NETWORK, 'stellar:pubnet'] } });
  const request = { ...env.payee.request({ network: SIM_NETWORK, amount: '10' }), network: 'stellar:pubnet' };
  delete request.sig;
  delete request.payee;
  assert.deepEqual(env.signer.pay(request).reasons, ['NO_ADAPTER']);
});
