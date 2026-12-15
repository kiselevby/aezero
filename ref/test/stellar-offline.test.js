// Offline tests of the optional Stellar testnet adapter, using a scripted HTTP stub.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createStellarTestnet, encodeAccount, decodeAccount } from '../net/stellar.js';
import { Home, generateKey } from '../src/index.js';
import { tmpDir } from './helpers.js';

const PASSPHRASE = 'Test SDF Network ; September 2015';
const REF = `sha256:${'ab'.repeat(32)}`;

function stub(routes) {
  const calls = [];
  const http = (url, opts = {}) => {
    calls.push({ url, method: opts.method ?? 'GET' });
    for (const [pattern, handler] of routes) if (pattern.test(`${opts.method ?? 'GET'} ${url}`)) return handler(url, opts);
    return { status: 404, body: {} };
  };
  return { http, calls };
}

function walletHome(adapter) {
  const home = new Home(tmpDir());
  home.ensure();
  return { home, wallet: adapter.createWallet(home, 'stellar:testnet') };
}

const base = (extra = []) => [
  [/^GET \S+\/$/, () => ({ status: 200, body: { network_passphrase: PASSPHRASE } })],
  [/^GET \S+\/accounts\/G/, () => ({ status: 200, body: { sequence: '100', subentry_count: 0, balances: [{ asset_type: 'native', balance: '50.0000000' }] } })],
  [/^GET \S+\/fee_stats/, () => ({ status: 200, body: { last_ledger_base_fee: '100' } })],
  ...extra,
];

test('account addresses round-trip and reject bad checksums', () => {
  const key = generateKey();
  const address = encodeAccount(key.publicKey);
  assert.match(address, /^G[A-Z2-7]{55}$/);
  assert.ok(decodeAccount(address).equals(key.publicKey));
  assert.equal(encodeAccount(Buffer.alloc(32)), 'GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF');
  const bad = address.slice(0, -1) + (address.endsWith('A') ? 'B' : 'A');
  assert.throws(() => decodeAccount(bad), /INVALID_ADDRESS/);
});

test('refuses a node that reports a different network', () => {
  const { http } = stub([[/^GET \S+\/$/, () => ({ status: 200, body: { network_passphrase: 'Public Global Stellar Network ; September 2015' } })]]);
  const adapter = createStellarTestnet({ http });
  const { home } = walletHome(adapter);
  assert.throws(() => adapter.transfer(home, { network: 'stellar:testnet', asset: 'native', amount: '20000000', payTo: encodeAccount(generateKey().publicKey), reference: REF }),
    (err) => err.code === 'WRONG_NETWORK' && err.settled === false);
});

test('a rejected submission is definitely not settled', () => {
  const { http } = stub(base([[/^POST/, () => ({ status: 400, body: { extras: { result_codes: { transaction: 'tx_bad_seq' } } } })]]));
  const adapter = createStellarTestnet({ http });
  const { home } = walletHome(adapter);
  assert.throws(() => adapter.transfer(home, { network: 'stellar:testnet', asset: 'native', amount: '20000000', payTo: encodeAccount(generateKey().publicKey), reference: REF }),
    (err) => err.code === 'TRANSFER_REJECTED' && err.settled === false);
});

test('an ambiguous submission that later appears is reported as settled', () => {
  let polls = 0;
  const { http } = stub(base([
    [/^POST/, () => ({ status: 0, error: 'TimeoutError' })],
    [/^GET \S+\/transactions\/[0-9a-f]{64}$/, () => (++polls < 2 ? { status: 404, body: {} } : { status: 200, body: { successful: true } })],
    [/^GET \S+\/ledgers/, () => ({ status: 200, body: { _embedded: { records: [{ closed_at: new Date().toISOString() }] } } })],
  ]));
  const adapter = createStellarTestnet({ http });
  const { home } = walletHome(adapter);
  const r = adapter.transfer(home, { network: 'stellar:testnet', asset: 'native', amount: '20000000', payTo: encodeAccount(generateKey().publicKey), reference: REF });
  assert.match(r.tx, /^[0-9a-f]{64}$/);
});

test('an ambiguous submission whose time bound has passed is definitely not settled', () => {
  const { http } = stub(base([
    [/^POST/, () => ({ status: 504, body: {} })],
    [/^GET \S+\/transactions\/[0-9a-f]{64}$/, () => ({ status: 404, body: {} })],
    [/^GET \S+\/ledgers/, () => ({ status: 200, body: { _embedded: { records: [{ closed_at: new Date(Date.now() + 3600000).toISOString() }] } } })],
  ]));
  const adapter = createStellarTestnet({ http });
  const { home } = walletHome(adapter);
  assert.throws(() => adapter.transfer(home, { network: 'stellar:testnet', asset: 'native', amount: '20000000', payTo: encodeAccount(generateKey().publicKey), reference: REF }),
    (err) => err.code === 'TRANSFER_EXPIRED' && err.settled === false);
});

test('only the Stellar testnet and native asset are accepted', () => {
  const adapter = createStellarTestnet({ http: stub(base()).http });
  const { home } = walletHome(adapter);
  for (const args of [{ network: 'stellar:pubnet', asset: 'native' }, { network: 'stellar:testnet', asset: 'stellar:testnet/token:USD' }]) {
    assert.throws(() => adapter.transfer(home, { ...args, amount: '1', payTo: encodeAccount(generateKey().publicKey), reference: REF }), (err) => err.settled === false);
  }
  assert.deepEqual(adapter.networks, [{ network: 'stellar:testnet', testnet: true }]);
});

// Regression vectors: envelopes as recorded by the public testnet. Three were built by this
// adapter; the faucet transactions were built by independent software and check hashing only.
import fs from 'node:fs';
import { createHash } from 'node:crypto';
import { transactionXdr } from '../net/stellar.js';

const recorded = JSON.parse(fs.readFileSync(new URL('./fixtures/stellar-testnet-envelopes.json', import.meta.url), 'utf8')).transactions;
const NET_ID = createHash('sha256').update('Test SDF Network ; September 2015').digest();
const stroops = (d) => { const [w, f = ''] = d.split('.'); return BigInt(w) * 10000000n + BigInt(f.padEnd(7, '0')); };

test('transaction hashes match the network for every recorded envelope', () => {
  for (const t of recorded) {
    const env = Buffer.from(t.envelope_xdr, 'base64');
    // Signatures sit at the end: count (4) + n × (hint 4 + length 4 + 64).
    let n = 0;
    while (n < 20 && env.readUInt32BE(env.length - 72 * n - 4) !== n) n++;
    const tx = env.subarray(4, env.length - 4 - 72 * n);
    const hash = createHash('sha256').update(Buffer.concat([NET_ID, Buffer.from([0, 0, 0, 2]), tx])).digest('hex');
    assert.equal(hash, t.hash);
  }
});

test('the encoder reproduces recorded envelopes byte for byte', () => {
  const own = recorded.filter((t) => t.memo_type === 'hash');
  assert.ok(own.length >= 3);
  for (const t of own) {
    const tx = transactionXdr({
      source: decodeAccount(t.source), fee: Number(t.fee), seq: BigInt(t.seq), maxTime: BigInt(t.maxTime),
      memoHash: Buffer.from(t.memo, 'base64'),
      op: { create: t.op.type === 'create_account', to: decodeAccount(t.op.to), amount: stroops(t.op.amount) },
    });
    assert.ok(Buffer.from(t.envelope_xdr, 'base64').subarray(4, 4 + tx.length).equals(tx), t.hash);
  }
});
