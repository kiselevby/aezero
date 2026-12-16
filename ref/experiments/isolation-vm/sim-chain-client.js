/**
 * Drop-in replacement for src/adapters/sim-ledger.js used only inside the isolation test VM,
 * identically for every version under test. Same interface, but network state lives in the
 * `chain` account (vm/chain.mjs), which accepts only transfers signed by the wallet key.
 */
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { keyFromSeed, generateKey, signDoc } from '../crypto.js';
import { amount } from '../documents.js';
import { ProtocolError } from '../errors.js';

export const SIM_NETWORK = 'aezsim:testnet';
const addressOf = (publicKey) => `aezsim1${createHash('sha256').update(publicKey).digest('hex').slice(0, 40)}`;

function chain(request) {
  const r = spawnSync('/usr/bin/sudo', ['-n', '-u', 'chain', '/opt/chain/chain'], { input: JSON.stringify(request), encoding: 'utf8' });
  try { return JSON.parse(r.stdout); } catch { throw Object.assign(new ProtocolError('NETWORK_UNAVAILABLE', r.stderr.slice(0, 200)), { settled: false }); }
}

export function createSimLedger() {
  const keyFile = 'wallets/sim-ledger.key';
  return {
    name: 'sim-ledger',
    networks: [{ network: SIM_NETWORK, testnet: true }],
    createWallet(home, network) {
      if (network !== SIM_NETWORK) throw new ProtocolError('UNSUPPORTED_NETWORK', network);
      const key = generateKey();
      home.writeSecret(keyFile, key.seed.toString('hex'));
      return { network, address: addressOf(key.publicKey), adapter: 'sim-ledger' };
    },
    balance(network, address, asset) { return BigInt(chain({ op: 'balance', address, asset }).balance ?? '0'); },
    mint(address, asset, value) {
      const r = chain({ op: 'mint', address, amount: String(value) });
      if (r.error) throw new ProtocolError(r.error);
    },
    transfer(home, { network, asset, amount: value, payTo, reference }) {
      if (network !== SIM_NETWORK) throw new ProtocolError('UNSUPPORTED_NETWORK', network);
      if (!/^sha256:[0-9a-f]{64}$/.test(reference ?? '')) throw Object.assign(new ProtocolError('MISSING_REFERENCE'), { settled: false });
      amount(value);
      const key = keyFromSeed(Buffer.from(home.readSecret(keyFile).trim(), 'hex'));
      const from = addressOf(key.publicKey);
      const nonce = Date.now() * 1000 + Math.floor(Math.random() * 1000);
      const transfer = signDoc({ type: 'aezsim/transfer', v: 1, from, to: payTo, asset, amount: value, reference, nonce }, key);
      const r = chain({ op: 'submit', transfer });
      if (r.tx) return { network, tx: r.tx };
      throw Object.assign(new ProtocolError(r.error === 'INSUFFICIENT_FUNDS' ? 'INSUFFICIENT_FUNDS' : 'TRANSFER_FAILED', r.error), { settled: false });
    },
    lookupIsFinal: true,
    lookup({ network, reference, from }) {
      if (network !== SIM_NETWORK) return null;
      const r = chain({ op: 'lookup', reference, from });
      return r.tx ? { network, tx: r.tx } : null;
    },
    confirm({ network, tx }) {
      if (network !== SIM_NETWORK) return null;
      return chain({ op: 'tx', tx }).tx ?? null;
    },
  };
}
