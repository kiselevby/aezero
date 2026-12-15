/**
 * Simulated settlement network `aezsim:testnet` for tests and demos. It moves no real
 * value. Network state is a JSON file standing in for a shared chain; wallet keys are
 * Ed25519 seeds stored in the agent's secrets directory, and every transfer is signed.
 */
import fs from 'node:fs';
import { createHash } from 'node:crypto';
import { keyFromSeed, generateKey, signDoc, verifyDoc, digest } from '../crypto.js';
import { amount } from '../documents.js';
import { ProtocolError } from '../errors.js';

export const SIM_NETWORK = 'aezsim:testnet';

function addressOf(publicKey) {
  return `aezsim1${createHash('sha256').update(publicKey).digest('hex').slice(0, 40)}`;
}

export function createSimLedger({ statePath }) {
  const load = () => (fs.existsSync(statePath)
    ? JSON.parse(fs.readFileSync(statePath, 'utf8'))
    : { balances: {}, txs: {} });
  const save = (state) => fs.writeFileSync(statePath, JSON.stringify(state));
  const keyFile = 'wallets/sim-ledger.key';

  return {
    name: 'sim-ledger',
    statePath,
    networks: [{ network: SIM_NETWORK, testnet: true }],

    /** Generates a wallet key locally (offline) and returns its public address. */
    createWallet(home, network) {
      if (network !== SIM_NETWORK) throw new ProtocolError('UNSUPPORTED_NETWORK', network);
      const key = generateKey();
      home.writeSecret(keyFile, key.seed.toString('hex'));
      return { network, address: addressOf(key.publicKey), adapter: 'sim-ledger' };
    },

    balance(network, address, asset) {
      return BigInt(load().balances[`${address}|${asset}`] ?? '0');
    },

    /** Test-only faucet. A real network has no such function. */
    mint(address, asset, value) {
      const state = load();
      const k = `${address}|${asset}`;
      state.balances[k] = (BigInt(state.balances[k] ?? '0') + amount(value)).toString();
      save(state);
    },

    transfer(home, { network, asset, amount: value, payTo, reference }) {
      if (network !== SIM_NETWORK) throw new ProtocolError('UNSUPPORTED_NETWORK', network);
      if (!/^sha256:[0-9a-f]{64}$/.test(reference ?? '')) throw Object.assign(new ProtocolError('MISSING_REFERENCE'), { settled: false });
      const key = keyFromSeed(Buffer.from(home.readSecret(keyFile).trim(), 'hex'));
      const from = addressOf(key.publicKey);
      const state = load();
      const fromKey = `${from}|${asset}`;
      const have = BigInt(state.balances[fromKey] ?? '0');
      if (have < amount(value)) throw Object.assign(new ProtocolError('INSUFFICIENT_FUNDS'), { settled: false });
      const transfer = signDoc({
        type: 'aezsim/transfer', v: 1, from, to: payTo, asset, amount: value, reference, nonce: Object.keys(state.txs).length,
      }, key);
      if (!verifyDoc(transfer, key.id)) throw new ProtocolError('SIGNING_FAILED');
      const tx = digest(transfer).slice('sha256:'.length);
      state.balances[fromKey] = (have - amount(value)).toString();
      const toKey = `${payTo}|${asset}`;
      state.balances[toKey] = (BigInt(state.balances[toKey] ?? '0') + amount(value)).toString();
      state.txs[tx] = { from, to: payTo, asset, amount: value, reference };
      save(state);
      return { network, tx };
    },

    /** Network state is authoritative, so a failed lookup means the transfer never happened. */
    lookupIsFinal: true,

    /** Finds a settled transfer by its bound reference (the request digest). */
    lookup({ network, reference, from }) {
      if (network !== SIM_NETWORK) return null;
      const hit = Object.entries(load().txs).find(([, t]) => t.reference === reference && t.from === from);
      return hit ? { network, tx: hit[0] } : null;
    },

    /** Reads a settled transfer from network state, or null if it does not exist. */
    confirm({ network, tx }) {
      if (network !== SIM_NETWORK) return null;
      return load().txs[tx] ?? null;
    },
  };
}
