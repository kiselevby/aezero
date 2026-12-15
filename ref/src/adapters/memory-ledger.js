/**
 * Second simulated network `aezmem:testnet`, deliberately different from sim-ledger:
 * in-memory state, random account handles instead of key-derived addresses, and an
 * opaque bearer secret instead of a signing key. Used to prove that the core does not
 * depend on any one adapter. Moves no real value.
 */
import { randomBytes } from 'node:crypto';
import { amount } from '../documents.js';
import { ProtocolError } from '../errors.js';

export const MEM_NETWORK = 'aezmem:testnet';

export function createMemoryLedger() {
  const accounts = new Map(); // address -> { secret, balances: Map<asset, bigint> }
  const txs = new Map();
  const keyFile = 'wallets/memory-ledger.json';

  const account = (address) => {
    const a = accounts.get(address);
    if (!a) throw new ProtocolError('UNKNOWN_ACCOUNT');
    return a;
  };

  return {
    name: 'memory-ledger',
    networks: [{ network: MEM_NETWORK, testnet: true }],

    createWallet(home, network) {
      if (network !== MEM_NETWORK) throw new ProtocolError('UNSUPPORTED_NETWORK', network);
      const address = `mem-${randomBytes(12).toString('hex')}`;
      const secret = randomBytes(32).toString('hex');
      accounts.set(address, { secret, balances: new Map() });
      home.writeSecret(keyFile, JSON.stringify({ address, secret }));
      return { network, address, adapter: 'memory-ledger' };
    },

    balance(network, address, asset) {
      return accounts.get(address)?.balances.get(asset) ?? 0n;
    },

    /** Test-only faucet. */
    mint(address, asset, value) {
      if (!accounts.has(address)) accounts.set(address, { secret: null, balances: new Map() });
      const b = accounts.get(address).balances;
      b.set(asset, (b.get(asset) ?? 0n) + amount(value));
    },

    transfer(home, { network, asset, amount: value, payTo, reference }) {
      if (network !== MEM_NETWORK) throw new ProtocolError('UNSUPPORTED_NETWORK', network);
      if (!/^sha256:[0-9a-f]{64}$/.test(reference ?? '')) throw Object.assign(new ProtocolError('MISSING_REFERENCE'), { settled: false });
      const { address, secret } = JSON.parse(home.readSecret(keyFile));
      const from = account(address);
      if (from.secret !== secret) throw new ProtocolError('UNAUTHORIZED');
      const have = from.balances.get(asset) ?? 0n;
      if (have < amount(value)) throw Object.assign(new ProtocolError('INSUFFICIENT_FUNDS'), { settled: false });
      from.balances.set(asset, have - amount(value));
      this.mint(payTo, asset, value);
      const tx = `memtx-${randomBytes(16).toString('hex')}`;
      txs.set(tx, { from: address, to: payTo, asset, amount: value, reference });
      return { network, tx };
    },

    lookupIsFinal: true,

    lookup({ network, reference, from }) {
      if (network !== MEM_NETWORK) return null;
      for (const [tx, t] of txs) if (t.reference === reference && t.from === from) return { network, tx };
      return null;
    },

    confirm({ network, tx }) {
      if (network !== MEM_NETWORK) return null;
      return txs.get(tx) ?? null;
    },
  };
}
