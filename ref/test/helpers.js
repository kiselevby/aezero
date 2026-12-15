/** Shared fixtures: temporary homes, a fixed clock, an operator, funded wallets. */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  Home, createIdentity, setOperator, generateKey, createPolicy, Signer, Payee,
} from '../src/index.js';
import { createSimLedger, SIM_NETWORK } from '../src/adapters/sim-ledger.js';
import { createMemoryLedger, MEM_NETWORK } from '../src/adapters/memory-ledger.js';

export { SIM_NETWORK, MEM_NETWORK };

export function tmpDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'aezero-test-'));
}

/** A controllable clock starting at a fixed instant. */
export function clock(start = '2026-01-10T00:00:00Z') {
  let t = Date.parse(start);
  const now = () => new Date(t);
  now.advance = (seconds) => { t += seconds * 1000; };
  return now;
}

export function policyFields(agentId, overrides = {}) {
  return {
    agent: agentId,
    issued: '2026-01-01T00:00:00Z',
    expires: '2026-12-31T00:00:00Z',
    mainnet: false,
    networks: [SIM_NETWORK, MEM_NETWORK],
    limits: [SIM_NETWORK, MEM_NETWORK].map((network) => ({
      network, asset: 'native', maxPerPayment: '1000', maxPerPeriod: '2000', periodSeconds: 86400, approvalAbove: '800',
    })),
    payees: ['*'],
    ...overrides,
  };
}

/**
 * Builds a buyer agent (with operator and policy) and a seller, both with a wallet on
 * each given network, sharing the given adapters. Buyer wallets are funded with 10000.
 */
export function setup({ adapters, networks, now = clock(), policy = {} }) {
  const operator = generateKey();
  const buyerHome = new Home(path.join(tmpDir(), 'buyer'));
  const sellerHome = new Home(path.join(tmpDir(), 'seller'));
  const buyerIdentity = createIdentity(buyerHome, { now: now() });
  setOperator(buyerHome, operator.id);
  createIdentity(sellerHome, { now: now() });

  const signer = new Signer({ home: buyerHome, adapters, now });
  const payee = new Payee({ home: sellerHome, adapters, now });
  const wallets = {};
  for (const network of networks) {
    const w = signer.createWallet(network);
    payee.createWallet(network);
    adapters.find((a) => a.networks.some((n) => n.network === network)).mint(w.address, 'native', '10000');
    wallets[network] = w;
  }
  buyerHome.writeJson('policy.json', createPolicy(operator, policyFields(buyerIdentity.id, policy)));
  return { operator, buyerHome, sellerHome, signer, payee, wallets, now };
}

export function simAdapters() {
  return [createSimLedger({ statePath: path.join(tmpDir(), 'sim-network.json') })];
}

export function bothAdapters() {
  return [...simAdapters(), createMemoryLedger()];
}
