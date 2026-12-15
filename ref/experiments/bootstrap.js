/**
 * Economic Bootstrap Experiment (simulated network only; no real value).
 *
 * An agent starts with a new identity and an empty wallet, earns its first income by
 * selling a digital service, spends part of it on a resource it needs, and makes an
 * optional operator-authorized contribution to an open-source project. Every payment is
 * verified by its recipient against the network.
 *
 * Usage: node experiments/bootstrap.js
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import {
  Home, createIdentity, setOperator, generateKey, createPolicy, Signer, Payee, paymentRequired402, extractFrom402,
} from '../src/index.js';
import { createSimLedger, SIM_NETWORK } from '../src/adapters/sim-ledger.js';
import { createContributionPolicy, contribute, verifyContribution } from '../ext/contribution.js';

export function runBootstrap({ dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aezero-bootstrap-')), start = '2026-01-10T00:00:00Z' } = {}) {
  let t = Date.parse(start);
  const now = () => new Date(t);
  const tick = () => { t += 1000; };
  const adapters = [createSimLedger({ statePath: path.join(dir, 'network.json') })];
  const net = adapters[0];
  const log = [];
  const step = (name, data = {}) => log.push({ step: name, ...data });

  // Participants. Each has its own home, identity, wallet, and operator.
  const party = (name) => {
    const home = new Home(path.join(dir, name));
    const operator = generateKey();
    const identity = createIdentity(home, { now: now() });
    setOperator(home, operator.id);
    const signer = new Signer({ home, adapters, now });
    const payee = new Payee({ home, adapters, now });
    const wallet = signer.createWallet(SIM_NETWORK);
    const policy = (fields = {}) => home.writeJson('policy.json', createPolicy(operator, {
      agent: identity.id, issued: '2026-01-01T00:00:00Z', expires: '2026-12-31T00:00:00Z', mainnet: false,
      networks: [SIM_NETWORK], payees: ['*'],
      limits: [{ network: SIM_NETWORK, asset: 'native', maxPerPayment: '100', maxPerPeriod: '300', periodSeconds: 86400 }],
      ...fields,
    }));
    return { name, home, operator, identity, signer, payee, wallet, policy };
  };
  const balance = (p) => net.balance(SIM_NETWORK, p.wallet.address, 'native').toString();

  const agent = party('agent');
  const customer = party('customer');
  const provider = party('provider');
  const project = party('open-source-project');
  agent.policy();
  customer.policy();
  net.mint(customer.wallet.address, 'native', '1000'); // the customer's operator funds the customer (test faucet)
  step('initialized', { agent: agent.identity.id, agentBalance: balance(agent) });

  // 1. Earn: the agent sells a digital service (a SHA-256 notarization of submitted text).
  const job = 'Quarterly report, final version';
  const offer = paymentRequired402(agent.payee.request({ network: SIM_NETWORK, amount: '40', memo: 'notarize: sha256 of submitted text' }));
  tick();
  const paid = customer.signer.pay(extractFrom402(JSON.stringify(offer)).raw);
  const accepted = agent.payee.verifyReceipt(paid.receipt);
  const delivered = accepted.ok ? createHash('sha256').update(job).digest('hex') : null;
  step('earned', { payment: paid.status, verifiedByAgent: accepted.ok, delivered: Boolean(delivered), agentBalance: balance(agent) });

  // 2. Contribute (optional): the agent's operator authorizes 5% of income to a project of its choice.
  agent.home.writeJson('contribution-policy.json', createContributionPolicy(agent.operator, {
    agent: agent.identity.id, issued: '2026-01-01T00:00:00Z', expires: '2026-12-31T00:00:00Z',
    rules: [{
      project: 'Example open-source project', network: SIM_NETWORK, asset: 'native', payTo: project.wallet.address,
      basisPoints: 500, minAmount: '1', maxPerPeriod: '50', periodSeconds: 2592000,
    }],
  }));
  tick();
  const [contribution] = contribute({ signer: agent.signer, income: { receipt: paid.receipt, request: accepted.request } });
  const contributionCheck = verifyContribution(contribution.record, adapters);
  step('contributed', {
    status: contribution.status, amount: contribution.record?.request.amount,
    verifiedByProject: contributionCheck.ok, agentBalance: balance(agent), projectBalance: balance(project),
  });

  // 3. Spend: the agent buys a resource it needs with earned funds.
  tick();
  const resource = provider.payee.request({ network: SIM_NETWORK, amount: '25', memo: 'dataset: reference exchange rates' });
  const bought = agent.signer.pay(resource);
  const providerCheck = provider.payee.verifyReceipt(bought.receipt);
  step('spent', { payment: bought.status, verifiedByProvider: providerCheck.ok, agentBalance: balance(agent) });

  const ok = paid.status === 'paid' && accepted.ok && contribution.status === 'contributed' && contributionCheck.ok
    && bought.status === 'paid' && providerCheck.ok;
  return { network: SIM_NETWORK, simulated: true, ok, startingBalance: '0', finalBalance: balance(agent), log };
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname)) {
  process.stdout.write(`${JSON.stringify(runBootstrap(), null, 2)}\n`);
}
