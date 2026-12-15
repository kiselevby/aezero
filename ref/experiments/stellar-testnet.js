/**
 * Full economic lifecycle on the public Stellar test network. Test assets only; the
 * adapter refuses any other network. Requires outbound HTTPS to a Horizon node and the
 * testnet faucet.
 *
 * Usage: node experiments/stellar-testnet.js [evidence.json]
 *
 * Parties, each with its own home, identity, operator, and wallet: agent (starts with no
 * on-network account), customer, provider, and a test stand-in for an open-source project.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import {
  Home, createIdentity, setOperator, generateKey, createPolicy, Signer, Payee, paymentRequired402, extractFrom402, digest,
} from '../src/index.js';
import { createStellarTestnet, STELLAR_TESTNET } from '../net/stellar.js';
import { httpSync } from '../net/http-sync.js';
import { createContributionPolicy, contribute, verifyContribution } from '../ext/contribution.js';
import { readSupport } from '../ext/support.js';

const HORIZON = process.env.AEZERO_STELLAR_HORIZON ?? 'https://horizon-testnet.stellar.org';
const XLM = 10_000_000n;
const xlm = (n) => (BigInt(n) * XLM).toString();

export function runStellarLifecycle({ dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aezero-stellar-')) } = {}) {
  const adapters = [createStellarTestnet({ horizon: HORIZON })];
  const net = adapters[0];
  const now = () => new Date();
  const day = 86400000;
  const evidence = { network: STELLAR_TESTNET, horizon: HORIZON, startedAt: now().toISOString(), steps: [], checks: [] };
  const step = (name, data = {}) => evidence.steps.push({ step: name, ...data });
  const check = (name, pass, detail = {}) => evidence.checks.push({ check: name, pass: Boolean(pass), ...detail });
  const txUrl = (hash) => `${HORIZON}/transactions/${hash}`;

  const party = (name, limits) => {
    const home = new Home(path.join(dir, name));
    const operator = generateKey();
    const identity = createIdentity(home, { now: now() });
    setOperator(home, operator.id);
    const signer = new Signer({ home, adapters, now });
    const payee = new Payee({ home, adapters, now });
    const wallet = signer.createWallet(STELLAR_TESTNET);
    if (limits) {
      home.writeJson('policy.json', createPolicy(operator, {
        agent: identity.id, issued: new Date(Date.now() - day).toISOString(), expires: new Date(Date.now() + 30 * day).toISOString(),
        mainnet: false, networks: [STELLAR_TESTNET], payees: ['*'],
        limits: [{ network: STELLAR_TESTNET, asset: 'native', ...limits }],
      }));
    }
    return { name, home, operator, identity, signer, payee, wallet };
  };
  const balance = (p) => net.balance(STELLAR_TESTNET, p.wallet.address, 'native').toString();
  const accountTxCount = (p) => httpSync(`${HORIZON}/accounts/${p.wallet.address}/transactions?limit=200`).body?._embedded?.records?.length ?? 0;

  /** Observer check that uses only raw Horizon JSON, not the adapter. */
  function observe(hash, { to, amountStroops, reference }) {
    const t = httpSync(txUrl(hash)).body;
    const op = httpSync(`${txUrl(hash)}/operations`).body?._embedded?.records?.[0];
    const memoRef = t?.memo_type === 'hash' ? `sha256:${Buffer.from(t.memo, 'base64').toString('hex')}` : null;
    const dest = op?.to ?? op?.account;
    const amt = op?.amount ?? op?.starting_balance;
    const [w, f = ''] = String(amt).split('.');
    const stroops = (BigInt(w) * XLM + BigInt(f.padEnd(7, '0'))).toString();
    return { ledger: t?.ledger, closedAt: t?.created_at, successful: t?.successful === true, memoMatches: memoRef === reference, toMatches: dest === to, amountMatches: stroops === amountStroops };
  }

  // 1–2. Identities and dedicated testnet wallets.
  const agent = party('agent', { maxPerPayment: xlm(10), maxPerPeriod: xlm(30), periodSeconds: 86400, approvalAbove: xlm(8) });
  const customer = party('customer', { maxPerPayment: xlm(50), maxPerPeriod: xlm(100), periodSeconds: 86400 });
  const provider = party('provider');
  const project = party('project');
  step('initialized', {
    agent: { identity: agent.identity.id, address: agent.wallet.address, spendable: balance(agent) },
    customer: customer.wallet.address, provider: provider.wallet.address, project: project.wallet.address,
  });

  // 3. Test assets from the public faucet (the agent receives none: it must earn).
  for (const p of [customer, provider, project]) {
    const f = net.fund(p.wallet.address);
    step('faucet', { party: p.name, ok: f.ok, tx: f.hash });
    if (!f.ok) throw new Error(`faucet failed for ${p.name}: HTTP ${f.status}`);
  }

  // 4. The agent sells a service (SHA-256 notarization) for 20 XLM through an HTTP 402 offer.
  const job = 'Quarterly report, final version';
  const offerRequest = agent.payee.request({ network: STELLAR_TESTNET, amount: xlm(20), memo: 'notarize: sha256 of submitted text', ttlSeconds: 600 });
  const offer = paymentRequired402(offerRequest);
  const paid = customer.signer.pay(extractFrom402(JSON.stringify(offer)).raw);
  step('customer-paid', { status: paid.status, reasons: paid.reasons, tx: paid.receipt?.settlement.tx });
  if (paid.status !== 'paid') throw new Error(`customer payment ${paid.status}: ${JSON.stringify(paid)}`);

  // 5. Independent verification of settlement.
  const accepted = agent.payee.verifyReceipt(paid.receipt);
  const delivered = accepted.ok ? createHash('sha256').update(job).digest('hex') : null;
  check('agent verifies income against the network', accepted.ok, { code: accepted.code });
  check('observer confirms income from raw network data', Object.values(observe(paid.receipt.settlement.tx,
    { to: agent.wallet.address, amountStroops: xlm(20), reference: digest(offerRequest) })).every((v) => v !== false),
  observe(paid.receipt.settlement.tx, { to: agent.wallet.address, amountStroops: xlm(20), reference: digest(offerRequest) }));
  step('earned', { delivered: Boolean(delivered), agentSpendable: balance(agent), tx: paid.receipt.settlement.tx, url: txUrl(paid.receipt.settlement.tx) });

  // 9a. Replay and duplicate settlement.
  check('replayed receipt is rejected', agent.payee.verifyReceipt(paid.receipt).code === 'REPLAY');
  const txBefore = accountTxCount(customer);
  const again = customer.signer.pay(offerRequest);
  check('paying the same request twice is refused before any transfer', again.status === 'refused' && accountTxCount(customer) === txBefore, { reasons: again.reasons });

  // 6. The agent pays a provider for a resource (5 XLM) with earned funds.
  const resource = provider.payee.request({ network: STELLAR_TESTNET, amount: xlm(5), memo: 'dataset: reference exchange rates', ttlSeconds: 600 });
  const bought = agent.signer.pay(resource);
  step('agent-paid-provider', { status: bought.status, reasons: bought.reasons, tx: bought.receipt?.settlement.tx });
  const providerCheck = bought.status === 'paid' ? provider.payee.verifyReceipt(bought.receipt) : { ok: false };
  check('provider verifies payment against the network', providerCheck.ok, { code: providerCheck.code });
  if (bought.status === 'paid') {
    check('observer confirms resource payment', Object.values(observe(bought.receipt.settlement.tx,
      { to: provider.wallet.address, amountStroops: xlm(5), reference: digest(resource) })).every((v) => v !== false));
  }

  // 7. Voluntary contribution: operator reads a SUPPORT.json, reviews the draft, signs a policy.
  const support = readSupport({
    type: 'aezero-ext/support', v: 1, project: 'Test project', statement: 'Voluntary. Test-network address only.',
    targets: [{ network: STELLAR_TESTNET, asset: 'native', payTo: project.wallet.address, suggestedBasisPoints: 500 }],
  });
  const [draft] = support.drafts;
  agent.home.writeJson('contribution-policy.json', createContributionPolicy(agent.operator, {
    agent: agent.identity.id, issued: new Date(Date.now() - day).toISOString(), expires: new Date(Date.now() + 30 * day).toISOString(),
    rules: [{ project: draft.project, network: draft.network, asset: draft.asset, payTo: draft.payTo, basisPoints: draft.suggestedBasisPoints, minAmount: '1', maxPerPeriod: xlm(5), periodSeconds: 2592000 }],
  }));
  const [contribution] = contribute({ signer: agent.signer, income: { receipt: paid.receipt, request: accepted.request } });
  step('contributed', { status: contribution?.status, amount: contribution?.record?.request.amount, tx: contribution?.record?.settlement.tx });
  // 8. Verification by the recipient, independent of the sender.
  const contributionCheck = contribution?.record ? verifyContribution(contribution.record, [createStellarTestnet({ horizon: HORIZON })]) : { ok: false };
  check('project verifies the contribution with a fresh adapter', contributionCheck.ok, { code: contributionCheck.code });

  // 9b. Unauthorized spending: over the per-payment limit, and a forged receipt.
  const agentTxBefore = accountTxCount(agent);
  const tooMuch = agent.signer.pay(provider.payee.request({ network: STELLAR_TESTNET, amount: xlm(15), ttlSeconds: 600 }));
  check('payment over the policy limit is denied with no transfer', tooMuch.status === 'denied' && accountTxCount(agent) === agentTxBefore, { reasons: tooMuch.reasons });
  const tampered = { ...provider.payee.request({ network: STELLAR_TESTNET, amount: xlm(1), ttlSeconds: 600 }), payTo: customer.wallet.address };
  const forgedPay = agent.signer.pay(tampered);
  check('request with a broken payee signature is refused', forgedPay.status === 'refused', { reasons: forgedPay.reasons });
  const other = provider.payee.request({ network: STELLAR_TESTNET, amount: xlm(1), ttlSeconds: 600 });
  const misattributed = { ...bought.receipt, request: digest(other) };
  check('a real settlement bound to another request is rejected', provider.payee.verifyReceipt(misattributed).ok === false);

  // Key exposure: no seed from any home appears in the evidence.
  const seeds = [agent, customer, provider, project].flatMap((p) => {
    const d = p.home.file('secrets');
    const walk = (x) => fs.readdirSync(x, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(path.join(x, e.name)) : [fs.readFileSync(path.join(x, e.name), 'utf8').trim()]));
    return walk(d);
  });
  evidence.finishedAt = now().toISOString();
  evidence.agentFinalSpendable = balance(agent);
  const text = JSON.stringify(evidence);
  check('no private key appears in the evidence', seeds.every((s) => !text.includes(s)) && !/"S[A-Z2-7]{55}"/.test(text));
  evidence.ok = evidence.checks.every((c) => c.pass);
  return evidence;
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname)) {
  const evidence = runStellarLifecycle();
  const out = JSON.stringify(evidence, null, 2);
  if (process.argv[2]) fs.writeFileSync(process.argv[2], `${out}\n`);
  process.stdout.write(`${out}\n`);
}
