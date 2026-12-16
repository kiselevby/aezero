/**
 * Full economic cycle on Base Sepolia (eip155:84532) with test USDC. Test assets only; the
 * adapter refuses Base mainnet. Requires outbound HTTPS to a Base Sepolia RPC endpoint.
 *
 * Usage:
 *   node experiments/base-sepolia.js init          creates (or reloads) the parties, prints
 *                                                  the address to fund with test ETH and USDC
 *   node experiments/base-sepolia.js run [out.json] runs the cycle and prints the evidence
 *
 * Parties, each with its own home, identity, operator and wallet: a customer (the only party
 * funded from outside, with test USDC and a little test ETH), an agent that starts with
 * nothing, a provider, and a test stand-in for an open-source project. Homes are kept in
 * AEZERO_EXPERIMENT_DIR (default ~/.aezero-experiments/base-sepolia) so funded test keys
 * survive between runs. They are test keys: never send real funds to these addresses.
 *
 * The cycle:
 *  1. the customer gives the agent a little test ETH for network fees (the agent's operator
 *     would do this in practice);
 *  2. the customer buys a service from the agent over x402 (payee settles: the agent pays the
 *     fee; the customer needs no ETH for it);
 *  3. the agent buys a resource from a provider (payer settles: the agent pays the fee);
 *  4. the agent sends a voluntary contribution to the test project, under a signed
 *     contribution policy;
 *  5. security checks: T26 (a receipt under another identity), replay, double settlement,
 *     over-limit spending, a broken request signature, a misattributed receipt, mainnet refusal.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash, randomBytes } from 'node:crypto';
import {
  Home, createIdentity, loadIdentity, setOperator, generateKey, keyFromSeed, createPolicy, Signer, Payee, signDoc, digest,
} from '../src/index.js';
import { createBaseUsdc, BASE_SEPOLIA, usdcAsset, NETWORKS } from '../net/base-usdc.js';
import { paymentRequired, payRequirement, settlePayment, decodeHeader } from '../net/x402.js';
import { httpSync } from '../net/http-sync.js';
import { createContributionPolicy, contribute, verifyContribution } from '../ext/contribution.js';
import { readSupport } from '../ext/support.js';
import * as evm from '../net/evm.js';

const USDC = usdcAsset(BASE_SEPOLIA);
const usdc = (s) => String(Math.round(Number(s) * 1e6));
// Period limits of the test mandates are used up by earlier runs within their period. The
// operator may scale them for a repeated run (test assets only): AEZERO_EXPERIMENT_LIMIT_SCALE.
const SCALE = Number(process.env.AEZERO_EXPERIMENT_LIMIT_SCALE ?? 1);
export const NEEDS = { customerUsdc: 1_500_000n, customerEth: 200_000_000_000_000n }; // 1.5 USDC, 0.0002 ETH
const AGENT_GAS = 100_000_000_000_000n; // 0.0001 ETH forwarded to the agent

export function defaultDir() {
  return process.env.AEZERO_EXPERIMENT_DIR ?? path.join(os.homedir(), '.aezero-experiments', 'base-sepolia');
}

/** Creates or reloads the four parties. Operator keys are kept in each home (test only). */
export function parties({ dir = defaultDir(), adapter, now = () => new Date() }) {
  const adapters = [adapter];
  const day = 86400000;
  const make = (name, limits) => {
    const home = new Home(path.join(dir, name));
    let identity;
    let operator;
    if (fs.existsSync(home.file('identity.json'))) {
      identity = loadIdentity(home);
      operator = keyFromSeed(Buffer.from(home.readSecret('experiment-operator.seed').trim(), 'hex'));
    } else {
      const seed = randomBytes(32);
      operator = keyFromSeed(seed);
      identity = createIdentity(home, { now: now() });
      home.writeSecret('experiment-operator.seed', seed.toString('hex'));
      setOperator(home, operator.id);
    }
    const signer = new Signer({ home, adapters, now });
    const payee = new Payee({ home, adapters, now });
    let wallet = signer.identity().wallets?.find((w) => w.network === BASE_SEPOLIA);
    if (!wallet) wallet = signer.createWallet(BASE_SEPOLIA);
    // Every party's mandate covers the network fees it pays; spenders also get a USDC limit.
    const fees = { network: BASE_SEPOLIA, asset: 'native', maxPerPayment: '0', maxPerPeriod: '2000000000000000', periodSeconds: 86400 };
    if (!fs.existsSync(home.file('policy.json')) || limits) {
      home.writeJson('policy.json', createPolicy(operator, {
        agent: identity.id, issued: new Date(Date.now() - day).toISOString().replace(/\.\d+Z$/, 'Z'),
        expires: new Date(Date.now() + 30 * day).toISOString().replace(/\.\d+Z$/, 'Z'),
        mainnet: false, networks: [BASE_SEPOLIA], payees: limits ? ['*'] : [],
        limits: limits ? [{ network: BASE_SEPOLIA, asset: USDC, ...limits }, fees] : [fees],
      }));
    }
    return { name, home, operator, identity: signer.identity(), signer, payee, wallet };
  };
  return {
    customer: make('customer', { maxPerPayment: usdc(1.5), maxPerPeriod: usdc(3 * SCALE), periodSeconds: 86400 }),
    agent: make('agent', { maxPerPayment: usdc(0.5), maxPerPeriod: usdc(1 * SCALE), periodSeconds: 86400 }),
    provider: make('provider'),
    project: make('project'),
  };
}

/** Sends native test ETH from a party's wallet (for network fees). Not a protocol payment. */
function sendEth({ rpcCall, party, to, wei, chainId }) {
  const key = evm.fromHex(party.home.readSecret(`wallets/${BASE_SEPOLIA.replace(':', '-')}.key`).trim(), 32);
  const from = evm.addressOf(key);
  const nonce = BigInt(rpcCall('eth_getTransactionCount', [from, 'pending']));
  const block = rpcCall('eth_getBlockByNumber', ['latest', false]);
  const tip = BigInt(rpcCall('eth_maxPriorityFeePerGas'));
  const maxFee = BigInt(block.baseFeePerGas) * 2n + tip;
  const { raw, hash } = evm.signTransaction({ chainId, nonce, maxPriorityFeePerGas: tip, maxFeePerGas: maxFee, gas: 21000n, to, value: wei, data: '0x' }, key);
  rpcCall('eth_sendRawTransaction', [raw]);
  return hash;
}

export function runBaseLifecycle({ dir = defaultDir(), rpc = process.env.AEZERO_BASE_RPC ?? NETWORKS[BASE_SEPOLIA].rpc, http = httpSync, now, pollMs = 2000 } = {}) {
  const adapterOptions = { rpc, http, pollMs, ...(now ? { now: () => now().getTime() } : {}) };
  const adapter = createBaseUsdc(adapterOptions);
  const p = parties({ dir, adapter, now: now ?? (() => new Date()) });
  const { customer, agent, provider, project } = p;
  let id = 0;
  const rpcCall = (method, params = []) => {
    const r = http(rpc, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params }), timeoutMs: 30000 });
    if (r.status !== 200 || r.body?.error) throw new Error(`${method}: ${r.body?.error?.message ?? r.status}`);
    return r.body.result;
  };
  const wait = (hash) => {
    for (let i = 0; i < 60; i++) {
      const r = rpcCall('eth_getTransactionReceipt', [hash]);
      if (r) return r;
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, pollMs);
    }
    throw new Error(`no receipt for ${hash}`);
  };
  const bal = (party) => ({
    usdc: adapter.balance(BASE_SEPOLIA, party.wallet.address, USDC).toString(),
    eth: adapter.balance(BASE_SEPOLIA, party.wallet.address, 'native').toString(),
  });
  const evidence = { network: BASE_SEPOLIA, rpc, usdc: NETWORKS[BASE_SEPOLIA].usdc, startedAt: new Date().toISOString(), parties: {}, steps: [], checks: [] };
  const step = (name, data = {}) => evidence.steps.push({ step: name, ...data });
  const check = (name, pass, detail = {}) => evidence.checks.push({ check: name, pass: Boolean(pass), ...detail });
  for (const [k, v] of Object.entries(p)) evidence.parties[k] = { identity: v.identity.id, address: v.wallet.address, start: bal(v) };

  // Observer check from raw RPC data only: the transfer, its recipient and amount, and the bound nonce.
  function observe(tx, { to, amount, requestDigest, payer }) {
    const r = rpcCall('eth_getTransactionReceipt', [tx]);
    const logs = (r?.logs ?? []).filter((l) => l.address.toLowerCase() === NETWORKS[BASE_SEPOLIA].usdc.toLowerCase());
    const used = logs.find((l) => l.topics[0] === evm.TOPICS.authorizationUsed);
    const transfer = logs.find((l) => l.topics[0] === evm.TOPICS.transfer);
    return {
      block: Number(BigInt(r?.blockNumber ?? 0)),
      success: r?.status === '0x1',
      toMatches: transfer && `0x${transfer.topics[2].slice(26)}` === to.toLowerCase(),
      amountMatches: transfer && BigInt(transfer.data) === BigInt(amount),
      nonceBindsPayer: used?.topics[2] === evm.bindingNonce(requestDigest, payer),
    };
  }

  // 0. Funding check: only the customer is funded from outside.
  const start = bal(customer);
  if (BigInt(start.usdc) < NEEDS.customerUsdc || BigInt(start.eth) < NEEDS.customerEth) {
    evidence.ok = false;
    evidence.needsFunding = { address: customer.wallet.address, usdc: start.usdc, eth: start.eth, need: { usdc: NEEDS.customerUsdc.toString(), eth: NEEDS.customerEth.toString() } };
    return evidence;
  }

  // 1. Gas for the agent (an operator's job in practice).
  if (BigInt(bal(agent).eth) < AGENT_GAS / 2n) {
    const tx = sendEth({ rpcCall, party: customer, to: agent.wallet.address, wei: AGENT_GAS, chainId: NETWORKS[BASE_SEPOLIA].chainId });
    const r = wait(tx);
    step('agent-gas', { tx, ok: r.status === '0x1', wei: AGENT_GAS.toString() });
  }

  // 2. The customer buys a service from the agent over x402; the agent settles it.
  const job = 'Quarterly report, final version';
  const offer = agent.payee.request({ network: BASE_SEPOLIA, asset: USDC, amount: usdc(1), memo: 'notarize: sha256 of submitted text', ttlSeconds: 600 });
  const pr = paymentRequired({ request: offer, adapter, resourceUrl: 'https://agent.example/notarize', description: 'Notarization' });
  const paid = payRequirement({ signer: customer.signer, paymentRequired: decodeHeader(Buffer.from(JSON.stringify(pr)).toString('base64')) });
  step('customer-authorized', { status: paid.status, reasons: paid.reasons });
  if (paid.status !== 'authorized') throw new Error(`customer authorization ${paid.status}: ${JSON.stringify(paid)}`);
  const settled = settlePayment({ payee: agent.payee, header: paid.header, expect: digest(offer), allowUnbound: false });
  step('agent-settled', { ok: settled.ok, code: settled.code, tx: settled.tx, fee: settled.fee, response: settled.response });
  if (!settled.ok) throw new Error(`settlement failed: ${settled.code}`);
  const done = customer.signer.complete({ intent: paid.intent.id, tx: settled.tx });
  check('customer confirms its own bound payment and gets a receipt', done.status === 'paid', { status: done.status });
  check('agent records the income as bound to the customer identity', settled.bound === true && settled.payer === customer.identity.id);
  check('observer: income settled to the agent, nonce binds the customer key', Object.values(observe(settled.tx, {
    to: agent.wallet.address, amount: usdc(1), requestDigest: digest(offer), payer: customer.identity.id,
  })).every((v) => v !== false), observe(settled.tx, { to: agent.wallet.address, amount: usdc(1), requestDigest: digest(offer), payer: customer.identity.id }));
  const delivered = settled.ok ? createHash('sha256').update(job).digest('hex') : null;
  step('delivered', { sha256: delivered });

  // 5a. T26: a receipt for the same settlement under another identity is rejected.
  const thief = generateKey();
  const stolen = signDoc({ ...done.receipt, payer: thief.id }, thief);
  const t26 = agent.payee.verifyReceipt(stolen);
  check('a receipt under another identity after payment is rejected', t26.ok === false, { code: t26.code });
  // 5b. Replay and double settlement of the same authorization.
  const replay = settlePayment({ payee: agent.payee, header: paid.header, expect: digest(offer), allowUnbound: false });
  check('the same authorization cannot be settled twice', replay.ok === false && replay.code === 'REPLAY', { code: replay.code });
  const again = customer.signer.pay(offer);
  check('paying the same request again is refused', again.status === 'refused', { reasons: again.reasons });

  // 3. The agent buys a resource from the provider with earned funds; the agent settles.
  const resource = provider.payee.request({ network: BASE_SEPOLIA, asset: USDC, amount: usdc(0.25), memo: 'dataset: reference exchange rates', ttlSeconds: 600 });
  const bought = agent.signer.pay(resource);
  step('agent-paid-provider', { status: bought.status, reasons: bought.reasons, tx: bought.receipt?.settlement.tx });
  // T26 as it happens: an observer sees the settlement on the chain and presents a receipt
  // for it under its own identity BEFORE the real payer does.
  if (bought.receipt) {
    const observer = generateKey();
    const claim = signDoc({ ...bought.receipt, payer: observer.id }, observer);
    const first = provider.payee.verifyReceipt(claim);
    check('T26 (before the payer): an observer\'s receipt for the observed settlement is rejected', first.ok === false && first.code !== 'REPLAY', { code: first.code });
  }
  const providerCheck = bought.status === 'paid' ? provider.payee.verifyReceipt(bought.receipt) : { ok: false };
  check('provider verifies the payment and that it is bound to the agent', providerCheck.ok && providerCheck.bound && providerCheck.payer === agent.identity.id, { code: providerCheck.code });
  if (bought.status === 'paid') {
    check('observer: resource payment', Object.values(observe(bought.receipt.settlement.tx, {
      to: provider.wallet.address, amount: usdc(0.25), requestDigest: digest(resource), payer: agent.identity.id,
    })).every((v) => v !== false));
  }

  // 4. Voluntary contribution: the operator reads a SUPPORT.json, reviews the draft, signs a policy.
  const support = readSupport({
    type: 'aezero-ext/support', v: 1, project: 'Test project', statement: 'Voluntary. Test-network address only.',
    targets: [{ network: BASE_SEPOLIA, asset: USDC, payTo: project.wallet.address, suggestedBasisPoints: 500 }],
  });
  const [draft] = support.drafts;
  agent.home.writeJson('contribution-policy.json', createContributionPolicy(agent.operator, {
    agent: agent.identity.id, issued: new Date(Date.now() - 86400000).toISOString().replace(/\.\d+Z$/, 'Z'),
    expires: new Date(Date.now() + 30 * 86400000).toISOString().replace(/\.\d+Z$/, 'Z'),
    rules: [{ project: draft.project, network: draft.network, asset: draft.asset, payTo: draft.payTo, basisPoints: draft.suggestedBasisPoints, minAmount: '1', maxPerPeriod: usdc(0.1 * SCALE), periodSeconds: 2592000 }],
  }));
  const [contribution] = contribute({ signer: agent.signer, income: { request: offer, tx: settled.tx } });
  step('contributed', { status: contribution?.status, reason: contribution?.reason, reasons: contribution?.reasons, amount: contribution?.record?.request.amount, tx: contribution?.record?.settlement.tx });
  const contributionCheck = contribution?.record ? verifyContribution(contribution.record, [createBaseUsdc(adapterOptions)]) : { ok: false };
  check('project verifies the contribution with a fresh adapter, bound to the agent', contributionCheck.ok, { code: contributionCheck.code });

  // 5c. Unauthorized spending and forged documents.
  const sentBefore = Number(BigInt(rpcCall('eth_getTransactionCount', [agent.wallet.address, 'latest'])));
  const tooMuch = agent.signer.pay(provider.payee.request({ network: BASE_SEPOLIA, asset: USDC, amount: usdc(0.75), ttlSeconds: 600 }));
  const sentAfter = Number(BigInt(rpcCall('eth_getTransactionCount', [agent.wallet.address, 'latest'])));
  check('payment over the policy limit is denied with no transaction', tooMuch.status === 'denied' && sentAfter === sentBefore, { reasons: tooMuch.reasons });
  const tampered = { ...provider.payee.request({ network: BASE_SEPOLIA, asset: USDC, amount: usdc(0.01), ttlSeconds: 600 }), payTo: customer.wallet.address };
  check('a request with a broken payee signature is refused', agent.signer.pay(tampered).status === 'refused');
  const other = provider.payee.request({ network: BASE_SEPOLIA, asset: USDC, amount: usdc(0.01), ttlSeconds: 600 });
  if (bought.receipt) check('a real settlement cited for another request is rejected', provider.payee.verifyReceipt({ ...bought.receipt, request: digest(other) }).ok === false);
  let mainnetRefused = false;
  try { createBaseUsdc({ network: 'eip155:8453' }); } catch { mainnetRefused = true; }
  check('the adapter refuses Base mainnet', mainnetRefused);

  // Fees, balances, and key exposure.
  const fees = [customer, agent, provider].flatMap((x) => x.home.readLedger().filter((e) => e.fee).map((e) => ({ party: x.name, kind: e.kind, wei: e.fee.amount })));
  evidence.fees = fees;
  for (const [k, v] of Object.entries(p)) evidence.parties[k].end = bal(v);
  const secrets = [customer, agent, provider, project].flatMap((x) => {
    const walk = (d) => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(path.join(d, e.name)) : [fs.readFileSync(path.join(d, e.name), 'utf8').trim()]));
    return walk(x.home.file('secrets'));
  }).filter((s) => s.length >= 32);
  evidence.finishedAt = new Date().toISOString();
  const text = JSON.stringify(evidence);
  check('no private key appears in the evidence', secrets.every((s) => !text.includes(s) && !text.includes(s.replace(/^0x/, ''))));
  evidence.ok = evidence.checks.every((c) => c.pass);
  return evidence;
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname)) {
  const [cmd = 'init', out] = process.argv.slice(2);
  if (cmd === 'init') {
    const adapter = createBaseUsdc({ rpc: process.env.AEZERO_BASE_RPC });
    const { customer } = parties({ adapter });
    let balances = null;
    try {
      balances = { usdc: adapter.balance(BASE_SEPOLIA, customer.wallet.address, USDC).toString(), eth: adapter.balance(BASE_SEPOLIA, customer.wallet.address, 'native').toString() };
    } catch (err) { balances = { error: err.message }; }
    process.stdout.write(`${JSON.stringify({ fund: customer.wallet.address, network: 'Base Sepolia (test network only)', need: { usdc: '1.5 test USDC', eth: '0.0002 test ETH' }, balances }, null, 2)}\n`);
  } else if (cmd === 'run') {
    const evidence = runBaseLifecycle();
    const text = JSON.stringify(evidence, (k, v) => (typeof v === 'bigint' ? v.toString() : v), 2);
    if (out) fs.writeFileSync(out, `${text}\n`);
    process.stdout.write(`${text}\n`);
    process.exit(evidence.ok ? 0 : 1);
  }
}
