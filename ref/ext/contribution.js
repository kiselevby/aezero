/**
 * Optional extension `aezero-ext/contribution/1` (spec/ext/CONTRIBUTION.md).
 * Lives outside the protocol core: nothing in `src/` imports it. Disabled unless the
 * operator installs a signed contribution policy. No recipient is built in.
 */
import { signDoc, verifyDoc, digest, randomId } from '../src/crypto.js';
import { amount, timeMs, isoTime, is, parse } from '../src/documents.js';
import { loadIdentity, loadIdentityKey } from '../src/identity.js';
import { referenceFor } from '../src/agent.js';

const POLICY_FILE = 'contribution-policy.json';

/** Operator side: signs a contribution policy. */
export function createContributionPolicy(operatorKey, fields) {
  return signDoc({ type: 'aezero-ext/contribution-policy', v: 1, ...fields }, operatorKey);
}

const validRule = (r) => r && is.text(r.project) && is.network(r.network) && is.asset(r.asset) && is.address(r.payTo)
  && Number.isSafeInteger(r.basisPoints) && r.basisPoints >= 1 && r.basisPoints <= 10000
  && is.amount(r.minAmount) && is.amount(r.maxPerPeriod) && Number.isSafeInteger(r.periodSeconds) && r.periodSeconds > 0;

function validPolicy(raw, identity, nowMs) {
  if (!raw || raw.type !== 'aezero-ext/contribution-policy' || raw.v !== 1) return null;
  if (!identity.operator || !verifyDoc(raw, identity.operator) || raw.agent !== identity.id) return null;
  if (!is.time(raw.issued) || !is.time(raw.expires)) return null;
  if (nowMs < timeMs(raw.issued) || nowMs > timeMs(raw.expires)) return null;
  if (!Array.isArray(raw.rules) || raw.rules.length > 64 || !raw.rules.every(validRule)) return null;
  return raw;
}

const ruleKey = (r) => `${r.network}|${r.asset}|${r.payTo}`;

/**
 * Applies the operator's contribution policy to one accepted income payment.
 * `income` is `{ receipt, request }` as accepted by `Payee.verifyReceipt`, or
 * `{ request, tx }` for a payment the agent settled itself (`Payee.acceptAuthorization`). Each matching
 * rule produces an ordinary payment through `signer.pay`, so the main policy still applies.
 * Returns one result per rule: 'contributed' (with `record`), 'skipped' (with `reason`),
 * or the signer's own status (with `reasons`). Returns [] when contributions are disabled.
 */
export function contribute({ signer, income }) {
  const { home } = signer;
  const raw = home.readJson(POLICY_FILE);
  if (!raw) return [];
  const now = signer.now();
  const identity = loadIdentity(home);
  const policy = validPolicy(raw, identity, now.getTime());
  if (!policy) return [{ status: 'skipped', reason: 'INVALID_CONTRIBUTION_POLICY' }];

  const { request: incomeRequest, receipt } = income ?? {};
  // Only income this agent itself verified counts, and each income is used at most once per rule.
  const ledger = home.readLedger();
  let incomeDigest;
  let verified;
  try {
    if (receipt) {
      incomeDigest = digest(receipt);
      verified = incomeRequest && ledger.some((e) => e.kind === 'received'
        && e.request === digest(incomeRequest) && e.tx === receipt?.settlement?.tx && e.receipt && digest(e.receipt) === incomeDigest);
    } else {
      // Income the agent settled itself has no receipt: identify it by request and transaction.
      incomeDigest = digest({ type: 'aezero-ext/income', v: 1, request: digest(incomeRequest), network: incomeRequest.network, tx: income.tx });
      verified = ledger.some((e) => e.kind === 'received' && !e.receipt && e.request === digest(incomeRequest) && e.tx === income.tx);
    }
  } catch { return [{ status: 'skipped', reason: 'UNVERIFIED_INCOME' }]; }
  if (!verified) return [{ status: 'skipped', reason: 'UNVERIFIED_INCOME' }];
  const received = amount(incomeRequest.amount);
  const results = [];
  for (const rule of policy.rules) {
    if (rule.network !== incomeRequest.network || rule.asset !== incomeRequest.asset) continue;
    // An attempt whose outcome is unknown counts as made, so one income is never paid twice.
    const attempted = (e) => (e.kind === 'contribution' && e.record?.income === incomeDigest)
      || (e.kind === 'contribution-pending' && e.income === incomeDigest && !ledger.some((x) => x.kind === 'contribution-failed' && x.attempt === e.attempt));
    if (ledger.some((e) => e.rule === ruleKey(rule) && attempted(e))) {
      results.push({ project: rule.project, status: 'skipped', reason: 'ALREADY_CONTRIBUTED' });
      continue;
    }
    const share = (received * BigInt(rule.basisPoints)) / 10000n;
    if (share < amount(rule.minAmount)) { results.push({ project: rule.project, status: 'skipped', reason: 'BELOW_MINIMUM' }); continue; }
    const since = now.getTime() - rule.periodSeconds * 1000;
    const all = home.readLedger();
    const settled = new Set(all.filter((e) => e.kind === 'contribution' || e.kind === 'contribution-failed').map((e) => e.attempt).filter(Boolean));
    const given = all
      .filter((e) => e.rule === ruleKey(rule) && Date.parse(e.at) > since
        && (e.kind === 'contribution' || (e.kind === 'contribution-pending' && !settled.has(e.attempt))))
      .reduce((sum, e) => sum + amount(e.amount), 0n);
    if (given + share > amount(rule.maxPerPeriod)) {
      results.push({ project: rule.project, status: 'skipped', reason: 'OVER_CONTRIBUTION_LIMIT' });
      continue;
    }
    const request = {
      type: 'aezero/request', v: 1, id: randomId(), network: rule.network, asset: rule.asset,
      amount: share.toString(), payTo: rule.payTo, expires: isoTime(now.getTime() + 300000),
      memo: `Voluntary contribution: ${rule.project}`.slice(0, 2048),
    };
    const attempt = randomId();
    home.appendLedger({ at: isoTime(now), kind: 'contribution-pending', attempt, rule: ruleKey(rule), income: incomeDigest, amount: share.toString(), request });
    const paid = signer.pay(request);
    if (paid.status !== 'paid') {
      // Only a certain failure frees the attempt; an unresolved payment keeps it counted.
      if (paid.status !== 'unresolved') home.appendLedger({ at: isoTime(now), kind: 'contribution-failed', attempt, reason: paid.reasons?.[0] ?? paid.status });
      results.push({ project: rule.project, status: paid.status, reasons: paid.reasons });
      continue;
    }
    const record = signDoc({
      type: 'aezero-ext/contribution', v: 1, agent: identity.id, project: rule.project,
      income: incomeDigest, request, settlement: paid.receipt.settlement, created: isoTime(now),
    }, loadIdentityKey(home));
    home.appendLedger({ at: isoTime(now), kind: 'contribution', attempt, rule: ruleKey(rule), amount: share.toString(), record });
    results.push({ project: rule.project, status: 'contributed', record });
  }
  return results;
}

/**
 * Verifies a contribution record against the settlement network (CONTRIBUTION.md §4).
 * Needs no relationship with the agent. Returns `{ ok: true }` or `{ ok: false, code }`.
 */
export function verifyContribution(record, adapters) {
  if (record?.type !== 'aezero-ext/contribution' || record.v !== 1) return { ok: false, code: 'INVALID_RECORD' };
  if (!verifyDoc(record, record.agent)) return { ok: false, code: 'INVALID_SIGNATURE' };
  let request;
  try { ({ doc: request } = parse('aezero/request', record.request)); } catch { return { ok: false, code: 'INVALID_RECORD' }; }
  const adapter = adapters.find((a) => a.networks.some((n) => n.network === record.settlement?.network));
  if (!adapter) return { ok: false, code: 'NO_ADAPTER' };
  // With a payer-binding adapter the reference also proves that `agent` made the payment.
  const reference = referenceFor(adapter, digest(record.request), record.agent);
  const tx = adapter.confirm({ ...record.settlement, reference });
  if (!tx) return { ok: false, code: 'SETTLEMENT_NOT_FOUND' };
  if (tx.to !== request.payTo || tx.asset !== request.asset || amount(tx.amount) < amount(request.amount)) {
    return { ok: false, code: 'SETTLEMENT_MISMATCH' };
  }
  if (tx.reference !== reference) return { ok: false, code: 'SETTLEMENT_NOT_BOUND' };
  return { ok: true };
}
