/** Mandate: policies, intent evaluation, approvals, spending (SPEC §3). Runs in the signer. */
import { digest, signDoc, verifyDoc } from './crypto.js';
import { parse, amount, timeMs, isoTime, is } from './documents.js';
import { ProtocolError } from './errors.js';

/** Operator side: signs a policy (mandate) for an agent. */
export function createPolicy(operatorKey, fields) {
  return signDoc({ type: 'aezero/policy', v: 1, ...fields }, operatorKey);
}

/** Operator side: approves exactly one intent. */
export function createApproval(operatorKey, intent, { expires }) {
  return signDoc({ type: 'aezero/approval', v: 1, intent: digest(intent), expires: isoTime(expires) }, operatorKey);
}

const decide = (decision, reasons = []) => ({ decision, reasons });

/** Returns the parsed policy if signed by the operator, bound to this agent, and in [issued, expires); else null. */
export function validPolicy(policyRaw, identity, nowMs) {
  if (!policyRaw || !identity.operator) return null;
  let policy;
  try { ({ doc: policy } = parse('aezero/policy', policyRaw)); } catch { return null; }
  if (!verifyDoc(policyRaw, identity.operator)) return null;
  if (policy.agent !== identity.id) return null;
  if (nowMs < timeMs(policy.issued) || nowMs >= timeMs(policy.expires)) return null;
  return policy;
}

/**
 * Pending payments with no later `payment` or `aborted` entry for the same intent id (SPEC §3.5).
 * Order matters: an intent whose first attempt was aborted can be used again, and the new
 * `pending` entry is open whatever happened before it.
 */
export function unresolvedPending(ledger) {
  const resolvedLater = new Set();
  const open = [];
  for (const e of ledger.toReversed()) {
    if (e.kind === 'payment' || e.kind === 'aborted') resolvedLater.add(e.intent?.id);
    else if (e.kind === 'pending' && !resolvedLater.has(e.intent?.id)) open.push(e);
  }
  return open.reverse();
}

/** Payee settlements still open: `settling` with no later `received` or `settle-aborted` for its reference. */
export function openSettlements(ledger) {
  return ledger.map((e, i) => [e, i]).filter(([e, i]) => e.kind === 'settling'
    && !ledger.slice(i + 1).some((x) => (x.kind === 'received' || x.kind === 'settle-aborted') && x.reference === e.reference))
    .map(([e]) => e);
}

/**
 * Attempts (`pending` or `settling` entries) whose network fee is not known yet: no later `fee`
 * entry names their intent or reference. Their `maxFee` stays reserved (SPEC §3.5).
 */
export function unknownFees(ledger) {
  const known = new Set();
  const out = new Set();
  for (const e of ledger.toReversed()) {
    if (e.kind === 'fee') { known.add(e.intent?.id); known.add(e.reference); }
    const id = e.kind === 'pending' ? e.intent?.id : e.kind === 'settling' ? e.reference : undefined;
    if (id !== undefined && e.maxFee && !known.has(id)) out.add(e);
  }
  return out;
}

const corrupt = () => { throw new ProtocolError('CORRUPTED_STATE', 'unreadable spending entry'); };

/**
 * Value that left (or may still leave) the signer's wallets on (network, asset), as
 * `[{ at, amount, until }]` (SPEC §3.5): payments, unresolved pending payments, and every
 * network fee paid or reserved. `until` (ms) keeps an authorization counted while it can apply.
 */
function outflows(ledger) {
  const open = new Set(unresolvedPending(ledger));
  const settling = new Set(openSettlements(ledger));
  const reserved = unknownFees(ledger);
  const out = [];
  const add = (entry, network, value, until = NaN) => {
    const at = Date.parse(entry.at);
    if (Number.isNaN(at) || !value || typeof value !== 'object' || !is.asset(value.asset) || !is.amount(value.amount)) corrupt();
    out.push({ network, asset: value.asset, at, amount: BigInt(value.amount), until });
  };
  for (const entry of ledger) {
    const i = entry.intent;
    if (entry.kind === 'payment' || (entry.kind === 'pending' && open.has(entry))) {
      if (!i || typeof i !== 'object' || !is.network(i.network)) corrupt();
      const until = entry.kind === 'pending' ? Number(entry.authorization?.authorization?.validBefore) * 1000 : NaN;
      add(entry, i.network, { asset: i.asset, amount: i.amount }, until);
      if (entry.kind === 'payment' && entry.fee) add(entry, i.network, entry.fee);
      if (entry.kind === 'pending' && reserved.has(entry)) add(entry, i.network, entry.maxFee, until);
    } else if (entry.kind === 'fee' || entry.kind === 'received') {
      if (entry.kind === 'fee' || entry.fee) {
        // Ledgers written by draft 0.2 recorded the network on the `settling` entry only.
        const network = entry.network ?? ledger.find((x) => x.kind === 'settling' && x.reference === entry.reference)?.network;
        if (!is.network(network)) corrupt();
        add(entry, network, entry.kind === 'fee' ? entry : entry.fee);
      }
    } else if (entry.kind === 'settling' && settling.has(entry) && reserved.has(entry)) {
      if (!is.network(entry.network)) corrupt();
      add(entry, entry.network, entry.maxFee);
    }
  }
  return out;
}

/**
 * Sum spent on (network, asset) in the window ending at `nowMs` (SPEC §3.3 step 6).
 * Entries dated after `now` still count, so moving the clock back cannot free budget.
 */
export function spentInPeriod(ledger, network, asset, periodSeconds, nowMs) {
  const since = nowMs - periodSeconds * 1000;
  let total = 0n;
  for (const o of outflows(ledger)) {
    if (o.network === network && o.asset === asset && (o.at > since || o.until > nowMs)) total += o.amount;
  }
  return total;
}

/**
 * Evaluates an intent (SPEC §3.3) in the normative order; the first failing check decides.
 * `isTestnet(network)` is true only for networks classified as test networks.
 * `isolated` is true only if the signer verified its isolation (SPEC §3.6).
 * `sameAddress(network, a, b)` compares network addresses (default: exact).
 * Returns `{ decision: 'allow' | 'approval-required' | 'deny', reasons: string[] }`.
 */
export function evaluate({
  intent, policy: policyRaw, identity, ledger = [], now = new Date(), isTestnet, isolated = false,
  sameAddress = (_n, a, b) => a === b,
}) {
  const nowMs = new Date(now).getTime();
  let valid = false;
  try { parse('aezero/intent', intent); valid = verifyDoc(intent, identity.id) && intent.agent === identity.id; } catch { valid = false; }
  if (!valid) return decide('deny', ['INVALID_INTENT']);

  const policy = validPolicy(policyRaw, identity, nowMs);
  if (!policy) return decide('deny', ['NO_POLICY']);
  if (!isTestnet(intent.network) && (policy.mainnet !== true || isolated !== true)) return decide('deny', ['MAINNET_DISABLED']);
  if (!policy.networks.includes(intent.network)) return decide('deny', ['NETWORK_NOT_ALLOWED']);

  const limit = policy.limits.find((l) => l.network === intent.network && l.asset === intent.asset);
  if (!limit) return decide('deny', ['ASSET_NOT_ALLOWED']);

  const value = amount(intent.amount);
  if (value > amount(limit.maxPerPayment)) return decide('deny', ['OVER_PAYMENT_LIMIT']);
  const spent = spentInPeriod(ledger, intent.network, intent.asset, limit.periodSeconds, nowMs);
  if (spent + value > amount(limit.maxPerPeriod)) return decide('deny', ['OVER_PERIOD_LIMIT']);

  const reasons = [];
  const anyPayee = policy.payees.length === 1 && policy.payees[0] === '*';
  if (!anyPayee && !policy.payees.some((p) => p !== '*' && sameAddress(intent.network, p, intent.payTo))) reasons.push('PAYEE_NOT_ALLOWED');
  if (limit.approvalAbove !== undefined && value > amount(limit.approvalAbove)) reasons.push('OVER_APPROVAL_THRESHOLD');
  return reasons.length ? decide('approval-required', reasons) : decide('allow');
}

/**
 * Checks that the mandate covers a network fee of up to `maxFee` (`{ asset, amount }`) on
 * `network`, on top of `extra` (`{ asset, amount }` about to be spent in the same action).
 * Returns null if covered, else 'FEES_NOT_ALLOWED' (SPEC §3.2).
 */
export function checkFee({ policy: policyRaw, identity, ledger, network, maxFee, extra, now }) {
  if (!maxFee || amount(maxFee.amount) === 0n) return null;
  const nowMs = new Date(now).getTime();
  const policy = validPolicy(policyRaw, identity, nowMs);
  if (!policy || !policy.networks.includes(network)) return 'FEES_NOT_ALLOWED';
  const limit = policy.limits.find((l) => l.network === network && l.asset === maxFee.asset);
  if (!limit) return 'FEES_NOT_ALLOWED';
  const same = extra && extra.asset === maxFee.asset ? amount(extra.amount) : 0n;
  const spent = spentInPeriod(ledger, network, maxFee.asset, limit.periodSeconds, nowMs);
  return spent + same + amount(maxFee.amount) > amount(limit.maxPerPeriod) ? 'FEES_NOT_ALLOWED' : null;
}

/**
 * Checks an approval for one intent (SPEC §3.4): operator signature, binding to the
 * intent digest, expiry, and single use. Returns null if valid, else a reason code.
 */
export function checkApproval({ approval, intent, identity, ledger = [], now = new Date() }) {
  let doc;
  try { ({ doc } = parse('aezero/approval', approval)); } catch { return 'INVALID_APPROVAL'; }
  if (!identity.operator || !verifyDoc(approval, identity.operator)) return 'INVALID_APPROVAL';
  if (doc.intent !== digest(intent)) return 'APPROVAL_MISMATCH';
  if (new Date(now).getTime() >= timeMs(doc.expires)) return 'APPROVAL_EXPIRED';
  const id = digest(approval);
  if (ledger.some((e) => e.kind === 'approval-used' && e.approval === id)) return 'APPROVAL_REUSED';
  return null;
}
