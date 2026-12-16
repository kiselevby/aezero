/** Authority: policies, intent evaluation, approvals (SPEC §5). Runs outside the model. */
import { digest, signDoc, verifyDoc } from './crypto.js';
import { parse, amount, timeMs, isoTime, is } from './documents.js';
import { ProtocolError } from './errors.js';

/** Operator side: signs a policy for an agent. */
export function createPolicy(operatorKey, fields) {
  return signDoc({ type: 'aezero/policy', v: 1, ...fields }, operatorKey);
}

/** Operator side: approves exactly one intent. */
export function createApproval(operatorKey, intent, { expires }) {
  return signDoc({ type: 'aezero/approval', v: 1, intent: digest(intent), expires: isoTime(expires) }, operatorKey);
}

const decide = (decision, reason) => ({ decision, reasons: reason ? [reason] : [] });

/** Returns the parsed policy if it is signed by the operator, bound to this agent, and current; else null. */
export function validPolicy(policyRaw, identity, nowMs) {
  if (!policyRaw || !identity.operator) return null;
  let policy;
  try { ({ doc: policy } = parse('aezero/policy', policyRaw)); } catch { return null; }
  if (!verifyDoc(policyRaw, identity.operator)) return null;
  if (policy.agent !== identity.id) return null;
  if (nowMs < timeMs(policy.issued) || nowMs > timeMs(policy.expires)) return null;
  return policy;
}

/**
 * Sum spent on (network, asset) within the window ending at `nowMs` (SPEC §5.3 step 6).
 * Counts settled payments and unresolved pending payments (fail closed); a pending
 * entry is resolved by a `payment` or `aborted` entry with the same intent id.
 */
export function spentInPeriod(ledger, network, asset, periodSeconds, nowMs) {
  const since = nowMs - periodSeconds * 1000;
  const resolved = new Set(ledger
    .filter((e) => e.kind === 'payment' || e.kind === 'aborted')
    .map((e) => e.intent?.id)
    .filter(Boolean));
  let total = 0n;
  for (const entry of ledger) {
    const counts = entry.kind === 'payment' || (entry.kind === 'pending' && !resolved.has(entry.intent?.id));
    if (!counts) continue;
    const i = entry.intent;
    const at = Date.parse(entry.at);
    // Fail closed: an entry that cannot be dated or read might be a spend.
    if (!i || typeof i !== 'object' || Number.isNaN(at) || !is.amount(i.amount)) throw new ProtocolError('CORRUPTED_STATE', 'unreadable spending entry');
    if (i.network !== network || i.asset !== asset) continue;
    // Entries dated after `now` still count, so moving the clock back cannot free budget.
    // A pending authorization counts for as long as it can still be applied.
    const validUntil = entry.kind === 'pending' ? Number(entry.authorization?.authorization?.validBefore) * 1000 : NaN;
    if (at > since || validUntil > nowMs) total += amount(i.amount);
  }
  return total;
}

/**
 * Evaluates an intent (SPEC §5.3) in the normative order. The first failing check decides.
 * `isTestnet(network)` must return true only for networks known to be test networks.
 * Returns `{ decision: 'allow' | 'approval-required' | 'deny', reasons: string[] }`.
 */
export function evaluate({ intent, policy: policyRaw, identity, ledger = [], now = new Date(), isTestnet }) {
  const nowMs = new Date(now).getTime();
  if (!verifyDoc(intent, identity.id) || intent.agent !== identity.id) return decide('deny', 'INVALID_INTENT');

  const policy = validPolicy(policyRaw, identity, nowMs);
  if (!policy) return decide('deny', 'NO_POLICY');
  if (!isTestnet(intent.network) && policy.mainnet !== true) return decide('deny', 'MAINNET_DISABLED');
  if (!policy.networks.includes(intent.network)) return decide('deny', 'NETWORK_NOT_ALLOWED');

  const limit = policy.limits.find((l) => l.network === intent.network && l.asset === intent.asset);
  if (!limit) return decide('deny', 'ASSET_NOT_ALLOWED');

  const value = amount(intent.amount);
  if (value > amount(limit.maxPerPayment)) return decide('deny', 'OVER_PAYMENT_LIMIT');
  const spent = spentInPeriod(ledger, intent.network, intent.asset, limit.periodSeconds, nowMs);
  if (spent + value > amount(limit.maxPerPeriod)) return decide('deny', 'OVER_PERIOD_LIMIT');

  const anyPayee = policy.payees.length === 1 && policy.payees[0] === '*';
  if (!anyPayee && !policy.payees.includes(intent.payTo)) return decide('approval-required', 'PAYEE_NOT_ALLOWED');
  if (limit.approvalAbove !== undefined && value > amount(limit.approvalAbove)) {
    return decide('approval-required', 'OVER_APPROVAL_THRESHOLD');
  }
  return decide('allow');
}

/**
 * Checks an approval for one intent (SPEC §5.4): operator signature, binding to the
 * intent digest, expiry, and single use. Returns null if valid, else a reason code.
 */
export function checkApproval({ approval, intent, identity, ledger = [], now = new Date() }) {
  let doc;
  try { ({ doc } = parse('aezero/approval', approval)); } catch { return 'INVALID_APPROVAL'; }
  if (!identity.operator || !verifyDoc(approval, identity.operator)) return 'INVALID_APPROVAL';
  if (doc.intent !== digest(intent)) return 'APPROVAL_MISMATCH';
  if (new Date(now).getTime() > timeMs(doc.expires)) return 'APPROVAL_EXPIRED';
  const id = digest(approval);
  if (ledger.some((e) => e.kind === 'approval-used' && e.approval === id)) return 'APPROVAL_REUSED';
  return null;
}
