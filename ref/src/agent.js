/**
 * Signer and payee roles (SPEC §5, §6). This module is the trust boundary between a
 * language model and secret keys: every method returns public data only.
 *
 * Adapters are injected. An adapter is an object with:
 *   name, networks: [{ network, testnet }],
 *   createWallet(home, network) -> { network, address, adapter }
 *   balance(network, address, asset) -> bigint
 *   transfer(home, { network, asset, amount, payTo, reference }) -> { network, tx }
 *     binds `reference` (the request digest) into the transaction; throws an error with
 *     `settled: false` only when it is certain that nothing was transferred
 *   confirm({ network, tx }) -> { to, asset, amount, reference } | null
 *   lookup({ network, reference, from }) -> { network, tx } | null  (only transfers sent from `from`)
 *   lookupIsFinal: true if a null lookup proves the transfer never happened
 */
import { canonicalize } from './canonical.js';
import { digest, randomId, signDoc, verifyDoc } from './crypto.js';
import { parse, amount, timeMs, isoTime } from './documents.js';
import { loadIdentity, loadIdentityKey, addWallet } from './identity.js';
import { evaluate, checkApproval, validPolicy, spentInPeriod } from './authority.js';
import { payeeSignature } from './discovery.js';
import { ProtocolError } from './errors.js';

function adapterFor(adapters, network) {
  return adapters.find((a) => a.networks.some((n) => n.network === network)) ?? null;
}

function testnetCheck(adapters) {
  return (network) => adapters.some((a) => a.networks.some((n) => n.network === network && n.testnet === true));
}

function walletFor(identity, network) {
  return identity.wallets.find((w) => w.network === network) ?? null;
}

const refuse = (reason) => ({ status: 'refused', reasons: [reason] });

class Role {
  constructor({ home, adapters, now = () => new Date() }) {
    this.home = home;
    this.adapters = adapters;
    this.now = now;
  }

  identity() {
    return loadIdentity(this.home);
  }

  /** Creates a wallet for `network` offline and records it in the identity. */
  createWallet(network) {
    const adapter = adapterFor(this.adapters, network);
    if (!adapter) throw new ProtocolError('NO_ADAPTER', network);
    if (walletFor(this.identity(), network)) throw new ProtocolError('WALLET_EXISTS', network);
    const wallet = adapter.createWallet(this.home, network);
    addWallet(this.home, wallet);
    return wallet;
  }
}

const STATE_ERRORS = new Set(['CORRUPTED_STATE', 'INVALID_IDENTITY', 'NO_IDENTITY', 'INSECURE_PERMISSIONS', 'SIGNER_BUSY', 'LOCK_UNSUPPORTED']);

/** Runs `fn` under the home lock; local-state failures become refusals (fail closed). */
function guarded(home, fn) {
  try {
    return home.withLock(fn);
  } catch (err) {
    if (err instanceof ProtocolError && STATE_ERRORS.has(err.code)) return refuse(err.code);
    throw err;
  }
}

/** Pending entries with no `payment` or `aborted` entry for the same intent id. */
function unresolvedPending(ledger) {
  const resolved = new Set(ledger.filter((e) => e.kind === 'payment' || e.kind === 'aborted').map((e) => e.intent?.id));
  return ledger.filter((e) => e.kind === 'pending' && !resolved.has(e.intent?.id));
}

export class Signer extends Role {
  /**
   * Pays a payment request. Result `status` is one of:
   * 'paid' (with `receipt`), 'approval-required' (with `approvalRequest`),
   * 'denied' or 'refused' (with `reasons`), 'insufficient-funds' (with `fundingRequest`),
   * 'unresolved' (the transfer outcome is unknown; call `reconcile()`).
   * To complete an approval, call again with `{ intent, approval }` taken from the
   * approval request and the operator's approval.
   */
  pay(requestInput, options = {}) {
    return guarded(this.home, () => this.#pay(requestInput, options));
  }

  /**
   * Read-only preview of `pay`: runs the same checks and policy evaluation, but writes
   * nothing and moves nothing. Returns `{ status: 'preview', decision, reasons, request,
   * sufficientFunds }`, or the same refusal `pay` would return.
   */
  preview(requestInput) {
    return guarded(this.home, () => this.#pay(requestInput, { dryRun: true }));
  }

  /** Read-only summary of this agent's spending authority and what remains of each limit. */
  authority() {
    return guarded(this.home, () => {
      const identity = this.identity();
      const now = this.now();
      const policy = validPolicy(this.home.readJson('policy.json'), identity, now.getTime());
      const ledger = this.home.readLedger();
      if (!policy) return { status: 'ok', operator: identity.operator, policy: null, canSpend: false };
      return {
        status: 'ok', operator: identity.operator, canSpend: true,
        policy: {
          expires: policy.expires, mainnet: policy.mainnet === true, networks: policy.networks, payees: policy.payees,
          limits: policy.limits.map((l) => {
            const spent = spentInPeriod(ledger, l.network, l.asset, l.periodSeconds, now.getTime());
            const left = amount(l.maxPerPeriod) - spent;
            return { ...l, spentInPeriod: spent.toString(), remainingInPeriod: (left > 0n ? left : 0n).toString() };
          }),
        },
      };
    });
  }

  #pay(requestInput, { intent: approvedIntent, approval, dryRun = false } = {}) {
    const now = this.now();
    const { doc: request, raw } = parse('aezero/request', requestInput);
    if (payeeSignature(raw, request) === 'invalid') return refuse('INVALID_REQUEST_SIGNATURE');
    if (now.getTime() > timeMs(request.expires)) return refuse('REQUEST_EXPIRED');

    const identity = this.identity();
    const ledger = this.home.readLedger();
    const requestDigest = digest(raw);
    if (ledger.some((e) => e.kind === 'payment' && e.intent?.request === requestDigest)) return refuse('DUPLICATE_PAYMENT');
    if (unresolvedPending(ledger).some((e) => e.intent?.request === requestDigest)) return refuse('PAYMENT_PENDING');

    const adapter = adapterFor(this.adapters, request.network);
    if (!adapter) return refuse('NO_ADAPTER');
    const wallet = walletFor(identity, request.network);
    if (!wallet) return refuse('NO_WALLET');

    const key = loadIdentityKey(this.home);
    let intent;
    if (approvedIntent) {
      const same = verifyDoc(approvedIntent, identity.id)
        && ['network', 'asset', 'amount', 'payTo'].every((f) => approvedIntent[f] === request[f])
        && approvedIntent.request === requestDigest;
      if (!same) return refuse('INTENT_MISMATCH');
      intent = approvedIntent;
    } else {
      intent = signDoc({
        type: 'aezero/intent', v: 1, id: randomId(), agent: identity.id, request: requestDigest,
        network: request.network, asset: request.asset, amount: request.amount, payTo: request.payTo,
        created: isoTime(now),
      }, key);
    }

    const result = evaluate({
      intent, policy: this.home.readJson('policy.json'), identity, ledger, now, isTestnet: testnetCheck(this.adapters),
    });
    if (dryRun) {
      return {
        status: 'preview', decision: result.decision, reasons: result.reasons, request: requestDigest,
        sufficientFunds: adapter.balance(request.network, wallet.address, request.asset) >= amount(request.amount),
      };
    }
    if (result.decision === 'deny') return { status: 'denied', reasons: result.reasons };
    // An approval is consulted (and consumed) only when the policy requires one.
    if (result.decision !== 'approval-required') approval = undefined;
    if (result.decision === 'approval-required') {
      if (!approval) {
        return {
          status: 'approval-required',
          reasons: result.reasons,
          approvalRequest: { type: 'aezero/approval-request', v: 1, intent, reasons: result.reasons },
        };
      }
      const problem = checkApproval({ approval, intent, identity, ledger, now });
      if (problem) return { status: 'denied', reasons: [problem] };
    }

    const fundingRequest = () => ({
      status: 'insufficient-funds',
      fundingRequest: signDoc({
        type: 'aezero/funding-request', v: 1, agent: identity.id, network: request.network, asset: request.asset,
        address: wallet.address, amount: request.amount, reason: `Payment for request ${requestDigest}`, created: isoTime(now),
      }, key),
    });
    if (adapter.balance(request.network, wallet.address, request.asset) < amount(request.amount)) return fundingRequest();

    // Record the attempt before money can move: if the process dies mid-transfer, the
    // pending entry still blocks a duplicate payment and still counts against the budget.
    const at = isoTime(now);
    this.home.appendLedger({ at, kind: 'pending', intent });
    if (approval) this.home.appendLedger({ at, kind: 'approval-used', approval: digest(approval) });
    let settlement;
    try {
      settlement = adapter.transfer(this.home, {
        network: request.network, asset: request.asset, amount: request.amount, payTo: request.payTo, reference: requestDigest,
      });
    } catch (err) {
      if (err?.settled === false) {
        this.home.appendLedger({ at, kind: 'aborted', intent: { id: intent.id }, reason: err.code ?? 'TRANSFER_FAILED' });
        return err.code === 'INSUFFICIENT_FUNDS' ? fundingRequest() : refuse(err.code ?? 'TRANSFER_FAILED');
      }
      return { status: 'unresolved', reasons: ['TRANSFER_UNRESOLVED'], intent };
    }
    return { status: 'paid', receipt: this.#settle(intent, settlement, key, now) };
  }

  #settle(intent, settlement, key, now) {
    const receipt = signDoc({
      type: 'aezero/receipt', v: 1, request: intent.request, payer: intent.agent,
      settlement: { network: settlement.network, tx: settlement.tx }, created: isoTime(now),
    }, key);
    this.home.appendLedger({ at: isoTime(now), kind: 'payment', intent, settlement, receipt });
    return receipt;
  }

  /**
   * Resolves pending payments after an interruption by looking up each bound reference
   * on its network. Returns one `{ intent, status: 'paid' | 'aborted' | 'unresolved', receipt? }`
   * per pending entry. Aborts only when the adapter's lookup is authoritative.
   */
  reconcile() {
    return guarded(this.home, () => {
      const key = loadIdentityKey(this.home);
      const now = this.now();
      const identity = this.identity();
      return unresolvedPending(this.home.readLedger()).map(({ intent }) => {
        const adapter = adapterFor(this.adapters, intent.network);
        const from = walletFor(identity, intent.network)?.address;
        const found = from ? adapter?.lookup?.({ network: intent.network, reference: intent.request, from }) ?? null : null;
        if (found) return { intent: intent.id, status: 'paid', receipt: this.#settle(intent, found, key, now) };
        if (adapter?.lookupIsFinal) {
          this.home.appendLedger({ at: isoTime(now), kind: 'aborted', intent: { id: intent.id }, reason: 'NOT_SETTLED' });
          return { intent: intent.id, status: 'aborted' };
        }
        return { intent: intent.id, status: 'unresolved' };
      });
    });
  }
}

export class Payee extends Role {
  /** Issues a signed payment request to this identity's wallet on `network`. */
  request({ network, asset = 'native', amount: value, ttlSeconds = 300, memo }) {
    const identity = this.identity();
    const wallet = walletFor(identity, network);
    if (!wallet) throw new ProtocolError('NO_WALLET', network);
    amount(value);
    const now = this.now();
    const body = {
      type: 'aezero/request', v: 1, id: randomId(), network, asset, amount: value, payTo: wallet.address,
      expires: isoTime(now.getTime() + ttlSeconds * 1000), payee: identity.id,
    };
    if (memo !== undefined) body.memo = memo;
    parse('aezero/request', body); // never sign a request payers would reject
    const request = signDoc(body, loadIdentityKey(this.home));
    this.home.appendLedger({ at: isoTime(now), kind: 'issued', request });
    return request;
  }

  /**
   * Builds a signed descriptor (SPEC §2.1) listing this identity's wallets, for any channel,
   * for example `/.well-known/aezero.json`. `specDigest` names the specification copy implemented.
   */
  descriptor({ asset = 'native', specDigest } = {}) {
    const identity = this.identity();
    const body = {
      type: 'aezero/descriptor', v: 1, protocol: 'aezero/1', identity: identity.id,
      accepts: identity.wallets.map((w) => ({ network: w.network, asset, payTo: w.address })),
    };
    if (specDigest !== undefined) body.specDigest = specDigest;
    return signDoc(body, loadIdentityKey(this.home));
  }

  /** Verifies a receipt as in SPEC §6.4. Returns `{ ok: true, request }` or `{ ok: false, code }`. */
  verifyReceipt(receiptInput) {
    const result = guarded(this.home, () => this.#verify(receiptInput));
    return result.status === 'refused' ? { ok: false, code: result.reasons[0] } : result;
  }

  #verify(receiptInput) {
    let receipt;
    let raw;
    try { ({ doc: receipt, raw } = parse('aezero/receipt', receiptInput)); } catch { return { ok: false, code: 'INVALID_RECEIPT' }; }
    if (!verifyDoc(raw, receipt.payer)) return { ok: false, code: 'INVALID_RECEIPT_SIGNATURE' };

    const ledger = this.home.readLedger();
    const issued = ledger.find((e) => e.kind === 'issued' && digest(e.request) === receipt.request);
    if (!issued) return { ok: false, code: 'UNKNOWN_REQUEST' };
    const request = issued.request;
    // Expiry is not checked here (SPEC §6.4): a bound, sufficient settlement is never kept and rejected.
    if (receipt.settlement.network !== request.network) return { ok: false, code: 'WRONG_NETWORK' };

    const replay = ledger.some((e) => e.kind === 'received'
      && (e.request === receipt.request || e.tx === receipt.settlement.tx));
    if (replay) return { ok: false, code: 'REPLAY' };

    const adapter = adapterFor(this.adapters, request.network);
    if (!adapter) return { ok: false, code: 'NO_ADAPTER' };
    const tx = adapter.confirm(receipt.settlement);
    if (!tx) return { ok: false, code: 'SETTLEMENT_NOT_FOUND' };
    if (tx.to !== request.payTo || tx.asset !== request.asset) return { ok: false, code: 'SETTLEMENT_MISMATCH' };
    if (amount(tx.amount) < amount(request.amount)) return { ok: false, code: 'UNDERPAID' };
    if (tx.reference !== receipt.request) return { ok: false, code: 'SETTLEMENT_NOT_BOUND' };

    this.home.appendLedger({
      at: isoTime(this.now()), kind: 'received', request: receipt.request, tx: receipt.settlement.tx, receipt: raw,
    });
    return { ok: true, request };
  }
}

/** HTTP binding helpers (SPEC §6.5). */
export function receiptHeader(receipt) {
  return Buffer.from(canonicalize(receipt), 'utf8').toString('base64url');
}

export function parseReceiptHeader(value) {
  return JSON.parse(Buffer.from(String(value), 'base64url').toString('utf8'));
}

export function paymentRequired402(request) {
  return { extensions: { aezero: { protocol: 'aezero/1', request } } };
}
