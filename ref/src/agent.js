/**
 * Signer and payee roles (SPEC §3, §4). This module runs inside the signer, the trust
 * boundary between an agent and its keys: every method returns public data only.
 *
 * Adapters are injected. An adapter is an object with:
 *   name, networks: [{ network, testnet }],
 *   createWallet(home, network) -> { network, address, adapter }
 *   balance(network, address, asset) -> bigint
 *   transfer(home, { network, asset, amount, payTo, reference }) -> { network, tx, fee? }
 *     binds `reference` into the transaction; throws an error with `settled: false` only
 *     when it is certain that nothing was transferred
 *     after a submission, errors carry `fee` (what it cost, or the most it can cost); errors
 *     with `submitted: false` certainly cost nothing
 *   confirm({ network, tx, reference, from?, to?, amount? })
 *     -> { from, to, asset, amount, reference, final? } | null
 *     (`from`, or `to` and `amount`, tell apart several transfers with one reference)
 *   lookup({ network, reference, from, pending }) -> { network, tx } | { absent: true } | null
 *     (only transfers sent from `from`; `absent` proves the transfer can never happen)
 *   lookupIsFinal: true if a null lookup proves the transfer never happened
 *
 * Optional adapter capabilities:
 *   bindReference(requestDigest, payerId) -> payer-bound reference (SPEC §4.2)
 *   authorize(home, { network, asset, amount, payTo, reference, validSeconds })
 *     -> { network, authorization, signature, blockHint } signs a payment the payee submits
 *   settle(home, { network, authorization, signature, blockHint }) -> { network, tx, fee }
 *   checkAuthorization(payment, { payTo, amount }) -> null | reason code (offline checks)
 *   authorizationUsed(payment) -> boolean: whether the network already applied it; throws if
 *     that cannot be read. Needed to accept payments without a receipt (SPEC §4.5)
 *   maxFee({ network }) -> { asset, amount }: the most one submission pays in fees
 *   sameAddress(network, a, b) -> boolean (default: exact comparison)
 * Settlements carry `fee: { asset, amount }`, the network fee paid by the submitter.
 */
import { digest, randomId, signDoc, verifyDoc } from './crypto.js';
import { parse, amount, timeMs, isoTime } from './documents.js';
import { loadIdentity, loadIdentityKey, addWallet } from './identity.js';
import {
  evaluate, checkApproval, checkFee, validPolicy, spentInPeriod, unresolvedPending, openSettlements, unknownFees,
} from './authority.js';
import { ProtocolError } from './errors.js';

function adapterFor(adapters, network) {
  return adapters.find((a) => a.networks.some((n) => n.network === network)) ?? null;
}

function testnetCheck(adapters) {
  return (network) => adapters.some((a) => a.networks.some((n) => n.network === network && n.testnet === true));
}

function sameAddressCheck(adapters) {
  return (network, a, b) => {
    const adapter = adapterFor(adapters, network);
    return typeof adapter?.sameAddress === 'function' ? adapter.sameAddress(network, a, b) : a === b;
  };
}

/** The on-network reference for a payment of `requestDigest` by `payerId` (SPEC §4.2). */
export function referenceFor(adapter, requestDigest, payerId) {
  return typeof adapter?.bindReference === 'function' ? adapter.bindReference(requestDigest, payerId) : requestDigest;
}

/** Signature status of payment terms: terms naming a payee must be signed by it (SPEC §4.1). */
export function payeeSignature(raw, doc) {
  if (doc.payee === undefined) return raw.sig ? 'invalid' : 'absent';
  return verifyDoc(raw, doc.payee) ? 'valid' : 'invalid';
}

function walletFor(identity, network) {
  return identity.wallets.find((w) => w.network === network) ?? null;
}

const maxFeeOf = (adapter, network) => (typeof adapter?.maxFee === 'function' ? adapter.maxFee({ network }) : null);

const refuse = (reason) => ({ status: 'refused', reasons: [reason] });

const STATE_ERRORS = new Set([
  'CORRUPTED_STATE', 'INVALID_IDENTITY', 'NO_IDENTITY', 'INSECURE_STATE', 'SIGNER_BUSY', 'LOCK_UNSUPPORTED', 'CLOCK_ROLLBACK',
]);

class Role {
  /**
   * `isolation` is 'verified' only when the signer runs isolated from the agent (SPEC §3.6);
   * with anything else, networks classified as mainnet are refused.
   */
  constructor({ home, adapters, now = () => new Date(), isolation = 'unverified' }) {
    this.home = home;
    this.adapters = adapters;
    this.now = now;
    this.isolation = isolation;
  }

  identity() {
    return loadIdentity(this.home);
  }

  /**
   * Runs `fn(now)` under the home lock (SPEC §3.6 I5) after the clock check (I6).
   * Local-state failures become refusals (fail closed).
   */
  guarded(fn) {
    try {
      return this.home.withLock(() => {
        const now = this.now();
        // A home without an identity is new, not corrupted: say so (the ledger starts with the identity).
        if (!this.home.exists('identity.json')) throw new ProtocolError('NO_IDENTITY');
        const ledger = this.home.readLedger();
        const latest = ledger.reduce((max, e) => Math.max(max, Date.parse(e.at) || 0), 0);
        if (now.getTime() < latest) throw new ProtocolError('CLOCK_ROLLBACK');
        return fn(now);
      });
    } catch (err) {
      if (err instanceof ProtocolError && STATE_ERRORS.has(err.code)) return refuse(err.code);
      throw err;
    }
  }

  /**
   * Records what a finished attempt cost, so that it counts whatever became of the payment and its
   * reserve is released (SPEC §3.5). `ref` is `{ intent: { id } }` or `{ reference }`. Without a
   * known fee nothing is written: the maximum stays reserved until `chargeUnknownFees`.
   */
  recordFee(ref, network, err, at) {
    const fee = err?.fee ?? (err?.submitted === false ? { asset: 'native', amount: '0' } : null);
    if (fee) this.home.appendLedger({ at, kind: 'fee', network, asset: fee.asset, amount: fee.amount, tx: err.tx ?? null, ...ref });
  }

  /**
   * Turns the reserves of attempts whose fee was never learned (for example after a crash) into
   * fees, dated as the attempt. Called before the entry that would otherwise release them.
   */
  chargeUnknownFees(ref, network) {
    const mine = (e) => (ref.reference !== undefined ? e.kind === 'settling' && e.reference === ref.reference
      : e.kind === 'pending' && e.intent?.id === ref.intent.id);
    const ledger = this.home.readLedger();
    const open = new Set([...openSettlements(ledger), ...unresolvedPending(ledger)]);
    for (const e of [...unknownFees(ledger)].reverse()) {
      if (mine(e) && open.has(e)) this.home.appendLedger({ at: e.at, kind: 'fee', network, asset: e.maxFee.asset, amount: e.maxFee.amount, tx: null, ...ref });
    }
  }

  /** Creates a wallet for `network` offline and records it in the identity. */
  createWallet(network) {
    const r = this.guarded(() => {
      const adapter = adapterFor(this.adapters, network);
      if (!adapter) throw new ProtocolError('NO_ADAPTER', network);
      if (walletFor(this.identity(), network)) throw new ProtocolError('WALLET_EXISTS', network);
      const wallet = adapter.createWallet(this.home, network);
      addWallet(this.home, wallet);
      return wallet;
    });
    if (r.status === 'refused') throw new ProtocolError(r.reasons[0]);
    return r;
  }

  /** Read-only summary of the mandate and what remains of each limit (SPEC §3). */
  authority() {
    return this.guarded((now) => {
      const identity = this.identity();
      const policy = validPolicy(this.home.readJson('policy.json'), identity, now.getTime());
      const ledger = this.home.readLedger();
      const base = { status: 'ok', operator: identity.operator, isolation: this.isolation };
      if (!policy) return { ...base, policy: null, canSpend: false };
      return {
        ...base,
        canSpend: true,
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

  /** Signs an operator request (SPEC §3.4). Grants nothing by itself. */
  operatorRequest(fields, now) {
    const body = { type: 'aezero/operator-request', v: 1, agent: this.identity().id, created: isoTime(now), ...fields };
    const signed = signDoc(body, loadIdentityKey(this.home));
    parse('aezero/operator-request', signed);
    return signed;
  }

  /**
   * Asks the operator for a mandate: an unsigned draft and this agent's wallets, signed by
   * the agent. The operator reviews it and signs a policy on its own device (SPEC §3.4).
   */
  requestMandate(draft) {
    return this.guarded((now) => {
      const identity = this.identity();
      const body = { agent: identity.id, mainnet: false, ...draft };
      delete body.sig;
      delete body.type;
      delete body.v;
      return { status: 'ok', operatorRequest: this.operatorRequest({ kind: 'mandate', draft: body, wallets: identity.wallets }, now) };
    });
  }

  /** Installs a mandate signed by the operator. Anything else is refused (SPEC §3.2). */
  installMandate(policyRaw) {
    return this.guarded((now) => {
      const identity = this.identity();
      if (!validPolicy(policyRaw, identity, now.getTime())) return refuse('INVALID_POLICY');
      // A mandate never goes back to an older one: the operator revokes by signing a newer one.
      const current = this.home.readJson('policy.json');
      if (current && verifyDoc(current, identity.operator) && Date.parse(current.issued) >= timeMs(policyRaw.issued)) return refuse('STALE_MANDATE');
      this.home.writeJson('policy.json', policyRaw);
      return { status: 'ok', policy: digest(policyRaw) };
    });
  }
}

export class Signer extends Role {
  /**
   * Pays payment terms. Result `status` is one of:
   * 'paid' (with `receipt`), 'authorized' (payee settles; with `receipt`, `payment`),
   * 'approval-required' or 'insufficient-funds' (with `operatorRequest`),
   * 'denied' or 'refused' (with `reasons`), 'unresolved' (call `reconcile()`).
   * To complete an approval, call again with `{ intent, approval }`.
   */
  pay(requestInput, options = {}) {
    return this.guarded((now) => this.#pay(requestInput, options, now));
  }

  /** Read-only preview of `pay`: same checks, writes nothing, moves nothing. */
  preview(requestInput) {
    return this.guarded((now) => this.#pay(requestInput, { dryRun: true }, now));
  }

  #pay(requestInput, { intent: approvedIntent, approval, dryRun = false, settle = 'payer', validSeconds } = {}, now) {
    let request;
    let raw;
    try { ({ doc: request, raw } = parse('aezero/request', requestInput)); } catch { return refuse('INVALID_REQUEST'); }
    if (payeeSignature(raw, request) === 'invalid') return refuse('INVALID_REQUEST_SIGNATURE');
    if (now.getTime() >= timeMs(request.expires)) return refuse('REQUEST_EXPIRED');

    const identity = this.identity();
    const ledger = this.home.readLedger();
    const requestDigest = digest(raw);
    if (ledger.some((e) => e.kind === 'payment' && e.intent?.request === requestDigest)) return refuse('DUPLICATE_PAYMENT');
    if (unresolvedPending(ledger).some((e) => e.intent?.request === requestDigest)) return refuse('PAYMENT_PENDING');

    const adapter = adapterFor(this.adapters, request.network);
    if (!adapter) return refuse('NO_ADAPTER');
    const wallet = walletFor(identity, request.network);
    if (!wallet) return refuse('NO_WALLET');
    if (settle !== 'payer' && settle !== 'payee') return refuse('INVALID_OPTION');
    if (settle === 'payee' && typeof adapter.authorize !== 'function') return refuse('PAYEE_SETTLEMENT_UNSUPPORTED');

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

    const policy = this.home.readJson('policy.json');
    const result = evaluate({
      intent, policy, identity, ledger, now, isTestnet: testnetCheck(this.adapters),
      isolated: this.isolation === 'verified', sameAddress: sameAddressCheck(this.adapters),
    });
    // The payer pays the network fee only when it submits the transfer itself.
    const maxFee = settle === 'payer' ? maxFeeOf(adapter, request.network) : null;
    const feeProblem = result.decision === 'deny' ? null
      : checkFee({ policy, identity, ledger, network: request.network, maxFee, extra: request, now });
    if (dryRun) {
      return {
        status: 'preview', decision: feeProblem ? 'deny' : result.decision, reasons: feeProblem ? [feeProblem] : result.reasons,
        request: requestDigest, sufficientFunds: adapter.balance(request.network, wallet.address, request.asset) >= amount(request.amount),
      };
    }
    if (result.decision === 'deny') return { status: 'denied', reasons: result.reasons };
    if (feeProblem) return refuse(feeProblem);
    // An approval is consulted (and consumed) only when the mandate requires one.
    if (result.decision !== 'approval-required') approval = undefined;
    if (result.decision === 'approval-required') {
      if (!approval) {
        return {
          status: 'approval-required', reasons: result.reasons, intent,
          operatorRequest: this.operatorRequest({ kind: 'approval', intent, reasons: result.reasons }, now),
        };
      }
      const problem = checkApproval({ approval, intent, identity, ledger, now });
      if (problem) return { status: 'denied', reasons: [problem] };
    }

    const fundingRequest = () => ({
      status: 'insufficient-funds',
      operatorRequest: this.operatorRequest({
        kind: 'funding', network: request.network, asset: request.asset, address: wallet.address,
        amount: request.amount, reason: `Payment for request ${requestDigest}`,
      }, now),
    });
    if (adapter.balance(request.network, wallet.address, request.asset) < amount(request.amount)) return fundingRequest();

    const reference = referenceFor(adapter, requestDigest, identity.id);
    const at = isoTime(now);
    const pendingEntry = (authorization) => {
      const e = { at, kind: 'pending', intent };
      if (authorization) e.authorization = authorization;
      if (maxFee && amount(maxFee.amount) > 0n) e.maxFee = maxFee;
      return e;
    };
    if (settle === 'payee') {
      // Signing an authorization moves nothing; the payee submits it. It counts against the
      // mandate from now on, until it is settled or has expired unused (reconcile).
      let authorization;
      try {
        authorization = adapter.authorize(this.home, {
          network: request.network, asset: request.asset, amount: request.amount, payTo: request.payTo, reference, validSeconds,
        });
      } catch (err) {
        return err.code === 'INSUFFICIENT_FUNDS' ? fundingRequest() : refuse(err.code ?? 'AUTHORIZATION_FAILED');
      }
      this.home.appendLedger(pendingEntry(authorization));
      if (approval) this.home.appendLedger({ at, kind: 'approval-used', approval: digest(approval) });
      const receipt = signDoc({
        type: 'aezero/receipt', v: 1, request: requestDigest, payer: identity.id,
        settlement: { network: request.network, from: authorization.authorization.from, nonce: authorization.authorization.nonce },
        created: at,
      }, key);
      return { status: 'authorized', intent, payment: authorization, receipt };
    }

    // Record the attempt before money can move: if the process dies mid-transfer, the
    // pending entry still blocks a duplicate payment and still counts against the mandate.
    let authorization = null;
    if (typeof adapter.authorize === 'function' && typeof adapter.settle === 'function') {
      try {
        authorization = adapter.authorize(this.home, {
          network: request.network, asset: request.asset, amount: request.amount, payTo: request.payTo, reference, validSeconds,
        });
      } catch (err) {
        return err.code === 'INSUFFICIENT_FUNDS' ? fundingRequest() : refuse(err.code ?? 'AUTHORIZATION_FAILED');
      }
    }
    this.home.appendLedger(pendingEntry(authorization));
    if (approval) this.home.appendLedger({ at, kind: 'approval-used', approval: digest(approval) });
    let settlement;
    try {
      settlement = authorization ? adapter.settle(this.home, authorization) : adapter.transfer(this.home, {
        network: request.network, asset: request.asset, amount: request.amount, payTo: request.payTo, reference,
      });
    } catch (err) {
      if (err?.fee || err?.settled !== false) this.recordFee({ intent: { id: intent.id } }, request.network, err, at);
      if (err?.settled === false) {
        this.home.appendLedger({ at, kind: 'aborted', intent: { id: intent.id }, reason: err.code ?? 'TRANSFER_FAILED' });
        return err.code === 'INSUFFICIENT_FUNDS' ? fundingRequest() : refuse(err.code ?? 'TRANSFER_FAILED');
      }
      return { status: 'unresolved', reasons: ['TRANSFER_UNRESOLVED'], intent };
    }
    return { status: 'paid', receipt: this.#record(intent, settlement, key, now) };
  }

  #record(intent, settlement, key, now) {
    const receipt = signDoc({
      type: 'aezero/receipt', v: 1, request: intent.request, payer: intent.agent,
      settlement: { network: settlement.network, tx: settlement.tx }, created: isoTime(now),
    }, key);
    const entry = { at: isoTime(now), kind: 'payment', intent, settlement: { network: settlement.network, tx: settlement.tx }, receipt };
    if (settlement.fee) entry.fee = settlement.fee;
    else this.chargeUnknownFees({ intent: { id: intent.id } }, intent.network);
    this.home.appendLedger(entry);
    return receipt;
  }

  /**
   * Completes a payment the payee settled (after `pay(..., { settle: 'payee' })`): confirms
   * `tx` on the network, checks that it is this agent's bound authorization, and returns
   * `{ status: 'paid', receipt }`, or `{ status: 'unresolved' }` if it cannot be confirmed yet.
   */
  complete({ intent: intentId, tx }) {
    return this.guarded((now) => {
      const key = loadIdentityKey(this.home);
      const identity = this.identity();
      const entry = unresolvedPending(this.home.readLedger()).find((e) => e.intent?.id === intentId);
      if (!entry?.authorization) return refuse('UNKNOWN_INTENT');
      const { intent } = entry;
      const adapter = adapterFor(this.adapters, intent.network);
      const same = sameAddressCheck(this.adapters);
      const reference = referenceFor(adapter, intent.request, identity.id);
      const from = walletFor(identity, intent.network)?.address;
      const found = adapter ? confirmOn(adapter, { network: intent.network, tx, reference, from }) : null;
      const ok = found && found.reference === reference && same(intent.network, found.from, from)
        && same(intent.network, found.to, intent.payTo) && found.asset === intent.asset && amount(found.amount) === amount(intent.amount);
      if (!ok) return { status: 'unresolved', reasons: ['SETTLEMENT_NOT_CONFIRMED'], intent };
      return { status: 'paid', receipt: this.#record(intent, { network: intent.network, tx }, key, now) };
    });
  }

  /**
   * Resolves pending payments after an interruption by looking up each bound reference.
   * Returns one `{ intent, status: 'paid' | 'aborted' | 'unresolved', receipt? }` per entry.
   * Aborts only when the adapter's lookup is authoritative.
   */
  reconcile() {
    return this.guarded((now) => {
      const key = loadIdentityKey(this.home);
      const identity = this.identity();
      return unresolvedPending(this.home.readLedger()).map((pending) => {
        const { intent } = pending;
        const adapter = adapterFor(this.adapters, intent.network);
        const from = walletFor(identity, intent.network)?.address;
        const reference = referenceFor(adapter, intent.request, identity.id);
        let found = null;
        try {
          found = from ? adapter?.lookup?.({ network: intent.network, reference, from, pending }) ?? null : null;
        } catch { found = null; }
        if (found?.tx) return { intent: intent.id, status: 'paid', receipt: this.#record(intent, found, key, now) };
        if (found?.absent || (!found && adapter?.lookupIsFinal)) {
          this.chargeUnknownFees({ intent: { id: intent.id } }, intent.network);
          this.home.appendLedger({ at: isoTime(now), kind: 'aborted', intent: { id: intent.id }, reason: 'NOT_SETTLED' });
          return { intent: intent.id, status: 'aborted' };
        }
        return { intent: intent.id, status: 'unresolved' };
      });
    });
  }
}

/** Confirms on the network; `undefined` means the network could not be read (not "absent"). */
function confirmOn(adapter, query) {
  try { return adapter.confirm(query) ?? null; } catch { return undefined; }
}

export class Payee extends Role {
  /** Issues signed payment terms to this identity's wallet on `network` (SPEC §4.1). */
  request({ network, asset = 'native', amount: value, ttlSeconds = 300, memo }) {
    const r = this.guarded((now) => {
      const identity = this.identity();
      const wallet = walletFor(identity, network);
      if (!wallet) throw new ProtocolError('NO_WALLET', network);
      amount(value);
      const body = {
        type: 'aezero/request', v: 1, id: randomId(), network, asset, amount: value, payTo: wallet.address,
        expires: isoTime(now.getTime() + ttlSeconds * 1000), payee: identity.id,
      };
      if (memo !== undefined) body.memo = memo;
      parse('aezero/request', body); // never sign terms payers would reject
      const request = signDoc(body, loadIdentityKey(this.home));
      this.home.appendLedger({ at: isoTime(now), kind: 'issued', request });
      return request;
    });
    if (r.status === 'refused') throw new ProtocolError(r.reasons[0]);
    return r;
  }

  /** Verifies a receipt as in SPEC §4.6. Returns `{ ok: true, request, payer, bound }` or `{ ok: false, code }`. */
  verifyReceipt(receiptInput) {
    const result = this.guarded((now) => this.#verify(receiptInput, now));
    return result.status === 'refused' ? { ok: false, code: result.reasons[0] } : result;
  }

  #verify(receiptInput, now) {
    let receipt;
    let raw;
    try { ({ doc: receipt, raw } = parse('aezero/receipt', receiptInput)); } catch { return { ok: false, code: 'INVALID_RECEIPT' }; }
    if (!verifyDoc(raw, receipt.payer)) return { ok: false, code: 'INVALID_RECEIPT' };
    if (receipt.settlement.tx === undefined) return { ok: false, code: 'NOT_SETTLED' };

    const ledger = this.home.readLedger();
    const issued = ledger.find((e) => e.kind === 'issued' && digest(e.request) === receipt.request);
    if (!issued) return { ok: false, code: 'UNKNOWN_REQUEST' };
    const request = issued.request;
    // Expiry is not checked here (SPEC §4.6): `expires` limits when a payer may start paying.
    if (receipt.settlement.network !== request.network) return { ok: false, code: 'UNKNOWN_REQUEST' };

    const adapter = adapterFor(this.adapters, request.network);
    if (!adapter) return { ok: false, code: 'NO_ADAPTER' };
    const same = sameAddressCheck(this.adapters);
    // With a payer-binding adapter the reference commits to receipt.payer: a receipt naming
    // anyone but the identity whose key the payment was bound to cannot match.
    const reference = referenceFor(adapter, receipt.request, receipt.payer);
    const tx = String(receipt.settlement.tx).toLowerCase();

    const replay = ledger.some((e) => e.kind === 'received'
      && (e.request === receipt.request || (String(e.tx).toLowerCase() === tx && (e.reference ?? receipt.request) === reference)));
    if (replay) return { ok: false, code: 'REPLAY' };

    const found = confirmOn(adapter, {
      network: request.network, tx: receipt.settlement.tx, reference, to: request.payTo, amount: request.amount,
    });
    if (found === undefined) return { ok: false, code: 'NETWORK_UNAVAILABLE' };
    if (!found) return { ok: false, code: 'NOT_SETTLED' };
    if (!same(request.network, found.to, request.payTo) || found.asset !== request.asset) return { ok: false, code: 'NOT_SETTLED' };
    if (amount(found.amount) < amount(request.amount)) return { ok: false, code: 'NOT_SETTLED' };
    if (found.reference !== reference) return { ok: false, code: 'WRONG_REFERENCE' };
    if (found.final === false) return { ok: false, code: 'NOT_FINAL' };

    const bound = reference !== receipt.request;
    this.chargeUnknownFees({ reference }, request.network); // of an own attempt this entry closes
    this.home.appendLedger({
      at: isoTime(now), kind: 'received', network: request.network, request: receipt.request, tx: receipt.settlement.tx,
      reference, payer: receipt.payer, bound, receipt: raw,
    });
    return { ok: true, request, payer: receipt.payer, bound };
  }

  /** The terms this payee issued with digest `requestDigest`, or null. */
  issuedRequest(requestDigest) {
    return this.home.readLedger().find((e) => e.kind === 'issued' && digest(e.request) === requestDigest)?.request ?? null;
  }

  /**
   * Accepts a payment authorization for terms this payee issued and submits it itself
   * (SPEC §4.5; the payee pays the network fee, which its mandate must cover). With the
   * payer's `receipt` the payment is bound to the payer's identity. Without it
   * (`allowUnbound`), it is accepted as an anonymous payment, as from a plain x402 client.
   * Returns `{ ok: true, request, tx, payer, bound, fee }` or `{ ok: false, code }`.
   */
  acceptAuthorization({ request: requestDigest, payment, receipt, allowUnbound = false }) {
    const result = this.guarded((now) => this.#accept({ requestDigest, payment, receipt, allowUnbound }, now));
    return result.status === 'refused' ? { ok: false, code: result.reasons[0] } : result;
  }

  /**
   * Resolves settlements this payee started but could not finish: found on the network →
   * `received`; proved expired unused → `settle-aborted`; otherwise left open.
   */
  reconcile() {
    return this.guarded((now) => {
      const ledger = this.home.readLedger();
      const same = sameAddressCheck(this.adapters);
      const credited = new Set();
      // Every retry of one authorization is an entry of its own: resolve it once.
      const attempts = new Map(openSettlements(ledger).map((s) => [`${s.request} ${s.reference}`, s]));
      return [...attempts.values()].map((s) => {
        // Ledgers written before #accept checked this may hold one authorization for several requests: it
        // is credited once, and that `received` entry closes the others.
        if (credited.has(s.reference)) return { request: s.request, status: 'unresolved' };
        const issued = ledger.find((e) => e.kind === 'issued' && digest(e.request) === s.request);
        const adapter = adapterFor(this.adapters, s.network);
        let found = null;
        try {
          found = adapter?.lookup?.({
            network: s.network, reference: s.reference, from: s.from,
            pending: { authorization: { authorization: { from: s.from, nonce: s.reference, validBefore: s.validBefore }, blockHint: s.blockHint } },
          }) ?? null;
        } catch { found = null; }
        if (found?.tx) {
          const tx = confirmOn(adapter, { network: s.network, tx: found.tx, reference: s.reference, from: s.from });
          if (tx && issued && same(s.network, tx.to, issued.request.payTo) && amount(tx.amount) === amount(issued.request.amount)) {
            this.chargeUnknownFees({ reference: s.reference }, s.network);
            this.home.appendLedger({
              at: isoTime(now), kind: 'received', network: s.network, request: s.request, tx: found.tx, reference: s.reference,
              payer: s.payer ?? null, bound: Boolean(s.payer), from: tx.from,
            });
            credited.add(s.reference);
            return { request: s.request, status: 'received', tx: found.tx };
          }
          return { request: s.request, status: 'unresolved' };
        }
        if (found?.absent) {
          this.chargeUnknownFees({ reference: s.reference }, s.network);
          this.home.appendLedger({ at: isoTime(now), kind: 'settle-aborted', request: s.request, reference: s.reference, reason: 'EXPIRED_UNUSED' });
          return { request: s.request, status: 'aborted' };
        }
        return { request: s.request, status: 'unresolved' };
      });
    });
  }

  #accept({ requestDigest, payment, receipt, allowUnbound }, now) {
    const ledger = this.home.readLedger();
    const issued = ledger.find((e) => e.kind === 'issued' && digest(e.request) === requestDigest);
    if (!issued) return { ok: false, code: 'UNKNOWN_REQUEST' };
    const request = issued.request;
    if (payment?.network !== request.network) return { ok: false, code: 'UNKNOWN_REQUEST' };
    const adapter = adapterFor(this.adapters, request.network);
    if (typeof adapter?.settle !== 'function') return { ok: false, code: 'PAYEE_SETTLEMENT_UNSUPPORTED' };
    const auth = payment.authorization;
    if (!auth || typeof auth !== 'object') return { ok: false, code: 'INVALID_AUTHORIZATION' };
    const same = sameAddressCheck(this.adapters);

    let payer = null;
    if (receipt !== undefined) {
      let doc;
      try { ({ doc } = parse('aezero/receipt', receipt)); } catch { return { ok: false, code: 'INVALID_RECEIPT' }; }
      if (!verifyDoc(receipt, doc.payer)) return { ok: false, code: 'INVALID_RECEIPT' };
      const s = doc.settlement;
      if (doc.request !== requestDigest || s.network !== request.network || String(s.nonce).toLowerCase() !== String(auth.nonce).toLowerCase()
        || !same(request.network, s.from, auth.from)) return { ok: false, code: 'RECEIPT_MISMATCH' };
      if (referenceFor(adapter, requestDigest, doc.payer) !== String(auth.nonce).toLowerCase()) return { ok: false, code: 'WRONG_REFERENCE' };
      payer = doc.payer;
    } else if (!allowUnbound) {
      return { ok: false, code: 'RECEIPT_REQUIRED' };
    }

    const problem = adapter.checkAuthorization(payment, { payTo: request.payTo, amount: request.amount });
    if (problem) return { ok: false, code: problem };
    if (ledger.some((e) => e.kind === 'received' && (e.request === requestDigest || e.reference === auth.nonce))) return { ok: false, code: 'REPLAY' };
    const open = openSettlements(ledger);
    // One authorization pays for one request, also while its settlement is still open.
    if (open.some((e) => e.reference === auth.nonce && e.request !== requestDigest)) return { ok: false, code: 'REPLAY' };
    // Another authorization for these terms is being settled. Retrying the same one is safe:
    // its nonce can be applied only once.
    if (open.some((e) => e.request === requestDigest && e.reference !== auth.nonce)) return { ok: false, code: 'PAYMENT_PENDING' };
    // Without a receipt nothing ties the authorization to whoever presents it. Once applied it is
    // public on the network, so one that was used before this payee first tried it proves nothing.
    if (payer === null && !open.some((e) => e.reference === auth.nonce)) {
      if (typeof adapter.authorizationUsed !== 'function') return { ok: false, code: 'RECEIPT_REQUIRED' };
      let used;
      try { used = adapter.authorizationUsed(payment); } catch { return { ok: false, code: 'NETWORK_UNAVAILABLE' }; }
      if (used) return { ok: false, code: 'AUTHORIZATION_ALREADY_USED' };
    }
    // Submitting pays a network fee from this agent's wallet: the mandate must cover it.
    const maxFee = maxFeeOf(adapter, request.network);
    const feeProblem = checkFee({
      policy: this.home.readJson('policy.json'), identity: this.identity(), ledger, network: request.network, maxFee, now,
    });
    if (feeProblem) return { ok: false, code: feeProblem };

    // An earlier attempt whose cost was never learned keeps counting, whatever this one does.
    this.chargeUnknownFees({ reference: auth.nonce }, request.network);
    // Record the attempt before submitting, so an interrupted settlement is never forgotten.
    const settling = {
      at: isoTime(now), kind: 'settling', request: requestDigest, network: request.network, reference: auth.nonce, from: auth.from,
      payer, validBefore: String(auth.validBefore),
    };
    if (/^[0-9]{1,20}$/.test(String(payment.blockHint ?? ''))) settling.blockHint = String(payment.blockHint);
    if (maxFee && amount(maxFee.amount) > 0n) settling.maxFee = maxFee;
    this.home.appendLedger(settling);
    let settlement;
    try {
      settlement = adapter.settle(this.home, payment);
    } catch (err) {
      this.recordFee({ reference: auth.nonce }, request.network, err, isoTime(now));
      if (err?.settled === false && err.code === 'INVALID_AUTHORIZATION') {
        this.home.appendLedger({ at: isoTime(now), kind: 'settle-aborted', request: requestDigest, reference: auth.nonce, reason: err.code });
      }
      // Otherwise the authorization may still apply (anyone holding it can submit it): the
      // entry stays open until reconcile() finds the transfer or its expiry (SPEC §4.5).
      return { ok: false, code: err?.settled === false ? err.code ?? 'SETTLEMENT_FAILED' : 'SETTLEMENT_UNRESOLVED', reason: err?.code };
    }
    const tx = confirmOn(adapter, { network: request.network, tx: settlement.tx, reference: auth.nonce, from: auth.from });
    if (!tx || !same(request.network, tx.to, request.payTo) || amount(tx.amount) !== amount(request.amount)) {
      this.recordFee({ reference: auth.nonce }, request.network, settlement, isoTime(now));
      return { ok: false, code: 'SETTLEMENT_UNRESOLVED' };
    }
    const entry = {
      at: isoTime(now), kind: 'received', network: request.network, request: requestDigest, tx: settlement.tx, reference: auth.nonce,
      payer, bound: payer !== null, from: tx.from,
    };
    if (settlement.fee) entry.fee = settlement.fee;
    else this.chargeUnknownFees({ reference: auth.nonce }, request.network);
    this.home.appendLedger(entry);
    return { ok: true, request, tx: settlement.tx, payer, bound: payer !== null, from: tx.from, fee: settlement.fee ?? null };
  }
}
