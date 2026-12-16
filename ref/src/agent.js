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
 *   lookup({ network, reference, from, pending }) -> { network, tx } | { absent: true } | null
 *     (only transfers sent from `from`; `absent` proves the transfer can never happen)
 *   lookupIsFinal: true if a null lookup proves the transfer never happened
 *
 * Optional adapter capabilities:
 *   bindReference(requestDigest, payerId) -> reference that also commits to the payer's
 *     identity key; when present it replaces the request digest as the on-network reference
 *   authorize(home, { network, asset, amount, payTo, reference, validSeconds })
 *     -> { network, authorization, signature, blockHint } signs a payment the payee submits
 *   settle(home, { network, authorization, signature, blockHint }) -> { network, tx, fee }
 *   checkAuthorization(payment, { payTo, amount }) -> null | reason code (offline checks)
 * Settlements may carry `fee: { asset, amount }`, the network fee paid by the submitter.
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

/** The on-network reference for a payment of `requestDigest` by `payerId` (SPEC §4.2). */
export function referenceFor(adapter, requestDigest, payerId) {
  return typeof adapter?.bindReference === 'function' ? adapter.bindReference(requestDigest, payerId) : requestDigest;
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
/** Confirms on the network; `undefined` means the network could not be read (not "absent"). */
function confirmOn(adapter, query) {
  try { return adapter.confirm(query) ?? null; } catch { return undefined; }
}

/**
 * Payee settlements still open: a `settling` entry with no later (by ledger position)
 * `received` or `settle-aborted` for the same reference.
 */
function openSettlements(ledger) {
  return ledger.map((e, i) => [e, i]).filter(([e, i]) => e.kind === 'settling'
    && !ledger.slice(i + 1).some((x) => (x.kind === 'received' || x.kind === 'settle-aborted') && x.reference === e.reference))
    .map(([e]) => e);
}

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

  #pay(requestInput, { intent: approvedIntent, approval, dryRun = false, settle = 'payer', validSeconds } = {}) {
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

    const reference = referenceFor(adapter, requestDigest, identity.id);
    const at = isoTime(now);
    if (settle === 'payee') {
      // Signing an authorization moves nothing; the payee submits it. It counts against the
      // budget from now on, until it is settled or has expired unused (reconcile).
      let authorization;
      try {
        authorization = adapter.authorize(this.home, {
          network: request.network, asset: request.asset, amount: request.amount, payTo: request.payTo, reference, validSeconds,
        });
      } catch (err) {
        return err.code === 'INSUFFICIENT_FUNDS' ? fundingRequest() : refuse(err.code ?? 'AUTHORIZATION_FAILED');
      }
      this.home.appendLedger({ at, kind: 'pending', intent, authorization });
      if (approval) this.home.appendLedger({ at, kind: 'approval-used', approval: digest(approval) });
      const proof = signDoc({
        type: 'aezero/payment-proof', v: 1, request: requestDigest, payer: identity.id, network: request.network,
        from: authorization.authorization.from, nonce: authorization.authorization.nonce, created: at,
      }, key);
      return { status: 'authorized', intent, payment: authorization, proof };
    }

    // Record the attempt before money can move: if the process dies mid-transfer, the
    // pending entry still blocks a duplicate payment and still counts against the budget.
    // Adapters that sign an authorization first record it too, so that an unknown outcome
    // can later be proved final (found on the network, or expired unused).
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
    this.home.appendLedger(authorization ? { at, kind: 'pending', intent, authorization } : { at, kind: 'pending', intent });
    if (approval) this.home.appendLedger({ at, kind: 'approval-used', approval: digest(approval) });
    let settlement;
    try {
      settlement = authorization ? adapter.settle(this.home, authorization) : adapter.transfer(this.home, {
        network: request.network, asset: request.asset, amount: request.amount, payTo: request.payTo, reference,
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
    const entry = { at: isoTime(now), kind: 'payment', intent, settlement: { network: settlement.network, tx: settlement.tx }, receipt };
    if (settlement.fee) entry.fee = settlement.fee;
    this.home.appendLedger(entry);
    return receipt;
  }

  /**
   * Completes a payment the payee settled (after `pay(..., { settle: 'payee' })`): confirms
   * `tx` on the network, checks that it is this agent's bound authorization, and returns
   * `{ status: 'paid', receipt }`, or `{ status: 'unresolved' }` if it cannot be confirmed yet.
   */
  complete({ intent: intentId, tx }) {
    return guarded(this.home, () => {
      const key = loadIdentityKey(this.home);
      const now = this.now();
      const identity = this.identity();
      const entry = unresolvedPending(this.home.readLedger()).find((e) => e.intent?.id === intentId);
      if (!entry?.authorization) return refuse('UNKNOWN_INTENT');
      const { intent } = entry;
      const adapter = adapterFor(this.adapters, intent.network);
      const reference = referenceFor(adapter, intent.request, identity.id);
      const found = adapter ? confirmOn(adapter, { network: intent.network, tx, reference }) : null;
      const from = walletFor(identity, intent.network)?.address;
      const ok = found && found.reference === reference && found.from === from && found.to === intent.payTo
        && found.asset === intent.asset && amount(found.amount) === amount(intent.amount);
      if (!ok) return { status: 'unresolved', reasons: ['SETTLEMENT_NOT_CONFIRMED'], intent };
      return { status: 'paid', receipt: this.#settle(intent, { network: intent.network, tx }, key, now) };
    });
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
      return unresolvedPending(this.home.readLedger()).map((pending) => {
        const { intent } = pending;
        const adapter = adapterFor(this.adapters, intent.network);
        const from = walletFor(identity, intent.network)?.address;
        const reference = referenceFor(adapter, intent.request, identity.id);
        let found = null;
        try {
          found = from ? adapter?.lookup?.({ network: intent.network, reference, from, pending }) ?? null : null;
        } catch { found = null; }
        if (found?.tx) return { intent: intent.id, status: 'paid', receipt: this.#settle(intent, found, key, now) };
        if (found?.absent || (!found && adapter?.lookupIsFinal)) {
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

    const adapter = adapterFor(this.adapters, request.network);
    if (!adapter) return { ok: false, code: 'NO_ADAPTER' };
    // With a payer-binding adapter the reference commits to receipt.payer: a receipt naming
    // anyone but the identity whose key the payment was bound to cannot match (T26).
    const reference = referenceFor(adapter, receipt.request, receipt.payer);

    const replay = ledger.some((e) => e.kind === 'received'
      && (e.request === receipt.request || (e.tx === receipt.settlement.tx && (e.reference ?? receipt.request) === reference)));
    if (replay) return { ok: false, code: 'REPLAY' };

    const tx = confirmOn(adapter, { ...receipt.settlement, reference });
    if (tx === undefined) return { ok: false, code: 'NETWORK_UNAVAILABLE' };
    if (!tx) return { ok: false, code: 'SETTLEMENT_NOT_FOUND' };
    if (tx.to !== request.payTo || tx.asset !== request.asset) return { ok: false, code: 'SETTLEMENT_MISMATCH' };
    if (amount(tx.amount) < amount(request.amount)) return { ok: false, code: 'UNDERPAID' };
    if (tx.reference !== reference) return { ok: false, code: 'SETTLEMENT_NOT_BOUND' };
    if (tx.final === false) return { ok: false, code: 'NOT_FINAL' };

    this.home.appendLedger({
      at: isoTime(this.now()), kind: 'received', request: receipt.request, tx: receipt.settlement.tx, reference,
      payer: receipt.payer, bound: reference !== receipt.request, receipt: raw,
    });
    return { ok: true, request, payer: receipt.payer, bound: reference !== receipt.request };
  }

  /** The request this payee issued with digest `requestDigest`, or null. */
  issuedRequest(requestDigest) {
    return this.home.readLedger().find((e) => e.kind === 'issued' && digest(e.request) === requestDigest)?.request ?? null;
  }

  /**
   * Accepts a payment authorization for a request this payee issued and submits it itself
   * (the x402 flow; the payee pays the network fee). `proof` is the payer's signed
   * `aezero/payment-proof`; with it the payment is bound to the payer's identity. Without it
   * (`allowUnbound`), it is accepted as an anonymous payment, as from a plain x402 client.
   * Returns `{ ok: true, request, tx, payer, bound, fee }` or `{ ok: false, code }`.
   */
  acceptAuthorization({ request: requestDigest, payment, proof, allowUnbound = false }) {
    const result = guarded(this.home, () => this.#accept({ requestDigest, payment, proof, allowUnbound }));
    return result.status === 'refused' ? { ok: false, code: result.reasons[0] } : result;
  }

  /**
   * Resolves settlements this payee started but could not finish (for example the process
   * stopped, or the network did not answer): found on the network → `received`; proved
   * expired unused → `settle-aborted`; otherwise left open. Returns one result per entry.
   */
  reconcile() {
    return guarded(this.home, () => {
      const ledger = this.home.readLedger();
      const open = openSettlements(ledger);
      return open.map((s) => {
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
          const tx = confirmOn(adapter, { network: s.network, tx: found.tx, reference: s.reference });
          if (tx && issued && tx.to === issued.request.payTo && amount(tx.amount) === amount(issued.request.amount)) {
            this.home.appendLedger({
              at: isoTime(this.now()), kind: 'received', request: s.request, tx: found.tx, reference: s.reference,
              payer: s.payer ?? null, bound: Boolean(s.payer), from: tx.from,
            });
            return { request: s.request, status: 'received', tx: found.tx };
          }
          return { request: s.request, status: 'unresolved' };
        }
        if (found?.absent) {
          this.home.appendLedger({ at: isoTime(this.now()), kind: 'settle-aborted', request: s.request, reference: s.reference, reason: 'EXPIRED_UNUSED' });
          return { request: s.request, status: 'aborted' };
        }
        return { request: s.request, status: 'unresolved' };
      });
    });
  }

  #accept({ requestDigest, payment, proof, allowUnbound }) {
    const ledger = this.home.readLedger();
    const issued = ledger.find((e) => e.kind === 'issued' && digest(e.request) === requestDigest);
    if (!issued) return { ok: false, code: 'UNKNOWN_REQUEST' };
    const request = issued.request;
    if (payment?.network !== request.network) return { ok: false, code: 'WRONG_NETWORK' };
    const adapter = adapterFor(this.adapters, request.network);
    if (typeof adapter?.settle !== 'function') return { ok: false, code: 'PAYEE_SETTLEMENT_UNSUPPORTED' };
    const auth = payment.authorization;
    if (!auth || typeof auth !== 'object') return { ok: false, code: 'INVALID_AUTHORIZATION' };

    let payer = null;
    if (proof !== undefined) {
      let doc;
      try { ({ doc } = parse('aezero/payment-proof', proof)); } catch { return { ok: false, code: 'INVALID_PROOF' }; }
      if (!verifyDoc(proof, doc.payer)) return { ok: false, code: 'INVALID_PROOF' };
      if (doc.request !== requestDigest || doc.network !== request.network || doc.nonce !== auth.nonce
        || String(doc.from).toLowerCase() !== String(auth.from).toLowerCase()) return { ok: false, code: 'PROOF_MISMATCH' };
      if (referenceFor(adapter, requestDigest, doc.payer) !== auth.nonce) return { ok: false, code: 'SETTLEMENT_NOT_BOUND' };
      payer = doc.payer;
    } else if (!allowUnbound) {
      return { ok: false, code: 'PROOF_REQUIRED' };
    }

    const problem = adapter.checkAuthorization(payment, { payTo: request.payTo, amount: request.amount });
    if (problem) return { ok: false, code: problem };
    if (ledger.some((e) => e.kind === 'received' && (e.request === requestDigest || e.reference === auth.nonce))) return { ok: false, code: 'REPLAY' };
    // Another authorization for this request is being settled. Retrying the same one is safe:
    // its nonce can be applied only once.
    if (openSettlements(ledger).some((e) => e.request === requestDigest && e.reference !== auth.nonce)) return { ok: false, code: 'PAYMENT_PENDING' };

    // Record the attempt before submitting, so an interrupted settlement is never forgotten.
    this.home.appendLedger({
      at: isoTime(this.now()), kind: 'settling', request: requestDigest, network: request.network, reference: auth.nonce, from: auth.from,
      payer, validBefore: String(auth.validBefore), blockHint: payment.blockHint,
    });
    let settlement;
    try {
      settlement = adapter.settle(this.home, payment);
    } catch (err) {
      if (err?.settled === false) {
        this.home.appendLedger({ at: isoTime(this.now()), kind: 'settle-aborted', request: requestDigest, reference: auth.nonce, reason: err.code });
        return { ok: false, code: err.code ?? 'SETTLEMENT_FAILED' };
      }
      // Not certain: the entry stays open until reconcile() finds the transfer or its expiry.
      return { ok: false, code: 'SETTLEMENT_UNRESOLVED', reason: err?.code };
    }
    const tx = confirmOn(adapter, { network: request.network, tx: settlement.tx, reference: auth.nonce });
    if (!tx || tx.to !== request.payTo || amount(tx.amount) !== amount(request.amount)) return { ok: false, code: 'SETTLEMENT_UNRESOLVED' };
    const entry = {
      at: isoTime(this.now()), kind: 'received', request: requestDigest, tx: settlement.tx, reference: auth.nonce,
      payer, bound: payer !== null, from: tx.from,
    };
    if (settlement.fee) entry.fee = settlement.fee;
    this.home.appendLedger(entry);
    return { ok: true, request, tx: settlement.tx, payer, bound: payer !== null, from: tx.from, fee: settlement.fee ?? null };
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
