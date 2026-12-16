/**
 * The signer's single entry (SPEC §3.6 I4): the only operations an agent can ask of its
 * signer. Every operation is evaluated here, inside the signer; none returns a secret, and
 * none changes the mandate, the operator, or any setting except through documents the
 * operator signed. MCP, the CLI, and the isolated signer process all use this table.
 *
 * Each operation takes one JSON object and returns one JSON value.
 */
import { createIdentity, loadIdentity, parse, digest, ProtocolError, Signer, Payee } from '../src/index.js';

export class ServiceError extends Error {
  constructor(code, message) { super(message ?? code); this.code = code; }
}

const json = (value) => JSON.parse(JSON.stringify(value, (_k, v) => (typeof v === 'bigint' ? v.toString() : v)));

function requestDoc(offer) {
  let body = offer;
  if (typeof body === 'string') {
    try { body = JSON.parse(body); } catch { throw new ServiceError('INVALID_OFFER', 'offer is not JSON'); }
  }
  try { return parse('aezero/request', body); } catch (err) { throw new ServiceError('INVALID_OFFER', err.code ?? 'not an aezero/request'); }
}

/**
 * `home`, `adapters`, `now`: the signer's own state, adapters, and clock.
 * `isolation`: 'verified' or 'unverified' (SPEC §3.6). `allowInit`: whether the agent may
 * create the identity (only for a local, unverified signer; an isolated one is set up by its operator).
 */
export async function createService({ home, adapters, now = () => new Date(), isolation = 'unverified', allowInit = true }) {
  const signer = new Signer({ home, adapters, now, isolation });
  const payee = new Payee({ home, adapters, now, isolation });
  const x402 = adapters.some((a) => typeof a.authorize === 'function') ? await import('../net/x402.js') : null;
  const contribution = await import('../ext/contribution.js');
  const needX402 = () => { if (!x402) throw new ServiceError('X402_DISABLED', 'no network with payee settlement is enabled'); };
  const header = (value, code) => {
    if (typeof value !== 'string') return value;
    try { return x402.decodeHeader(value.trim()); } catch { throw new ServiceError(code, 'not a base64 x402 header'); }
  };

  const ops = {
    'signer.info': () => ({
      isolation, networks: adapters.flatMap((a) => a.networks.map((n) => ({ network: n.network, testnet: n.testnet === true, adapter: a.name }))),
    }),

    'identity.init': () => {
      try { return { created: false, identity: loadIdentity(home) }; } catch (err) { if (err.code !== 'NO_IDENTITY') throw err; }
      if (!allowInit) throw new ServiceError('NO_IDENTITY', 'this signer is set up by its operator');
      return { created: true, identity: createIdentity(home, { now: now() }) };
    },
    'identity.get': () => ({ identity: loadIdentity(home) }),

    'wallet.create': ({ network }) => ({ wallet: signer.createWallet(network) }),
    'wallet.balances': ({ network, asset = 'native' } = {}) => {
      const wallets = loadIdentity(home).wallets.filter((w) => !network || w.network === network);
      return {
        balances: wallets.map((w) => {
          const adapter = adapters.find((a) => a.networks.some((n) => n.network === w.network));
          return { network: w.network, address: w.address, asset, balance: adapter ? adapter.balance(w.network, w.address, asset) : null };
        }),
      };
    },

    authority: () => signer.authority(),
    'mandate.request': ({ draft = {} } = {}) => signer.requestMandate(draft),
    'mandate.install': ({ policy }) => signer.installMandate(policy),

    'payment.prepare': ({ offer }) => {
      const { doc, raw, ignored } = requestDoc(offer);
      return { request: doc, digest: digest(raw), ignored, evaluation: signer.preview(raw) };
    },
    'payment.pay': ({ offer, intent, approval }) => {
      if ((intent === undefined) !== (approval === undefined)) throw new ServiceError('INVALID_ARGUMENTS', 'intent and approval go together');
      const { raw, ignored } = requestDoc(offer);
      return { ...signer.pay(raw, intent ? { intent, approval } : {}), ignored };
    },
    'payment.status': ({ request, reconcile = false }) => {
      const reconciled = reconcile ? { asPayer: signer.reconcile(), asPayee: payee.reconcile() } : undefined;
      const ledger = home.readLedger();
      const mine = ledger.filter((e) => e.intent?.request === request);
      const resolved = new Set(ledger.filter((e) => e.kind === 'payment' || e.kind === 'aborted').map((e) => e.intent?.id));
      const paid = ledger.find((e) => e.kind === 'payment' && e.intent?.request === request);
      const pending = mine.some((e) => e.kind === 'pending' && !resolved.has(e.intent?.id));
      const aborted = ledger.some((e) => e.kind === 'aborted' && mine.some((m) => m.intent?.id === e.intent?.id));
      const asPayer = paid ? 'paid' : pending ? 'pending' : aborted ? 'aborted' : 'none';
      const issued = ledger.some((e) => e.kind === 'issued' && digest(e.request) === request);
      const received = ledger.some((e) => e.kind === 'received' && e.request === request);
      return { request, asPayer, receipt: paid?.receipt, asPayee: received ? 'received' : issued ? 'issued' : 'none', reconciled };
    },
    'payment.request': ({ network, amount, asset = 'native', memo, ttlSeconds = 300 }) => {
      const request = payee.request({ network, amount, asset, memo, ttlSeconds });
      return { request, digest: digest(request) };
    },
    'payment.verify': ({ receipt }) => payee.verifyReceipt(receipt),

    'x402.pay': ({ paymentRequired }) => {
      needX402();
      const r = x402.payRequirement({ signer, paymentRequired: header(paymentRequired, 'INVALID_OFFER') });
      if (r.status !== 'authorized') return r;
      return { status: 'authorized', intent: r.intent, intentId: r.intent.id, paymentSignature: r.header };
    },
    'x402.complete': ({ intent, paymentResponse }) => {
      needX402();
      const resp = header(paymentResponse, 'INVALID_RESPONSE');
      if (resp?.success !== true || typeof resp.transaction !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(resp.transaction)) {
        return { status: 'unresolved', reasons: ['NOT_SETTLED_BY_SERVER'], errorReason: typeof resp?.errorReason === 'string' ? resp.errorReason.slice(0, 128) : undefined };
      }
      return signer.complete({ intent, tx: resp.transaction.toLowerCase() });
    },
    'x402.offer': ({ network, amount, resourceUrl, description, ttlSeconds = 300 }) => {
      needX402();
      const adapter = adapters.find((a) => typeof a.authorize === 'function' && a.networks.some((n) => n.network === network));
      if (!adapter) throw new ServiceError('UNSUPPORTED_NETWORK', network);
      const request = payee.request({ network, asset: adapter.asset, amount, memo: resourceUrl, ttlSeconds });
      const pr = x402.paymentRequired({ request, adapter, resourceUrl, description });
      return { request, digest: digest(request), paymentRequired: x402.encodeHeader(pr) };
    },
    'x402.settle': ({ paymentSignature, request }) => {
      needX402();
      const r = x402.settlePayment({ payee, header: String(paymentSignature).trim(), expect: request });
      const out = { ok: r.ok, code: r.code, paymentResponse: r.header };
      if (r.ok) Object.assign(out, { tx: r.tx, payer: r.payer, bound: r.bound, from: r.from, fee: r.fee });
      return out;
    },

    'contribution.apply': ({ request }) => {
      const ledger = home.readLedger();
      const issued = ledger.find((e) => e.kind === 'issued' && digest(e.request) === request)?.request;
      const received = ledger.find((e) => e.kind === 'received' && e.request === request);
      if (!issued || !received) throw new ServiceError('UNVERIFIED_INCOME', 'no verified income for this request');
      const income = received.receipt ? { request: issued, receipt: received.receipt } : { request: issued, tx: received.tx };
      const results = contribution.contribute({ signer, income });
      return { results: results.length ? results : [{ status: 'skipped', reason: 'NO_CONTRIBUTION_POLICY' }] };
    },
  };

  return {
    operations: Object.keys(ops),
    /** Runs one operation. Returns `{ ok: true, result }` or `{ ok: false, error: { code, message } }`. */
    call(op, args = {}) {
      if (!Object.hasOwn(ops, op)) return { ok: false, error: { code: 'UNKNOWN_OPERATION', message: 'unknown operation' } };
      if (args === null || typeof args !== 'object' || Array.isArray(args)) return { ok: false, error: { code: 'INVALID_ARGUMENTS', message: 'arguments must be an object' } };
      try {
        return { ok: true, result: json(ops[op](args)) };
      } catch (err) {
        const known = err instanceof ServiceError || err instanceof ProtocolError;
        return { ok: false, error: { code: known ? err.code : 'INTERNAL_ERROR', message: known ? err.message : 'internal error' } };
      }
    },
  };
}
