/**
 * Optional x402 v2 binding (`exact` scheme, EIP-3009) for AEZERO agents and payees.
 * Lives outside the protocol core: nothing in `src/` imports it.
 *
 * - A payee answers 402 with a standard `PAYMENT-REQUIRED` header. An `aezero` extension
 *   carries its signed `aezero/request`, so AEZERO clients can verify who asks for payment.
 * - An AEZERO client pays any x402 `exact` requirement on a supported network: the operator's
 *   policy decides first, the authorization nonce binds the payment to the request and to the
 *   payer's identity, and the payer's `aezero/receipt` is attached for AEZERO payees.
 * - An AEZERO payee settles the authorization itself. No facilitator is required.
 *
 * Headers are base64 (standard alphabet) of UTF-8 JSON, as in the x402 v2 HTTP transport.
 */
import { digest, randomId } from '../src/crypto.js';
import { isoTime } from '../src/documents.js';
import { httpSync } from './http-sync.js';
import { checksumAddress } from './evm.js';

export const X402_VERSION = 2;

const AEZERO_SCHEMA = {
  $schema: 'https://json-schema.org/draft/2020-12/schema',
  type: 'object',
  properties: { protocol: { const: 'aezero/1' }, request: { type: 'object' }, receipt: { type: 'object' } },
  required: ['protocol'],
};

export const encodeHeader = (value) => Buffer.from(JSON.stringify(value), 'utf8').toString('base64');

export function decodeHeader(value) {
  if (typeof value !== 'string' || value.length > 64 * 1024 || !/^[A-Za-z0-9+/]*={0,2}$/.test(value)) throw new TypeError('invalid x402 header');
  const parsed = JSON.parse(Buffer.from(value, 'base64').toString('utf8'));
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) throw new TypeError('invalid x402 header');
  return parsed;
}

const checksum = (a) => { try { return checksumAddress(a); } catch { return null; } };

const erc20Of = (asset) => {
  const m = /^eip155:\d+\/erc20:(0x[0-9a-fA-F]{40})$/.exec(asset);
  return m ? m[1] : null;
};

/**
 * Payee side: the `PaymentRequired` object for an issued `aezero/request` paid in an ERC-20
 * with EIP-3009 (USDC). `adapter` supplies the EIP-712 domain.
 */
export function paymentRequired({ request, adapter, resourceUrl, description, maxTimeoutSeconds = 120 }) {
  const token = erc20Of(request.asset);
  if (!token) throw new TypeError('x402 exact requires an ERC-20 asset');
  const resource = { url: resourceUrl };
  if (description) resource.description = description;
  return {
    x402Version: X402_VERSION,
    error: 'PAYMENT-SIGNATURE header is required',
    resource,
    accepts: [{
      scheme: 'exact', network: request.network, amount: request.amount, asset: token, payTo: request.payTo,
      maxTimeoutSeconds, extra: { name: adapter.domain.name, version: adapter.domain.version, aezeroRequest: digest(request) },
    }],
    extensions: { aezero: { info: { protocol: 'aezero/1', request }, schema: AEZERO_SCHEMA } },
  };
}

/**
 * Client side: pays one requirement of a `PaymentRequired` object under the operator's
 * policy. Returns `{ status: 'authorized', intent, header, payload }` (send `header` as
 * `PAYMENT-SIGNATURE`), or the signer's refusal / denial / approval request unchanged.
 */
export function payRequirement({ signer, paymentRequired: pr, now = signer.now() }) {
  if (pr?.x402Version !== X402_VERSION || !Array.isArray(pr.accepts)) return { status: 'refused', reasons: ['UNSUPPORTED_X402'] };
  const supported = new Set(signer.adapters.flatMap((a) => (typeof a.authorize === 'function' ? a.networks.map((n) => n.network) : [])));
  const requirement = pr.accepts.find((r) => r?.scheme === 'exact' && supported.has(r.network)
    && (r.extra?.assetTransferMethod ?? 'eip3009') === 'eip3009' && erc20Of(`${r.network}/erc20:${r.asset}`));
  if (!requirement) return { status: 'refused', reasons: ['NO_SUPPORTED_REQUIREMENT'] };

  const offered = pr.extensions?.aezero?.info?.request;
  let request;
  if (offered && typeof offered === 'object') {
    // An AEZERO payee: pay its signed request, which must match the requirement exactly.
    const same = offered.network === requirement.network && offered.amount === String(requirement.amount)
      && String(offered.payTo).toLowerCase() === String(requirement.payTo).toLowerCase()
      && String(offered.asset).toLowerCase() === `${requirement.network}/erc20:${requirement.asset}`.toLowerCase();
    if (!same) return { status: 'refused', reasons: ['REQUIREMENT_MISMATCH'] };
    request = offered;
  } else {
    // Any other x402 server: describe its requirement as an unsigned request, so that the
    // same policy, limits, and ledger apply.
    const seconds = Math.min(Math.max(Number(requirement.maxTimeoutSeconds) || 60, 10), 3600);
    const token = checksum(requirement.asset);
    const payTo = checksum(requirement.payTo);
    if (!token || !payTo || !/^[1-9][0-9]{0,30}$/.test(String(requirement.amount))) return { status: 'refused', reasons: ['INVALID_REQUIREMENT'] };
    request = {
      type: 'aezero/request', v: 1, id: randomId(), network: requirement.network,
      asset: `${requirement.network}/erc20:${token}`, amount: String(requirement.amount),
      payTo, expires: isoTime(new Date(now).getTime() + seconds * 1000),
    };
    const url = pr.resource?.url;
    if (typeof url === 'string' && url.length > 0 && url.length <= 2048) request.memo = url;
  }

  const validSeconds = Math.min(Math.max(Number(requirement.maxTimeoutSeconds) || 60, 10), 3600);
  const result = signer.pay(request, { settle: 'payee', validSeconds });
  if (result.status !== 'authorized') return result;

  const extensions = { ...(pr.extensions ?? {}) };
  if (offered) extensions.aezero = { ...pr.extensions.aezero, info: { ...pr.extensions.aezero.info, receipt: result.receipt } };
  const payload = {
    x402Version: X402_VERSION,
    resource: pr.resource,
    accepted: requirement,
    payload: { authorization: result.payment.authorization, signature: result.payment.signature },
  };
  if (Object.keys(extensions).length) payload.extensions = extensions;
  return { status: 'authorized', intent: result.intent, header: encodeHeader(payload), payload, blockHint: result.payment.blockHint };
}

/**
 * Payee side: verifies and settles a `PAYMENT-SIGNATURE` header for one of this payee's
 * requests. The client names the request it pays, so the server MUST say what it expects:
 * `expect` is the request digest, or a function `(request) => boolean` that accepts a request
 * as payment for the resource being served (for example by its memo and amount).
 * Returns `{ ok: true, response, header, ... }` (send `header` as `PAYMENT-RESPONSE`) or
 * `{ ok: false, code, response }`.
 */
export function settlePayment({ payee, header, expect, allowUnbound = true }) {
  let payload;
  try { payload = decodeHeader(header); } catch { return failure('INVALID_PAYLOAD'); }
  if (payload.x402Version !== X402_VERSION || payload.accepted?.scheme !== 'exact') return failure('UNSUPPORTED_X402');
  const requestDigest = payload.accepted?.extra?.aezeroRequest;
  if (typeof requestDigest !== 'string') return failure('UNKNOWN_REQUEST');
  if (typeof expect === 'string') {
    if (expect !== requestDigest) return failure('UNEXPECTED_REQUEST');
  } else if (typeof expect === 'function') {
    const issued = payee.issuedRequest(requestDigest);
    if (!issued || expect(issued) !== true) return failure('UNEXPECTED_REQUEST');
  } else {
    return failure('EXPECTATION_REQUIRED');
  }
  const auth = payload.payload?.authorization;
  const payment = { network: payload.accepted.network, authorization: auth, signature: payload.payload?.signature };
  const receipt = payload.extensions?.aezero?.info?.receipt;
  const r = payee.acceptAuthorization({ request: requestDigest, payment, receipt, allowUnbound });
  if (!r.ok) return failure(r.code, payment.network, auth?.from);
  const response = { success: true, transaction: r.tx, network: payment.network, payer: r.from, amount: String(auth.value) };
  return { ...r, response, header: encodeHeader(response) };
}

function failure(code, network, payer) {
  const response = { success: false, errorReason: code, transaction: '', network: network ?? '' };
  if (payer) response.payer = payer;
  return { ok: false, code, response, header: encodeHeader(response) };
}

/**
 * Client convenience (synchronous): requests `url`; on 402 pays under the operator's policy
 * and retries once. Returns `{ status, http, receipt? }`, where `http` is the final response.
 */
export function fetchPaid({ signer, url, method = 'GET', headers = {}, body, http = httpSync }) {
  const first = http(url, { method, headers, body });
  if (first.status !== 402) return { status: 'not-required', http: first };
  let pr;
  try { pr = decodeHeader(first.headers?.['payment-required']); } catch { return { status: 'refused', reasons: ['INVALID_PAYMENT_REQUIRED'], http: first }; }
  const paid = payRequirement({ signer, paymentRequired: pr });
  if (paid.status !== 'authorized') return { ...paid, http: first };
  const second = http(url, { method, headers: { ...headers, 'PAYMENT-SIGNATURE': paid.header }, body });
  let response = null;
  try { response = decodeHeader(second.headers?.['payment-response']); } catch { response = null; }
  if (second.status >= 200 && second.status < 300 && response?.success && typeof response.transaction === 'string') {
    const done = signer.complete({ intent: paid.intent.id, tx: response.transaction });
    return { status: done.status, receipt: done.receipt, response, http: second };
  }
  // Not settled as far as the server says: the authorization stays pending until it settles
  // or expires; `signer.reconcile()` resolves it either way.
  return { status: 'unresolved', intent: paid.intent, response, http: second };
}
