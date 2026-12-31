/**
 * Document schemas, sanitizing, and validation (SPEC §1.1, §1.7).
 *
 * `parse()` is the only way untrusted JSON enters the implementation: it keeps
 * spec-defined fields, reports every other field as ignored, and validates formats.
 * Signatures and digests are always computed over the original (raw) document,
 * because signatures cover unknown fields too.
 */
import { ProtocolError } from './errors.js';

const re = (pattern) => (v) => typeof v === 'string' && pattern.test(v);
const listOf = (check, max = 256) => (v) => Array.isArray(v) && v.length <= max && v.every(check);

export const is = {
  text: (v) => typeof v === 'string' && v.length > 0 && [...v].length <= 2048,
  id: re(/^[A-Za-z0-9_-]{22,128}$/),
  key: re(/^aez:ed25519:[A-Za-z0-9_-]{43}$/),
  network: re(/^[-a-z0-9]{3,8}:[-_a-zA-Z0-9]{1,32}$/),
  asset: (v) => v === 'native' || re(/^[-a-z0-9]{3,8}:[-_a-zA-Z0-9]{1,32}\/[-a-z0-9]{3,8}:[-.%a-zA-Z0-9]{1,128}$/)(v),
  amount: re(/^(0|[1-9][0-9]{0,77})$/),
  time: (v) => re(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/)(v) && !Number.isNaN(Date.parse(v))
    && new Date(Date.parse(v)).toISOString().slice(0, 19) === v.slice(0, 19), // rejects impossible dates such as 02-31
  digest: re(/^sha256:[0-9a-f]{64}$/),
  address: re(/^[A-Za-z0-9:._-]{1,128}$/),
  uint: (v) => Number.isSafeInteger(v) && v >= 0,
  bool: (v) => typeof v === 'boolean',
  nullableKey: (v) => v === null || is.key(v),
};

const req = (check) => ({ check, required: true });
const opt = (check) => ({ check, required: false });
const obj = (schema, required = true) => ({ schema, required });
const arr = (schema) => ({ items: schema, required: true });

// `strict`: members of `sig` are not covered by the signature, so unknown ones are refused (SPEC §1.3).
const SIG = { ...obj({ alg: req((v) => v === 'ed25519'), key: req(is.key), value: req(re(/^[A-Za-z0-9_-]{86}$/)) }), strict: true };
const OPT_SIG = { ...SIG, required: false };
const HEADER = { type: req(is.text), v: req((v) => v === 1) };

export const SCHEMAS = {
  'aezero/identity': {
    ...HEADER,
    id: req(is.key),
    seq: req(is.uint),
    created: req(is.time),
    operator: req(is.nullableKey),
    wallets: arr({ network: req(is.network), address: req(is.address), adapter: req(is.text) }),
    sig: SIG,
  },
  'aezero/policy': {
    ...HEADER,
    agent: req(is.key),
    issued: req(is.time),
    expires: req(is.time),
    mainnet: req(is.bool),
    networks: req(listOf(is.network)),
    limits: arr({
      network: req(is.network),
      asset: req(is.asset),
      maxPerPayment: req(is.amount),
      maxPerPeriod: req(is.amount),
      periodSeconds: req((v) => is.uint(v) && v > 0),
      approvalAbove: opt(is.amount),
    }),
    payees: req(listOf((v) => v === '*' || is.address(v))),
    sig: SIG,
  },
  'aezero/intent': {
    ...HEADER,
    id: req(is.id),
    agent: req(is.key),
    request: req(is.digest),
    network: req(is.network),
    asset: req(is.asset),
    amount: req(is.amount),
    payTo: req(is.address),
    created: req(is.time),
    sig: SIG,
  },
  'aezero/approval': {
    ...HEADER,
    intent: req(is.digest),
    expires: req(is.time),
    sig: SIG,
  },
  'aezero/request': {
    ...HEADER,
    id: req(is.id),
    network: req(is.network),
    asset: req(is.asset),
    amount: req(is.amount),
    payTo: req(is.address),
    expires: req(is.time),
    memo: opt(is.text),
    payee: opt(is.key),
    sig: OPT_SIG,
  },
  'aezero/receipt': {
    ...HEADER,
    request: req(is.digest),
    payer: req(is.key),
    settlement: obj({ network: req(is.network), tx: opt(is.address), from: opt(is.address), nonce: opt(is.address) }),
    created: req(is.time),
    sig: SIG,
  },
  'aezero/operator-request': {
    ...HEADER,
    kind: req((v) => v === 'approval' || v === 'funding' || v === 'mandate'),
    agent: req(is.key),
    created: req(is.time),
    // kind approval
    intent: opt((v) => v !== null && typeof v === 'object' && !Array.isArray(v)),
    reasons: opt(listOf(is.text, 16)),
    // kind funding
    network: opt(is.network),
    asset: opt(is.asset),
    address: opt(is.address),
    amount: opt(is.amount),
    reason: opt(is.text),
    // kind mandate
    draft: opt((v) => v !== null && typeof v === 'object' && !Array.isArray(v)),
    wallets: opt((v) => Array.isArray(v) && v.length <= 256),
    sig: SIG,
  },
};

/** Fields an operator request of each kind must carry (SPEC §3.4). */
export const OPERATOR_REQUEST_FIELDS = {
  approval: ['intent', 'reasons'],
  funding: ['network', 'asset', 'address', 'amount', 'reason'],
  mandate: ['draft', 'wallets'],
};

/**
 * JSON.parse that also rejects duplicate object keys (SPEC §1.1), which JSON.parse would
 * silently resolve. Throws ProtocolError('INVALID_DOCUMENT').
 */
export function parseJson(text) {
  let value;
  try { value = JSON.parse(text); } catch { throw new ProtocolError('INVALID_DOCUMENT', 'not JSON'); }
  // JSON.parse accepted the text, so it is well-formed: a light scan finds each object's keys.
  const stack = [];
  let i = 0;
  let expectKey = false;
  while (i < text.length) {
    const c = text[i];
    if (c === '"') {
      let j = i + 1;
      while (text[j] !== '"') j += text[j] === '\\' ? 2 : 1;
      if (expectKey) {
        const key = JSON.parse(text.slice(i, j + 1));
        const keys = stack[stack.length - 1];
        if (keys.has(key)) throw new ProtocolError('INVALID_DOCUMENT', 'duplicate key');
        keys.add(key);
        expectKey = false;
      }
      i = j + 1;
      continue;
    }
    if (c === '-' || (c >= '0' && c <= '9')) {
      // Numbers are checked on the text (SPEC 1.1): no fraction, no exponent, no leading zero.
      const m = /^(0|-?[1-9][0-9]*)([.eE0-9])?/.exec(text.slice(i, i + 40));
      if (!m || m[2]) throw new ProtocolError('INVALID_DOCUMENT', 'number with fraction or exponent');
      i += m[0].length;
      continue;
    }
    if (c === '{') { stack.push(new Set()); expectKey = true; } else if (c === '[') stack.push(null);
    else if (c === '}' || c === ']') stack.pop();
    else if (c === ',') expectKey = stack[stack.length - 1] instanceof Set;
    i++;
  }
  return value;
}

/** True if every string and key in `v` is well-formed UTF-16 and every number a safe integer (SPEC §1.1). */
function wellFormed(v, depth = 0) {
  if (depth > 64) return false;
  if (typeof v === 'string') return v.isWellFormed();
  if (typeof v === 'number') return Number.isSafeInteger(v);
  if (Array.isArray(v)) return v.every((x) => wellFormed(x, depth + 1));
  if (v !== null && typeof v === 'object') return Object.entries(v).every(([k, x]) => k.isWellFormed() && wellFormed(x, depth + 1));
  return true;
}

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function sanitizeObject(schema, raw, path, ignored, errors) {
  const out = {};
  for (const key of Object.keys(raw)) {
    if (Object.hasOwn(schema, key)) continue;
    // Field names are untrusted text: report only short, plain names, and at most 64 of them.
    if (ignored.length < 64) ignored.push(`${path}.${/^[A-Za-z0-9_-]{1,64}$/.test(key) ? key : '<unprintable>'}`);
  }
  for (const [key, field] of Object.entries(schema)) {
    const p = `${path}.${key}`;
    if (!Object.hasOwn(raw, key)) {
      if (field.required) errors.push(`${p} missing`);
      continue;
    }
    const value = raw[key];
    if (field.schema) {
      if (!isPlainObject(value)) { errors.push(`${p} must be an object`); continue; }
      if (field.strict && Object.keys(value).some((k) => !Object.hasOwn(field.schema, k))) { errors.push(`${p} has an unknown member`); continue; }
      out[key] = sanitizeObject(field.schema, value, p, ignored, errors);
    } else if (field.items) {
      if (!Array.isArray(value) || value.length > 256) { errors.push(`${p} must be an array`); continue; }
      out[key] = value.map((item, i) => {
        if (!isPlainObject(item)) { errors.push(`${p}[${i}] must be an object`); return {}; }
        return sanitizeObject(field.items, item, `${p}[${i}]`, ignored, errors);
      });
    } else {
      if (!field.check(value)) { errors.push(`${p} invalid`); continue; }
      out[key] = value;
    }
  }
  return out;
}

/**
 * Parses an untrusted document of the expected `type`.
 * Returns `{ doc, raw, ignored }`: `doc` holds only spec-defined, validated fields;
 * `raw` is the original object (use it for signatures and digests); `ignored`
 * lists the paths of every dropped field. Throws ProtocolError('INVALID_DOCUMENT').
 */
export function parse(type, input) {
  let raw = input;
  if (typeof raw === 'string') raw = parseJson(raw);
  const schema = SCHEMAS[type];
  if (!schema) throw new ProtocolError('UNKNOWN_TYPE', type);
  if (!isPlainObject(raw)) throw new ProtocolError('INVALID_DOCUMENT', 'not an object');
  if (!wellFormed(raw)) throw new ProtocolError('INVALID_DOCUMENT', 'unpaired surrogate, non-integer number, or too deep');
  if (raw.type !== type) throw new ProtocolError('INVALID_DOCUMENT', `expected type ${type}`);
  if (raw.v !== 1) throw new ProtocolError('UNSUPPORTED_VERSION', String(raw.v));
  const ignored = [];
  const errors = [];
  const doc = sanitizeObject(schema, raw, '$', ignored, errors);
  if (type === 'aezero/operator-request' && !errors.length) {
    for (const field of OPERATOR_REQUEST_FIELDS[doc.kind]) if (!Object.hasOwn(doc, field)) errors.push(`$.${field} missing`);
  }
  if (errors.length) throw new ProtocolError('INVALID_DOCUMENT', errors.join('; '));
  return { doc, raw, ignored };
}

/** Arbitrary-precision amount (SPEC §1.5). */
export function amount(value) {
  if (!is.amount(value)) throw new ProtocolError('INVALID_AMOUNT', String(value));
  return BigInt(value);
}

/** Milliseconds since epoch for an RFC 3339 UTC time. */
export function timeMs(value) {
  if (!is.time(value)) throw new ProtocolError('INVALID_TIME', String(value));
  return Date.parse(value);
}

/** RFC 3339 UTC time without fractional seconds. */
export function isoTime(date) {
  return new Date(date).toISOString().replace(/\.\d{3}Z$/, 'Z');
}
