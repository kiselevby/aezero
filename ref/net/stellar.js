/**
 * Optional adapter for the public Stellar test network (`stellar:testnet`).
 * Not part of the protocol core and not imported by it. Zero dependencies.
 *
 * - Wallet keys are Ed25519 seeds kept in the agent's secrets directory.
 * - Every payment carries the request digest as its 32-byte `memo_hash` (SPEC §4.2).
 * - Every transaction has a short validity window (time bound), so an ambiguous
 *   submission becomes final: once the window has closed, a missing transaction can
 *   never be applied.
 * - A payment to an account that does not exist yet creates it (minimum 1 XLM), so an
 *   agent can start with no on-network presence and receive its first income.
 * - Amounts are integer strings in stroops (1 XLM = 10,000,000 stroops).
 *
 * Testnet resets periodically; afterwards accounts and history are gone and earlier
 * receipts can no longer be verified. This adapter refuses mainnet by construction.
 */
import { createHash } from 'node:crypto';
import { sign as ed25519Sign } from 'node:crypto';
import { keyFromSeed, generateKey } from '../src/crypto.js';
import { amount } from '../src/documents.js';
import { ProtocolError } from '../src/errors.js';
import { httpSync } from './http-sync.js';

export const STELLAR_TESTNET = 'stellar:testnet';
const PASSPHRASE = 'Test SDF Network ; September 2015';
const NETWORK_ID = createHash('sha256').update(PASSPHRASE).digest();
const KEY_FILE = 'wallets/stellar-testnet.key';
const BASE_RESERVE = 5_000_000n;
const MIN_CREATE = 10_000_000n;
const MAX_I64 = (1n << 63n) - 1n;
const MAX_FEE = 1_000_000; // stroops (0.1 XLM): refuse absurd fees reported by a node
const sleepCell = new Int32Array(new SharedArrayBuffer(4));
const sleep = (ms) => Atomics.wait(sleepCell, 0, 0, ms);

// --- StrKey (account addresses) -------------------------------------------------------

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function crc16(bytes) {
  let crc = 0;
  for (const b of bytes) {
    crc ^= b << 8;
    for (let i = 0; i < 8; i++) crc = crc & 0x8000 ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
  }
  return crc;
}
function base32(bytes) {
  let bits = 0; let value = 0; let out = '';
  for (const b of bytes) {
    value = (value << 8) | b; bits += 8;
    while (bits >= 5) { out += B32[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}
function unbase32(text) {
  let bits = 0; let value = 0; const out = [];
  for (const c of text) {
    const i = B32.indexOf(c);
    if (i < 0) throw new ProtocolError('INVALID_ADDRESS');
    value = (value << 5) | i; bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Buffer.from(out);
}
export function encodeAccount(publicKey) {
  const body = Buffer.concat([Buffer.from([6 << 3]), publicKey]);
  const crc = crc16(body);
  return base32(Buffer.concat([body, Buffer.from([crc & 255, crc >> 8])]));
}
export function decodeAccount(address) {
  if (typeof address !== 'string' || !/^G[A-Z2-7]{55}$/.test(address)) throw new ProtocolError('INVALID_ADDRESS');
  const raw = unbase32(address);
  const body = raw.subarray(0, 33);
  const crc = crc16(body);
  if (raw.length !== 35 || body[0] !== 6 << 3 || raw[33] !== (crc & 255) || raw[34] !== crc >> 8) throw new ProtocolError('INVALID_ADDRESS');
  return body.subarray(1);
}

// --- XDR ------------------------------------------------------------------------------

class Xdr {
  constructor() { this.parts = []; }
  u32(n) { const b = Buffer.alloc(4); b.writeUInt32BE(n); this.parts.push(b); return this; }
  i32(n) { const b = Buffer.alloc(4); b.writeInt32BE(n); this.parts.push(b); return this; }
  i64(n) { const b = Buffer.alloc(8); b.writeBigInt64BE(BigInt(n)); this.parts.push(b); return this; }
  u64(n) { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); this.parts.push(b); return this; }
  fixed(bytes) { this.parts.push(Buffer.from(bytes)); return this; }
  bytes() { return Buffer.concat(this.parts); }
}

export function transactionXdr({ source, fee, seq, maxTime, memoHash, op }) {
  const x = new Xdr()
    .i32(0).fixed(source) // MuxedAccount: KEY_TYPE_ED25519
    .u32(fee)
    .i64(seq)
    .i32(1).u64(0).u64(maxTime) // Preconditions: PRECOND_TIME
    .i32(3).fixed(memoHash) // Memo: MEMO_HASH
    .u32(1) // one operation
    .u32(0); // no operation source account
  if (op.create) x.i32(0).i32(0).fixed(op.to).i64(op.amount); // CREATE_ACCOUNT, AccountID
  else x.i32(1).i32(0).fixed(op.to).i32(0).i64(op.amount); // PAYMENT, MuxedAccount, native asset
  return x.i32(0).bytes(); // ext v0
}

export function signTransaction(tx, key) {
  const payload = new Xdr().fixed(NETWORK_ID).i32(2).fixed(tx).bytes(); // ENVELOPE_TYPE_TX
  const hash = createHash('sha256').update(payload).digest();
  const signature = ed25519Sign(null, hash, key.privateKey);
  const envelope = new Xdr().i32(2).fixed(tx)
    .u32(1).fixed(key.publicKey.subarray(28)).u32(64).fixed(signature)
    .bytes();
  return { hash: hash.toString('hex'), envelope: envelope.toString('base64') };
}

// --- Amounts --------------------------------------------------------------------------

const toStroops = (decimal) => {
  const [whole, frac = ''] = String(decimal).split('.');
  return (BigInt(whole) * 10_000_000n + BigInt(frac.padEnd(7, '0').slice(0, 7))).toString();
};

// --- Adapter --------------------------------------------------------------------------

export function createStellarTestnet({
  horizon = 'https://horizon-testnet.stellar.org',
  friendbot = 'https://friendbot.stellar.org',
  http = httpSync,
  validitySeconds = 60,
  pollMs = 3000,
} = {}) {
  let networkChecked = false;
  const get = (path) => http(`${horizon}${path}`);

  // Reads never claim an outcome: only transfer() knows whether anything was submitted yet.

  /** Network identity: refuse to operate against any network but the Stellar testnet. */
  function checkNetwork() {
    if (networkChecked) return;
    const root = get('/');
    if (root.status !== 200) throw new ProtocolError('NETWORK_UNAVAILABLE');
    if (root.body?.network_passphrase !== PASSPHRASE) throw new ProtocolError('WRONG_NETWORK');
    networkChecked = true;
  }

  function account(address) {
    const r = get(`/accounts/${address}`);
    if (r.status === 404) return null;
    if (r.status !== 200) throw new ProtocolError('NETWORK_UNAVAILABLE');
    return r.body;
  }

  function latestCloseTime() {
    const r = get('/ledgers?order=desc&limit=1');
    const at = r.body?._embedded?.records?.[0]?.closed_at;
    return at ? Date.parse(at) / 1000 : null;
  }

  function txStatus(hash) {
    const r = get(`/transactions/${hash}`);
    if (r.status === 200 && r.body?.successful === true) return { status: 'success', fee: r.body.fee_charged };
    if (r.status === 200 && r.body?.successful === false) return { status: 'failed', fee: r.body.fee_charged };
    return { status: r.status === 404 ? 'missing' : 'unknown' };
  }

  const loadKey = (home) => keyFromSeed(Buffer.from(home.readSecret(KEY_FILE).trim(), 'hex'));

  return {
    name: 'stellar-testnet',
    networks: [{ network: STELLAR_TESTNET, testnet: true }],
    /** The most one transfer pays in network fees, in stroops (SPEC §6). */
    maxFee: () => ({ asset: 'native', amount: String(MAX_FEE) }),
    lookupIsFinal: false,

    /** Generates a wallet key locally. The account exists on the network only once funded. */
    createWallet(home, network) {
      if (network !== STELLAR_TESTNET) throw new ProtocolError('UNSUPPORTED_NETWORK', network);
      const key = generateKey();
      home.writeSecret(KEY_FILE, key.seed.toString('hex'));
      return { network, address: encodeAccount(key.publicKey), adapter: 'stellar-testnet' };
    },

    /** Spendable native balance in stroops: balance minus the account's minimum reserve. */
    balance(network, address, asset) {
      if (network !== STELLAR_TESTNET || asset !== 'native') return 0n;
      checkNetwork();
      const acct = account(address);
      if (!acct) return 0n;
      const native = acct.balances.find((b) => b.asset_type === 'native');
      const spendable = BigInt(toStroops(native?.balance ?? '0')) - (2n + BigInt(acct.subentry_count ?? 0)) * BASE_RESERVE;
      return spendable > 0n ? spendable : 0n;
    },

    /** Test-only: asks the public testnet faucet to create and fund an account. */
    fund(address) {
      decodeAccount(address);
      const r = http(`${friendbot}?addr=${encodeURIComponent(address)}`, { timeoutMs: 60000 });
      return { ok: r.status === 200, hash: r.body?.hash ?? r.body?.id ?? null, status: r.status };
    },

    transfer(home, { network, asset, amount: value, payTo, reference }) {
      const fail = (code) => Object.assign(new ProtocolError(code), { settled: false });
      if (network !== STELLAR_TESTNET) throw fail('UNSUPPORTED_NETWORK');
      if (asset !== 'native') throw fail('UNSUPPORTED_ASSET');
      if (!/^sha256:[0-9a-f]{64}$/.test(reference ?? '')) throw fail('MISSING_REFERENCE');
      // Everything before submission is certain not to move funds: any error here is `settled: false`.
      let key; let from; let seq; let maxTime; let hash; let envelope; let bid;
      try {
        const to = decodeAccount(payTo);
        const value64 = amount(value);
        if (value64 <= 0n || value64 > MAX_I64) throw fail('INVALID_AMOUNT');
        checkNetwork();
        key = loadKey(home);
        from = encodeAccount(key.publicKey);
        const source = account(from);
        if (!source) throw fail('NO_ACCOUNT');
        const create = account(payTo) === null;
        if (create && value64 < MIN_CREATE) throw fail('BELOW_ACCOUNT_MINIMUM');
        const stats = get('/fee_stats');
        const fee = Math.max(100, Number(stats.body?.last_ledger_base_fee ?? 100));
        if (!Number.isSafeInteger(fee) || fee > MAX_FEE) throw fail('FEE_TOO_HIGH');
        bid = fee;
        seq = BigInt(source.sequence) + 1n;
        maxTime = Math.floor(Date.now() / 1000) + validitySeconds;
        const tx = transactionXdr({
          source: key.publicKey, fee, seq, maxTime,
          memoHash: Buffer.from(reference.slice(7), 'hex'),
          op: { create, to, amount: value64 },
        });
        ({ hash, envelope } = signTransaction(tx, key));
      } catch (err) {
        if (err?.settled === false) throw err;
        throw fail(err?.code ?? 'TRANSFER_NOT_BUILT');
      }

      const r = http(`${horizon}/transactions`, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: `tx=${encodeURIComponent(envelope)}`,
        timeoutMs: 40000,
      });
      const paid = (charged) => ({ asset: 'native', amount: String(/^[0-9]{1,18}$/.test(String(charged ?? '')) ? charged : bid) });
      if (r.status === 200 && r.body?.successful !== false) return { network, tx: hash, fee: paid(r.body?.fee_charged) };
      if (r.status === 400) {
        const err = Object.assign(fail('TRANSFER_REJECTED'), { detail: r.body?.extras?.result_codes ?? null });
        // `tx_failed`: the transaction was applied, its operation failed, and its fee was charged.
        if (err.detail?.transaction === 'tx_failed') err.fee = paid();
        throw err;
      }

      // Ambiguous outcome. The transaction can never be applied once a ledger closed after its
      // time bound AND the account's sequence number has not reached it. Read the close time
      // first and the account second, and require the same answer on two polls, so that a
      // node catching up between reads cannot make an applied transaction look absent. An
      // answer that cannot be read says nothing about the outcome.
      let absentPolls = 0;
      for (let i = 0; i < 30; i++) {
        let absent = false;
        let seen = { status: 'unknown' };
        try {
          const closed = latestCloseTime();
          seen = txStatus(hash);
          if (seen.status === 'missing' && closed !== null && closed > maxTime) {
            const acct = account(from);
            absent = acct !== null && BigInt(acct.sequence) < seq;
          }
        } catch { absent = false; }
        if (seen.status === 'success') return { network, tx: hash, fee: paid(seen.fee) };
        if (seen.status === 'failed') throw Object.assign(fail('TRANSFER_FAILED'), { tx: hash, fee: paid(seen.fee) });
        absentPolls = absent ? absentPolls + 1 : 0;
        if (absentPolls >= 2) throw fail('TRANSFER_EXPIRED');
        sleep(pollMs);
      }
      throw Object.assign(new ProtocolError('TRANSFER_UNKNOWN'), { tx: hash, fee: paid() }); // the most it can cost
    },

    /** Finds a successful transaction from `from` bound to `reference` (latest 200 only). */
    lookup({ network, reference, from }) {
      if (network !== STELLAR_TESTNET || !from) return null;
      const r = get(`/accounts/${from}/transactions?order=desc&limit=200`);
      if (r.status !== 200) return null;
      const want = Buffer.from(reference.slice(7), 'hex').toString('base64');
      const hit = r.body._embedded.records.find((t) => t.successful && t.memo_type === 'hash' && t.memo === want && t.source_account === from);
      return hit ? { network, tx: hit.hash } : null;
    },

    /** Reads a settled payment from the network, or null if it is absent or not a single native payment. */
    confirm({ network, tx }) {
      if (network !== STELLAR_TESTNET || !/^[0-9a-f]{64}$/.test(tx ?? '')) return null;
      checkNetwork();
      const t = get(`/transactions/${tx}`);
      if (t.status !== 200 || !t.body.successful || t.body.memo_type !== 'hash') return null;
      const ops = get(`/transactions/${tx}/operations`).body?._embedded?.records ?? [];
      if (ops.length !== 1) return null;
      const op = ops[0];
      const reference = `sha256:${Buffer.from(t.body.memo, 'base64').toString('hex')}`;
      if (op.type === 'payment' && op.asset_type === 'native') {
        return { from: op.from, to: op.to, asset: 'native', amount: toStroops(op.amount), reference };
      }
      if (op.type === 'create_account') {
        return { from: op.funder, to: op.account, asset: 'native', amount: toStroops(op.starting_balance), reference };
      }
      return null;
    },
  };
}
