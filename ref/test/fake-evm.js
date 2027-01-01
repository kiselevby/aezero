/**
 * An in-process stand-in for a Base JSON-RPC node with a USDC (FiatToken v2) contract,
 * for offline tests. It enforces the EIP-3009 rules that matter to AEZERO: the signature
 * must recover to `from`, a nonce is single-use per authorizer, the validity window is
 * strict, balances must cover the value, and the submitter pays a fee in ETH.
 *
 * Knobs: `dropSends` (the node accepts a transaction but never includes it),
 * `holdSends` (transactions wait in a mempool until `mine()`), `advancePerRead` (seconds
 * the clock moves on every block read, so polling loops make progress), `beforeExecute` (called
 * once when a transaction was accepted but not yet applied: lets a test win that race).
 */
import * as evm from '../net/evm.js';
import { NETWORKS, BASE_SEPOLIA } from '../net/base-usdc.js';

const cfg = NETWORKS[BASE_SEPOLIA];
const ORACLE = '0x420000000000000000000000000000000000000F';
const q = (n) => `0x${BigInt(n).toString(16)}`;
const pad = (a) => `0x${'0'.repeat(24)}${evm.checksumAddress(a).slice(2).toLowerCase()}`;

function rlpDecode(buf) {
  function item(i) {
    const b = buf[i];
    if (b < 0x80) return [buf.subarray(i, i + 1), i + 1];
    if (b < 0xb8) return [buf.subarray(i + 1, i + 1 + b - 0x80), i + 1 + b - 0x80];
    if (b < 0xc0) { const l = b - 0xb7; const n = Number(BigInt(evm.hex(buf.subarray(i + 1, i + 1 + l)))); return [buf.subarray(i + 1 + l, i + 1 + l + n), i + 1 + l + n]; }
    let len; let start;
    if (b < 0xf8) { len = b - 0xc0; start = i + 1; } else { const l = b - 0xf7; len = Number(BigInt(evm.hex(buf.subarray(i + 1, i + 1 + l)))); start = i + 1 + l; }
    const out = []; let j = start;
    while (j < start + len) { const [v, k] = item(j); out.push(v); j = k; }
    return [out, start + len];
  }
  return item(0)[0];
}
const num = (b) => (b.length ? BigInt(evm.hex(b)) : 0n);

export function createFakeChain({ start = 1_800_000_000, advancePerRead = 5 } = {}) {
  const state = {
    time: start, block: 1000n, usdc: new Map(), eth: new Map(), used: new Map(), nonces: new Map(),
    receipts: new Map(), blocks: [], mempool: [], dropSends: false, holdSends: false, offline: false, onReceiptQuery: null, beforeExecute: null, sent: [], calls: [],
  };
  const domain = { ...cfg.domain, chainId: cfg.chainId, verifyingContract: cfg.usdc };
  const key = (a) => evm.checksumAddress(a);
  const now = () => state.time * 1000;

  function newBlock() {
    state.block += 1n;
    state.blocks.push({ number: state.block, timestamp: state.time });
  }

  /** Applies a transferWithAuthorization call; returns logs or an error string. */
  function apply(data, at) {
    const d = evm.fromHex(data);
    if (!d.subarray(0, 4).equals(evm.SELECTORS.transferWithAuthorization)) return 'unknown selector';
    const w = (i) => d.subarray(4 + 32 * i, 36 + 32 * i);
    const auth = {
      from: evm.checksumAddress(evm.hex(w(0).subarray(12))), to: evm.checksumAddress(evm.hex(w(1).subarray(12))),
      value: BigInt(evm.hex(w(2))).toString(), validAfter: BigInt(evm.hex(w(3))).toString(),
      validBefore: BigInt(evm.hex(w(4))).toString(), nonce: evm.hex(w(5)),
    };
    const sig = evm.hex(Buffer.concat([w(7), w(8), w(6).subarray(31)]));
    let signer;
    try { signer = evm.recoverAddress(evm.authorizationDigest(domain, auth), sig); } catch { return 'invalid signature'; }
    if (signer !== auth.from) return 'invalid signature';
    if (!(BigInt(at) > BigInt(auth.validAfter))) return 'authorization is not yet valid';
    if (!(BigInt(at) < BigInt(auth.validBefore))) return 'authorization is expired';
    const id = `${auth.from}:${auth.nonce}`;
    if (state.used.has(id)) return 'authorization is used or canceled';
    const bal = state.usdc.get(auth.from) ?? 0n;
    if (bal < BigInt(auth.value)) return 'transfer amount exceeds balance';
    return { auth, id };
  }

  function execute(raw) {
    const buf = evm.fromHex(raw);
    const f = rlpDecode(buf.subarray(1));
    const unsigned = Buffer.concat([Buffer.from([2]), evm.rlp(f.slice(0, 9))]);
    const sig = evm.hex(Buffer.concat([Buffer.from(f[10].toString('hex').padStart(64, '0'), 'hex'), Buffer.from(f[11].toString('hex').padStart(64, '0'), 'hex'), Buffer.from([27 + Number(num(f[9]))])]));
    const sender = evm.recoverAddress(evm.keccak(unsigned), sig);
    const hash = evm.hex(evm.keccak(buf));
    const gasPrice = 1_000_000n; const gasUsed = 80_000n; const l1Fee = 1_000_000_000n;
    const fee = gasUsed * gasPrice + l1Fee;
    state.eth.set(sender, (state.eth.get(sender) ?? 0n) - fee);
    state.nonces.set(sender, (state.nonces.get(sender) ?? 0n) + 1n);
    newBlock();
    const value = num(f[6]);
    if (f[7].length === 0) { // plain native transfer
      const to = evm.checksumAddress(evm.hex(f[5]));
      const ok = (state.eth.get(sender) ?? 0n) >= value;
      if (ok) { state.eth.set(sender, state.eth.get(sender) - value); state.eth.set(to, (state.eth.get(to) ?? 0n) + value); }
      const receipt = { transactionHash: hash, blockNumber: q(state.block), status: ok ? '0x1' : '0x0', gasUsed: q(gasUsed), effectiveGasPrice: q(gasPrice), l1Fee: q(l1Fee), logs: [] };
      state.receipts.set(hash, receipt);
      return receipt;
    }
    const r = apply(evm.hex(f[7]), state.time);
    const blockHash = evm.hex(evm.keccak(Buffer.from(`block${state.block}`)));
    const receipt = {
      transactionHash: hash, blockNumber: q(state.block), blockHash, transactionIndex: '0x0', from: sender, to: cfg.usdc,
      cumulativeGasUsed: q(gasUsed), gasUsed: q(gasUsed), effectiveGasPrice: q(gasPrice), l1Fee: q(l1Fee), status: '0x0',
      type: '0x2', contractAddress: null, logsBloom: `0x${'0'.repeat(512)}`, logs: [],
    };
    const logMeta = { blockNumber: q(state.block), blockHash, transactionIndex: '0x0', removed: false };
    if (typeof r !== 'string') {
      state.used.set(r.id, state.block);
      state.usdc.set(r.auth.from, state.usdc.get(r.auth.from) - BigInt(r.auth.value));
      state.usdc.set(r.auth.to, (state.usdc.get(r.auth.to) ?? 0n) + BigInt(r.auth.value));
      receipt.status = '0x1';
      receipt.logs = [
        { ...logMeta, address: cfg.usdc, logIndex: '0x0', topics: [evm.TOPICS.authorizationUsed, pad(r.auth.from), r.auth.nonce], data: '0x', transactionHash: hash },
        { ...logMeta, address: cfg.usdc, logIndex: '0x1', topics: [evm.TOPICS.transfer, pad(r.auth.from), pad(r.auth.to)], data: evm.hex(evm.word(r.auth.value)), transactionHash: hash },
      ];
    }
    state.receipts.set(hash, receipt);
    return receipt;
  }

  const handlers = {
    eth_chainId: () => q(cfg.chainId),
    eth_call: ([{ to, data }, tag]) => {
      const d = evm.fromHex(data);
      if (evm.sameAddress(to, ORACLE)) return evm.hex(evm.word(1_000_000_000n));
      if (!evm.sameAddress(to, cfg.usdc)) return '0x';
      if (data === '0x06fdde03' || data === '0x54fd4d50') {
        const s = Buffer.from(data === '0x06fdde03' ? cfg.domain.name : cfg.domain.version);
        return evm.hex(Buffer.concat([evm.word(32), evm.word(s.length), s, Buffer.alloc(32 - s.length)]));
      }
      if (d.subarray(0, 4).equals(evm.SELECTORS.balanceOf)) return evm.hex(evm.word(state.usdc.get(evm.checksumAddress(evm.hex(d.subarray(16, 36)))) ?? 0n));
      if (d.subarray(0, 4).equals(evm.SELECTORS.authorizationState)) {
        const id = `${evm.checksumAddress(evm.hex(d.subarray(16, 36)))}:${evm.hex(d.subarray(36, 68))}`;
        const at = /^0x/.test(tag ?? '') ? BigInt(tag) : state.block;
        return evm.hex(evm.word(state.used.has(id) && state.used.get(id) <= at ? 1 : 0));
      }
      if (d.subarray(0, 4).equals(evm.SELECTORS.transferWithAuthorization)) {
        const r = apply(data, state.time + 1); // simulation (eth_call) of transferWithAuthorization
        if (typeof r === 'string') throw new Error(`execution reverted: FiatTokenV2: ${r}`);
        return '0x';
      }
      throw new Error('execution reverted: unknown call');
    },
    eth_getBlockByNumber: ([tag]) => {
      state.time += advancePerRead;
      const number = tag === 'finalized' ? state.block - 10n : state.block;
      return { number: q(number), timestamp: q(state.time), baseFeePerGas: q(1_000_000n) };
    },
    eth_maxPriorityFeePerGas: () => q(1000n),
    eth_blockNumber: () => q(state.block),
    eth_gasPrice: () => q(1_001_000n),
    eth_getCode: ([a]) => (evm.sameAddress(a, cfg.usdc) ? '0x6080604052' : '0x'),
    eth_getTransactionByHash: () => null,
    eth_getTransactionCount: ([a]) => q(state.nonces.get(key(a)) ?? 0n),
    eth_getBalance: ([a]) => q(state.eth.get(key(a)) ?? 0n),
    eth_estimateGas: ([{ data }]) => {
      if (!data || data === '0x') return q(21_000n);
      const r = apply(data, state.time + 1);
      if (typeof r === 'string') throw new Error(`execution reverted: FiatTokenV2: ${r}`);
      return q(80_000n);
    },
    eth_sendRawTransaction: ([raw]) => {
      const hash = evm.hex(evm.keccak(evm.fromHex(raw)));
      state.sent.push(raw);
      if (state.dropSends) { if (state.offlineAfterSend) state.offline = true; return hash; }
      if (state.holdSends) { state.mempool.push(raw); if (state.offlineAfterSend) state.offline = true; return hash; }
      if (state.beforeExecute) { const f = state.beforeExecute; state.beforeExecute = null; f(raw); }
      execute(raw);
      if (state.offlineAfterSend) state.offline = true;
      return hash;
    },
    eth_getTransactionReceipt: ([hash]) => {
      if (state.onReceiptQuery) { const f = state.onReceiptQuery; state.onReceiptQuery = null; f(hash); }
      return state.receipts.get(hash) ?? null;
    },
    eth_getLogs: ([{ topics, fromBlock, toBlock }]) => [...state.receipts.values()].flatMap((r) => r.logs)
      .filter((l) => BigInt(l.blockNumber) >= BigInt(fromBlock) && BigInt(l.blockNumber) <= BigInt(toBlock))
      .filter((l) => l.topics[0] === topics[0] && l.topics[1] === topics[1] && l.topics[2] === topics[2]),
  };

  function http(url, { body }) {
    const { id, method, params } = JSON.parse(body);
    state.calls.push(method);
    if (state.offline) return { status: 0, error: 'offline' };
    const h = handlers[method];
    // As the public Base Sepolia node does (measured 2027-01-01).
    if (method === 'eth_getLogs' && BigInt(params[0].toBlock) - BigInt(params[0].fromBlock) >= 200n) {
      return { status: 413, body: { jsonrpc: '2.0', id, error: { code: -32614, message: 'eth_getLogs is limited to a 200 range' } } };
    }
    if (!h) return { status: 200, body: { jsonrpc: '2.0', id, error: { code: -32601, message: 'method not found' } } };
    try {
      return { status: 200, body: { jsonrpc: '2.0', id, result: h(params) } };
    } catch (err) {
      return { status: 200, body: { jsonrpc: '2.0', id, error: { code: 3, message: err.message } } };
    }
  }

  return {
    http, state, now,
    mint(address, usdc = 0n, eth = 0n) {
      state.usdc.set(key(address), (state.usdc.get(key(address)) ?? 0n) + BigInt(usdc));
      state.eth.set(key(address), (state.eth.get(key(address)) ?? 0n) + BigInt(eth));
    },
    usdcOf: (a) => state.usdc.get(key(a)) ?? 0n,
    ethOf: (a) => state.eth.get(key(a)) ?? 0n,
    /** Includes every held transaction now. */
    mine() { const held = state.mempool.splice(0); return held.map(execute); },
    /** A third party submits `raw` (for example a copied authorization) from its own account. */
    submitAs(secretKey, data) {
      const sender = evm.addressOf(secretKey);
      state.eth.set(sender, (state.eth.get(sender) ?? 0n) + 10n ** 16n);
      const { raw } = evm.signTransaction({ chainId: cfg.chainId, nonce: state.nonces.get(sender) ?? 0n, maxPriorityFeePerGas: 1n, maxFeePerGas: 2n, gas: 100000n, to: cfg.usdc, data }, secretKey);
      return execute(raw);
    },
    decodeCall(raw) { return evm.hex(rlpDecode(evm.fromHex(raw).subarray(1))[7]); },
    advance(seconds) { state.time += seconds; },
  };
}
