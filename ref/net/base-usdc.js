/**
 * Optional adapter for USDC on Base Sepolia (`eip155:84532`), the public Base test network.
 * Not part of the protocol core and not imported by it. This beta refuses Base mainnet.
 *
 * Payments use EIP-3009 `transferWithAuthorization`, the same method as the x402 `exact`
 * scheme, so a payment is both an AEZERO payment and a valid x402 payment.
 *
 * - The payer signs an authorization; whoever submits it pays the network fee (gas).
 *   Two modes: the payer submits it (`transfer`), or the payee does (`authorize` +
 *   `settle`, the x402 flow). Funds can only ever move to the authorized `to` address.
 * - The authorization `nonce` is the reference that binds the transfer on-chain. With
 *   `bindReference`, it commits to both the request digest and the payer's identity key.
 * - Every authorization has a short validity window (`validBefore`). After it passes, an
 *   unused authorization can never be applied, so an ambiguous submission becomes definite.
 * - Network fees are capped (`maxFeeWei`) and reported with each settlement.
 * - The RPC endpoint is operator configuration. The default public endpoint is rate
 *   limited and best effort.
 */
import { ProtocolError } from '../src/errors.js';
import { amount } from '../src/documents.js';
import { httpSync } from './http-sync.js';
import * as evm from './evm.js';

export const BASE_SEPOLIA = 'eip155:84532';

export const NETWORKS = Object.freeze({
  [BASE_SEPOLIA]: Object.freeze({
    chainId: 84532,
    testnet: true,
    usdc: '0x036CbD53842c5426634e7929541eC2318f3dCF7e',
    domain: { name: 'USDC', version: '2' },
    rpc: 'https://sepolia.base.org',
  }),
});

const GAS_PRICE_ORACLE = '0x420000000000000000000000000000000000000F';
const MAX_VALIDITY = 3600; // seconds (SPEC Appendix A)
const FEE_POLLS = 5; // how long to wait for our own receipt once the outcome itself is known
const sleepCell = new Int32Array(new SharedArrayBuffer(4));
const sleep = (ms) => Atomics.wait(sleepCell, 0, 0, ms);
const big = (h) => BigInt(h ?? '0x0');

export const usdcAsset = (network) => `${network}/erc20:${NETWORKS[network].usdc}`;

/** Normalizes an asset identifier; returns 'usdc', 'native', or null. */
function assetKind(network, asset) {
  if (asset === 'native') return 'native';
  const [chain, ref] = String(asset).split('/');
  if (chain !== network || !ref?.startsWith('erc20:')) return null;
  return evm.sameAddress(ref.slice(6), NETWORKS[network].usdc) ? 'usdc' : null;
}

export function createBaseUsdc({
  network = BASE_SEPOLIA, rpc, http = httpSync, validitySeconds = 120, maxFeeWei = 50_000_000_000_000n,
  pollMs = 2000, maxPolls = 200, requireFinalized = false, logChunk = 200, now = () => Date.now(),
} = {}) {
  const cfg = NETWORKS[network];
  if (!cfg) throw new ProtocolError('UNSUPPORTED_NETWORK', `${network} (this beta supports ${BASE_SEPOLIA} only)`);
  const url = rpc ?? cfg.rpc;
  const keyFile = `wallets/${network.replace(':', '-')}.key`;
  const domain = { ...cfg.domain, chainId: cfg.chainId, verifyingContract: cfg.usdc };
  const asset = usdcAsset(network);
  let rpcId = 0;
  let networkChecked = false;

  function call(method, params = []) {
    const r = http(url, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: ++rpcId, method, params }), timeoutMs: 30000,
    });
    if (r.status === 200 && r.body && Object.hasOwn(r.body, 'result')) return r.body.result;
    const err = new ProtocolError('RPC_ERROR', `${method}: ${r.body?.error?.message ?? r.error ?? r.status}`);
    err.rpcMessage = String(r.body?.error?.message ?? '');
    err.unknown = r.status !== 200 || !r.body?.error; // no definite answer from the node
    throw err;
  }
  const ethCall = (to, data, block = 'latest') => call('eth_call', [{ to, data }, block]);

  /** Checks the chain id and the USDC EIP-712 domain before anything is signed. */
  function checkNetwork() {
    if (networkChecked) return;
    if (Number(big(call('eth_chainId'))) !== cfg.chainId) throw new ProtocolError('WRONG_NETWORK', 'chain id mismatch');
    const name = decodeString(ethCall(cfg.usdc, '0x06fdde03'));
    const version = decodeString(ethCall(cfg.usdc, '0x54fd4d50'));
    if (name !== cfg.domain.name || version !== cfg.domain.version) throw new ProtocolError('WRONG_NETWORK', 'USDC domain mismatch');
    networkChecked = true;
  }

  const loadKey = (home) => evm.fromHex(home.readSecret(keyFile).trim(), 32);

  function authorizationUsed(from, nonce, block = 'latest') {
    return big(ethCall(cfg.usdc, evm.encodeAuthorizationState(from, nonce), block)) !== 0n;
  }

  function latestBlock() {
    const b = call('eth_getBlockByNumber', ['latest', false]);
    return { number: big(b.number), timestamp: Number(big(b.timestamp)), baseFee: big(b.baseFeePerGas) };
  }

  /** Finds the transaction that used an authorization, in a bounded number of queries. */
  function findAuthorizationTx({ from, nonce }, blockHint) {
    const head = latestBlock();
    const topics = [evm.TOPICS.authorizationUsed, evm.hex(Buffer.concat([Buffer.alloc(12), evm.fromHex(evm.checksumAddress(from), 20)])), nonce];
    const chunk = BigInt(logChunk);
    const search = (lo, hi) => call('eth_getLogs', [{
      address: cfg.usdc, topics, fromBlock: `0x${lo.toString(16)}`, toBlock: `0x${hi.toString(16)}`,
    }])[0]?.transactionHash ?? null;
    // The hint may come from the other party. It is only a shortcut: one chunk is read there first,
    // and what it does not show is still searched for below.
    const hint = /^[0-9]{1,20}$/.test(String(blockHint ?? '')) ? BigInt(blockHint) : null;
    if (hint !== null && hint <= head.number) {
      const tx = search(hint, hint + chunk - 1n < head.number ? hint + chunk - 1n : head.number);
      if (tx) return tx;
    }
    // Find the block in which the authorization became used from the contract's state at earlier
    // blocks: back from the head in growing steps, then by halving. This needs no assumption about
    // block times, which a network may change, and the whole chain takes some 50 reads.
    const usedAt = (block) => authorizationUsed(from, nonce, `0x${block.toString(16)}`);
    let used = head.number;
    let unused = used;
    for (let step = chunk; ; step *= 2n) {
      unused = used > step ? used - step : 0n;
      if (unused === 0n || !usedAt(unused)) break;
      used = unused;
    }
    while (used - unused > 1n) {
      const middle = (used + unused) / 2n;
      if (usedAt(middle)) used = middle; else unused = middle;
    }
    return search(used, used);
  }

  /**
   * One consistent reading of an authorization's state. `{ tx }` if it was used (someone
   * submitted it; funds can only have gone to `to`), `{ expired: true }` if a block later than
   * `validBefore` exists and the authorization is unused at that block, else `{}`.
   */
  function settledState(auth, blockHint) {
    const b = latestBlock();
    const at = `0x${b.number.toString(16)}`;
    if (authorizationUsed(auth.from, auth.nonce, at)) {
      const tx = findAuthorizationTx(auth, blockHint);
      return tx ? { tx } : {};
    }
    return b.timestamp > Number(auth.validBefore) ? { expired: true } : {};
  }

  /**
   * Reads the USDC transfer bound to `reference` from a transaction receipt, or null. Nonces are
   * unique per authorizer only, so one transaction may use the same nonce for several of them (a
   * front-runner can arrange that). What the caller knows (`from`, or `to` and the least `amount`)
   * tells them apart; if it does not, the answer is null.
   */
  function readTransfer(receipt, reference, { from, to, amount: least } = {}) {
    if (!receipt || big(receipt.status) !== 1n) return null;
    const logs = receipt.logs.filter((l) => evm.sameAddress(l.address, cfg.usdc));
    const used = logs.filter((l) => l.topics[0] === evm.TOPICS.authorizationUsed);
    const pick = reference !== undefined ? used.filter((l) => l.topics[2]?.toLowerCase() === reference.toLowerCase()) : used;
    let found = pick.map((l) => transferOf(l, logs, receipt)).filter(Boolean);
    if (from !== undefined) found = found.filter((t) => evm.sameAddress(t.from, from));
    if (found.length > 1 && to !== undefined && least !== undefined) {
      return found.find((t) => evm.sameAddress(t.to, to) && BigInt(t.amount) >= amount(least)) ?? null;
    }
    return found.length === 1 ? found[0] : null;
  }

  function transferOf(auth, logs, receipt) {
    const from = evm.checksumAddress(`0x${auth.topics[1].slice(26)}`);
    // FiatToken emits AuthorizationUsed immediately before the Transfer it authorizes.
    const t = logs.find((l) => big(l.logIndex) === big(auth.logIndex) + 1n && l.topics[0] === evm.TOPICS.transfer);
    if (!t || !evm.sameAddress(`0x${t.topics[1].slice(26)}`, from)) return null;
    return {
      from, to: evm.checksumAddress(`0x${t.topics[2].slice(26)}`), asset, amount: big(t.data).toString(),
      reference: auth.topics[2].toLowerCase(), block: big(receipt.blockNumber),
    };
  }

  const fail = (code, detail) => Object.assign(new ProtocolError(code, detail), { settled: false });

  /**
   * Submits a signed authorization from the wallet in `home` (which pays the fee) and waits
   * until the outcome is definite. Returns { network, tx, fee } or throws: `settled: false`
   * only when the authorization can no longer be used; otherwise the outcome is unknown.
   * `fee` is what this wallet paid, whoever's transaction settled. Errors say it too: `fee` after
   * our transaction was sent (the signed maximum if its receipt cannot be read), or
   * `submitted: false` if it never was.
   */
  function submit(home, payment) {
    let prepared;
    try { prepared = prepare(home, payment); } catch (err) { throw Object.assign(err, { submitted: false }); }
    return prepared.tx ? prepared : broadcast(payment, prepared);
  }

  /** Everything before sending. Returns a settlement if one already exists, else the signed transaction. */
  function prepare(home, { authorization: auth, signature, blockHint }) {
    let submitter; let key; let raw; let hash; let estimate;
    // An authorization signed by this wallet never left this process before submission, so a
    // failure before sending is certain. One received from someone else may still be submitted
    // by them (or anyone holding it) until it expires: then nothing before expiry is certain.
    let shared = true;
    try {
      checkNetwork();
      key = loadKey(home);
      submitter = evm.addressOf(key);
      shared = !evm.sameAddress(auth.from, submitter);
      let valid = false;
      try { valid = evm.recoverAddress(evm.authorizationDigest(domain, auth), signature) === evm.checksumAddress(auth.from); } catch { valid = false; }
      if (!valid) throw fail('INVALID_AUTHORIZATION'); // can never apply
      if (authorizationUsed(auth.from, auth.nonce)) {
        const tx = findAuthorizationTx(auth, blockHint);
        if (tx) return { network, tx, fee: { asset: 'native', amount: '0' }, submittedBy: null };
        throw Object.assign(new ProtocolError('TRANSFER_UNKNOWN', 'authorization already used'), { settled: undefined });
      }
      const data = evm.encodeTransferWithAuthorization(auth, signature);
      let gas;
      try {
        gas = big(call('eth_estimateGas', [{ from: submitter, to: cfg.usdc, data }]));
      } catch (err) {
        throw fail('TRANSFER_REJECTED', err.rpcMessage || err.message); // simulation reverted: invalid now
      }
      gas = (gas * 13n) / 10n;
      const block = latestBlock();
      const tip = big(call('eth_maxPriorityFeePerGas'));
      const maxFee = block.baseFee * 2n + tip;
      const nonce = big(call('eth_getTransactionCount', [submitter, 'pending']));
      ({ raw, hash } = evm.signTransaction({ chainId: cfg.chainId, nonce, maxPriorityFeePerGas: tip, maxFeePerGas: maxFee, gas, to: cfg.usdc, value: 0n, data }, key));
      const l1 = big(ethCall(GAS_PRICE_ORACLE, evm.encodeGetL1Fee(raw)));
      estimate = gas * maxFee + l1;
      if (estimate > BigInt(maxFeeWei)) throw fail('FEE_TOO_HIGH', `${estimate} wei`);
      if (big(call('eth_getBalance', [submitter, 'latest'])) < estimate) throw fail('INSUFFICIENT_GAS', `${estimate} wei needed`);
    } catch (err) {
      if (err?.code === 'TRANSFER_UNKNOWN' || err?.code === 'INVALID_AUTHORIZATION') throw err;
      const code = err?.code === 'RPC_ERROR' ? 'NETWORK_UNAVAILABLE' : (err?.code ?? 'TRANSFER_NOT_BUILT');
      // Not sent by us. It may still have been (or still be) applied by someone else.
      try {
        const state = settledState(auth, blockHint);
        if (state.tx) return { network, tx: state.tx, fee: { asset: 'native', amount: '0' }, submittedBy: null };
        if (state.expired) throw fail('TRANSFER_EXPIRED');
      } catch (inner) {
        if (inner?.settled === false) throw inner;
      }
      if (!shared) throw fail(code, err?.message);
      throw Object.assign(new ProtocolError(code, err?.message), { settled: undefined });
    }
    return { raw, hash, submitter, estimate };
  }

  function broadcast({ authorization: auth, blockHint }, { raw, hash, submitter, estimate }) {
    // From here the authorization has left this process: only the chain can say what happened.
    try { call('eth_sendRawTransaction', [raw]); } catch { /* outcome decided below */ }
    let own = null; // our receipt, whatever its status: a reverted transaction costs gas too
    const fee = () => ({
      asset: 'native',
      amount: (own ? big(own.gasUsed) * big(own.effectiveGasPrice) + big(own.l1Fee) : estimate).toString(),
    });
    let expiredPolls = 0;
    let waited = 0;
    const giveUp = (Number(auth.validBefore) + 180) * 1000;
    for (let poll = 0; poll < maxPolls; poll++) {
      try { own ??= call('eth_getTransactionReceipt', [hash]); } catch { /* read again on the next poll */ }
      if (own && big(own.status) === 1n) return { network, tx: hash, fee: fee(), submittedBy: submitter };
      let state = null;
      try { state = settledState(auth, blockHint); } catch { state = null; }
      // Settled, by us or by someone else. Wait a little for our own receipt, which tells our cost.
      if (state?.tx && (own || ++waited >= FEE_POLLS)) {
        return { network, tx: state.tx, fee: fee(), submittedBy: state.tx === hash ? submitter : null };
      }
      expiredPolls = state?.expired ? expiredPolls + 1 : 0;
      if (expiredPolls >= 2) throw Object.assign(fail('TRANSFER_EXPIRED'), { tx: hash, fee: fee() });
      // Ours was mined and reverted: waiting changes nothing, and it would hold the signer's lock.
      // The authorization may still be submitted by anyone who has it, so the outcome stays open.
      if (own && !state?.tx && !state?.expired && (state || ++waited >= FEE_POLLS)) {
        throw Object.assign(new ProtocolError('TRANSFER_REVERTED'), { tx: hash, fee: fee() });
      }
      if (now() > giveUp) break;
      sleep(pollMs);
    }
    throw Object.assign(new ProtocolError('TRANSFER_UNKNOWN'), { tx: hash, fee: fee() });
  }

  function buildAuthorization(home, { asset: a, amount: value, payTo, reference, validSeconds = validitySeconds }) {
    if (assetKind(network, a) !== 'usdc') throw fail('UNSUPPORTED_ASSET');
    if (!/^0x[0-9a-f]{64}$/.test(reference ?? '')) throw fail('MISSING_REFERENCE');
    if (!Number.isSafeInteger(validSeconds) || validSeconds < 10 || validSeconds > MAX_VALIDITY) throw fail('INVALID_VALIDITY');
    const v = amount(value);
    if (v <= 0n) throw fail('INVALID_AMOUNT');
    let to;
    try { to = evm.parseAddress(payTo); } catch { throw fail('INVALID_ADDRESS'); }
    try { checkNetwork(); } catch (err) { throw fail(err.code === 'WRONG_NETWORK' ? 'WRONG_NETWORK' : 'NETWORK_UNAVAILABLE', err.message); }
    const key = loadKey(home);
    let blockHint;
    try { blockHint = (latestBlock().number - 5n).toString(); } catch { blockHint = undefined; }
    const auth = {
      from: evm.addressOf(key), to, value: v.toString(), validAfter: '0',
      validBefore: String(Math.floor(now() / 1000) + validSeconds), nonce: reference,
    };
    const signature = evm.signatureHex(evm.signDigest(evm.authorizationDigest(domain, auth), key));
    return { network, authorization: auth, signature, blockHint };
  }

  return {
    name: 'base-usdc',
    networks: [{ network, testnet: cfg.testnet }],
    lookupIsFinal: false,
    asset,
    domain,

    /** The most this adapter pays in network fees for one submission (SPEC §6). */
    maxFee: () => ({ asset: 'native', amount: BigInt(maxFeeWei).toString() }),

    /** EVM addresses compare case-insensitively (SPEC Appendix A). */
    sameAddress(_net, a, b) {
      try { return evm.sameAddress(a, b); } catch { return false; }
    },

    /** Binds a payment to a request and to the payer's identity key (EIP-3009 nonce). */
    bindReference: (requestDigest, payerId) => evm.bindingNonce(requestDigest, payerId),

    createWallet(home, net) {
      if (net !== network) throw new ProtocolError('UNSUPPORTED_NETWORK', net);
      const key = evm.generateSecretKey();
      home.writeSecret(keyFile, evm.hex(key));
      return { network, address: evm.addressOf(key), adapter: 'base-usdc' };
    },

    /** USDC (or `native` ETH, used for network fees) balance in the smallest unit. */
    balance(net, address, a) {
      if (net !== network) return 0n;
      const kind = assetKind(network, a);
      if (kind === 'usdc') return big(ethCall(cfg.usdc, evm.encodeBalanceOf(address)));
      if (kind === 'native') return big(call('eth_getBalance', [evm.checksumAddress(address), 'latest']));
      return 0n;
    },

    /** Signs an authorization without submitting it (the payee settles it). Moves nothing. */
    authorize(home, request) {
      if (request.network !== network) throw fail('UNSUPPORTED_NETWORK');
      return buildAuthorization(home, request);
    },

    /** The payer signs and submits the authorization itself, paying the network fee. */
    transfer(home, request) {
      if (request.network !== network) throw fail('UNSUPPORTED_NETWORK');
      return submit(home, buildAuthorization(home, request));
    },

    /** The payee submits an authorization it received, paying the network fee. */
    settle(home, { network: net, authorization, signature, blockHint }) {
      if (net !== network) throw fail('UNSUPPORTED_NETWORK');
      return submit(home, { authorization, signature, blockHint });
    },

    /** Checks an authorization offline: signature, recipient, amount, and time window. */
    checkAuthorization({ authorization: auth, signature }, { payTo, amount: value, minSecondsLeft = 6 }) {
      try {
        if (evm.recoverAddress(evm.authorizationDigest(domain, auth), signature) !== evm.checksumAddress(auth.from)) return 'INVALID_AUTHORIZATION';
      } catch { return 'INVALID_AUTHORIZATION'; }
      if (!evm.sameAddress(auth.to, payTo)) return 'SETTLEMENT_MISMATCH';
      if (BigInt(auth.value) !== amount(value)) return 'AMOUNT_MISMATCH';
      const t = Math.floor(now() / 1000);
      if (BigInt(auth.validAfter) > BigInt(t)) return 'NOT_YET_VALID';
      if (BigInt(auth.validBefore) < BigInt(t + minSecondsLeft)) return 'AUTHORIZATION_EXPIRED';
      if (BigInt(auth.validBefore) > BigInt(t + MAX_VALIDITY)) return 'VALIDITY_TOO_LONG';
      if (!/^0x[0-9a-f]{64}$/.test(auth.nonce)) return 'INVALID_AUTHORIZATION';
      return null;
    },

    /** Whether the chain already applied this authorization, whoever submitted it. Throws if unreadable. */
    authorizationUsed({ network: net, authorization: auth }) {
      if (net !== network) throw fail('UNSUPPORTED_NETWORK');
      checkNetwork();
      return authorizationUsed(auth.from, auth.nonce);
    },

    /**
     * Reads a settled transfer bound to `reference` from the chain, or null. `from`, or `to` and
     * `amount`, select it if the transaction used the same nonce for several authorizers.
     */
    confirm({ network: net, tx, reference, from, to, amount: least }) {
      if (net !== network || !/^0x[0-9a-f]{64}$/.test(tx ?? '')) return null;
      checkNetwork();
      const receipt = call('eth_getTransactionReceipt', [tx]);
      const t = readTransfer(receipt, reference, { from, to, amount: least });
      if (!t) return null;
      let final = true;
      if (requireFinalized) {
        const fin = call('eth_getBlockByNumber', ['finalized', false]);
        final = big(fin?.number) >= t.block;
      }
      return { from: t.from, to: t.to, asset: t.asset, amount: t.amount, reference: t.reference, final };
    },

    /**
     * Finds the settlement of authorization (from, reference). Returns { network, tx },
     * { absent: true } once the authorization has expired unused (it can never apply), or null.
     */
    lookup({ network: net, reference, from, pending }) {
      if (net !== network || !from) return null;
      checkNetwork();
      const auth = pending?.authorization?.authorization ?? { from, nonce: reference, validBefore: Number.MAX_SAFE_INTEGER };
      const blockHint = pending?.authorization?.blockHint;
      const first = settledState(auth, blockHint);
      if (first.tx) return { network, tx: first.tx };
      if (!first.expired) return null;
      sleep(pollMs);
      const second = settledState(auth, blockHint);
      if (second.tx) return { network, tx: second.tx };
      return second.expired ? { absent: true } : null;
    },
  };
}

function decodeString(data) {
  const b = evm.fromHex(data);
  if (b.length < 64) return null;
  const len = Number(BigInt(evm.hex(b.subarray(32, 64))));
  return b.subarray(64, 64 + len).toString('utf8');
}
