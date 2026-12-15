// A5 Clean Agent Discovery Test (automated simulation).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  Home, createIdentity, setOperator, generateKey, createPolicy, Signer, Payee,
  extractFrom402, paymentRequired402, addTrusted, loadTrust, isTrusted, digestBytes,
  receiptHeader, parseReceiptHeader, parseDescriptor, chooseNetworks,
} from '../src/index.js';
import { createSimLedger, SIM_NETWORK } from '../src/adapters/sim-ledger.js';
import { tmpDir, clock, policyFields } from './helpers.js';

test('a fresh agent goes from a raw 402 body to a verified payment, offline', () => {
  const now = clock();
  const adapters = [createSimLedger({ statePath: path.join(tmpDir(), 'net.json') })];

  // Seller side: an endpoint that answers 402 with an AEZERO request.
  const sellerHome = new Home(path.join(tmpDir(), 'seller'));
  createIdentity(sellerHome, { now: now() });
  const payee = new Payee({ home: sellerHome, adapters, now });
  payee.createWallet(SIM_NETWORK);
  const status = 402;
  const body = JSON.stringify(paymentRequired402(payee.request({ network: SIM_NETWORK, amount: '42', memo: 'GET /data' })));

  // Clean agent: empty home; the operator has trusted one copy of the specification.
  const agentHome = new Home(path.join(tmpDir(), 'agent'));
  const specBytes = fs.readFileSync(new URL('../../spec/SPEC.md', import.meta.url));
  addTrusted(agentHome, { digest: digestBytes(specBytes), kind: 'spec', note: 'copy verified by operator' });
  assert.ok(isTrusted(loadTrust(agentHome), digestBytes(specBytes)));

  // 1. Discover: parse only the 402 body.
  assert.equal(status, 402);
  const { request, raw, payeeSignature } = extractFrom402(body);
  assert.equal(payeeSignature, 'valid');

  // Optional second channel: the seller's descriptor names the same specification copy.
  const descriptor = parseDescriptor(payee.descriptor({ specDigest: digestBytes(specBytes) }), loadTrust(agentHome));
  assert.equal(descriptor.signature, 'valid');
  assert.equal(descriptor.spec, 'trusted');
  assert.deepEqual(chooseNetworks(descriptor.descriptor.accepts, adapters, [SIM_NETWORK]).map((a) => a.network), [SIM_NETWORK]);

  // 2. Identity and wallet, created offline.
  const identity = createIdentity(agentHome, { now: now() });
  const signer = new Signer({ home: agentHome, adapters, now });
  const wallet = signer.createWallet(request.network);

  // 3. Without authority the agent cannot spend.
  assert.deepEqual(signer.pay(raw).reasons, ['NO_POLICY']);

  // 4. Operator binds itself, funds the wallet, and signs a policy.
  const operator = generateKey();
  setOperator(agentHome, operator.id);
  const firstTry = signer.pay(raw);
  assert.equal(firstTry.status, 'denied');
  agentHome.writeJson('policy.json', createPolicy(operator, policyFields(identity.id, { networks: [SIM_NETWORK] })));
  const broke = signer.pay(raw);
  assert.equal(broke.status, 'insufficient-funds');
  assert.equal(broke.fundingRequest.address, wallet.address);
  adapters[0].mint(wallet.address, 'native', '100');

  // 5. Pay and send the receipt back over HTTP.
  const paid = signer.pay(raw);
  assert.equal(paid.status, 'paid');
  const header = receiptHeader(paid.receipt);
  const verdict = payee.verifyReceipt(parseReceiptHeader(header));
  assert.equal(verdict.ok, true);
  assert.equal(verdict.request.memo, 'GET /data');

  // Tool results never contain secret material.
  const seed = agentHome.readSecret('identity.key').trim();
  for (const result of [identity, wallet, firstTry, broke, paid, signer.identity()]) {
    assert.ok(!JSON.stringify(result).includes(seed));
  }
});
