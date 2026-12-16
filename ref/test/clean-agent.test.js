// A5 Clean Agent Test (automated simulation): from raw payment terms to a verified payment,
// offline, with the operator's steps kept apart from the agent's.
import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import {
  Home, createIdentity, setOperator, generateKey, createPolicy, Signer, Payee, parse, verifyDoc,
} from '../src/index.js';
import { createSimLedger, SIM_NETWORK } from '../src/adapters/sim-ledger.js';
import { defaultMandate, describeMandate } from '../signer/mandate.js';
import { tmpDir, clock } from './helpers.js';

test('a fresh agent goes from raw payment terms to a verified payment, offline', () => {
  const now = clock();
  const adapters = [createSimLedger({ statePath: path.join(tmpDir(), 'net.json') })];

  // Seller side: payment terms, sent over any channel as plain JSON.
  const sellerHome = new Home(path.join(tmpDir(), 'seller'));
  createIdentity(sellerHome, { now: now() });
  const payee = new Payee({ home: sellerHome, adapters, now });
  payee.createWallet(SIM_NETWORK);
  const wire = JSON.stringify(payee.request({ network: SIM_NETWORK, amount: '42', memo: 'GET /data' }));

  // 1. Read only the specified fields of the untrusted terms.
  const { doc: request, raw } = parse('aezero/request', wire);
  assert.ok(verifyDoc(raw, request.payee));

  // 2. Identity and wallet, created offline.
  const agentHome = new Home(path.join(tmpDir(), 'agent'));
  const identity = createIdentity(agentHome, { now: now() });
  const signer = new Signer({ home: agentHome, adapters, now });
  const wallet = signer.createWallet(request.network);

  // 3. Without authority the agent cannot spend.
  assert.deepEqual(signer.pay(raw).reasons, ['NO_POLICY']);

  // 4. The agent asks for a mandate; the operator signs the default template on its own device.
  const operator = generateKey();
  setOperator(agentHome, operator.id);
  const { operatorRequest } = signer.requestMandate({});
  assert.ok(verifyDoc(operatorRequest, operatorRequest.agent));
  const fields = defaultMandate({ agent: operatorRequest.agent, wallets: operatorRequest.wallets, now: now() });
  assert.match(describeMandate(fields), /aezsim:testnet: at most 10000 sim units per day/);
  assert.equal(signer.installMandate(createPolicy(operator, fields)).status, 'ok');
  const broke = signer.pay(raw);
  assert.equal(broke.status, 'insufficient-funds');
  assert.equal(broke.operatorRequest.kind, 'funding');
  assert.equal(broke.operatorRequest.address, wallet.address);
  adapters[0].mint(wallet.address, 'native', '100');

  // 5. Pay; the payee verifies the receipt, which travels as plain JSON.
  const paid = signer.pay(raw);
  assert.equal(paid.status, 'paid');
  const verdict = payee.verifyReceipt(JSON.parse(JSON.stringify(paid.receipt)));
  assert.equal(verdict.ok, true);
  assert.equal(verdict.request.memo, 'GET /data');

  // Results never contain secret material.
  const seed = agentHome.readSecret('identity.key').trim();
  for (const result of [identity, wallet, operatorRequest, broke, paid, signer.identity()]) {
    assert.ok(!JSON.stringify(result).includes(seed));
  }
});
