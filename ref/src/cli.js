#!/usr/bin/env node
/**
 * Minimal command-line interface. Prints JSON with public data only; never prints
 * secrets. Uses the simulated network `aezsim:testnet`, whose state file is set by
 * AEZERO_SIM_STATE (default: <home>/sim-network.json). No real funds are involved.
 */
import fs from 'node:fs';
import path from 'node:path';
import {
  Home, createIdentity, loadIdentity, setOperator, addTrusted, generateKey, keyFromSeed,
  createPolicy, createApproval, Signer, Payee, digestBytes, extractFrom402,
} from './index.js';
import { createSimLedger } from './adapters/sim-ledger.js';

const [command, ...args] = process.argv.slice(2);
if (command === 'mcp') {
  // `aezero mcp` starts the local MCP server (stdio), the same as the `aezero-mcp` binary.
  const { serve } = await import('../mcp/server.js');
  await serve();
  process.exit(0);
}
const home = new Home();
const simState = process.env.AEZERO_SIM_STATE ?? path.join(home.dir, 'sim-network.json');
const adapters = [createSimLedger({ statePath: simState })];
const out = (v) => process.stdout.write(`${JSON.stringify(v, null, 2)}\n`);
const readJson = (file) => JSON.parse(fs.readFileSync(file, 'utf8'));
const operatorKey = (file) => keyFromSeed(Buffer.from(fs.readFileSync(file, 'utf8').trim(), 'hex'));

const commands = {
  init: () => out(createIdentity(home)),
  show: () => out(loadIdentity(home)),
  wallet: (network = 'aezsim:testnet') => out(new Signer({ home, adapters }).createWallet(network)),
  'set-operator': (id) => out(setOperator(home, id)),
  'trust-add': (file, kind = 'spec') => out(addTrusted(home, { digest: digestBytes(fs.readFileSync(file)), kind })),
  digest: (file) => out(digestBytes(fs.readFileSync(file))),
  request: (amount, memo) => out(new Payee({ home, adapters }).request({ network: 'aezsim:testnet', amount, memo })),
  pay: (file, intentFile, approvalFile) => {
    const input = readJson(file);
    const request = input.extensions ? extractFrom402(input).raw : input;
    const opts = intentFile ? { intent: readJson(intentFile), approval: readJson(approvalFile) } : {};
    out(new Signer({ home, adapters }).pay(request, opts));
  },
  verify: (file) => out(new Payee({ home, adapters }).verifyReceipt(readJson(file))),
  // Operator commands. Run them where the operator key lives, never inside the agent's home.
  'operator-keygen': (file) => {
    const key = generateKey();
    fs.writeFileSync(file, key.seed.toString('hex'), { mode: 0o600, flag: 'wx' });
    out({ operator: key.id });
  },
  'operator-policy': (keyFile, fieldsFile) => out(createPolicy(operatorKey(keyFile), readJson(fieldsFile))),
  'operator-approve': (keyFile, intentFile, minutes = '10') => out(
    createApproval(operatorKey(keyFile), readJson(intentFile), { expires: Date.now() + Number(minutes) * 60000 }),
  ),
  'sim-mint': (address, amount) => { adapters[0].mint(address, 'native', amount); out({ minted: amount, address }); },
};

if (!commands[command]) {
  process.stderr.write(`usage: aezero <${[...Object.keys(commands), 'mcp'].join('|')}> [args]\n`);
  process.exit(2);
}
try {
  commands[command](...args);
} catch (err) {
  process.stderr.write(`${err.code ?? 'ERROR'}: ${err.message}\n`);
  process.exit(1);
}
