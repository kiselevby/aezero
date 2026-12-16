#!/usr/bin/env node
/**
 * Command-line interface. Prints JSON with public data only; never prints secrets.
 *
 * Agent commands reach the signer through signer/client.js: the isolated signer when one is
 * installed, otherwise a local signer in AEZERO_HOME (test networks only). The simulated
 * network `aezsim:testnet` state file is AEZERO_SIM_STATE (default <home>/sim-network.json).
 *
 * Operator commands use an operator key file and run where that key lives: never in the
 * agent's account (SPEC §3.6 I7).
 */
import fs from 'node:fs';
import {
  Home, setOperator, generateKey, keyFromSeed, createPolicy, createApproval, digestBytes, parse,
  verifyDoc,
} from './index.js';
import { connect } from '../signer/client.js';
import { defaultMandate, describeMandate } from '../signer/mandate.js';

const [command, ...args] = process.argv.slice(2);
if (command === 'mcp') {
  // `aezero mcp` starts the local MCP server (stdio), the same as the `aezero-mcp` binary.
  const { serve } = await import('../mcp/server.js');
  await serve();
  process.exit(0);
}
const out = (v) => process.stdout.write(`${JSON.stringify(v, null, 2)}\n`);
const readJson = (file) => JSON.parse(fs.readFileSync(file, 'utf8'));
/** Reads a document, or takes it out of a command's result (`{ status, <key>: doc }`), so outputs pipe into inputs. */
const readDoc = (file, key) => { const v = readJson(file); return v && typeof v === 'object' && !v.type && v[key] ? v[key] : v; };
const operatorKey = (file) => keyFromSeed(Buffer.from(fs.readFileSync(file, 'utf8').trim(), 'hex'));
let client;
const signer = async () => (client ??= await connect());

const commands = {
  // Agent commands.
  init: async () => out((await signer()).call('identity.init')),
  show: async () => out((await signer()).call('identity.get')),
  info: async () => out({ mode: (await signer()).mode, ...(await signer()).call('signer.info') }),
  wallet: async (network = 'aezsim:testnet') => out((await signer()).call('wallet.create', { network })),
  balance: async (network) => out((await signer()).call('wallet.balances', network ? { network } : {})),
  authority: async () => out((await signer()).call('authority')),
  request: async (amount, memo, network = 'aezsim:testnet') => out((await signer()).call('payment.request', { network, amount, ...(memo ? { memo } : {}) })),
  prepare: async (file) => out((await signer()).call('payment.prepare', { offer: readDoc(file, 'request') })),
  pay: async (file, intentFile, approvalFile) => out((await signer()).call('payment.pay', {
    offer: readDoc(file, 'request'), ...(intentFile ? { intent: readDoc(intentFile, 'intent'), approval: readJson(approvalFile) } : {}),
  })),
  verify: async (file) => out((await signer()).call('payment.verify', { receipt: readDoc(file, 'receipt') })),
  status: async (request, reconcile) => out((await signer()).call('payment.status', { request, reconcile: reconcile === 'reconcile' })),
  'mandate-request': async (draftFile) => out((await signer()).call('mandate.request', { draft: draftFile ? readJson(draftFile) : {} })),
  'mandate-install': async (file) => out((await signer()).call('mandate.install', { policy: readDoc(file, 'policy') })),
  digest: (file) => out(digestBytes(fs.readFileSync(file))),

  // Local signer only: bind the operator key (the isolated signer is set up by its installer).
  'set-operator': (id) => out(setOperator(new Home(), id)),
  'sim-mint': async (address, amount) => {
    const c = await signer();
    if (c.mode !== 'local') throw Object.assign(new Error('sim-mint needs a local signer'), { code: 'LOCAL_ONLY' });
    c.adapters[0].mint(address, 'native', amount);
    out({ minted: amount, address });
  },

  // Operator commands. Run them where the operator key lives, never in the agent's account.
  'operator-keygen': (file) => {
    const key = generateKey();
    fs.writeFileSync(file, key.seed.toString('hex'), { mode: 0o600, flag: 'wx' });
    out({ operator: key.id });
  },
  /** Reviews an agent's mandate request (operatorRequest file) and signs it, or the default template. */
  // The limits always come from the operator's default template; the agent's draft is only shown.
  'operator-sign': async (keyFile, requestFile, flag) => {
    const req = readDoc(requestFile, 'operatorRequest');
    const { doc } = parse('aezero/operator-request', req);
    if (doc.kind !== 'mandate' || !verifyDoc(req, doc.agent)) throw Object.assign(new Error('not a mandate request signed by its agent'), { code: 'INVALID_REQUEST' });
    const fields = defaultMandate({ agent: doc.agent, wallets: doc.wallets });
    process.stderr.write(`${describeMandate(fields)}\n`);
    if (flag !== '--yes' && !(await confirm('Sign this mandate? [y/N] '))) throw Object.assign(new Error('not signed'), { code: 'CANCELLED' });
    out(createPolicy(operatorKey(keyFile), fields));
  },
  'operator-policy': (keyFile, fieldsFile) => out(createPolicy(operatorKey(keyFile), readJson(fieldsFile))),
  /** Approves one payment: takes a `pay` result, an operator request of kind approval, or an intent. */
  'operator-approve': async (keyFile, file, minutesOrFlag = '10', flag) => {
    const minutes = minutesOrFlag === '--yes' ? '10' : minutesOrFlag;
    const v = readJson(file);
    const request = v?.type === 'aezero/operator-request' ? v : v?.operatorRequest;
    const intent = request ? request.intent : (v?.type === 'aezero/intent' ? v : v?.intent);
    if (request && (parse('aezero/operator-request', request).doc.kind !== 'approval' || !verifyDoc(request, request.agent) || request.agent !== intent?.agent)) {
      throw Object.assign(new Error('not an approval request signed by its agent'), { code: 'INVALID_REQUEST' });
    }
    const { doc } = parse('aezero/intent', intent);
    if (!verifyDoc(intent, doc.agent)) throw Object.assign(new Error('intent not signed by its agent'), { code: 'INVALID_INTENT' });
    process.stderr.write(`\nAgent ${doc.agent}\nPay ${doc.amount} of ${doc.asset}\non ${doc.network}\nto ${doc.payTo}\n${request ? `reasons: ${request.reasons.join(', ')}\n` : ''}\n`);
    if (minutesOrFlag !== '--yes' && flag !== '--yes' && !(await confirm('Approve this one payment? [y/N] '))) throw Object.assign(new Error('not approved'), { code: 'CANCELLED' });
    out(createApproval(operatorKey(keyFile), intent, { expires: Date.now() + Number(minutes) * 60000 }));
  },
};

/** Asks on the terminal itself, not on stdin, so that piped input cannot answer for the operator. */
async function confirm(question) {
  let fd;
  try { fd = fs.openSync('/dev/tty', 'r+'); } catch { return false; }
  try {
    fs.writeSync(fd, question);
    const buf = Buffer.alloc(16);
    const n = fs.readSync(fd, buf, 0, 16, null);
    return /^y(es)?$/i.test(buf.subarray(0, n).toString('utf8').trim());
  } finally { fs.closeSync(fd); }
}

const USAGE = `usage: aezero <command> [args]

Agent (through the signer):
  authority                         identity, mandate, remaining limits, isolation (start here)
  init                              create the identity (local signer only; an installed signer has one)
  wallet <network>                  create a wallet, for example: wallet aezsim:testnet
  show | info | balance [network]   identity | signer mode and networks | balances
  prepare <terms.json>              what the signer would decide, paying nothing
  pay <terms.json> [<result.json> <approval.json>]
                                    pay; after approval-required, pass the saved result and the approval
  status <terms digest> [reconcile] ledger status of a payment; reconcile interrupted ones
  mandate-request [draft.json]      a signed request for a mandate (draft: networks, limits, payees)
  mandate-install <mandate.json>    install a mandate the operator signed
  request <amount> [memo] [network] create payment terms to be paid
  verify <receipt.json>             verify a received payment on the network
  mcp                               serve the same operations over MCP (stdio)

Every command prints JSON; a result file can be passed on as it is.

Operator (never in the agent's account):
  operator-keygen <key file>        operator-sign <key> <request.json>
  operator-approve <key> <result or request.json> [minutes] [--yes]
  set-operator <id> | sim-mint <address> <amount>   (local signer, test only)
`;

if (!commands[command]) {
  process.stderr.write(USAGE);
  process.exit(2);
}
try {
  await commands[command](...args);
} catch (err) {
  process.stderr.write(`${err.code ?? 'ERROR'}: ${err.message}\n`);
  process.exit(1);
}
