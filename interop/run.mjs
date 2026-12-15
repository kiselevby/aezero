// Interoperability harness: the Node.js reference implementation (library) against another
// implementation's CLI, on one shared aezsim:testnet state.
// Usage: node interop/run.mjs python | swift   (build the Swift CLI first: swift build -c release)
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
const ROOT = new URL('..', import.meta.url).pathname;
const REF = `${ROOT}ref/src`;
const { Home, createIdentity, setOperator, generateKey, keyFromSeed, createPolicy, createApproval, Signer, Payee, verifyDoc, digest, parse } = await import(`${REF}/index.js`);
const { createSimLedger, SIM_NETWORK } = await import(`${REF}/adapters/sim-ledger.js`);

const which = process.argv[2] ?? 'python';
const IMPL = which === 'swift' ? `${ROOT}implementations/swift` : `${ROOT}implementations/python`;
const COMMAND = which === 'swift' ? [`${IMPL}/.build/release/aezero`] : ['python3', 'aezero_cli.py'];
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aezero-interop-'));
const state = path.join(dir, 'network.json');
const adapters = [createSimLedger({ statePath: state })];
const NOW = '2026-01-10T00:00:00Z';
const now = () => new Date(NOW);
const results = [];
const check = (name, cond, detail) => { results.push({ name, pass: Boolean(cond), detail }); };
const file = (name, obj) => { const p = path.join(dir, name); fs.writeFileSync(p, JSON.stringify(obj)); return p; };
function py(...args) {
  const r = spawnSync(COMMAND[0], [...COMMAND.slice(1), ...args, '--now', NOW], { cwd: IMPL, encoding: 'utf8' });
  try { return JSON.parse(r.stdout); } catch { return { cliError: r.stdout + r.stderr, status: r.status }; }
}
const policyFields = (agent) => ({
  agent, issued: '2026-01-01T00:00:00Z', expires: '2026-12-31T00:00:00Z', mainnet: false, networks: [SIM_NETWORK],
  limits: [{ network: SIM_NETWORK, asset: 'native', maxPerPayment: '500', maxPerPeriod: '2000', periodSeconds: 86400, approvalAbove: '300' }],
  payees: ['*'],
});

// Node participant (buyer and seller roles).
const nodeHome = new Home(path.join(dir, 'node'));
const nodeOperator = generateKey();
const nodeId = createIdentity(nodeHome, { now: now() });
setOperator(nodeHome, nodeOperator.id);
const nodeSigner = new Signer({ home: nodeHome, adapters, now });
const nodePayee = new Payee({ home: nodeHome, adapters, now });
const nodeWallet = nodeSigner.createWallet(SIM_NETWORK);
adapters[0].mint(nodeWallet.address, 'native', '5000');

// Python participant.
const pyHome = path.join(dir, 'py');
const pyIdentity = py('init', '--home', pyHome);
check('py identity verifies in Node', verifyDoc(pyIdentity, pyIdentity.id) && parse('aezero/identity', pyIdentity), pyIdentity);
const pyWallet = py('wallet', '--home', pyHome, '--state', state);
check('py wallet address follows Appendix A format', /^aezsim1[0-9a-f]{40}$/.test(pyWallet.address ?? ''), pyWallet);
const pyOpKey = path.join(dir, 'py-operator.key');
const pyOp = py('operator-keygen', '--out', pyOpKey);
py('set-operator', '--home', pyHome, '--operator', pyOp.operator);
const pyPolicy = py('operator-policy', '--key', pyOpKey, '--fields', file('pyfields.json', policyFields(pyIdentity.id)));
check('py-signed policy verifies in Node', verifyDoc(pyPolicy, pyOp.operator), pyPolicy);
py('install-policy', '--home', pyHome, '--policy', file('pypolicy.json', pyPolicy));
py('mint', '--state', state, '--address', pyWallet.address, '--amount', '5000');

// 1. Python pays, Node verifies.
const req1 = nodePayee.request({ network: SIM_NETWORK, amount: '120', memo: 'node sells' });
const paid1 = py('pay', '--home', pyHome, '--state', state, '--request', file('req1.json', req1));
check('py pays a Node request', paid1.status === 'paid', paid1);
const v1 = nodePayee.verifyReceipt(paid1.receipt);
check('Node verifies the py receipt against the shared network', v1.ok, v1);
check('Node rejects a replay of the py receipt', nodePayee.verifyReceipt(paid1.receipt).code === 'REPLAY');

// 1b. Python pays a whole 402 body.
const req1b = nodePayee.request({ network: SIM_NETWORK, amount: '10' });
const paid1b = py('pay', '--home', pyHome, '--state', state, '--request', file('body.json', { extensions: { aezero: { protocol: 'aezero/1', request: req1b } }, other: 'ignored' }));
check('py pays from a raw 402 body', paid1b.status === 'paid' && nodePayee.verifyReceipt(paid1b.receipt).ok, paid1b);

// 2. Node pays, Python verifies.
nodeHome.writeJson('policy.json', createPolicy(nodeOperator, policyFields(nodeId.id)));
const req2 = py('request', '--home', pyHome, '--amount', '200', '--ttl', '600', '--memo', 'py sells');
check('py request verifies in Node', verifyDoc(req2, req2.payee), req2);
const paid2 = nodeSigner.pay(req2);
check('Node pays a py request', paid2.status === 'paid', paid2);
const v2 = py('verify', '--home', pyHome, '--state', state, '--receipt', file('rcpt2.json', paid2.receipt));
check('py verifies the Node receipt', v2.ok === true, v2);
const v2b = py('verify', '--home', pyHome, '--state', state, '--receipt', file('rcpt2.json', paid2.receipt));
check('py rejects a replay', v2b.ok === false, v2b);

if (which !== 'swift') { // the Swift implementation does not consume approvals
// 3. Approval across implementations: Node agent, py operator tool signs the approval.
const node2Home = new Home(path.join(dir, 'node2'));
const n2 = createIdentity(node2Home, { now: now() });
setOperator(node2Home, pyOp.operator);
const n2Signer = new Signer({ home: node2Home, adapters, now });
const n2Wallet = n2Signer.createWallet(SIM_NETWORK);
adapters[0].mint(n2Wallet.address, 'native', '1000');
const n2Policy = py('operator-policy', '--key', pyOpKey, '--fields', file('n2fields.json', policyFields(n2.id)));
node2Home.writeJson('policy.json', n2Policy);
const req3 = py('request', '--home', pyHome, '--amount', '400', '--ttl', '600');
const ask = n2Signer.pay(req3);
check('Node agent under a py-signed policy needs approval above threshold', ask.status === 'approval-required', ask);
const approval = py('operator-approve', '--key', pyOpKey, '--intent', file('intent3.json', ask.approvalRequest?.intent), '--expires', '2026-01-10T00:10:00Z');
const paid3 = n2Signer.pay(req3, { intent: ask.approvalRequest?.intent, approval });
check('py-signed approval authorizes the Node payment', paid3.status === 'paid', paid3);
check('py verifies it', py('verify', '--home', pyHome, '--state', state, '--receipt', file('rcpt3.json', paid3.receipt)).ok === true);

}

// 4. Forgeries across implementations.
const attacker = generateKey();
const forged = { ...paid2.receipt, payer: attacker.id };
check('py rejects a receipt with a forged signature', py('verify', '--home', pyHome, '--state', state, '--receipt', file('forged.json', forged)).ok === false);
const req5 = py('request', '--home', pyHome, '--amount', '50', '--ttl', '600');
const tampered = { ...req5, payTo: nodeWallet.address };
const t5 = py('pay', '--home', pyHome, '--state', state, '--request', file('tampered.json', tampered));
check('py refuses a request whose payee signature no longer matches', t5.status === 'refused', t5);
const n5 = nodeSigner.pay(tampered);
check('Node refuses the same tampered request', n5.status === 'refused', n5);

// 5. Digests agree.
check('both sides compute the same request digest', paid1.receipt?.request === digest(req1));

const passed = results.filter((r) => r.pass).length;
process.stdout.write(`${JSON.stringify({ implementation: which, passed, total: results.length, failures: results.filter((r) => !r.pass) }, null, 2)}\n`);
