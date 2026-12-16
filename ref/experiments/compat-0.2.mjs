// Development only: a home created by the published 0.2.0-beta.0 CLI, then used by this version.
// Usage: git archive v0.2.0-beta.0 ref | tar -x -C <dir>; node experiments/compat-0.2.mjs <dir> src/cli.js
// Local signer and aezsim:testnet only; writes only inside <dir>.
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
const S = process.argv[2], OLD = `${S}/ref/src/cli.js`, NEW = process.argv[3];
const run = (cli, who, args, extra = {}) => {
  try { return JSON.parse(execFileSync('node', [cli, ...args], { cwd: S, env: { PATH: process.env.PATH, AEZERO_HOME: `${S}/${who}`, AEZERO_SIM_STATE: `${S}/net.json`, AEZERO_SIGNER: 'local', ...extra }, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] })); }
  catch (e) { return { error: (e.stdout || e.stderr || e.message).toString().slice(0, 300) }; }
};
const w = (f, v) => fs.writeFileSync(`${S}/${f}`, JSON.stringify(v));
run(OLD, 'agent', ['init']); const wal = run(OLD, 'agent', ['wallet']);
run(OLD, 'payee', ['init']); run(OLD, 'payee', ['wallet']);
const op = run(OLD, 'x', ['operator-keygen', `${S}/op.key`]);
const opId = op.operator ?? op.id; run(OLD, 'agent', ['set-operator', opId]);
const show = run(OLD, 'agent', ['show']); const id = show.identity?.id ?? show.id;
w('f.json', { agent: id, issued: '2026-12-01T00:00:00Z', expires: '2027-06-01T00:00:00Z', mainnet: false, networks: ['aezsim:testnet'], limits: [{ network: 'aezsim:testnet', asset: 'native', maxPerPayment: '500', maxPerPeriod: '1000', periodSeconds: 86400 }], payees: ['*'] });
fs.writeFileSync(`${S}/agent/policy.json`, JSON.stringify(run(OLD, 'x', ['operator-policy', `${S}/op.key`, `${S}/f.json`])));
const addr = wal.wallet?.address ?? wal.address ?? JSON.stringify(wal);
run(OLD, 'agent', ['sim-mint', addr, '5000']);
w('t1.json', run(OLD, 'payee', ['request', '400', 'old']));
const r1 = run(OLD, 'agent', ['pay', `${S}/t1.json`]); console.log('0.2 pay:', r1.status ?? r1.error);
w('rc1.json', r1.receipt);
const a = run(NEW, 'agent', ['authority']); console.log('0.3 authority:', a.status ?? a.error, 'canSpend', a.canSpend, JSON.stringify(a.mandate?.limits ?? a.reasons));
w('t2.json', run(NEW, 'payee', ['request', '400', 'new'])); const r2 = run(NEW, 'agent', ['pay', `${S}/t2.json`]); console.log('0.3 pay within remaining:', r2.status, r2.reasons ?? '');
w('t3.json', run(NEW, 'payee', ['request', '400', 'over'])); const r3 = run(NEW, 'agent', ['pay', `${S}/t3.json`]); console.log('0.3 pay beyond period limit:', r3.status, r3.reasons ?? '');
const r4 = run(NEW, 'agent', ['pay', `${S}/t1.json`]); console.log('0.3 pay 0.2 terms again:', r4.status, r4.reasons ?? r4.error ?? '');
const v = run(NEW, 'payee', ['verify', `${S}/rc1.json`]); console.log('0.3 payee verifies 0.2 receipt again:', v.ok, v.code ?? v.error ?? '');
w('rc2.json', r2.receipt); const v3 = run(OLD, 'payee', ['verify', `${S}/rc2.json`]); console.log('0.2 payee verifies 0.3 receipt:', v3.ok, v3.code ?? v3.error ?? '');
