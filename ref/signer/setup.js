/**
 * Operator-only steps inside an isolated signer's state, run as the signer account by the
 * installer or `aezero-operator` (both run as root). The agent cannot start this: its sudoers
 * rule allows only the signer launcher. One JSON command on stdin, one JSON result on stdout.
 *
 *   { "op": "init", "operator": "aez:ed25519:...", "networks": [...] }  identity + wallets
 *   { "op": "install-mandate", "policy": { ... } }                    signed by the operator
 *   { "op": "status" }                                                identity and authority
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Home } from '../src/home.js';
import { createIdentity, loadIdentity } from '../src/identity.js';
import { Signer } from '../src/agent.js';
import { adaptersFrom } from './adapters.js';

const APP = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const config = JSON.parse(fs.readFileSync(path.join(path.dirname(APP), 'config.json'), 'utf8'));
const out = (v) => process.stdout.write(`${JSON.stringify(v)}\n`);

const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const home = new Home(config.state);
const adapters = await adaptersFrom(config.networks);
const signer = new Signer({ home, adapters });

try {
  if (input.op === 'init') {
    let identity;
    try { identity = loadIdentity(home); } catch { identity = createIdentity(home, { operator: input.operator }); }
    if (identity.operator !== input.operator) throw Object.assign(new Error('the existing identity has another operator'), { code: 'OPERATOR_MISMATCH' });
    for (const network of input.networks) {
      if (!signer.identity().wallets.some((w) => w.network === network)) signer.createWallet(network);
    }
    out({ ok: true, identity: signer.identity() });
  } else if (input.op === 'install-mandate') {
    out({ ok: true, result: signer.installMandate(input.policy) });
  } else if (input.op === 'status') {
    out({ ok: true, identity: signer.identity(), authority: signer.authority() });
  } else {
    out({ ok: false, error: { code: 'UNKNOWN_OPERATION' } });
  }
} catch (err) {
  out({ ok: false, error: { code: err.code ?? 'ERROR', message: err.message } });
}
