/**
 * Operator commands for an isolated signer: `sudo aezero-operator <command>`. They need root
 * (the operator's password), so an agent without it cannot run them. The operator key never
 * leaves its root-only file.
 *
 *   status                      identity, wallets, isolation, and what remains of each limit
 *   mandate [days]              sign the default test-network mandate and install it
 *   approve <operator-request>  approve one payment (prints the approval for the agent)
 *   sim-mint <amount>           test faucet: credit the signer's simulated-network wallet
 */
import fs from 'node:fs';
import { keyFromSeed, createPolicy, createApproval, parse, verifyDoc } from '../src/index.js';
import { defaultMandate, describeMandate } from './mandate.js';
import { OPERATOR_KEY, requireRoot, runAsSigner, confirm, fail } from './host.js';

const out = (v) => process.stdout.write(`${JSON.stringify(v, null, 2)}\n`);
const operatorKey = () => keyFromSeed(Buffer.from(fs.readFileSync(OPERATOR_KEY, 'utf8').trim(), 'hex'));

/** Shows the default mandate, asks, signs, installs. Returns the policy or null. */
export function signDefaultMandate({ days = 30, yes = false } = {}) {
  const { identity } = runAsSigner({ op: 'status' });
  const fields = defaultMandate({ agent: identity.id, wallets: identity.wallets, days });
  process.stderr.write(`\nMandate for your agent:\n${describeMandate(fields)}\n\n`);
  if (!yes && !confirm('Sign this mandate? [y/N] ')) return null;
  const policy = createPolicy(operatorKey(), fields);
  const r = runAsSigner({ op: 'install-mandate', policy });
  if (r.result.status !== 'ok') throw fail(r.result.reasons?.[0] ?? 'NOT_INSTALLED');
  return policy;
}

const commands = {
  status: () => out(runAsSigner({ op: 'status' })),
  mandate: (days = '30') => {
    const policy = signDefaultMandate({ days: Number(days) });
    out(policy ? { installed: true, expires: policy.expires } : { installed: false });
  },
  'sim-mint': (amount) => out(runAsSigner({ op: 'sim-mint', amount })),
  approve: (file) => {
    const doc = JSON.parse(fs.readFileSync(file, 'utf8'));
    const request = doc.type === 'aezero/operator-request' ? doc : null;
    const intent = request ? request.intent : doc;
    if (request && (parse('aezero/operator-request', request).doc.kind !== 'approval' || !verifyDoc(request, request.agent))) throw fail('INVALID_REQUEST');
    parse('aezero/intent', intent);
    process.stderr.write(`\nPay ${intent.amount} of ${intent.asset}\non ${intent.network}\nto ${intent.payTo}\n${request ? `reasons: ${request.reasons.join(', ')}\n` : ''}\n`);
    if (!confirm('Approve this one payment? [y/N] ')) return out({ approved: false });
    return out(createApproval(operatorKey(), intent, { expires: Date.now() + 10 * 60000 }));
  },
};

const isMain = process.argv[1] && fs.realpathSync(process.argv[1]) === fs.realpathSync(new URL(import.meta.url).pathname);
if (isMain) {
  const [command, ...args] = process.argv.slice(2);
  try {
    requireRoot();
    if (!commands[command]) throw fail('USAGE', `usage: sudo aezero-operator <${Object.keys(commands).join('|')}>`);
    commands[command](...args);
  } catch (err) {
    process.stderr.write(`${err.code ?? 'ERROR'}: ${err.message}\n`);
    process.exit(1);
  }
}
