/**
 * How an agent reaches its signer. Two transports, one interface: `call(op, args)` returns
 * the operation's result or throws a `ServiceError`.
 *
 * - account: an isolated signer installed by its operator (`aezero-signer-install`), running as
 *   its own operating-system account. Each call is `sudo -n -u <account> <launcher>`, allowed by
 *   a narrow sudoers rule. The agent cannot read its keys or state, or change its code.
 * - local: the signer runs inside the agent's own process, with state in AEZERO_HOME. Its
 *   isolation is unverified, so it refuses mainnet (SPEC §3.6). For tests and test networks.
 *
 * The transport is `account` when an isolated signer is installed, unless AEZERO_SIGNER=local.
 * Choosing `local` never reaches the isolated signer's wallets: it is a different identity.
 */
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { Home } from '../src/home.js';
import { createService, ServiceError } from './service.js';
import { adaptersFrom } from './adapters.js';

export const DEFAULT_PREFIX = '/usr/local/lib/aezero-signer';

function unwrap(r) {
  if (r?.ok === true) return r.result;
  const e = r?.error ?? {};
  const err = new ServiceError(typeof e.code === 'string' ? e.code : 'SIGNER_UNAVAILABLE', typeof e.message === 'string' ? e.message : undefined);
  if (Array.isArray(e.reasons)) err.reasons = e.reasons;
  throw err;
}

/** Settings of a local signer from the agent's environment (test networks only). */
export function localSettings(env, home) {
  const settings = { sim: { state: env.AEZERO_SIM_STATE ?? path.join(home.dir, 'sim-network.json') } };
  if (env.AEZERO_STELLAR_TESTNET === '1') settings.stellarTestnet = { horizon: env.AEZERO_STELLAR_HORIZON };
  if (env.AEZERO_BASE_SEPOLIA === '1') settings.baseSepolia = { rpc: env.AEZERO_BASE_RPC, maxFeeWei: env.AEZERO_BASE_MAX_FEE_WEI };
  return settings;
}

export async function connect({ env = process.env, prefix = env.AEZERO_SIGNER_PREFIX ?? DEFAULT_PREFIX, extraAdapters = [], now } = {}) {
  const launcher = path.join(prefix, 'bin', 'aezero-signer');
  const mode = env.AEZERO_SIGNER ?? (fs.existsSync(launcher) ? 'account' : 'local');
  if (mode === 'account') {
    let account;
    try { account = JSON.parse(fs.readFileSync(path.join(prefix, 'config.json'), 'utf8')).user; } catch { account = null; }
    if (typeof account !== 'string' || !/^[_a-z][-_a-z0-9]{0,31}$/.test(account)) throw new ServiceError('SIGNER_UNAVAILABLE', 'isolated signer configuration unreadable');
    return {
      mode,
      call(op, args = {}) {
        const r = spawnSync('/usr/bin/sudo', ['-n', '-u', account, launcher], {
          input: JSON.stringify({ op, args }), encoding: 'utf8', timeout: 300000, maxBuffer: 16 * 1024 * 1024,
        });
        let parsed = null;
        try { parsed = JSON.parse(r.stdout); } catch { parsed = null; }
        if (!parsed) throw new ServiceError('SIGNER_UNAVAILABLE', 'the isolated signer did not answer (is the sudoers rule installed?)');
        return unwrap(parsed);
      },
    };
  }
  if (mode !== 'local') throw new ServiceError('SIGNER_UNAVAILABLE', `unknown AEZERO_SIGNER: ${String(mode).slice(0, 32)}`);
  const home = new Home(env.AEZERO_HOME);
  const adapters = [...await adaptersFrom(localSettings(env, home)), ...extraAdapters];
  const service = await createService({ home, adapters, isolation: 'unverified', allowInit: true, ...(now ? { now } : {}) });
  return { mode, home, adapters, service, call: (op, args = {}) => unwrap(service.call(op, args)) };
}
