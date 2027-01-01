/**
 * Host-side helpers for installing and operating an isolated signer (run as root by the
 * operator). Paths and accounts in one place.
 *
 * Layout (root-owned code, signer-owned state, root-only operator key):
 *   /usr/local/aezero-signer/            code and configuration, root:0755 (I3)
 *     app/                               this package's src, signer, net, ext, pinned libraries
 *     bin/node                           a root-owned node (hard link or copy)
 *     bin/aezero-signer                  the only command the agent may run, as the signer account
 *     bin/aezero-operator                operator commands (sudo, with the operator's password)
 *     config.json                        account, state path, networks and endpoints (I2)
 *   <state>/                             signer account, 0700: identity, wallets, mandate, ledger
 *   <operator>/operator.key              root, 0600: the operator key (I7)
 */
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync, execFileSync } from 'node:child_process';

export const PREFIX = '/usr/local/aezero-signer';
export const ACCOUNT = '_aezero';
export const STATE = process.platform === 'darwin' ? '/var/db/aezero-signer' : '/var/lib/aezero-signer';
export const OPERATOR_DIR = process.platform === 'darwin' ? '/var/db/aezero-operator' : '/var/lib/aezero-operator';
export const OPERATOR_KEY = path.join(OPERATOR_DIR, 'operator.key');
export const SUDOERS = '/etc/sudoers.d/aezero-signer';

export const fail = (code, message) => Object.assign(new Error(message ?? code), { code });

export function requireRoot() {
  if (process.getuid() !== 0) throw fail('NOT_ROOT', 'run this with sudo');
}

/** uid and gid of an account, or null. */
export function accountIds(name) {
  try {
    const uid = Number(execFileSync('/usr/bin/id', ['-u', name], { encoding: 'utf8', env: {} }).trim());
    const gid = Number(execFileSync('/usr/bin/id', ['-g', name], { encoding: 'utf8', env: {} }).trim());
    return { uid, gid };
  } catch { return null; }
}

export function readConfig(prefix = PREFIX) {
  return JSON.parse(fs.readFileSync(path.join(prefix, 'config.json'), 'utf8'));
}

/**
 * The directory of a library this package depends on. npm puts it inside the package (global
 * installation) or beside it (project-local installation); this looks where Node looks.
 */
export function libraryDir(packageDir, name) {
  for (let dir = path.resolve(packageDir); ; dir = path.dirname(dir)) {
    const candidate = path.join(dir, 'node_modules', name);
    if (fs.existsSync(path.join(candidate, 'package.json'))) return candidate;
    if (dir === path.dirname(dir)) throw fail('MISSING_LIBRARY', `${name} not found; install the package with npm first`);
  }
}

/** Runs one setup step (signer/setup.js) as the signer account. */
export function runAsSigner(command, prefix = PREFIX) {
  const config = readConfig(prefix);
  const ids = accountIds(config.user);
  if (!ids) throw fail('NO_ACCOUNT', config.user);
  const r = spawnSync(path.join(prefix, 'bin', 'node'), [path.join(prefix, 'app', 'signer', 'setup.js')], {
    input: JSON.stringify(command), encoding: 'utf8', uid: ids.uid, gid: ids.gid, env: { PATH: '/usr/bin:/bin' }, cwd: '/',
  });
  let parsed;
  try { parsed = JSON.parse(r.stdout); } catch { throw fail('SETUP_FAILED', r.stderr?.slice(0, 2000) || 'no output'); }
  if (!parsed.ok) throw fail(parsed.error?.code ?? 'SETUP_FAILED', parsed.error?.message);
  return parsed;
}

/** Asks on the terminal itself, so that piped input cannot answer for the operator. */
export function confirm(question) {
  let fd;
  try { fd = fs.openSync('/dev/tty', 'r+'); } catch { return false; }
  try {
    fs.writeSync(fd, question);
    const buf = Buffer.alloc(16);
    const n = fs.readSync(fd, buf, 0, 16, null);
    return /^y(es)?$/i.test(buf.subarray(0, n).toString('utf8').trim());
  } finally { fs.closeSync(fd); }
}
