#!/usr/bin/env node
/**
 * Installs an isolated signer (SPEC §3.6) on macOS or Linux. Run once by the operator:
 *
 *   sudo node <package>/signer/install.js [--base-sepolia] [--base-rpc URL] [--sim-state PATH] [--yes]
 *
 * It creates a signer account, copies this package's code to a root-owned place, creates the
 * agent's identity and test-network wallets in the signer's private state, keeps the operator
 * key in a root-only file, lets the account that ran sudo call the signer and nothing else,
 * and asks the operator to sign the default test-network mandate.
 *
 * Installing is the one step that trusts this copy of the package: check it first.
 * Running it again updates the code and keeps the state, the mandate included: only
 * `aezero-operator mandate` replaces a mandate. Test networks only.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';
import { generateKey, keyFromSeed } from '../src/index.js';
import { PREFIX, ACCOUNT, STATE, OPERATOR_DIR, OPERATOR_KEY, SUDOERS, requireRoot, accountIds, runAsSigner, libraryDir, fail } from './host.js';
import { signDefaultMandate } from './operator.js';
import { describeKeptMandate } from './mandate.js';

const PACKAGE = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const LIBRARIES = ['@noble/curves', '@noble/hashes'];
const run = (cmd, args) => execFileSync(cmd, args, { encoding: 'utf8', env: { PATH: '/usr/bin:/bin:/usr/sbin:/sbin' } });
const say = (line) => process.stderr.write(`${line}\n`);

function options(argv) {
  const o = { baseSepolia: false, yes: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--base-sepolia') o.baseSepolia = true;
    else if (a === '--base-rpc') o.baseRpc = argv[++i];
    else if (a === '--sim-state') o.simState = argv[++i];
    else if (a === '--agent-user') o.agentUser = argv[++i];
    else if (a === '--yes') o.yes = true;
    else throw fail('USAGE', `unknown option ${a}`);
  }
  o.agentUser ??= process.env.SUDO_USER;
  if (!o.agentUser || o.agentUser === 'root' || !/^[a-z_][-a-z0-9_.]{0,31}$/i.test(o.agentUser)) throw fail('USAGE', 'run with sudo from the agent\'s account, or pass --agent-user NAME');
  if (o.baseRpc !== undefined && !/^https:\/\/[^\s"]{1,512}$/.test(o.baseRpc)) throw fail('USAGE', '--base-rpc must be an https URL');
  return o;
}

/** The signer account: no shell, no home, no password, hidden. */
function ensureAccount() {
  const existing = accountIds(ACCOUNT);
  if (existing) return existing;
  if (process.platform === 'darwin') {
    const used = new Set(run('/usr/bin/dscl', ['.', '-list', '/Users', 'UniqueID']).split('\n').map((l) => Number(l.trim().split(/\s+/)[1])));
    const usedG = new Set(run('/usr/bin/dscl', ['.', '-list', '/Groups', 'PrimaryGroupID']).split('\n').map((l) => Number(l.trim().split(/\s+/)[1])));
    let id = 400;
    while (used.has(id) || usedG.has(id)) id--;
    if (id < 300) throw fail('NO_FREE_ID');
    const g = `/Groups/${ACCOUNT}`;
    const u = `/Users/${ACCOUNT}`;
    run('/usr/bin/dscl', ['.', '-create', g]);
    run('/usr/bin/dscl', ['.', '-create', g, 'PrimaryGroupID', String(id)]);
    run('/usr/bin/dscl', ['.', '-create', g, 'Password', '*']);
    run('/usr/bin/dscl', ['.', '-create', u]);
    for (const [k, v] of [['UniqueID', id], ['PrimaryGroupID', id], ['UserShell', '/usr/bin/false'], ['NFSHomeDirectory', '/var/empty'], ['RealName', 'AEZERO signer'], ['Password', '*'], ['IsHidden', '1']]) {
      run('/usr/bin/dscl', ['.', '-create', u, k, String(v)]);
    }
  } else if (process.platform === 'linux') {
    run('/usr/sbin/useradd', ['--system', '--no-create-home', '--home-dir', '/nonexistent', '--shell', '/usr/sbin/nologin', '--user-group', ACCOUNT]);
  } else {
    throw fail('UNSUPPORTED_PLATFORM', `${process.platform}: run a local signer (test networks only)`);
  }
  const ids = accountIds(ACCOUNT);
  if (!ids) throw fail('NO_ACCOUNT');
  return ids;
}

/** Root-owned, read-only for everyone else. */
function seal(target) {
  const st = fs.lstatSync(target);
  fs.lchownSync(target, 0, 0);
  if (st.isSymbolicLink()) return;
  fs.chmodSync(target, st.isDirectory() ? 0o755 : (st.mode & 0o111 ? 0o755 : 0o644));
  if (st.isDirectory()) for (const name of fs.readdirSync(target)) seal(path.join(target, name));
}

function installCode(nodeBinary) {
  const libraries = LIBRARIES.map((name) => [name, libraryDir(PACKAGE, name)]);
  const parent = path.dirname(PREFIX);
  const ps = fs.statSync(parent);
  if (ps.uid !== 0 || (ps.mode & 0o022) !== 0) throw fail('UNSAFE_PREFIX', `${parent} must be owned by root and not writable by others`);
  fs.mkdirSync(path.join(PREFIX, 'bin'), { recursive: true, mode: 0o755 });
  const staging = path.join(PREFIX, `app.new.${process.pid}`);
  fs.rmSync(staging, { recursive: true, force: true });
  fs.mkdirSync(staging, { mode: 0o755 });
  for (const part of ['src', 'signer', 'net', 'ext', 'package.json', 'LICENSE']) {
    fs.cpSync(path.join(PACKAGE, part), path.join(staging, part), { recursive: true, dereference: true });
  }
  for (const [name, dir] of libraries) fs.cpSync(dir, path.join(staging, 'node_modules', name), { recursive: true, dereference: true });
  seal(staging);
  const app = path.join(PREFIX, 'app');
  const old = path.join(PREFIX, `app.old.${process.pid}`);
  if (fs.existsSync(app)) fs.renameSync(app, old);
  fs.renameSync(staging, app);
  fs.rmSync(old, { recursive: true, force: true });

  // A node the agent cannot replace: a hard link to a root-owned binary, else a copy.
  const node = path.join(PREFIX, 'bin', 'node');
  fs.rmSync(node, { force: true });
  const src = fs.realpathSync(nodeBinary);
  const st = fs.statSync(src);
  try {
    if (st.uid !== 0 || (st.mode & 0o022) !== 0) throw new Error('not root-owned');
    fs.linkSync(src, node);
  } catch {
    fs.copyFileSync(src, node);
  }
  fs.chownSync(node, 0, 0);
  fs.chmodSync(node, 0o755);

  const q = (s) => `'${s.replace(/'/g, "'\\''")}'`;
  const launcher = `#!/bin/sh\n# The only command the agent may run as ${ACCOUNT} (see ${SUDOERS}).\nexec /usr/bin/env -i AEZERO_CALLER_UID="$SUDO_UID" ${q(node)} --disable-proto=delete ${q(path.join(app, 'signer', 'main.js'))}\n`;
  const operator = `#!/bin/sh\n# Operator commands; run with sudo.\nexec /usr/bin/env -i PATH=/usr/bin:/bin ${q(node)} ${q(path.join(app, 'signer', 'operator.js'))} "$@"\n`;
  for (const [name, text] of [['aezero-signer', launcher], ['aezero-operator', operator]]) {
    const p = path.join(PREFIX, 'bin', name);
    fs.writeFileSync(`${p}.new`, text, { mode: 0o755 });
    fs.chownSync(`${p}.new`, 0, 0);
    fs.renameSync(`${p}.new`, p);
  }
  seal(path.join(PREFIX, 'bin'));
  fs.chmodSync(PREFIX, 0o755);
  fs.chownSync(PREFIX, 0, 0);
}

function writeConfig(o, ids) {
  const networks = { sim: { state: o.simState ?? path.join(STATE, 'sim-network.json') } };
  if (o.baseSepolia) networks.baseSepolia = { ...(o.baseRpc ? { rpc: o.baseRpc } : {}) };
  const config = { user: ACCOUNT, uid: ids.uid, state: STATE, networks };
  const p = path.join(PREFIX, 'config.json');
  fs.writeFileSync(`${p}.new`, `${JSON.stringify(config, null, 2)}\n`, { mode: 0o644 });
  fs.chownSync(`${p}.new`, 0, 0);
  fs.renameSync(`${p}.new`, p);
  return config;
}

function ensureState(ids) {
  fs.mkdirSync(STATE, { recursive: true, mode: 0o700 });
  fs.chownSync(STATE, ids.uid, ids.gid);
  fs.chmodSync(STATE, 0o700);
}

function ensureOperatorKey() {
  fs.mkdirSync(OPERATOR_DIR, { recursive: true, mode: 0o700 });
  fs.chownSync(OPERATOR_DIR, 0, 0);
  fs.chmodSync(OPERATOR_DIR, 0o700);
  if (!fs.existsSync(OPERATOR_KEY)) {
    fs.writeFileSync(OPERATOR_KEY, generateKey().seed.toString('hex'), { mode: 0o600, flag: 'wx' });
  }
  fs.chmodSync(OPERATOR_KEY, 0o600);
  return keyFromSeed(Buffer.from(fs.readFileSync(OPERATOR_KEY, 'utf8').trim(), 'hex')).id;
}

function writeSudoers(agentUser) {
  const rule = `# AEZERO: ${agentUser} may run the signer as ${ACCOUNT}, without arguments, and nothing else.\n`
    + `${agentUser} ALL=(${ACCOUNT}) NOPASSWD: ${path.join(PREFIX, 'bin', 'aezero-signer')} ""\n`;
  const draft = `${SUDOERS}.new`;
  fs.writeFileSync(draft, rule, { mode: 0o440 });
  fs.chownSync(draft, 0, 0);
  try { run('/usr/sbin/visudo', ['-cf', draft]); } catch (err) { fs.rmSync(draft, { force: true }); throw fail('SUDOERS_INVALID', err.message); }
  fs.renameSync(draft, SUDOERS);
}

function main() {
  requireRoot();
  const o = options(process.argv.slice(2));
  say('Installing the AEZERO isolated signer (test networks only).');
  const ids = ensureAccount();
  installCode(process.execPath);
  const config = writeConfig(o, ids);
  ensureState(ids);
  if (o.simState) {
    // A simulated network that other local parties (for example a test payee) can read but
    // only the signer writes, so that its record of transfers cannot be forged by the agent.
    fs.mkdirSync(path.dirname(o.simState), { recursive: true, mode: 0o755 });
    if (!fs.existsSync(o.simState)) fs.writeFileSync(o.simState, JSON.stringify({ balances: {}, txs: {} }));
    fs.chownSync(o.simState, ids.uid, ids.gid);
    fs.chmodSync(o.simState, 0o644);
  }
  const operator = ensureOperatorKey();
  const networks = ['aezsim:testnet', ...(o.baseSepolia ? ['eip155:84532'] : [])];
  const { identity } = runAsSigner({ op: 'init', operator, networks });
  writeSudoers(o.agentUser);
  say(`Signer account: ${ACCOUNT} (uid ${ids.uid}). Code: ${PREFIX}. State: ${config.state}.`);
  say(`Agent identity: ${identity.id}`);
  for (const w of identity.wallets) say(`Wallet on ${w.network}: ${w.address}`);
  // A mandate is the operator's decision: an update never replaces it, whatever the options.
  const kept = fs.existsSync(path.join(STATE, 'policy.json'));
  let active;
  if (kept) {
    const { policy } = runAsSigner({ op: 'status' }).authority;
    active = Boolean(policy);
    say(describeKeptMandate(policy, networks));
  } else {
    const policy = signDefaultMandate({ yes: o.yes });
    active = Boolean(policy);
    say(policy ? `Mandate installed, valid until ${policy.expires}.` : 'No mandate signed: the agent can receive but not spend. Later: sudo aezero-operator mandate');
  }
  say(`The agent (${o.agentUser}) now reaches the signer through sudo; it cannot read its keys or state.`);
  process.stdout.write(`${JSON.stringify({ installed: true, account: ACCOUNT, prefix: PREFIX, identity: identity.id, wallets: identity.wallets, mandate: active, mandateKept: kept }, null, 2)}\n`);
}

try {
  main();
} catch (err) {
  process.stderr.write(`${err.code ?? 'ERROR'}: ${err.message}\n`);
  process.exit(1);
}
