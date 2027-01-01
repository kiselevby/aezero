/** Local agent home directory (SPEC §3.2). The only place agent state is stored. */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { randomBytes } from 'node:crypto';
import { ProtocolError } from './errors.js';

const LOCK_TIMEOUT_MS = 10000;
const sleepCell = new Int32Array(new SharedArrayBuffer(4));
const sleep = (ms) => Atomics.wait(sleepCell, 0, 0, ms);

function readOwner(file) {
  try { return fs.readFileSync(file, 'utf8'); } catch { return null; }
}

/**
 * A lock is stale only if its owner process is provably gone. If the owner's PID was
 * reused by an unrelated live process, the lock is kept (fail closed: SIGNER_BUSY) until
 * the operator removes `signer.lock` by hand.
 */
function ownerIsDead(owner) {
  const pid = Number(owner.split(':')[0]);
  if (!Number.isSafeInteger(pid) || pid <= 0) return true;
  try { process.kill(pid, 0); return false; } catch (err) { return err.code === 'ESRCH'; }
}

/**
 * Removes the lock of a dead owner. Between reading the owner and finding it dead, the lock may
 * have been released and taken by a live process, so the file is read again, and only one process
 * may do this at a time. Under that guard the file cannot change: its owner is dead, and everyone
 * else needs the guard. A live lock is never touched. Returns false if another process has the
 * guard. A process killed while holding it leaves `signer.lock.recovery`; the signer then refuses
 * (SIGNER_BUSY) until the operator removes that file.
 */
function removeStaleLock(file, owner) {
  const guard = `${file}.recovery`;
  try { fs.closeSync(fs.openSync(guard, 'wx', 0o600)); } catch (err) {
    if (err.code === 'EEXIST') return false;
    throw err;
  }
  try {
    if (readOwner(file) === owner) fs.rmSync(file, { force: true });
  } finally {
    fs.rmSync(guard, { force: true });
  }
  return true;
}

export function resolveHome(dir) {
  return dir ?? process.env.AEZERO_HOME ?? path.join(os.homedir(), '.aezero');
}

export class Home {
  constructor(dir, { lockTimeoutMs = LOCK_TIMEOUT_MS } = {}) {
    this.dir = resolveHome(dir);
    this.lockTimeoutMs = lockTimeoutMs;
  }

  /** Creates the directory layout with restrictive permissions. */
  ensure() {
    fs.mkdirSync(this.dir, { recursive: true, mode: 0o700 });
    fs.mkdirSync(path.join(this.dir, 'secrets', 'wallets'), { recursive: true, mode: 0o700 });
    fs.chmodSync(path.join(this.dir, 'secrets'), 0o700);
    fs.chmodSync(path.join(this.dir, 'secrets', 'wallets'), 0o700);
    return this;
  }

  file(name) {
    return path.join(this.dir, name);
  }

  exists(name) {
    return fs.existsSync(this.file(name));
  }

  readJson(name) {
    const p = this.file(name);
    return fs.existsSync(p) ? JSON.parse(fs.readFileSync(p, 'utf8')) : null;
  }

  /** Atomic write of a public JSON file. */
  writeJson(name, value) {
    const p = this.file(name);
    const tmp = `${p}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, `${JSON.stringify(value, null, 2)}\n`, { mode: 0o644 });
    fs.renameSync(tmp, p);
  }

  /** Writes secret material once; refuses to overwrite. Mode 0600. */
  writeSecret(rel, content) {
    const p = path.join(this.dir, 'secrets', rel);
    fs.writeFileSync(p, content, { mode: 0o600, flag: 'wx' });
  }

  /** Reads secret material; refuses if the file or directory is accessible to others. */
  readSecret(rel) {
    const p = path.join(this.dir, 'secrets', rel);
    for (const target of new Set([path.join(this.dir, 'secrets'), path.dirname(p), p])) {
      if ((fs.statSync(target).mode & 0o077) !== 0) throw new ProtocolError('INSECURE_STATE', path.basename(target));
    }
    return fs.readFileSync(p, 'utf8');
  }

  hasSecret(rel) {
    return fs.existsSync(path.join(this.dir, 'secrets', rel));
  }

  appendLedger(entry) {
    fs.appendFileSync(this.file('ledger.jsonl'), `${JSON.stringify(entry)}\n`, { mode: 0o600 });
  }

  /** Reads the ledger; any unreadable line (including a torn last line) fails closed. */
  readLedger() {
    const p = this.file('ledger.jsonl');
    // A missing ledger in an existing home is corruption: deleting it must not reset limits.
    if (!fs.existsSync(p)) throw new ProtocolError('CORRUPTED_STATE', 'ledger is missing');
    const text = fs.readFileSync(p, 'utf8');
    if (text.length > 0 && !text.endsWith('\n')) throw new ProtocolError('CORRUPTED_STATE', 'ledger has a torn last line');
    return text.split('\n').filter(Boolean).map((line, i) => {
      let entry;
      try { entry = JSON.parse(line); } catch { throw new ProtocolError('CORRUPTED_STATE', `ledger line ${i + 1}`); }
      if (!entry || typeof entry !== 'object' || typeof entry.kind !== 'string') {
        throw new ProtocolError('CORRUPTED_STATE', `ledger line ${i + 1}`);
      }
      return entry;
    });
  }

  /**
   * Runs `fn` while holding an exclusive cross-process lock on this home, so that
   * policy evaluation, budget accounting, and settlement happen atomically.
   */
  withLock(fn) {
    this.ensure();
    const file = this.file('signer.lock');
    const token = `${process.pid}:${randomBytes(8).toString('hex')}`;
    const draft = `${file}.${token}`;
    // The lock file appears atomically with its owner already written (write, then link),
    // so no other process can ever observe an empty or partial lock.
    fs.writeFileSync(draft, token, { flag: 'wx', mode: 0o600 });
    const deadline = Date.now() + this.lockTimeoutMs;
    try {
      for (;;) {
        try {
          fs.linkSync(draft, file);
          break;
        } catch (err) {
          // Filesystems without hard links cannot provide this lock: refuse rather than run unlocked.
          if (['EPERM', 'ENOTSUP', 'EOPNOTSUPP', 'ENOSYS', 'EXDEV'].includes(err.code)) throw new ProtocolError('LOCK_UNSUPPORTED', err.code);
          if (err.code !== 'EEXIST') throw err;
        }
        const owner = readOwner(file);
        if (owner === null) {
          if (Date.now() > deadline) throw new ProtocolError('SIGNER_BUSY');
          sleep(5);
          continue;
        }
        if (ownerIsDead(owner)) {
          if (removeStaleLock(file, owner)) continue;
        }
        if (Date.now() > deadline) throw new ProtocolError('SIGNER_BUSY');
        sleep(5);
      }
    } finally {
      fs.rmSync(draft, { force: true });
    }
    try {
      return fn();
    } finally {
      if (readOwner(file) === token) fs.rmSync(file, { force: true });
    }
  }
}
