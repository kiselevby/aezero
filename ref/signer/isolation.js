/**
 * Observable checks of signer isolation (SPEC §3.6), run by the isolated signer at every start.
 *
 * Result:
 *   { isolation: 'verified', reasons: [] }      every check passed
 *   { isolation: 'unverified', reasons: [...] } runs, but mainnet is refused (for example the
 *                                               caller is an administrator and could become anyone)
 *   { isolation: 'insecure', reasons: [...] }   state or code is reachable by the caller: refuse everything
 *
 * `sys` is injectable for tests: { uid, stat(path) -> { uid, mode, isDirectory() }, readdir(path),
 * groupsOf(uid) -> [names] }.
 */
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const ADMIN_GROUPS = new Set(['admin', 'wheel', 'sudo', 'root']);

export const systemProbe = {
  uid: () => process.getuid(),
  stat: (p) => fs.statSync(p),
  readdir: (p) => fs.readdirSync(p),
  groupsOf: (uid) => execFileSync('/usr/bin/id', ['-Gn', String(uid)], { encoding: 'utf8', env: {} }).trim().split(/\s+/),
};

/** `p` and every parent directory up to `/`. */
function withParents(p) {
  const out = [];
  let cur = path.resolve(p);
  for (;;) {
    out.push(cur);
    const up = path.dirname(cur);
    if (up === cur) return out;
    cur = up;
  }
}

/** Every file and directory under `dir`, `dir` included. */
function tree(sys, dir, out = []) {
  out.push(dir);
  if (sys.stat(dir).isDirectory()) for (const name of sys.readdir(dir)) tree(sys, path.join(dir, name), out);
  return out;
}

/**
 * `code`: paths that hold code or protected configuration (each checked with its parents; a
 * directory is checked recursively). `state`: the signer's state directory.
 * `callerUid`: the account that asked (set by sudo, not by the caller).
 */
export function checkIsolation({ code, state, callerUid, sys = systemProbe }) {
  const insecure = [];
  const unverified = [];
  const me = sys.uid();
  const caller = Number(callerUid);
  if (!Number.isSafeInteger(caller) || caller < 0 || String(callerUid).trim() === '') insecure.push('UNKNOWN_CALLER');
  if (me === 0) insecure.push('SIGNER_IS_ROOT');
  if (caller === me) insecure.push('CALLER_IS_SIGNER');
  if (caller === 0) insecure.push('CALLER_IS_ROOT');

  // State: owned by the signer and closed to everyone else.
  try {
    const st = sys.stat(state);
    if (st.uid !== me || (st.mode & 0o077) !== 0) insecure.push('STATE_NOT_PRIVATE');
  } catch { insecure.push('STATE_MISSING'); }

  // Code and configuration: owned by root and writable by no one else (I3).
  const seen = new Set();
  for (const root of code) {
    let paths;
    try { paths = [...withParents(path.dirname(root)), ...tree(sys, root)]; } catch { insecure.push('CODE_MISSING'); continue; }
    for (const p of paths) {
      if (seen.has(p)) continue;
      seen.add(p);
      let st;
      try { st = sys.stat(p); } catch { insecure.push('CODE_MISSING'); continue; }
      // A sticky world-writable directory (such as /tmp) is not on these paths by design.
      if (st.uid !== 0 || (st.mode & 0o022) !== 0) { insecure.push('CODE_WRITABLE'); break; }
    }
  }

  // An administrator can become any account, including the signer's (residual risk, SPEC §3.6).
  if (!insecure.length) {
    try {
      if (sys.groupsOf(caller).some((g) => ADMIN_GROUPS.has(g))) unverified.push('CALLER_IS_ADMIN');
    } catch { unverified.push('CALLER_GROUPS_UNKNOWN'); }
  }

  if (insecure.length) return { isolation: 'insecure', reasons: [...new Set(insecure)] };
  if (unverified.length) return { isolation: 'unverified', reasons: unverified };
  return { isolation: 'verified', reasons: [] };
}
