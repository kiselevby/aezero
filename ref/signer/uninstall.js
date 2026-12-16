#!/usr/bin/env node
/**
 * Removes an isolated signer's code and the agent's sudo rule:
 *
 *   sudo node <package>/signer/uninstall.js [--delete-state]
 *
 * The state (identity, wallet keys, mandate, ledger) and the operator key are kept, because
 * wallets may still hold funds. `--delete-state` also deletes them and the signer account:
 * any funds left in those wallets are then lost.
 */
import fs from 'node:fs';
import { execFileSync } from 'node:child_process';
import { PREFIX, ACCOUNT, STATE, OPERATOR_DIR, SUDOERS, requireRoot, accountIds, confirm } from './host.js';

const run = (cmd, args) => execFileSync(cmd, args, { encoding: 'utf8', env: { PATH: '/usr/bin:/bin:/usr/sbin:/sbin' } });

try {
  requireRoot();
  const deleteState = process.argv.includes('--delete-state');
  fs.rmSync(SUDOERS, { force: true });
  fs.rmSync(PREFIX, { recursive: true, force: true });
  process.stderr.write(`Removed ${SUDOERS} and ${PREFIX}.\n`);
  if (deleteState) {
    if (!confirm(`Delete ${STATE} (wallet keys and ledger), ${OPERATOR_DIR} (operator key) and the ${ACCOUNT} account? Funds left in those wallets are lost. [y/N] `)) {
      process.stderr.write('State kept.\n');
      process.exit(0);
    }
    fs.rmSync(STATE, { recursive: true, force: true });
    fs.rmSync(OPERATOR_DIR, { recursive: true, force: true });
    if (accountIds(ACCOUNT)) {
      if (process.platform === 'darwin') {
        run('/usr/bin/dscl', ['.', '-delete', `/Users/${ACCOUNT}`]);
        try { run('/usr/bin/dscl', ['.', '-delete', `/Groups/${ACCOUNT}`]); } catch { /* no group */ }
      } else {
        run('/usr/sbin/userdel', [ACCOUNT]);
      }
    }
    process.stderr.write(`Deleted the state, the operator key, and the ${ACCOUNT} account.\n`);
  } else {
    process.stderr.write(`Kept ${STATE} and ${OPERATOR_DIR}. Reinstalling continues with the same identity, wallets, and ledger.\n`);
  }
} catch (err) {
  process.stderr.write(`${err.code ?? 'ERROR'}: ${err.message}\n`);
  process.exit(1);
}
