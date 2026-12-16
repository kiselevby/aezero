// Child process for the load tests: pays each given terms file in turn. On SIGNER_BUSY it
// waits briefly and retries the same terms, as SPEC 4.4 allows, until the result is final.
// Prints one JSON line: [{ status, reasons, busy }] per terms file.
import fs from 'node:fs';
import { Home, Signer } from '../../src/index.js';
import { createSimLedger } from '../../src/adapters/sim-ledger.js';

const [homeDir, statePath, nowIso, lockTimeoutMs, ...files] = process.argv.slice(2);
const signer = new Signer({
  home: new Home(homeDir, { lockTimeoutMs: Number(lockTimeoutMs) }),
  adapters: [createSimLedger({ statePath })],
  now: () => new Date(nowIso),
});
const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
const out = [];
for (const file of files) {
  const terms = JSON.parse(fs.readFileSync(file, 'utf8'));
  let busy = 0;
  let r;
  for (;;) {
    r = signer.pay(terms);
    if (r.status !== 'refused' || r.reasons?.[0] !== 'SIGNER_BUSY') break;
    busy += 1;
    if (busy > 2000) break;
    sleep(1 + Math.floor(Math.random() * 10));
  }
  out.push({ status: r.status, reasons: r.reasons ?? [], busy });
}
process.stdout.write(JSON.stringify(out));
