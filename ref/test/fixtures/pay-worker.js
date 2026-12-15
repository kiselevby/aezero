// Child process used by the concurrency test: pays one request and prints the result status.
import fs from 'node:fs';
import { Home, Signer } from '../../src/index.js';
import { createSimLedger } from '../../src/adapters/sim-ledger.js';

const [homeDir, statePath, requestFile, nowIso] = process.argv.slice(2);
const signer = new Signer({
  home: new Home(homeDir),
  adapters: [createSimLedger({ statePath })],
  now: () => new Date(nowIso),
});
const result = signer.pay(JSON.parse(fs.readFileSync(requestFile, 'utf8')));
process.stdout.write(JSON.stringify({ status: result.status, reasons: result.reasons ?? [] }));
