// Child process for the load tests: holds a home's signer lock for a while, so that every
// other process meets SIGNER_BUSY first. Prints "held" once it has the lock.
import { Home } from '../../src/index.js';

const [homeDir, holdMs] = process.argv.slice(2);
new Home(homeDir).withLock(() => {
  process.stdout.write('held\n');
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, Number(holdMs));
});
