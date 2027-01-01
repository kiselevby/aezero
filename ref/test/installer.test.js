// The parts of the isolated-signer installer that can be checked without root. The installer
// itself runs in a disposable VM (experiments/isolation-vm/upgrade.sh).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { libraryDir } from '../signer/host.js';
import { describeKeptMandate } from '../signer/mandate.js';
import { tmpDir } from './helpers.js';

const library = (dir, version) => {
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ version }));
  return dir;
};

test('libraries are found inside the package (global installation)', () => {
  const pkg = path.join(tmpDir(), 'node_modules', 'aezero');
  const inside = library(path.join(pkg, 'node_modules', '@noble', 'curves'), '1');
  library(path.join(path.dirname(pkg), '@noble', 'curves'), '2');
  assert.equal(libraryDir(pkg, '@noble/curves'), inside);
});

test('libraries are found beside the package (project-local installation)', () => {
  const pkg = path.join(tmpDir(), 'node_modules', 'aezero');
  fs.mkdirSync(pkg, { recursive: true });
  const beside = library(path.join(path.dirname(pkg), '@noble', 'hashes'), '1');
  assert.equal(libraryDir(pkg, '@noble/hashes'), beside);
});

test('a missing library is a clear error', () => {
  assert.throws(() => libraryDir(tmpDir(), '@noble/does-not-exist'), { code: 'MISSING_LIBRARY' });
});

test('the installer signs a default mandate only when there is none', () => {
  const source = fs.readFileSync(new URL('../signer/install.js', import.meta.url), 'utf8');
  assert.equal(source.match(/signDefaultMandate\(/g).length, 1);
  assert.match(source, /const kept = fs\.existsSync\(path\.join\(STATE, 'policy\.json'\)\);[\s\S]*if \(kept\) \{[\s\S]*\} else \{\s*const policy = signDefaultMandate\(/);
});

test('the operator is told about a kept mandate', () => {
  const policy = { expires: '2027-02-01T00:00:00Z', networks: ['aezsim:testnet'] };
  assert.match(describeKeptMandate(policy, ['aezsim:testnet']), /kept, valid until 2027-02-01T00:00:00Z\. To sign/);
  assert.match(describeKeptMandate(policy, ['aezsim:testnet', 'eip155:84532']), /does not cover eip155:84532/);
  assert.match(describeKeptMandate(null, ['aezsim:testnet']), /not valid now: the agent cannot spend/);
});
