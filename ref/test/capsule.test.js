// Capsule: reproducible, self-contained, verifiable with system tools only.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { buildCapsule } from '../scripts/build-capsule.js';
import { tmpDir } from './helpers.js';

const have = (cmd) => spawnSync(cmd, ['--version']).status === 0 || spawnSync('which', [cmd]).status === 0;

test('two builds are byte-identical', () => {
  const a = buildCapsule();
  const b = buildCapsule();
  assert.equal(a.digest, b.digest);
  assert.ok(a.tar.equals(b.tar));
});

test('capsule contains the required parts and nothing private', () => {
  const { manifest } = buildCapsule();
  const paths = manifest.files.map((f) => f.path);
  for (const required of ['LICENSE', 'spec/LICENSE', 'spec/LICENSE.md', 'spec/SPEC.md', 'spec/DISTRIBUTION.md', 'spec/schemas.json',
    'spec/vectors.json', 'spec/SKILL.md', 'spec/ACCEPTANCE.md', 'spec/THREAT_MODEL.md', 'ref/src/index.js', 'ref/test/vectors.test.js']) {
    assert.ok(paths.includes(required), required);
  }
  assert.ok(!paths.some((p) => p.startsWith('notes/') || p.startsWith('dist/') || p.includes('/.')));
});

test('system tar extracts it and system shasum verifies every file', { skip: !have('tar') || !have('shasum') }, () => {
  const dir = tmpDir();
  const { name, tar } = buildCapsule();
  const file = path.join(dir, `${name}.tar`);
  fs.writeFileSync(file, tar);
  assert.equal(spawnSync('tar', ['-xf', file, '-C', dir]).status, 0);
  const check = spawnSync('shasum', ['-a', '256', '-c', 'SHA256SUMS'], { cwd: path.join(dir, name) });
  assert.equal(check.status, 0, check.stdout.toString() + check.stderr.toString());
  assert.doesNotMatch(check.stdout.toString(), /FAILED/);

  // A tampered file is detected.
  fs.appendFileSync(path.join(dir, name, 'spec/SPEC.md'), '\nextra');
  assert.notEqual(spawnSync('shasum', ['-a', '256', '-c', 'SHA256SUMS'], { cwd: path.join(dir, name) }).status, 0);
});

test('the extracted capsule passes its own compatibility tests offline', { skip: !have('tar') }, () => {
  const dir = tmpDir();
  const { name, tar } = buildCapsule();
  fs.writeFileSync(path.join(dir, 'c.tar'), tar);
  spawnSync('tar', ['-xf', path.join(dir, 'c.tar'), '-C', dir]);
  const root = path.join(dir, name, 'ref');
  const files = fs.readdirSync(path.join(root, 'test')).filter((f) => f.endsWith('.test.js') && f !== 'capsule.test.js');
  const run = spawnSync(process.execPath, ['--test', ...files.map((f) => `test/${f}`)], { cwd: root, encoding: 'utf8' });
  assert.equal(run.status, 0, run.stdout.slice(-2000));
});
