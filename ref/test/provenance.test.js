// The optional authorship statement: verifiable, tamper-evident, and without any runtime role.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { createStatement, verifyStatement } from '../scripts/provenance.js';
import { generateKey, digestBytes } from '../src/index.js';

const capsule = Buffer.from('capsule bytes');
const commit = 'a'.repeat(40);

test('a statement verifies and detects altered artifacts', () => {
  const key = generateKey();
  const statement = createStatement(key, { author: 'example-author', commit, artifacts: [{ name: 'capsule.tar', digest: digestBytes(capsule) }] });
  assert.deepEqual(verifyStatement(statement, { 'capsule.tar': capsule }), { ok: true, author: 'example-author', key: key.id, commit, mismatched: [] });
  assert.deepEqual(verifyStatement(statement, { 'capsule.tar': Buffer.from('changed') }).mismatched, ['capsule.tar']);
  assert.equal(verifyStatement({ ...statement, author: 'someone-else' }).code, 'INVALID_STATEMENT');
  const other = generateKey();
  assert.equal(verifyStatement({ ...statement, key: other.id }).code, 'INVALID_STATEMENT');
});

test('the author key has no runtime role: no implementation code refers to provenance', () => {
  const dirs = ['../src/', '../ext/', '../mcp/', '../net/'].map((d) => new URL(d, import.meta.url).pathname);
  const walk = (d) => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(path.join(d, e.name)) : [path.join(d, e.name)]));
  for (const file of dirs.flatMap(walk)) assert.doesNotMatch(fs.readFileSync(file, 'utf8'), /provenance/i, file);
});
