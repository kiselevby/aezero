#!/usr/bin/env node
/**
 * Optional proof of original publication and authorship.
 *
 * An author key signs a statement naming released artifacts by digest. The key has no
 * administrative or runtime role: no part of the protocol or of any implementation reads
 * it, trusts it, or behaves differently because of it. A valid statement proves only that
 * the holder of this key vouched for these exact bytes; it does not make them safe.
 *
 * Usage:
 *   node scripts/provenance.js keygen <key-file>                  (run offline; writes a 0600 seed)
 *   node scripts/provenance.js sign <key-file> <author> <commit> <artifact>... > statement.json
 *   node scripts/provenance.js verify <statement.json> [<artifact>...]
 */
import fs from 'node:fs';
import path from 'node:path';
import { generateKey, keyFromSeed, signDoc, verifyDoc, digestBytes } from '../src/crypto.js';

export const STATEMENT_TYPE = 'aezero-provenance/statement';
const TEXT = 'The holder of this key published the listed artifacts. This key has no authority over the protocol, its implementations, or any agent.';

export function createStatement(key, { author, commit, artifacts, created = new Date() }) {
  if (typeof author !== 'string' || author.length < 1 || author.length > 128) throw new Error('INVALID_AUTHOR');
  if (!/^[0-9a-f]{40}([0-9a-f]{24})?$/.test(commit)) throw new Error('INVALID_COMMIT');
  return signDoc({
    type: STATEMENT_TYPE, v: 1, project: 'AEZERO', author, key: key.id, commit,
    artifacts: artifacts.map(({ name, digest }) => ({ name, digest })),
    created: new Date(created).toISOString().replace(/\.\d{3}Z$/, 'Z'), statement: TEXT,
  }, key);
}

/** Returns { ok, author, key, commit, mismatched: [names] }. `files` maps artifact name to bytes. */
export function verifyStatement(statement, files = {}) {
  if (statement?.type !== STATEMENT_TYPE || statement.v !== 1 || !verifyDoc(statement, statement.key)) {
    return { ok: false, code: 'INVALID_STATEMENT' };
  }
  const mismatched = Object.entries(files)
    .filter(([name, bytes]) => statement.artifacts.find((a) => a.name === name)?.digest !== digestBytes(bytes))
    .map(([name]) => name);
  return { ok: mismatched.length === 0, author: statement.author, key: statement.key, commit: statement.commit, mismatched };
}

function main([command, ...args]) {
  const out = (v) => process.stdout.write(`${JSON.stringify(v, null, 2)}\n`);
  if (command === 'keygen') {
    const key = generateKey();
    fs.writeFileSync(args[0], key.seed.toString('hex'), { flag: 'wx', mode: 0o600 });
    return out({ key: key.id });
  }
  if (command === 'sign') {
    const [keyFile, author, commit, ...files] = args;
    const key = keyFromSeed(Buffer.from(fs.readFileSync(keyFile, 'utf8').trim(), 'hex'));
    const artifacts = files.map((f) => ({ name: path.basename(f), digest: digestBytes(fs.readFileSync(f)) }));
    return out(createStatement(key, { author, commit, artifacts }));
  }
  if (command === 'verify') {
    const [statementFile, ...files] = args;
    const result = verifyStatement(JSON.parse(fs.readFileSync(statementFile, 'utf8')),
      Object.fromEntries(files.map((f) => [path.basename(f), fs.readFileSync(f)])));
    out(result);
    process.exitCode = result.ok ? 0 : 1;
    return undefined;
  }
  process.stderr.write('usage: provenance.js keygen|sign|verify ...\n');
  process.exitCode = 2;
  return undefined;
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname)) {
  main(process.argv.slice(2));
}
