// A1 Creator Disappearance Test and A2 Registry Disappearance Test (automated parts).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import net from 'node:net';
import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import { setup, simAdapters, SIM_NETWORK } from './helpers.js';
import { paymentRequired402, extractFrom402 } from '../src/index.js';

const SRC = new URL('../src/', import.meta.url);

function sourceFiles(dir) {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = path.join(dir, e.name);
    return e.isDirectory() ? sourceFiles(p) : [p];
  });
}

test('full flow completes with every outbound network API disabled', () => {
  const attempts = [];
  const block = (name) => () => { attempts.push(name); throw new Error(`network disabled: ${name}`); };
  const saved = {
    fetch: globalThis.fetch, connect: net.Socket.prototype.connect, lookup: dns.lookup,
    httpRequest: http.request, httpsRequest: https.request,
  };
  globalThis.fetch = block('fetch');
  net.Socket.prototype.connect = block('net.connect');
  dns.lookup = block('dns.lookup');
  http.request = block('http.request');
  https.request = block('https.request');
  try {
    const { signer, payee } = setup({ adapters: simAdapters(), networks: [SIM_NETWORK] });
    const body = JSON.parse(JSON.stringify(paymentRequired402(payee.request({ network: SIM_NETWORK, amount: '100' }))));
    const paid = signer.pay(extractFrom402(body).raw);
    assert.equal(paid.status, 'paid');
    assert.deepEqual(payee.verifyReceipt(paid.receipt).ok, true);
  } finally {
    globalThis.fetch = saved.fetch;
    net.Socket.prototype.connect = saved.connect;
    dns.lookup = saved.lookup;
    http.request = saved.httpRequest;
    https.request = saved.httpsRequest;
  }
  assert.deepEqual(attempts, []);
});

test('source code contains no network modules, calls, URLs, or hostnames', () => {
  const forbidden = [/https?:\/\//, /node:(http|https|net|dns|dgram|tls|http2)\b/, /\bfetch\s*\(/, /\bWebSocket\b/, /\.(com|org|net|io|xyz|dev)\b/];
  // The core, the optional extensions, and the offline experiment. Network adapters (`net/`)
  // and the real-network experiment are optional and deliberately excluded.
  const dirs = ['../src/', '../ext/', '../mcp/'].map((d) => new URL(d, import.meta.url).pathname);
  const files = [...dirs.flatMap(sourceFiles), new URL('../experiments/bootstrap.js', import.meta.url).pathname];
  for (const file of files.filter((f) => f.endsWith('.js'))) {
    const text = fs.readFileSync(file, 'utf8');
    for (const pattern of forbidden) assert.doesNotMatch(text, pattern, `${file} matches ${pattern}`);
  }
});

test('the core has zero dependencies; only the optional EVM adapter uses two pinned, audited libraries', () => {
  const pkg = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
  for (const field of ['devDependencies', 'peerDependencies', 'optionalDependencies']) assert.equal(pkg[field], undefined, field);
  assert.deepEqual(pkg.dependencies, { '@noble/curves': '2.5.0', '@noble/hashes': '2.5.0' }, 'exact pins only');
  const lock = JSON.parse(fs.readFileSync(new URL('../package-lock.json', import.meta.url), 'utf8'));
  const locked = Object.entries(lock.packages).filter(([k]) => k.startsWith('node_modules/'));
  assert.deepEqual(locked.map(([k]) => k).sort(), ['node_modules/@noble/curves', 'node_modules/@noble/hashes']);
  for (const [, meta] of locked) assert.match(meta.integrity ?? '', /^sha512-/);
  for (const dir of ['../src/', '../ext/', '../mcp/']) {
    for (const file of sourceFiles(new URL(dir, import.meta.url).pathname)) {
      const imports = [...fs.readFileSync(file, 'utf8').matchAll(/from\s+'([^']+)'/g)].map((m) => m[1]);
      for (const spec of imports) assert.ok(spec.startsWith('node:') || spec.startsWith('.'), `${file} imports ${spec}`);
    }
  }
  for (const file of sourceFiles(new URL('../net/', import.meta.url).pathname)) {
    const imports = [...fs.readFileSync(file, 'utf8').matchAll(/from\s+'([^']+)'/g)].map((m) => m[1]);
    const external = imports.filter((spec) => !spec.startsWith('node:') && !spec.startsWith('.'));
    if (file.endsWith('/evm.js')) assert.deepEqual(external.sort(), ['@noble/curves/secp256k1.js', '@noble/hashes/sha3.js']);
    else assert.deepEqual(external, [], `${file} imports ${external}`);
  }
});
