#!/usr/bin/env node
/**
 * Entry point of an isolated signer (SPEC §3.6). It runs as its own operating-system account,
 * started by sudo for one request: one JSON object `{ op, args }` on stdin, one JSON result on
 * stdout. It reads nothing from the caller's environment except the caller's uid set by sudo,
 * and takes every setting from its protected configuration next to its own code.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Home } from '../src/home.js';
import { createService } from './service.js';
import { adaptersFrom } from './adapters.js';
import { checkIsolation } from './isolation.js';

const MAX_INPUT = 1024 * 1024;
const APP = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PREFIX = path.dirname(APP);
const CONFIG = path.join(PREFIX, 'config.json');

const reply = (value) => { process.stdout.write(`${JSON.stringify(value)}\n`); };
const fail = (code, message = code, extra = {}) => reply({ ok: false, error: { code, message, ...extra } });

function readInput() {
  const chunks = [];
  let size = 0;
  const buf = Buffer.alloc(65536);
  for (;;) {
    let n;
    try { n = fs.readSync(0, buf, 0, buf.length, null); } catch (err) { if (err.code === 'EAGAIN') continue; if (err.code === 'EOF') break; throw err; }
    if (n === 0) break;
    size += n;
    if (size > MAX_INPUT) return null;
    chunks.push(Buffer.from(buf.subarray(0, n)));
  }
  return Buffer.concat(chunks).toString('utf8');
}

async function main() {
  let config;
  try { config = JSON.parse(fs.readFileSync(CONFIG, 'utf8')); } catch { return fail('INSECURE_STATE', 'configuration missing'); }
  const check = checkIsolation({ code: [APP, CONFIG, process.execPath], state: config.state, callerUid: process.env.AEZERO_CALLER_UID });
  if (check.isolation === 'insecure') return fail('INSECURE_STATE', 'isolation check failed', { reasons: check.reasons });

  const text = readInput();
  if (text === null) return fail('INVALID_ARGUMENTS', 'request too large');
  let request;
  try { request = JSON.parse(text); } catch { return fail('INVALID_ARGUMENTS', 'request is not JSON'); }
  if (!request || typeof request !== 'object' || typeof request.op !== 'string') return fail('INVALID_ARGUMENTS', 'expected { op, args }');

  const home = new Home(config.state);
  const service = await createService({
    home, adapters: await adaptersFrom(config.networks), isolation: check.isolation, allowInit: false,
  });
  const result = service.call(request.op, request.args ?? {});
  if (request.op === 'signer.info' && result.ok) result.result.reasons = check.reasons;
  return reply(result);
}

main().catch(() => fail('INTERNAL_ERROR', 'internal error'));
