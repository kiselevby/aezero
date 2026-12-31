/**
 * Minimal synchronous HTTP client for network adapters. The protocol core is synchronous,
 * so each request runs in a short-lived child process. Never throws on HTTP errors:
 * returns `{ status, body, headers }` (header names lower-case), with status 0 when the outcome is unknown (timeout, network error).
 */
import { spawnSync } from 'node:child_process';

const CHILD = `
let input = '';
for await (const chunk of process.stdin) input += chunk;
const { url, method, headers, body, timeoutMs } = JSON.parse(input);
try {
  const res = await fetch(url, { method, headers, body, signal: AbortSignal.timeout(timeoutMs) });
  const text = await res.text();
  let parsed = null;
  try { parsed = JSON.parse(text); } catch { parsed = { text: text.slice(0, 2000) }; }
  const h = {};
  for (const [k, v] of res.headers) h[k.toLowerCase()] = v;
  process.stdout.write(JSON.stringify({ status: res.status, body: parsed, headers: h }));
} catch (err) {
  process.stdout.write(JSON.stringify({ status: 0, error: String(err && err.name || err) }));
}
`;

// The default of 1 MiB is too small: anyone can make a transaction whose receipt is larger, and
// an unreadable receipt would make the payment in it unconfirmable.
const MAX_RESPONSE = 64 * 1024 * 1024;

export function httpSync(url, { method = 'GET', headers = {}, body, timeoutMs = 40000 } = {}) {
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', CHILD], {
    input: JSON.stringify({ url, method, headers, body, timeoutMs }),
    encoding: 'utf8',
    timeout: timeoutMs + 5000,
    maxBuffer: MAX_RESPONSE,
  });
  try { return JSON.parse(r.stdout); } catch { return { status: 0, error: 'NO_RESPONSE' }; }
}
