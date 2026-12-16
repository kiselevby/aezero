// Development only: control run. The official @x402/fetch client pays the same @x402/express
// server with the public facilitator, to tell AEZERO-specific failures from facilitator ones.
import { spawn } from 'node:child_process';
import os from 'node:os';
import path from 'node:path';
import { wrapFetchWithPaymentFromConfig, decodePaymentResponseHeader } from '@x402/fetch';
import { ExactEvmScheme as ExactEvmClient } from '@x402/evm/exact/client';
import { privateKeyToAccount, generatePrivateKey } from 'viem/accounts';
import { Home, Signer, randomId } from '../../ref/src/index.js';
import { createBaseUsdc, BASE_SEPOLIA, usdcAsset } from '../../ref/net/base-usdc.js';

const DIR = process.env.AEZERO_EXPERIMENT_DIR ?? path.join(os.homedir(), '.aezero-experiments', 'base-sepolia');
const adapter = createBaseUsdc();
const customer = new Signer({ home: new Home(path.join(DIR, 'customer')), adapters: [adapter] });
const account = privateKeyToAccount(generatePrivateKey());
const fund = customer.pay({ type: 'aezero/request', v: 1, id: randomId(), network: BASE_SEPOLIA, asset: usdcAsset(BASE_SEPOLIA), amount: '20000', payTo: account.address, expires: new Date(Date.now() + 600000).toISOString().replace(/\.\d+Z$/, 'Z') });
console.log('funding', fund.status, fund.receipt?.settlement.tx);
const p = spawn(process.execPath, ['x402-server.mjs'], { env: { ...process.env, FACILITATOR_URL: process.env.FACILITATOR_URL ?? 'https://x402.org/facilitator' }, stdio: ['ignore', 'pipe', 'inherit'] });
const srv = await new Promise((res) => { let b = ''; p.stdout.on('data', (d) => { b += d; const m = /READY (.*)\n/.exec(b); if (m) res(JSON.parse(m[1])); }); });
for (let i = 1; i <= 2; i++) {
  const pay = wrapFetchWithPaymentFromConfig(fetch, { schemes: [{ network: BASE_SEPOLIA, client: new ExactEvmClient(account) }] });
  const res = await pay(`${srv.url}/weather`);
  const h = res.headers.get('PAYMENT-RESPONSE');
  const s = h ? decodePaymentResponseHeader(h) : null;
  console.log(`attempt ${i}`, res.status, JSON.stringify({ success: s?.success, transaction: s?.transaction, errorReason: s?.errorReason, errorMessage: String(s?.errorMessage ?? '').slice(0, 160) }));
  if (res.status === 200) break;
}
p.kill();
