// Root, inside the VM: signs a mandate for the test. `current` is the default (1000/10000 per
// day); `old` is an earlier, more generous one (1000/50000), issued a day before; `strict` is an
// operator's own, tighter one (1000/8000), issued now.
import fs from 'node:fs';
const [keyFile, agent, which] = process.argv.slice(2);
const root = fs.existsSync('/opt/aezero-v03/signer') && keyFile.includes('aezero-operator') ? '/opt/aezero-v03' : '/opt/aezero-v02';
const { keyFromSeed, createPolicy } = await import(`${root}/src/index.js`);
const key = keyFromSeed(Buffer.from(fs.readFileSync(keyFile, 'utf8').trim(), 'hex'));
const iso = (ms) => new Date(ms).toISOString().replace(/\.\d+Z$/, 'Z');
const now = Date.now();
const issued = { old: now - 86400000, strict: now }[which] ?? now - 60000;
const maxPerPeriod = { old: '50000', strict: '8000' }[which] ?? '10000';
process.stdout.write(JSON.stringify(createPolicy(key, {
  agent, issued: iso(issued), expires: iso(now + 30 * 86400000), mainnet: false, networks: ['aezsim:testnet'],
  limits: [{ network: 'aezsim:testnet', asset: 'native', maxPerPayment: '1000', maxPerPeriod, periodSeconds: 86400 }],
  payees: ['*'],
})));
