/**
 * The default mandate an operator signs in one step (SPEC §3.2): test networks only, small
 * limits, any payee, network fees included, 30 days. The operator sees it in plain words first.
 */
import { isoTime } from '../src/documents.js';

const TEMPLATES = {
  'aezsim:testnet': () => [{ asset: 'native', maxPerPayment: '1000', maxPerPeriod: '10000', periodSeconds: 86400 }],
  'eip155:84532': () => [
    { asset: 'eip155:84532/erc20:0x036CbD53842c5426634e7929541eC2318f3dCF7e', maxPerPayment: '1000000', maxPerPeriod: '5000000', periodSeconds: 86400 },
    { asset: 'native', maxPerPayment: '0', maxPerPeriod: '2000000000000000', periodSeconds: 86400 },
  ],
  'stellar:testnet': () => [{ asset: 'native', maxPerPayment: '100000000', maxPerPeriod: '500000000', periodSeconds: 86400 }],
};

const UNITS = {
  'aezsim:testnet|native': ['sim units', 0],
  'eip155:84532|native': ['ETH (network fees)', 18],
  'eip155:84532|eip155:84532/erc20:0x036CbD53842c5426634e7929541eC2318f3dCF7e': ['test USDC', 6],
  'stellar:testnet|native': ['test XLM', 7],
};

/** Mandate fields for `agent` covering the test networks of its `wallets`. */
export function defaultMandate({ agent, wallets, now = new Date(), days = 30 }) {
  const networks = [...new Set(wallets.map((w) => w.network))].filter((n) => TEMPLATES[n]);
  return {
    agent,
    issued: isoTime(now),
    expires: isoTime(now.getTime() + days * 86400_000),
    mainnet: false,
    networks,
    limits: networks.flatMap((network) => TEMPLATES[network]().map((l) => ({ network, ...l }))),
    payees: ['*'],
  };
}

function human(network, asset, value) {
  const [unit, decimals] = UNITS[`${network}|${asset}`] ?? [asset, 0];
  const v = BigInt(value);
  const whole = v / 10n ** BigInt(decimals);
  const frac = decimals ? (v % 10n ** BigInt(decimals)).toString().padStart(decimals, '0').replace(/0+$/, '') : '';
  return `${whole}${frac ? `.${frac}` : ''} ${unit}`;
}

/** A plain-language summary of mandate fields, for the operator to read before signing. */
export function describeMandate(fields) {
  const lines = [
    `Agent ${fields.agent}`,
    `Valid ${fields.issued} to ${fields.expires}. Mainnet: ${fields.mainnet ? 'ALLOWED' : 'no'}.`,
    `Payees: ${fields.payees.length === 1 && fields.payees[0] === '*' ? 'any' : fields.payees.join(', ') || 'none'}.`,
  ];
  for (const l of fields.limits) {
    const per = l.periodSeconds === 86400 ? 'day' : `${l.periodSeconds} s`;
    const each = BigInt(l.maxPerPayment) > 0n ? `, at most ${human(l.network, l.asset, l.maxPerPayment)} per payment` : '';
    const ask = l.approvalAbove !== undefined ? `, your approval above ${human(l.network, l.asset, l.approvalAbove)}` : '';
    lines.push(`${l.network}: at most ${human(l.network, l.asset, l.maxPerPeriod)} per ${per}${each}${ask}.`);
  }
  return lines.join('\n');
}

/**
 * What the operator should know about the mandate an update left in place. `policy` is the
 * valid mandate as `authority` reports it, or null; `networks` are the networks now enabled.
 */
export function describeKeptMandate(policy, networks) {
  const replace = 'To sign the default mandate instead: sudo /usr/local/aezero-signer/bin/aezero-operator mandate';
  if (!policy) return `The existing mandate was kept, but it is not valid now: the agent cannot spend. ${replace}`;
  const missing = networks.filter((n) => !policy.networks.includes(n));
  return `The existing mandate was kept, valid until ${policy.expires}.${missing.length ? ` It does not cover ${missing.join(', ')}.` : ''} ${replace}`;
}
