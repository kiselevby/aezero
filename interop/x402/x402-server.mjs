// Development only: an independent x402 resource server built with the official SDK
// (@x402/express + @x402/core + @x402/evm), with a local SDK facilitator on the chain at CHAIN_URL.
import express from 'express';
import { paymentMiddleware, x402ResourceServer } from '@x402/express';
import { x402Facilitator } from '@x402/core/facilitator';
import { HTTPFacilitatorClient } from '@x402/core/server';
import { ExactEvmScheme as ExactEvmServer } from '@x402/evm/exact/server';
import { ExactEvmScheme as ExactEvmFacilitator } from '@x402/evm/exact/facilitator';
import { createPublicClient, createWalletClient, http as viemHttp, verifyTypedData } from 'viem';
import { privateKeyToAccount, generatePrivateKey } from 'viem/accounts';
import { baseSepolia } from 'viem/chains';

const transport = viemHttp(process.env.CHAIN_URL ?? 'https://sepolia.base.org');
const facilitatorAccount = privateKeyToAccount(process.env.FACILITATOR_KEY ?? generatePrivateKey());
const payTo = process.env.PAY_TO ?? privateKeyToAccount(generatePrivateKey()).address;
const pub = createPublicClient({ chain: baseSepolia, transport, pollingInterval: 250 });
const wallet = createWalletClient({ chain: baseSepolia, transport, account: facilitatorAccount });

const signer = {
  address: facilitatorAccount.address,
  getAddresses: () => [facilitatorAccount.address],
  readContract: (args) => pub.readContract(args),
  verifyTypedData: (args) => verifyTypedData(args),
  writeContract: (args) => wallet.writeContract(args),
  sendTransaction: (args) => wallet.sendTransaction(args),
  waitForTransactionReceipt: (args) => pub.waitForTransactionReceipt({ ...args, pollingInterval: 250 }),
  getCode: (args) => pub.getCode(args),
};

// FACILITATOR_URL set: use that public facilitator over HTTP (the server operator's choice).
const facilitator = process.env.FACILITATOR_URL
  ? new HTTPFacilitatorClient({ url: process.env.FACILITATOR_URL })
  : new x402Facilitator().register('eip155:84532', new ExactEvmFacilitator(signer));
const resourceServer = new x402ResourceServer(facilitator).register('eip155:84532', new ExactEvmServer());
const app = express();
app.use(paymentMiddleware({
  'GET /weather': { accepts: [{ scheme: 'exact', price: '$0.01', network: 'eip155:84532', payTo }], description: 'Weather report' },
}, resourceServer));
app.get('/weather', (req, res) => res.json({ weather: 'sunny' }));
const server = app.listen(0, '127.0.0.1', () => console.log(`READY ${JSON.stringify({ url: `http://127.0.0.1:${server.address().port}`, payTo, facilitator: facilitatorAccount.address })}`));
