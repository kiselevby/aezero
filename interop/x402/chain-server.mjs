// Development only: a local JSON-RPC stand-in for Base Sepolia with a USDC (EIP-3009) contract.
// The clock follows wall time. Admin routes fund addresses and read balances for the harness.
import http from 'node:http';
import { createFakeChain } from '../../ref/test/fake-evm.js';

const chain = createFakeChain({ start: Math.floor(Date.now() / 1000), advancePerRead: 0 });
const server = http.createServer((req, res) => {
  let body = '';
  req.on('data', (c) => { body += c; });
  req.on('end', () => {
    chain.state.time = Math.floor(Date.now() / 1000);
    let out;
    if (req.url === '/admin/mint') {
      const { address, usdc = '0', eth = '0' } = JSON.parse(body);
      chain.mint(address, BigInt(usdc), BigInt(eth));
      out = { ok: true };
    } else if (req.url === '/admin/balances') {
      const { addresses } = JSON.parse(body);
      out = Object.fromEntries(addresses.map((a) => [a, { usdc: chain.usdcOf(a).toString(), eth: chain.ethOf(a).toString() }]));
    } else if (req.url === '/admin/sent') {
      out = { sent: chain.state.sent.length, calls: chain.state.calls.length };
    } else {
      const msgs = JSON.parse(body);
      const one = (m) => chain.http('', { body: JSON.stringify(m) }).body;
      out = Array.isArray(msgs) ? msgs.map(one) : one(msgs);
    }
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify(out));
  });
});
server.listen(0, '127.0.0.1', () => console.log(`READY ${JSON.stringify({ url: `http://127.0.0.1:${server.address().port}` })}`));
