// Development-only: cross-checks ref/net/evm.js against viem (addresses, EIP-712, signatures, transactions).
import * as E from '../../ref/net/evm.js';
import { privateKeyToAccount } from 'viem/accounts';
import { hashTypedData, getAddress, keccak256, serializeTransaction, parseTransaction, recoverTypedDataAddress, toFunctionSelector } from 'viem';
let ok = 0, bad = 0; const eq = (n, a, b) => { if (String(a) === String(b)) ok++; else { bad++; console.log('MISMATCH', n, a, b); } };
for (let i = 0; i < 50; i++) {
  const sk = E.generateSecretKey(); const acct = privateKeyToAccount(E.hex(sk));
  eq('addr', E.addressOf(sk), acct.address);
  const to = E.addressOf(E.generateSecretKey());
  eq('cksum', E.checksumAddress(to.toLowerCase()), getAddress(to.toLowerCase()));
  const domain = { name: i % 2 ? 'USDC' : 'USD Coin', version: '2', chainId: i % 2 ? 84532 : 8453, verifyingContract: '0x036CbD53842c5426634e7929541eC2318f3dCF7e' };
  const auth = { from: acct.address, to, value: String(1000n + BigInt(i) * 7919n), validAfter: '0', validBefore: String(1800000000 + i), nonce: E.hex(E.keccak('n' + i)) };
  const types = { TransferWithAuthorization: [{ name: 'from', type: 'address' }, { name: 'to', type: 'address' }, { name: 'value', type: 'uint256' }, { name: 'validAfter', type: 'uint256' }, { name: 'validBefore', type: 'uint256' }, { name: 'nonce', type: 'bytes32' }] };
  const message = { ...auth, value: BigInt(auth.value), validAfter: 0n, validBefore: BigInt(auth.validBefore) };
  const h = hashTypedData({ domain, types, primaryType: 'TransferWithAuthorization', message });
  eq('712', E.hex(E.authorizationDigest(domain, auth)), h);
  const vsig = await acct.signTypedData({ domain, types, primaryType: 'TransferWithAuthorization', message });
  eq('sig', E.signatureHex(E.signDigest(E.authorizationDigest(domain, auth), sk)), vsig);
  eq('recover', E.recoverAddress(E.authorizationDigest(domain, auth), vsig), acct.address);
  const tx = { chainId: 84532, nonce: i, maxPriorityFeePerGas: 1000n + BigInt(i), maxFeePerGas: 2000000n * BigInt(i + 1), gas: 90000n, to: domain.verifyingContract, value: 0n, data: E.encodeTransferWithAuthorization(auth, vsig) };
  const mine = E.signTransaction(tx, sk);
  const theirs = await acct.signTransaction({ ...tx, type: 'eip1559' });
  eq('rawtx', mine.raw, theirs); eq('txhash', mine.hash, keccak256(theirs));
}
eq('sel twa', E.hex(E.SELECTORS.transferWithAuthorization), toFunctionSelector('transferWithAuthorization(address,address,uint256,uint256,uint256,bytes32,uint8,bytes32,bytes32)'));
eq('sel as', E.hex(E.SELECTORS.authorizationState), '0xe94a0102');
console.log('ok', ok, 'bad', bad);
