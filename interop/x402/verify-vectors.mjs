// Development only: checks spec/vectors-evm.json with viem, independently of ref/net/evm.js.
import fs from 'node:fs';
import { keccak256, concat, toBytes, hashTypedData, recoverTypedDataAddress } from 'viem';
import { privateKeyToAccount, privateKeyToAddress } from 'viem/accounts';

const v = JSON.parse(fs.readFileSync(new URL('../../spec/vectors-evm.json', import.meta.url)));
const b64u = (s) => Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
let ok = 0; let bad = 0;
const check = (cond, what) => { if (cond) ok++; else { bad++; console.log('BAD', what); } };
for (const b of v.binding) {
  const nonce = keccak256(concat([toBytes('aezero/1 eip3009 nonce'), Buffer.from(b.requestDigest.slice(7), 'hex'), b64u(b.payer.slice('aez:ed25519:'.length))]));
  check(nonce === b.nonce, `binding ${b.payer}`);
}
const a = v.authorization;
const types = { TransferWithAuthorization: [
  { name: 'from', type: 'address' }, { name: 'to', type: 'address' }, { name: 'value', type: 'uint256' },
  { name: 'validAfter', type: 'uint256' }, { name: 'validBefore', type: 'uint256' }, { name: 'nonce', type: 'bytes32' }] };
const message = { ...a.authorization, value: BigInt(a.authorization.value), validAfter: BigInt(a.authorization.validAfter), validBefore: BigInt(a.authorization.validBefore) };
check(privateKeyToAddress(a.secretKeyHex) === a.authorization.from, 'from address');
check(hashTypedData({ domain: a.domain, types, primaryType: 'TransferWithAuthorization', message }) === a.digest, 'digest');
check(await recoverTypedDataAddress({ domain: a.domain, types, primaryType: 'TransferWithAuthorization', message, signature: a.signature }) === a.authorization.from, 'recover');
const viemSig = await privateKeyToAccount(a.secretKeyHex).signTypedData({ domain: a.domain, types, primaryType: 'TransferWithAuthorization', message });
check(viemSig === a.signature, 'deterministic signature (RFC 6979)');
console.log(`ok ${ok} bad ${bad}`);
process.exit(bad ? 1 : 0);
