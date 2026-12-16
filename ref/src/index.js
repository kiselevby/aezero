/** Public API of the AEZERO reference implementation. Adapters and bindings are imported separately. */
export { canonicalize } from './canonical.js';
export { keyFromSeed, generateKey, publicKeyFromId, signDoc, verifyDoc, digest, digestBytes, randomId } from './crypto.js';
export { parse, SCHEMAS } from './documents.js';
export { Home, resolveHome } from './home.js';
export { createIdentity, loadIdentity, setOperator, addWallet } from './identity.js';
export { createPolicy, createApproval, evaluate, checkApproval, checkFee } from './authority.js';
export { Signer, Payee, payeeSignature, referenceFor } from './agent.js';
export { ProtocolError } from './errors.js';
