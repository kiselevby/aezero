/**
 * Builds a signer's adapters from settings. For an isolated signer the settings come from
 * its protected configuration (SPEC §3.6 I2), never from the caller's environment.
 *
 * settings: {
 *   sim: { state: <path> }                         aezsim:testnet (offline, always testnet)
 *   stellarTestnet: { horizon?: <url> }            Stellar testnet
 *   baseSepolia: { rpc?: <url>, maxFeeWei?: <integer string> }   USDC on Base Sepolia
 * }
 * The Base adapter loads two pinned libraries (`@noble/curves`, `@noble/hashes`) only when enabled.
 */
import { createSimLedger } from '../src/adapters/sim-ledger.js';

export async function adaptersFrom(settings = {}) {
  const adapters = [];
  if (settings.sim) adapters.push(createSimLedger({ statePath: settings.sim.state }));
  if (settings.stellarTestnet) {
    const { createStellarTestnet } = await import('../net/stellar.js');
    adapters.push(createStellarTestnet({ horizon: settings.stellarTestnet.horizon || undefined }));
  }
  if (settings.baseSepolia) {
    const { createBaseUsdc } = await import('../net/base-usdc.js');
    const fee = settings.baseSepolia.maxFeeWei;
    adapters.push(createBaseUsdc({
      rpc: settings.baseSepolia.rpc || undefined,
      ...(/^[0-9]{1,30}$/.test(fee ?? '') ? { maxFeeWei: BigInt(fee) } : {}),
    }));
  }
  return adapters;
}
