# AEZERO 0.3.0-beta.1 (pre-release)

> **Test networks only. Not audited.** No independent security review and no adversarial test of the signer isolation have been done. Never use with real funds. Mainnet is disabled.

**Security release. Update from 0.3.0-beta.0.** An internal adversarial audit of 0.3.0-beta.0 found four high-severity and seven medium-severity defects, the release tests found one more of high severity (12), and the live runs one of medium severity (13). This release fixes all thirteen. **Finding 12 affects every earlier version of the Node.js implementation, 0.1.1 included.** There are no new features.

## Who is affected

| You run | Affected by |
|---|---|
| Node.js agent that pays | Findings 1, 5, 7, 8, 11, 12, 13 |
| Node.js payee that settles x402 payments itself | Findings 3, 4, 5, 6, 9, 10, 12, 13 |
| Operator who approves payments with the command-line tools | Finding 2 |
| Python or Swift implementation | Finding 11 only |

## Fixed

High:

1. A payment that reused the intent of an aborted one was not counted against the mandate and could be paid twice.
2. The operator's approval tool printed text chosen by the agent, which could show a different amount and payee.
3. An authorization copied from the chain could be presented without a receipt and be served instead of its real payer.
4. One authorization could be credited to several requests.
12. Two processes could hold the signer's lock at the same time, so parallel payments could exceed the period limit. An agent chooses how many requests it sends in parallel, so it could try this on purpose.

Medium:

5. Fees of failed or overtaken transactions were not counted against the mandate.
6. An unfunded client could use up a payee's fee budget.
7. A reverted transaction kept the signer locked for minutes.
8. Stellar: a node error after submission was reported as "not paid", so the same terms could be paid again.
9. A third party could make a settlement impossible to confirm.
10. A payer's block hint could start a scan of the whole chain, or hide the settlement.
11. Unsigned members inside `sig` changed a document's digest, so an approval could be used twice.
13. Base Sepolia: a settlement that was not confirmed at once could not be found later, because the public node now limits log queries and the network's block time changed. Payments left open by this are resolved by `reconcile` after the update.

Details and tests: `VALIDATION.md`, section "Fixes in 0.3.0-beta.1".

Packaging: the capsule of 0.3.0-beta.0 lacked `ref/signer`, so its command-line tool and MCP server did not start. The npm package was not affected. The capsule is now complete, and its test runs the extracted copy. The MCP server reported version `0.3.0-dev`; it now reports the version of its package.

## Protocol change

`sig` has exactly the members `alg`, `key` and `value`. A document with any other member inside `sig` is rejected (`SPEC.md` 1.3, `schemas.json`, a negative vector). Documents produced by the AEZERO implementations are not affected.

Received payment authorizations may be valid for at most 3600 seconds (`VALIDITY_TOO_LONG`).

## Updating

- **Isolated signer: run the installer again.** The signer uses its own copy of the code, so updating the npm package alone leaves the old code running. Use `sudo node signer/install.js` **with the same options as before** (`--base-sepolia`, `--base-rpc`, `--sim-state`, `--agent-user`): the configuration is written again. Keys and ledger are kept. **The installer offers the default mandate again:** if you use your own mandate, answer `N`, and do not pass `--yes`, or the default one replaces it.
- **Installer and npm:** run the installer from a global installation (`npm install -g aezero@beta`) or from the repository. From a project-local `npm install` it stops with `ENOENT ... node_modules/@noble` and changes nothing that is in use.
- **Data:** no migration. Homes created by 0.2.0-beta.0 and 0.3.0-beta.0 keep working, receipts verify in both directions, and earlier spending still counts.
- **Budgets may look smaller.** Where the fee of an old attempt was never recorded, its maximum now counts against the period limit.

## Validation

| Check | Result |
|---|---|
| Node.js reference | 158/158 tests |
| Python | 61 tests; interop with Node.js 18/18 |
| Swift | 187 self-test, 113 end-to-end checks; interop 15/15 |
| Negative vectors | 28/28 rejected by all three implementations |
| x402 with the official SDK 2.34.0, offline | 5/5 |
| Homes of 0.2.0-beta.0 and 0.3.0-beta.0 | 7/7 checks each |
| Base Sepolia, live | 15/15; through MCP 14/14; faults 13/13 |
| Stellar testnet, live | 11/11; faults 5/5 |
| x402 with the official SDK, live | 3/3, including the public facilitator |
| Isolation in a Linux VM (run after publication, 2027-01-01) | access audit, mandate regression and update from 0.3.0-beta.0 as expected; two installer limitations, see "Updating" |
| macOS installer | **Not run** |

These are the developer's own tests.

## Remaining risks

- A process killed in the instant it removes a dead process's lock leaves `signer.lock.recovery`. The signer then refuses every payment (`SIGNER_BUSY`) until the operator deletes that file.
- No independent audit. The internal audit did not cover the isolated signer (`ref/signer`) as an area.
- A payee that accepts payments without a receipt can still be given an authorization copied from a pending transaction. `allowUnbound: false` prevents it.
- A payer that repeatedly makes the payee's transaction fail costs it real fees, up to the payee's period limit.
- The low-severity findings of the audit are open. Among them: a lagging Stellar node can make an applied payment look expired and payable again.
- An administrator of the host, or anyone controlling the operator's account, defeats every local mechanism.
- The Base adapter needs a node that serves the contract's state at the block of the settlement. The default node does.
- If a payer cancels an authorization on the network, the payee's entry stays open. It costs no budget.
- A single RPC endpoint is trusted for payment outcomes.

Everything else about 0.3: `RELEASE_NOTES_0.3.md`.
