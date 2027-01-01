# AEZERO signer

License: Apache-2.0. Draft 0.3. Test networks only until a separate decision.

The signer holds the agent's keys, ledger and mandate, and is the only thing that can spend. The agent talks to it through one entry and gets public data back. `SPEC.md` 3.6 states what it must guarantee against an agent that runs arbitrary code under its own account; this file says how the reference implementation does it, where, and at what cost.

## Two modes

| Mode | How | Isolation | Use |
|---|---|---|---|
| Isolated | `sudo node signer/install.js` | `verified` when the agent's account is a standard one; `unverified` when it is an administrator | an agent you do not fully trust |
| Local | `AEZERO_SIGNER=local`, or no isolated signer installed | `unverified` | tests and development; main networks are always refused |

The client (`client.js`) picks the isolated signer when it is installed. Both modes run the same service (`service.js`) and the same checks; only the boundary differs.

## How the isolated signer meets 3.6

| Property | Mechanism | Checked at every call (`isolation.js`) |
|---|---|---|
| I1 keys | state in `/var/lib/aezero-signer` (Linux) or `/var/db/aezero-signer` (macOS), owned by the hidden account `_aezero`, mode 0700 | state not readable or writable by the caller |
| I2 state | the same directory; the agent can neither write nor restore it; reinstalling needs root | as above; a missing ledger is `CORRUPTED_STATE` |
| I3 code | code and a copy of Node under `/usr/local/aezero-signer`, owned by root, not writable by group or others, nor are its parent directories | every path and parent owned by root, no group/other write |
| I4 single entry | one sudo rule: the agent's account may run `bin/aezero-signer` as `_aezero` with no arguments; the launcher clears the environment (`env -i`) and starts Node with prototype mutation disabled; requests arrive as JSON on stdin (1 MiB at most) | caller identity from sudo; the caller is not root and not `_aezero` |
| I5 serialization | an exclusive lock on the state directory around every operation. If every call gives `SIGNER_BUSY` and the state directory contains `signer.lock.recovery`, a process was killed while removing a dead process's lock: the operator deletes that file | — |
| I6 time | the system clock of the signer process; no operation takes a time from the request | `CLOCK_ROLLBACK` against the latest ledger entry |
| I7 operator | operator key in a root-only file (`/var/lib/aezero-operator`); operator commands need sudo (`bin/aezero-operator`) | — |

An agent whose account is in an administrator group (`admin`, `wheel`, `sudo`, `root`) can undo all of this, so the signer reports `unverified` for it and refuses main networks.

## Requirements

- Linux or macOS, with `sudo` and the operator's administrator password (the operator runs the installer; the agent never does).
- Node.js ≥ 20, installed where only root can change it.
- The agent runs under a **standard** account, separate from the operator's.
- Working host-name resolution: `sudo` resolves the host's own name on every call. Without it (for example offline, with the name missing from `/etc/hosts`) every payment waits for a DNS timeout, about 10 s in our test.

## Operating systems

Operating-system support is a property of this implementation, not of the protocol. `SPEC.md` requires the isolation properties; it does not require an operating system or a mechanism.

| OS | Status in 0.3 | Meaning |
|---|---|---|
| Linux | **Tested** | Reference isolation environment. Installed and checked in a disposable VM (Ubuntu 24.04): access audit, `isolation: verified`, mandate regression tests, timing (`experiments/isolation-vm/`, `evidence/isolation-vm/`) |
| macOS | **Experimental** | The isolated-signer installer is implemented (`dscl` for the account) but not validated. The local signer works; it reports `unverified` |
| Windows | **Testnet only** | No isolated signer; isolation is not confirmed. The local signer works for simulation and test networks |

Containers, VMs, a second machine and hardware signers are not required. Any of them may also meet `SPEC.md` 3.6; this implementation does not provide one.

## First run (three operator actions)

1. `sudo node signer/install.js [--base-sepolia]`: creates the account, state, operator key, identity and wallets, and prints a default test mandate in plain language.
2. Confirm it (`y`). Main networks are never in the default mandate.
3. Fund the printed wallet address from a test-network faucet.

Running the installer again updates the code and keeps keys, ledger and mandate; only `aezero-operator mandate` replaces a mandate. (0.3.0-beta.1 and earlier offer the default mandate again, and sign it with `--yes`.)

Then the operator uses `sudo /usr/local/aezero-signer/bin/aezero-operator status | mandate [days] | approve <file>`. Remove everything with `sudo node signer/uninstall.js` (`--delete-state` also removes keys and ledger, after confirmation).

## Measured performance

| Measurement | Result | Where |
|---|---|---|
| One payment, full path (CLI → signer → stand-in chain), Linux VM | median 176 ms with the signer in the agent's process (0.2 architecture); 292 ms isolated | `evidence/isolation-vm/` |
| Isolation overhead per call | about 115 ms (sudo and a separate process) | same |
| 200 payments by 20 concurrent processes, local signer, simulated network | 65–72 payments per second; about 500–600 `SIGNER_BUSY` refusals, all retried; no double payment | `test/load.test.js` |
| One payment on Base Sepolia | seconds, dominated by the network | `evidence/v0.3/` |

The isolated signer serializes every operation, so throughput is bounded by one payment at a time per signer. Agents that pay in bursts should expect `SIGNER_BUSY` and retry the same terms (`SPEC.md` 4.4, Retries).

## What is not claimed

- No independent security review has been done. The VM test checks the access-control preconditions and the mandate logic through the normal interface; it does not try to defeat the isolation.
- An administrator on the host, or anyone who controls the operator's account, defeats every local mechanism.
- The macOS path is untested.
