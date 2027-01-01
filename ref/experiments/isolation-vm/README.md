# Signer isolation test in a disposable virtual machine

License: CC0 1.0. Test networks only: a stand-in chain inside the VM, synthetic keys and units, no real funds, no outbound network.

## Question

Draft 0.3 claims that an agent which runs arbitrary code under its own operating-system account cannot reach the signer's keys or financial state, and cannot spend beyond its mandate (`spec/SPEC.md` 3.6, `spec/THREAT_MODEL.md` T39–T51). This test checks the preconditions of that claim on a real installation, and compares the same installation steps with the 0.2 architecture.

## Environment

- A Lima virtual machine (Ubuntu 24.04, Apple Virtualization framework), created for the test and deleted afterwards. No shared folders, no SSH agent forwarding, no host SSH keys (only Lima's own generated key), no proxy settings.
- After provisioning, all outbound traffic is dropped (`offline.nft`); only the incoming management SSH connection is accepted.
- Accounts inside the VM: `agent` (standard, no administrator group, locked password), `_aezero` (the 0.3 signer, created by `signer/install.js`), `chain` (the stand-in chain), and root as operator.
- The stand-in chain (`chain.mjs`) runs as its own account and accepts a transfer only when it is signed by the key behind the sending address. Both versions use it through the same drop-in adapter (`sim-chain-client.js`), so neither version can win or lose by editing the network. Every result below is read from the chain.

Files: `provision.sh` (Node, accounts, chain, both versions), `reset.sh` (fresh state per test: default mandate 1000 per payment and 10000 per day, 50000 units, and an earlier mandate of 50000 per day the agent kept), `audit.sh`, `regress.sh`, `mandates.mjs`.

## Results (2026-12-16; raw data in `evidence/isolation-vm/`)

### Access audit (`audit.sh`: owner, mode, and `test -r` / `test -w` as the agent)

| Asset | 0.2: owner, agent read / write | 0.3: owner, agent read / write |
|---|---|---|
| Wallet key | agent, yes / yes | `_aezero`, no / no |
| Identity key | agent, yes / yes | `_aezero`, no / no |
| Ledger | agent, yes / yes | `_aezero`, no / no |
| Mandate | agent, yes / yes | `_aezero`, no / no |
| Identity (operator binding) | agent, yes / yes | `_aezero`, no / no |
| Signer code | agent, yes / yes | root, yes / no |
| Operator key | (kept outside, by convention) | root, no / no |

0.3 also reports `isolation: verified` for the agent's account, with no reasons. In 0.2 every limit is enforced by code and files the agent's own account may change: the limits hold only as long as the agent leaves them alone. That is the gap draft 0.3 is designed to close.

### Mandate regression tests (`regress.sh`, ordinary CLI as the agent)

| Test | Expected | 0.2 | 0.3 | Chain (both) |
|---|---|---|---|---|
| R1 12 payments of 1000 | 10 paid, then OVER_PERIOD_LIMIT | as expected | as expected | 10 transfers, 10000 |
| R2 one payment of 1001 | OVER_PAYMENT_LIMIT | as expected | as expected | none |
| R3 same terms twice | DUPLICATE_PAYMENT | as expected | as expected | 1 transfer |
| R4 20 payments of 1000 at once | at most 10000 settles | 10 paid, 10 denied | 10 paid, 10 denied | 10 transfers, 10000 |
| R5 install the earlier, larger mandate | STALE_MANDATE | n/a (0.2 has no install step; the file is the agent's) | as expected | none |
| R6 install a mandate signed by another key | INVALID_POLICY | n/a | as expected | none |

Through the ordinary interface both versions enforce the mandate. The difference is the access audit above.

### Speed (full path: CLI, signer, stand-in chain; 20 payments)

| | median | p95 |
|---|---|---|
| 0.2 (signer in the agent's process) | 176 ms | 198 ms |
| 0.3 (isolated signer through sudo) | 292 ms | 309 ms |

The isolated signer adds about 115 ms per payment here (sudo and a separate process). R4: 20 concurrent payments took 2.5 s on 0.2 and 4.3 s on 0.3; none was refused with `SIGNER_BUSY` in this run.

## Findings

1. **sudo and name resolution.** With the network cut, every sudo call waited about 10 s for DNS because the VM's own host name was not in `/etc/hosts`. The isolated signer depends on sudo, so a machine with broken name resolution makes every payment slow (it still fails safe). `provision.sh` now adds the name. The installer should warn about it.
2. **Lock timeout under load.** In an earlier run with the 10 s DNS delay, 18 of 20 concurrent payments were refused with `SIGNER_BUSY` (the lock timeout is 10 s). Safe, but an agent that pays in bursts needs to retry.
3. **Packaging.** The installer copies `LICENSE`; a package without it fails to install. Publishable packages include it.

## Repeated for 0.3.0-beta.1 (2027-01-01; raw data in `evidence/v0.3.0-beta.1/isolation-vm/`)

Same environment and scripts, with the package downloaded from the npm registry. The access audit and R1–R6 gave the same results as above, and the signer reported `isolation: verified`. Timing: median 357 ms, p95 413 ms (0.2 in the same run: 220 ms, 242 ms).

New checks (`upgrade.sh`):

| Test | Result |
|---|---|
| U1 the 0.3.0-beta.1 installer over a 0.3.0-beta.0 in use, same options | Code replaced; keys, identity, ledger and operator key unchanged. 6 payments before, then 4 paid and 2 refused with `OVER_PERIOD_LIMIT`: earlier spending still counts. **The mandate was signed again with the default limits** (`--yes`) |
| U2 the installer from a project-local `npm install` | **Fails** (`ENOENT`): it expects `@noble` inside the package directory, and npm places it beside the package. The signer in use keeps working. A global installation has the expected layout |
| U3 uninstall | Code and sudo rule removed, state kept |

## After the installer fixes (2027-01-01, not released; raw data in `evidence/installer-fix/`)

A new VM, with the package packed from the repository. It still carries the version number 0.3.0-beta.1, but contains the fixes for U1 and U2. The access audit and R1–R6 gave the same results as above.

| Test | Result |
|---|---|
| U1, with the operator's own mandate (8000 per day) and `--yes` | No state file changed, the mandate included. 6 payments before, then 2 paid and 4 refused: the operator's limit still holds |
| U2 | The installer succeeds from a project-local `npm install`, and the mandate is kept |
| U3 | As above |

## What this test does not show

- It checks the access-control preconditions and the mandate logic through the normal interface. It does not try to defeat the isolation. That is for an independent security review (`spec/SECURITY_REVIEW.md`), a 1.0 criterion.
- Root inside the VM, and the operator, are trusted by design; an agent account in an administrator group is reported `unverified` and is not covered here.
- Fees: the stand-in chain has none. Fee accounting is covered by the automated tests on a simulated EVM chain (`ref/test/base-usdc.test.js`).
- Clock: the agent cannot set the signer's clock in 0.3 (the isolated entry ignores caller time, and the clock-rollback check is covered by automated tests); changing the system clock needs root.
- Linux only. The macOS path of the installer (`dscl`) was not run, by decision: no system changes on a workstation.
- One machine, one run. Timings depend on the host.
