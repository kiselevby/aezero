# Dedicated Contribution Wallet: Offline Creation and Backup

Status: **instructions only. No wallet has been created and no address has been published.** Creating the wallet and publishing its address are separate steps.

The wallet receives voluntary contributions listed in an optional `SUPPORT.json`. It never appears in the protocol core and gives its holder no power over the protocol.

## 1. Decisions to make first

- **Network.** The project has only been validated on the Stellar test network; the instructions below assume a Stellar account. A main-network account exists only after it receives a first payment of at least the network's minimum balance, which means real funds.
- **Custody.** Who holds the backup copies, and how many must cooperate to recover them. One person holding the only copy is a single point of failure.
- **Privacy.** A public address is not anonymous. Every incoming and outgoing payment is visible and can be linked to other activity. Never send funds from this wallet to an account tied to a person.

## 2. Create the key offline

1. Use a computer that is disconnected from every network for the whole procedure. Ideally boot a fresh operating system from read-only media and run nothing else.
2. Copy the release capsule to it on removable media and verify the capsule against its published digest (`spec/DISTRIBUTION.md`).
3. Generate the key with the reference implementation, which uses the operating system's secure random generator:

   ```sh
   export AEZERO_HOME="$(mktemp -d)"
   node ref/src/cli.js init >/dev/null
   node -e "
     import('./ref/src/index.js').then(async ({ Home, Signer }) => {
       const { createStellarTestnet } = await import('./ref/net/stellar.js');
       const w = new Signer({ home: new Home(), adapters: [createStellarTestnet()] }).createWallet('stellar:testnet');
       console.log(w.address);
     });"
   ```

   This prints the public address (`G…`). The secret is the 64-hex-digit seed in `$AEZERO_HOME/secrets/wallets/stellar-testnet.key`. The same Ed25519 key is valid on every Stellar network. The label "testnet" only names the file.

4. Check that the seed really gives the address, by deriving it again:

   ```sh
   node -e "
     import('./ref/src/crypto.js').then(async ({ keyFromSeed }) => {
       const { encodeAccount } = await import('./ref/net/stellar.js');
       const seed = require('fs').readFileSync(process.argv[1], 'utf8').trim();
       console.log(encodeAccount(keyFromSeed(Buffer.from(seed, 'hex')).publicKey));
     });" "$AEZERO_HOME/secrets/wallets/stellar-testnet.key"
   ```

## 3. Back up

- Write the seed by hand, or stamp it into metal, at least twice. Check each copy character by character against the screen.
- Store the copies in separate physical places. Optionally split the seed with a threshold secret-sharing scheme so that no single location can reconstruct it.
- Never photograph it, print it on a networked printer, store it in a cloud service, or type it into any networked device.
- Record the public address separately. It is not secret.
- Then delete the home directory (`rm -rf "$AEZERO_HOME"`) and shut the machine down.

## 4. Test recovery before use

On the offline machine, re-derive the address from one backup copy (step 2.4) and compare it with the recorded address. Do this for every copy. Do not publish the address until recovery has been tested.

## 5. Publishing the address

- Put the address into a `SUPPORT.json` at the repository root, outside `spec/` and the core. Never put it in examples, tests, or defaults.
- Release notes say that support is voluntary, that using the project never requires payment, and that the address is public and not anonymous.
- Spending from the wallet requires a main-network signer, which this project does not provide. Do it from the offline machine with separately reviewed software.
