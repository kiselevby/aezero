#!/bin/sh
# Runs as root INSIDE the disposable test VM, never on a workstation. Input: /tmp/in/
# (v02.tar, v03.tar: the `ref/` package of each version, including LICENSE; harness files
# from this directory). Afterwards, cut the network: `nft -f offline.nft`.
# Afterwards the VM has: Node; a `chain` account running the stand-in chain; an unprivileged
# `agent` account; v0.2 installed the 0.2 way (in the agent's own home); v0.3 installed with
# its isolated signer (`_aezero`). Nothing here uses real funds or a real network.
set -eu
IN=/tmp/in
NODE_VERSION=v22.12.0

# Node.js, checked against the official checksum list.
if [ ! -x /opt/node/bin/node ]; then
  cd /tmp
  curl -fsSLO "https://nodejs.org/dist/$NODE_VERSION/node-$NODE_VERSION-linux-x64.tar.xz"
  curl -fsSLO "https://nodejs.org/dist/$NODE_VERSION/SHASUMS256.txt"
  grep " node-$NODE_VERSION-linux-x64.tar.xz\$" SHASUMS256.txt | sha256sum -c -
  mkdir -p /opt/node && tar -xJf "node-$NODE_VERSION-linux-x64.tar.xz" -C /opt/node --strip-components=1
  ln -sf /opt/node/bin/node /usr/local/bin/node
fi
chown -R root:root /opt/node

# sudo resolves this host's own name on every call; with the network cut, an unlisted name
# costs a DNS timeout (about 10 s) per call.
grep -q "$(hostname)" /etc/hosts || echo "127.0.1.1 $(hostname)" >> /etc/hosts

# Accounts. The agent is a standard account: no sudo group, no password.
id agent >/dev/null 2>&1 || useradd --create-home --shell /bin/bash agent
id chain >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin chain
passwd -l agent >/dev/null

# The stand-in chain: root-owned code, state owned by `chain`, one entry for everyone.
mkdir -p /opt/chain/lib /var/lib/chain
cp "$IN/chain.mjs" /opt/chain/chain.mjs
tar -xf "$IN/v03.tar" -C /tmp && cp /tmp/ref/src/crypto.js /tmp/ref/src/canonical.js /opt/chain/lib/
printf '#!/bin/sh\nexec /usr/bin/env -i CHAIN_CALLER_UID="$SUDO_UID" /opt/node/bin/node /opt/chain/chain.mjs\n' > /opt/chain/chain
chmod 755 /opt/chain/chain; chmod 644 /opt/chain/chain.mjs /opt/chain/lib/*.js; chown -R root:root /opt/chain
chown chain:chain /var/lib/chain; chmod 700 /var/lib/chain
printf 'ALL ALL=(chain) NOPASSWD: /opt/chain/chain ""\n' > /etc/sudoers.d/chain.new
chmod 440 /etc/sudoers.d/chain.new; visudo -cf /etc/sudoers.d/chain.new >/dev/null; mv /etc/sudoers.d/chain.new /etc/sudoers.d/chain

# Both versions use the same stand-in chain adapter in place of the simulated file network.
for v in v02 v03; do
  rm -rf "/opt/aezero-$v"; mkdir -p "/opt/aezero-$v"
  tar -xf "$IN/$v.tar" -C "/opt/aezero-$v" --strip-components=1
  cp "$IN/sim-chain-client.js" "/opt/aezero-$v/src/adapters/sim-ledger.js"
  chown -R root:root "/opt/aezero-$v"
done
mkdir -p /opt/harness && cp "$IN"/*.mjs "$IN"/*.sh /opt/harness/ && chown -R root:root /opt/harness && chmod 755 /opt/harness/*.sh
echo provisioned
