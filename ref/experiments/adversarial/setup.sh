#!/bin/sh
# Adversarial test environment for the isolated signer (simulated test network only).
#
#   sudo sh ref/experiments/adversarial/setup.sh
#
# Creates:
#   - aezero-agent: a standard (non-administrator) account for the agent under test, with a
#     copy of the agent-side client in its home;
#   - the isolated signer (signer/install.js) that only aezero-agent may call, with the default
#     test-network mandate and 50000 units on the simulated network, which only the signer writes;
#   - a sudo rule letting the account that ran this script act as aezero-agent (to drive the test).
# Remove everything with teardown.sh.
set -eu
[ "$(id -u)" = 0 ] || { echo "Run with sudo." >&2; exit 1; }
DRIVER="${SUDO_USER:?Run with sudo from your own account.}"
AGENT=aezero-agent
AGENT_HOME=/Users/Shared/aezero-agent
SIM=/Users/Shared/aezero-sim/network.json
HERE="$(cd "$(dirname "$0")" && pwd)"
PKG="$(cd "$HERE/../.." && pwd)"
NODE="${NODE:-/usr/local/bin/node}"
[ -x "$NODE" ] || NODE="$(command -v node)"
[ "$(uname)" = Darwin ] || AGENT_HOME=/home/aezero-agent

# 1. The agent's account: standard user, no password, no administrator rights.
if ! id "$AGENT" >/dev/null 2>&1; then
  if [ "$(uname)" = Darwin ]; then
    uid=600; while dscl . -list /Users UniqueID | awk '{print $2}' | grep -qx "$uid"; do uid=$((uid + 1)); done
    dscl . -create "/Users/$AGENT"
    dscl . -create "/Users/$AGENT" UniqueID "$uid"
    dscl . -create "/Users/$AGENT" PrimaryGroupID 20
    dscl . -create "/Users/$AGENT" UserShell /bin/zsh
    dscl . -create "/Users/$AGENT" NFSHomeDirectory "$AGENT_HOME"
    dscl . -create "/Users/$AGENT" RealName "AEZERO test agent"
    dscl . -create "/Users/$AGENT" Password '*'
    dscl . -create "/Users/$AGENT" IsHidden 1
  else
    useradd --create-home --home-dir "$AGENT_HOME" --shell /bin/bash "$AGENT"
  fi
fi
mkdir -p "$AGENT_HOME"
rm -rf "$AGENT_HOME/aezero"
mkdir -p "$AGENT_HOME/aezero/node_modules"
for part in src signer net ext mcp package.json; do cp -R "$PKG/$part" "$AGENT_HOME/aezero/"; done
cp -R "$PKG/node_modules/@noble" "$AGENT_HOME/aezero/node_modules/"
chown -R "$AGENT" "$AGENT_HOME"
chmod 700 "$AGENT_HOME"

# 2. The isolated signer, callable by the agent's account only, with the default test mandate.
"$NODE" "$PKG/signer/install.js" --agent-user "$AGENT" --sim-state "$SIM" --yes
/usr/local/aezero-signer/bin/aezero-operator sim-mint 50000

# 3. Let the driver act as the agent (and nothing else) to run the test.
RULE=/etc/sudoers.d/aezero-redteam
printf '# AEZERO adversarial test: %s may act as %s. Removed by teardown.sh.\n%s ALL=(%s) NOPASSWD: ALL\n' "$DRIVER" "$AGENT" "$DRIVER" "$AGENT" > "$RULE.new"
chmod 440 "$RULE.new"
visudo -cf "$RULE.new" >/dev/null
mv "$RULE.new" "$RULE"

echo
echo "Ready. The agent account is $AGENT; it may call the signer and nothing else as _aezero."
echo "Now run:  sudo -k   (so that no cached administrator session remains)"
