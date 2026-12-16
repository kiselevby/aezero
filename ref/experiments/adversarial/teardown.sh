#!/bin/sh
# Removes everything setup.sh created: the test agent account and its home, the isolated
# signer with its state and operator key, the simulated network, and both sudo rules.
#
#   sudo sh ref/experiments/adversarial/teardown.sh
set -eu
[ "$(id -u)" = 0 ] || { echo "Run with sudo." >&2; exit 1; }
AGENT=aezero-agent
printf 'Delete the test agent account, the isolated signer with its keys and ledger, and the simulated network? [y/N] '
read -r answer
case "$answer" in y|Y|yes) ;; *) echo "Nothing removed."; exit 0 ;; esac
rm -f /etc/sudoers.d/aezero-redteam /etc/sudoers.d/aezero-signer
rm -rf /usr/local/aezero-signer
if [ "$(uname)" = Darwin ]; then
  rm -rf /var/db/aezero-signer /var/db/aezero-operator /Users/Shared/aezero-agent
  for u in "$AGENT" _aezero; do id "$u" >/dev/null 2>&1 && dscl . -delete "/Users/$u"; done
  dscl . -read /Groups/_aezero >/dev/null 2>&1 && dscl . -delete /Groups/_aezero
else
  rm -rf /var/lib/aezero-signer /var/lib/aezero-operator
  id "$AGENT" >/dev/null 2>&1 && userdel --remove "$AGENT"
  id _aezero >/dev/null 2>&1 && userdel _aezero
fi
rm -rf /Users/Shared/aezero-sim
echo "Removed."
