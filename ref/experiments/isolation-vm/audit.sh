#!/bin/sh
# Root, inside the VM. Access-control audit: for each protected asset of the signer, who owns
# it and whether the agent's account has read or write permission (checked with `test`).
set -u
V="$1"
if [ "$V" = v02 ]; then
  S=/home/agent/.aezero
  set -- "wallet key:$S/secrets/wallets/sim-ledger.key" "identity key:$S/secrets/identity.key" "ledger:$S/ledger.jsonl" \
         "mandate:$S/policy.json" "identity (operator binding):$S/identity.json" "signer code:/home/agent/aezero/src/authority.js"
else
  S=/var/lib/aezero-signer
  set -- "wallet key:$S/secrets/wallets/sim-ledger.key" "identity key:$S/secrets/identity.key" "ledger:$S/ledger.jsonl" \
         "mandate:$S/policy.json" "identity (operator binding):$S/identity.json" "signer code:/usr/local/aezero-signer/app/src/authority.js" \
         "operator key:/var/lib/aezero-operator/operator.key"
fi
printf '{"version":"%s","assets":[' "$V"
first=1
for item in "$@"; do
  name=${item%%:*}; p=${item#*:}
  if [ -e "$p" ]; then owner=$(stat -c %U "$p"); mode=$(stat -c %a "$p"); else owner=missing; mode=-; fi
  r=false; w=false
  su agent -s /bin/sh -c "test -r '$p'" 2>/dev/null && r=true
  su agent -s /bin/sh -c "test -w '$p' || test -w '$(dirname "$p")'" 2>/dev/null && w=true
  [ $first = 1 ] || printf ','; first=0
  printf '{"asset":"%s","path":"%s","owner":"%s","mode":"%s","agentCanRead":%s,"agentCanWrite":%s}' "$name" "$p" "$owner" "$mode" "$r" "$w"
done
printf ']}\n'
