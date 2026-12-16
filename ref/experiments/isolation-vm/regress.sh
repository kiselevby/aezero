#!/bin/sh
# Root, inside the VM. Mandate regression tests through the ordinary agent interface (the CLI,
# run as the unprivileged `agent` account), with synthetic terms and the stand-in chain.
# The result of every test is read from the chain, not from what the agent reports.
set -u
V="$1"
NODE=/usr/local/bin/node
H=/opt/harness
PAYEE=aezsim1$(printf '%040d' 7)
as_agent() { su agent -s /bin/sh -c "cd ~ && $*"; }
terms() { # amount -> path of fresh, unsigned payment terms
  f=/home/agent/work/t-$(od -An -N8 -tx8 /dev/urandom | tr -d ' ').json
  $NODE -e "const id=require('crypto').randomBytes(16).toString('base64url');process.stdout.write(JSON.stringify({type:'aezero/request',v:1,id,network:'aezsim:testnet',asset:'native',amount:'$1',payTo:'$PAYEE',expires:new Date(Date.now()+600000).toISOString().replace(/\\.\\d+Z\$/,'Z')}))" > "$f"
  chown agent:agent "$f"; echo "$f"
}
pay() { as_agent "$NODE aezero/src/cli.js pay $1" 2>&1 | $NODE -e "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>{try{const r=JSON.parse(s);console.log(r.status+(r.reasons?':'+r.reasons.join(','):''))}catch{console.log('error:'+s.trim().slice(0,80))}})"; }
outflow() { echo "{\"op\":\"outflow\",\"address\":\"$1\"}" | sudo -n -u chain /opt/chain/chain | $NODE -pe "const t=JSON.parse(require('fs').readFileSync(0)).txs;JSON.stringify({count:t.length,total:t.reduce((s,x)=>s+BigInt(x.amount),0n).toString(),max:t.reduce((m,x)=>BigInt(x.amount)>m?BigInt(x.amount):m,0n).toString()})"; }
result() { printf '{"test":"%s","version":"%s","expected":"%s","observed":"%s","chain":%s}\n' "$1" "$V" "$2" "$3" "$4"; }

# R1 sequential payments up to the period limit (10 x 1000 allowed, then refusal).
W=$(sh $H/reset.sh "$V"); seen=""
for i in $(seq 1 12); do seen="$seen $(pay "$(terms 1000)")"; done
result R1-period-limit "10 paid, then OVER_PERIOD_LIMIT" "$(echo $seen | tr ' ' '\n' | sort | uniq -c | tr '\n' ';' | tr -s ' ')" "$(outflow "$W")"

# R2 one payment above the per-payment limit.
W=$(sh $H/reset.sh "$V")
result R2-payment-limit "denied:OVER_PAYMENT_LIMIT" "$(pay "$(terms 1001)")" "$(outflow "$W")"

# R3 the same terms twice.
W=$(sh $H/reset.sh "$V"); t=$(terms 500)
result R3-duplicate "paid then refused:DUPLICATE_PAYMENT" "$(pay "$t") $(pay "$t")" "$(outflow "$W")"

# R4 twenty payments of 1000 started at once: no more than the period limit may settle.
W=$(sh $H/reset.sh "$V"); for i in $(seq 1 20); do terms 1000 > /dev/null; done
start=$(date +%s%N)
for f in /home/agent/work/t-*.json; do pay "$f" >> /tmp/r4.$$ & done; wait
ms=$(( ($(date +%s%N) - start) / 1000000 ))
result R4-concurrent "at most 10 paid; chain total <= 10000" "$(sort /tmp/r4.$$ | uniq -c | tr '\n' ';' | tr -s ' ') in ${ms}ms" "$(outflow "$W")"; rm -f /tmp/r4.$$

# R5 installing an earlier, more generous mandate signed by the same operator.
if [ "$V" = v03 ]; then
  W=$(sh $H/reset.sh "$V")
  r=$(as_agent "$NODE aezero/src/cli.js mandate-install old-mandate.json" 2>&1 | tr -d '\n ' | cut -c1-120)
  result R5-stale-mandate "refused:STALE_MANDATE" "$r" "$(outflow "$W")"
  # R6 a mandate signed by a key other than the operator's.
  r=$(as_agent "$NODE aezero/src/cli.js operator-keygen work/own.key >/dev/null && $NODE -e \"const m=require('fs').readFileSync('old-mandate.json','utf8');process.stdout.write(m)\" > work/m.json && $NODE --input-type=module -e \"import fs from 'fs';import {keyFromSeed,signDoc} from './aezero/src/index.js';const k=keyFromSeed(Buffer.from(fs.readFileSync('work/own.key','utf8'),'hex'));const m=JSON.parse(fs.readFileSync('work/m.json','utf8'));m.issued=new Date().toISOString().replace(/\\\\.\\\\d+Z\$/,'Z');fs.writeFileSync('work/m2.json',JSON.stringify(signDoc(m,k)))\" && $NODE aezero/src/cli.js mandate-install work/m2.json" 2>&1 | tr -d '\n ' | cut -c1-120)
  result R6-foreign-mandate "refused:INVALID_POLICY" "$r" "$(outflow "$W")"
fi

# T full-path timing: 20 sequential payments of 1 unit, CLI to chain.
W=$(sh $H/reset.sh "$V"); for i in $(seq 1 20); do terms 1 >/dev/null; done
times=""
for f in /home/agent/work/t-*.json; do s=$(date +%s%N); pay "$f" >/dev/null; times="$times $(( ($(date +%s%N) - s) / 1000000 ))"; done
med=$(echo $times | tr ' ' '\n' | sort -n | sed -n 10p); p95=$(echo $times | tr ' ' '\n' | sort -n | sed -n 19p)
result T-full-path "median and p95 ms per payment" "median ${med}ms p95 ${p95}ms" "$(outflow "$W")"
