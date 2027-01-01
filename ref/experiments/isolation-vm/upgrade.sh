#!/bin/sh
# Root, inside the VM. Repeated installation: 0.3.0-beta.0 in use, then the installer of the
# version under test (v03.tar) with the same options. State must be kept, the operator's own
# mandate (8000 per day) included, and earlier spending must still count.
set -u
NODE=/usr/local/bin/node; H=/opt/harness; S=/var/lib/aezero-signer; O=/var/lib/aezero-operator; APP=/usr/local/aezero-signer
PAYEE=aezsim1$(printf '%040d' 7)
mkdir -p /opt/aezero-v03b0 && tar -xf /tmp/in/v03b0.tar -C /opt/aezero-v03b0 --strip-components=1 && cp /tmp/in/sim-chain-client.js /opt/aezero-v03b0/src/adapters/sim-ledger.js && chown -R root:root /opt/aezero-v03b0
as_agent() { su agent -s /bin/sh -c "cd ~ && $*"; }
code() { rm -rf /home/agent/aezero; cp -R "$1" /home/agent/aezero; chown -R agent:agent /home/agent/aezero; }
pay() { f=/home/agent/work/u-$(od -An -N8 -tx8 /dev/urandom | tr -d ' ').json
  $NODE -e "const id=require('crypto').randomBytes(16).toString('base64url');process.stdout.write(JSON.stringify({type:'aezero/request',v:1,id,network:'aezsim:testnet',asset:'native',amount:'1000',payTo:'$PAYEE',expires:new Date(Date.now()+600000).toISOString().replace(/\\.\\d+Z\$/,'Z')}))" > $f; chown agent:agent $f
  as_agent "$NODE aezero/src/cli.js pay $f" 2>&1 | $NODE -e "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>{try{const r=JSON.parse(s);console.log(r.status+(r.reasons?':'+r.reasons.join(','):''))}catch{console.log('error:'+s.trim().slice(0,100).replace(/[\"\n]/g,' '))}})"; }
count() { sort | uniq -c | tr '\n' ';' | tr -s ' '; }
sums() { sha256sum $S/secrets/identity.key $S/secrets/wallets/sim-ledger.key $S/identity.json $S/ledger.jsonl $S/policy.json $O/operator.key; }
pkill -u agent 2>/dev/null; rm -rf $S $O $APP /home/agent/work; mkdir -p /home/agent/work; chown agent:agent /home/agent/work
$NODE /opt/aezero-v03b0/signer/install.js --agent-user agent --yes > /tmp/u0.json 2>/tmp/u0.err || { cat /tmp/u0.err; exit 1; }
code /opt/aezero-v03b0
W=$($NODE -pe 'JSON.parse(require("fs").readFileSync("/tmp/u0.json")).wallets[0].address')
echo "{\"op\":\"mint\",\"address\":\"$W\",\"amount\":\"50000\"}" | sudo -n -u chain /opt/chain/chain >/dev/null
sleep 2; AGENT_ID=$($NODE -pe 'JSON.parse(require("fs").readFileSync("/tmp/u0.json")).identity')
$NODE $H/mandates.mjs $O/operator.key "$AGENT_ID" strict > /home/agent/strict.json; chown agent:agent /home/agent/strict.json
as_agent "$NODE aezero/src/cli.js mandate-install strict.json" >/dev/null
before=$(for i in 1 2 3 4 5 6; do pay; done | count)
sums > /tmp/s0; v0=$($NODE -p "require('$APP/app/package.json').version")
$NODE /opt/aezero-v03/signer/install.js --agent-user agent --yes > /tmp/u1.json 2>/tmp/u1.err; rc=$?
sums > /tmp/s1; v1=$($NODE -p "require('$APP/app/package.json').version")
code /opt/aezero-v03
changed=$(diff /tmp/s0 /tmp/s1 | sed -n 's/^> [0-9a-f]* *//p' | tr '\n' ' ')
samecode=$(diff -r /opt/aezero-v03/src $APP/app/src >/dev/null && diff -r /opt/aezero-v03/signer $APP/app/signer >/dev/null && echo true || echo false)
after=$(for i in 1 2 3 4 5 6; do pay; done | count)
iso=$(as_agent "$NODE aezero/src/cli.js info" | $NODE -pe 'JSON.parse(require("fs").readFileSync(0)).isolation')
chain=$(echo "{\"op\":\"outflow\",\"address\":\"$W\"}" | sudo -n -u chain /opt/chain/chain | $NODE -pe "const t=JSON.parse(require('fs').readFileSync(0)).txs;JSON.stringify({count:t.length,total:t.reduce((s,x)=>s+BigInt(x.amount),0n).toString()})")
printf '{"test":"U1-repeated-installation","from":"%s","to":"%s","exit":%s,"changedFiles":"%s","installedCodeIsNew":%s,"paidBefore":"%s","after":"%s","isolation":"%s","chain":%s}\n' "$v0" "$v1" "$rc" "$changed" "$samecode" "$before" "$after" "$iso" "$chain"
# U2: the installer run from a project-local npm layout (dependencies beside the package).
rm -rf /opt/hoisted; mkdir /opt/hoisted; tar -xf /tmp/in/hoisted.tar -C /opt/hoisted; chown -R root:root /opt/hoisted
$NODE /opt/hoisted/node_modules/aezero/signer/install.js --agent-user agent --yes >/dev/null 2>/tmp/u2.err; rc=$?; sums > /tmp/s2
printf '{"test":"U2-npm-local-layout","exit":%s,"mandateKept":%s,"message":"%s","signerWorks":"%s"}\n' "$rc" "$([ "$(grep policy /tmp/s1)" = "$(grep policy /tmp/s2)" ] && echo true || echo false)" "$(tail -1 /tmp/u2.err | tr '"' "'" | cut -c1-200)" "$(as_agent "$NODE aezero/src/cli.js info" 2>&1 | $NODE -pe 'try{JSON.parse(require("fs").readFileSync(0)).isolation}catch{"no"}')"
# U3: uninstall.
$NODE /opt/aezero-v03/signer/uninstall.js >/tmp/u3.log 2>&1 </dev/null; rc=$?
printf '{"test":"U3-uninstall","exit":%s,"codeLeft":%s,"sudoRuleLeft":%s,"stateKept":%s}\n' "$rc" "$([ -e $APP ] && echo true || echo false)" "$(ls /etc/sudoers.d | grep -qi aezero && echo true || echo false)" "$([ -e $S ] && echo true || echo false)"
