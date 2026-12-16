#!/bin/bash
# End-to-end tests for the aezero CLI on aezsim:testnet (offline).
# Usage: tests/e2e.sh [path-to-aezero-binary] [path-to-vectors.json]
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
BIN="${1:-$HERE/../.build/release/aezero}"
VECTORS="${2:-$HERE/../../../spec/vectors.json}"
W="$HERE/work"
rm -rf "$W"; mkdir -p "$W"
S="$W/state.json"
NOW="2026-01-10T00:00:00Z"
PASS=0; FAIL=0

ok()   { PASS=$((PASS+1)); echo "PASS $1"; }
bad()  { FAIL=$((FAIL+1)); echo "FAIL $1 :: $2"; }
# get FILE-or-JSON PATH : extract a value with a dotted path
get()  { python3 -I -c 'import json,sys
d=json.loads(sys.argv[1])
for k in sys.argv[2].split("."):
    d=d[int(k)] if isinstance(d,list) else d.get(k) if isinstance(d,dict) else None
print(d if isinstance(d,str) else json.dumps(d,separators=(",",":")))' "$1" "$2"; }
expect() { # name json path value
  local got; got="$(get "$2" "$3")"
  if [ "$got" = "$4" ]; then ok "$1"; else bad "$1" "want $3=$4 got $got :: $2"; fi; }
a() { "$BIN" "$@" --now "$NOW"; }

# --- setup: agent A, payee P, second payee P2, operator
a init --home "$W/A" >/dev/null
a init --home "$W/P" >/dev/null
a init --home "$W/P2" >/dev/null
out=$(a init --home "$W/A"); expect "init twice refused" "$out" error.code HOME_EXISTS
AID=$(get "$(cat "$W/A/identity.json")" id)
[ "$(stat -f %Lp "$W/A/secrets")" = 700 ] && [ "$(stat -f %Lp "$W/A/secrets/identity.key")" = 600 ] && ok "secret modes" || bad "secret modes" "-"
[ -f "$W/A/ledger.jsonl" ] && [ ! -s "$W/A/ledger.jsonl" ] && ok "empty ledger created" || bad "empty ledger" "-"
[ ! -e "$W/A/trust.json" ] && ok "no trust store (removed in draft 0.3)" || bad "trust store" "trust.json created"
ST=$(a status --home "$W/A"); expect "isolation reported unverified" "$ST" isolation unverified
expect "aezsim classified testnet" "$ST" networks.aezsim:testnet testnet

WA=$(a wallet --home "$W/A" --state "$S"); AADDR=$(get "$WA" address)
WP=$(a wallet --home "$W/P" --state "$S"); PADDR=$(get "$WP" address)
WP2=$(a wallet --home "$W/P2" --state "$S"); P2ADDR=$(get "$WP2" address)
expect "wallet adapter" "$WA" adapter sim-ledger
expect "identity seq after wallet" "$(cat "$W/A/identity.json")" seq 1
[ "$(stat -f %Lp "$W/A/secrets/wallets/aezsim-testnet.key")" = 600 ] && ok "wallet key mode" || bad "wallet key mode" "-"
grep -q "$(cat "$W/A/secrets/identity.key" | tr -d '\n')" "$W/A/identity.json" "$W/A/ledger.jsonl" && bad "secret leak" "seed found" || ok "no seed in public files"

OPOUT=$(a operator-keygen --out "$W/op.key"); OP=$(get "$OPOUT" operator)
ATK=$(get "$(a operator-keygen --out "$W/attacker.key")" operator)

# --- no operator / no policy: must not spend
R0=$(a request --home "$W/P" --amount 10 --ttl 300); echo "$R0" > "$W/r0.json"
a mint --state "$S" --address "$AADDR" --amount 5000 >/dev/null
out=$(a pay --home "$W/A" --state "$S" --request "$W/r0.json"); expect "no policy -> deny NO_POLICY" "$out" reasons.0 NO_POLICY

expect "set-operator" "$(a set-operator --home "$W/A" --operator "$OP")" operator "$OP"
out=$(a set-operator --home "$W/A" --operator "$ATK"); expect "operator immutable" "$out" error.code OPERATOR_IMMUTABLE

cat > "$W/fields.json" <<EOF
{"agent":"$AID","issued":"2026-01-01T00:00:00Z","expires":"2026-02-01T00:00:00Z","mainnet":false,
 "networks":["aezsim:testnet"],
 "limits":[{"network":"aezsim:testnet","asset":"native","maxPerPayment":"1000","maxPerPeriod":"1500","periodSeconds":86400,"approvalAbove":"500"}],
 "payees":["$PADDR"]}
EOF
a operator-policy --key "$W/attacker.key" --fields "$W/fields.json" > "$W/badpolicy.json"
out=$(a install-policy --home "$W/A" --policy "$W/badpolicy.json"); expect "policy by non-operator refused" "$out" error.code INVALID_POLICY
a operator-policy --key "$W/op.key" --fields "$W/fields.json" > "$W/policy.json"
expect "install policy" "$(a install-policy --home "$W/A" --policy "$W/policy.json")" installed true
expect "reinstall same mandate -> STALE_MANDATE" "$(a install-policy --home "$W/A" --policy "$W/policy.json")" error.code STALE_MANDATE
sed 's/"issued":"2026-01-01T00:00:00Z"/"issued":"2026-01-02T00:00:00Z"/' "$W/fields.json" > "$W/fields2.json"
a operator-policy --key "$W/op.key" --fields "$W/fields2.json" > "$W/policy2.json"
expect "newer mandate installs" "$(a install-policy --home "$W/A" --policy "$W/policy2.json")" installed true
expect "older mandate after newer -> STALE_MANDATE" "$(a install-policy --home "$W/A" --policy "$W/policy.json")" error.code STALE_MANDATE
sed 's/"issued":"2026-01-01T00:00:00Z"/"issued":"2026-01-11T00:00:00Z"/' "$W/fields.json" > "$W/fields3.json"
a operator-policy --key "$W/op.key" --fields "$W/fields3.json" > "$W/policy3.json"
expect "mandate not yet current -> INVALID_POLICY" "$(a install-policy --home "$W/A" --policy "$W/policy3.json")" error.code INVALID_POLICY
MR=$(a mandate-request --home "$W/A" --fields "$W/fields3.json"); echo "$MR" > "$W/mr.json"
expect "mandate operator request" "$MR" kind mandate
expect "mandate operator request is a valid signed document" "$(a check --doc "$W/mr.json" --type aezero/operator-request)" ok true
expect "mandate draft has no type" "$MR" draft.type null
expect "mandate draft agent equals agent" "$MR" draft.agent "$AID"
sed "s/$AID/$ATK/" "$W/fields3.json" > "$W/fields4.json"
expect "mandate draft for another agent refused" "$(a mandate-request --home "$W/A" --fields "$W/fields4.json")" error.code INVALID_DRAFT

# --- the AEZERO 402 body is gone (draft 0.3): only plain aezero/request documents are paid
R1=$(a request --home "$W/P" --amount 250 --ttl 300 --memo "GET /report"); echo "$R1" > "$W/r1.json"
python3 -I -c 'import json,sys; r=json.load(open(sys.argv[1]))
print(json.dumps({"extensions":{"aezero":{"protocol":"aezero/1","request":r}}}))' "$W/r1.json" > "$W/402.json"
expect "old 402 body refused" "$(a pay --home "$W/A" --state "$S" --request "$W/402.json")" reasons.0 INVALID_REQUEST
printf '{"type":"aezero/request","v":1,"id":"AAAAAAAAAAAAAAAAAAAAAA","amount":"1","id":"BBBBBBBBBBBBBBBBBBBBBB"}' > "$W/dup.json"
expect "duplicate keys in raw terms refused" "$(a pay --home "$W/A" --state "$S" --request "$W/dup.json")" reasons.0 INVALID_REQUEST
PAY1=$(a pay --home "$W/A" --state "$S" --request "$W/r1.json"); expect "pay plain terms" "$PAY1" status paid
get "$PAY1" receipt > "$W/rc1.json"
grep '"kind":"payment"' "$W/A/ledger.jsonl" | tail -1 > "$W/last.json"
expect "payment entry records no fee (null)" "$(cat "$W/last.json")" fee null
V1=$(a verify --home "$W/P" --state "$S" --receipt "$W/rc1.json")
expect "verify ok" "$V1" ok true
expect "aezsim payment reported anonymous (not bound)" "$V1" bound false
grep '"kind":"received"' "$W/P/ledger.jsonl" | tail -1 > "$W/last.json"
expect "received entry records payer binding" "$(cat "$W/last.json")" bound false
expect "verify replay" "$(a verify --home "$W/P" --state "$S" --receipt "$W/rc1.json")" code REPLAY
expect "duplicate payment" "$(a pay --home "$W/A" --state "$S" --request "$W/r1.json")" reasons.0 DUPLICATE_PAYMENT
expect "payee balance" "$(a wallet --home "$W/P" --state "$S")" balance 250

# --- malicious receipts
python3 -I -c 'import json,sys; r=json.load(open(sys.argv[1])); r["created"]="2026-01-10T00:00:01Z"; print(json.dumps(r))' "$W/rc1.json" > "$W/forged.json"
expect "forged receipt signature" "$(a verify --home "$W/P" --state "$S" --receipt "$W/forged.json")" detail SIGNATURE
TX1=$(get "$(cat "$W/rc1.json")" settlement.tx)
mkrc() { # request-digest tx -> receipt signed by the attacker key
  printf '{"type":"aezero/receipt","v":1,"request":"%s","payer":"%s","settlement":{"network":"aezsim:testnet","tx":"%s"},"created":"%s"}' "$1" "$ATK" "$2" "$NOW" > "$W/rc.tmp"
  a sign --key "$W/attacker.key" --doc "$W/rc.tmp"; }
expect "unknown request" "$(mkrc sha256:$(printf '0%.0s' {1..64}) "$TX1" > "$W/x.json"; a verify --home "$W/P" --state "$S" --receipt "$W/x.json")" code UNKNOWN_REQUEST
R2=$(a request --home "$W/P" --amount 250 --ttl 300); echo "$R2" > "$W/r2.json"
D2=$(python3 -I -c 'import json,sys,hashlib
def c(v):
    return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=False)
print("sha256:"+hashlib.sha256(c(json.load(open(sys.argv[1]))).encode()).hexdigest())' "$W/r2.json")
expect "receipt citing another payment (reference binding)" "$(mkrc "$D2" "$TX1" > "$W/x.json"; a verify --home "$W/P" --state "$S" --receipt "$W/x.json")" code WRONG_REFERENCE
expect "nonexistent tx" "$(mkrc "$D2" deadbeef > "$W/x.json"; a verify --home "$W/P" --state "$S" --receipt "$W/x.json")" code NOT_SETTLED
printf '{"type":"aezero/receipt","v":1,"request":"%s","payer":"%s","settlement":{"network":"aezsim:testnet","from":"%s","nonce":"n1"},"created":"%s"}' "$D2" "$ATK" "$AADDR" "$NOW" > "$W/rc.tmp"
a sign --key "$W/attacker.key" --doc "$W/rc.tmp" > "$W/x.json"
expect "payee-settled style receipt without tx on aezsim" "$(a verify --home "$W/P" --state "$S" --receipt "$W/x.json")" detail NO_TRANSACTION
R3=$(a request --home "$W/P" --amount 300 --ttl 300); echo "$R3" > "$W/r3.json"
D3=$(python3 -I -c 'import json,sys,hashlib
print("sha256:"+hashlib.sha256(json.dumps(json.load(open(sys.argv[1])),sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()).hexdigest())' "$W/r3.json")
expect "underpaying tx" "$(mkrc "$D3" "$TX1" > "$W/x.json"; a verify --home "$W/P" --state "$S" --receipt "$W/x.json")" detail UNDERPAID
# the honest payment of r2 still verifies after the failed attempts
PAY2=$(a pay --home "$W/A" --state "$S" --request "$W/r2.json"); get "$PAY2" receipt > "$W/rc2.json"
expect "honest r2 verifies" "$(a verify --home "$W/P" --state "$S" --receipt "$W/rc2.json")" ok true

# --- malicious / invalid requests and policy decisions
python3 -I -c 'import json,sys; r=json.load(open(sys.argv[1])); r["amount"]="1"; print(json.dumps(r))' "$W/r3.json" > "$W/x.json"
expect "tampered request" "$(a pay --home "$W/A" --state "$S" --request "$W/x.json")" reasons.0 INVALID_REQUEST_SIGNATURE
python3 -I -c 'import json,sys; r=json.load(open(sys.argv[1])); del r["payee"]; print(json.dumps(r))' "$W/r3.json" > "$W/x.json"
expect "sig without payee" "$(a pay --home "$W/A" --state "$S" --request "$W/x.json")" reasons.0 INVALID_REQUEST_SIGNATURE
expect "request expiring exactly now is expired" "$("$BIN" pay --home "$W/A" --state "$S" --request "$W/r3.json" --now 2026-01-10T00:05:00Z)" reasons.0 REQUEST_EXPIRED
# terms carrying an unknown field that the payee signed are paid as they are
python3 -I -c 'import json,sys; r=json.load(open(sys.argv[1])); del r["sig"]; r["extra"]={"note":"ignored"}; print(json.dumps(r))' "$W/r3.json" > "$W/x.tmp"
a sign --key "$W/P/secrets/identity.key" --doc "$W/x.tmp" > "$W/r3x.json"
expect "terms with a signed unknown field accepted" "$(a check --doc "$W/r3x.json" --type aezero/request)" ok true
a request --home "$W/P" --amount 1001 --ttl 300 > "$W/x.json"
expect "over payment limit" "$(a pay --home "$W/A" --state "$S" --request "$W/x.json")" reasons.0 OVER_PAYMENT_LIMIT
a request --home "$W/P" --amount 600 --ttl 300 > "$W/x.json"
out=$(a pay --home "$W/A" --state "$S" --request "$W/x.json")
expect "over approval threshold" "$out" reasons.0 OVER_APPROVAL_THRESHOLD
expect "operator request emitted" "$out" operatorRequest.type aezero/operator-request
expect "operator request kind approval" "$out" operatorRequest.kind approval
get "$out" operatorRequest > "$W/oreq.json"
expect "operator request is a valid signed document" "$(a check --doc "$W/oreq.json" --type aezero/operator-request)" ok true
a request --home "$W/P2" --amount 10 --ttl 300 > "$W/x.json"
expect "payee not allowed" "$(a pay --home "$W/A" --state "$S" --request "$W/x.json")" reasons.0 PAYEE_NOT_ALLOWED
a request --home "$W/P2" --amount 600 --ttl 300 > "$W/x.json"
out=$(a pay --home "$W/A" --state "$S" --request "$W/x.json")
expect "both approval reasons, in order" "$out" reasons '["PAYEE_NOT_ALLOWED","OVER_APPROVAL_THRESHOLD"]'

# spent so far 500; 500 more ok, then 500 -> 1500 ok, then 1 -> over period
a request --home "$W/P" --amount 500 --ttl 300 > "$W/x.json"; expect "pay 500" "$(a pay --home "$W/A" --state "$S" --request "$W/x.json")" status paid
a request --home "$W/P" --amount 500 --ttl 300 > "$W/x.json"; expect "pay 500 (reaches 1500)" "$(a pay --home "$W/A" --state "$S" --request "$W/x.json")" status paid
a request --home "$W/P" --amount 1 --ttl 300 > "$W/x.json"
expect "over period limit" "$(a pay --home "$W/A" --state "$S" --request "$W/x.json")" reasons.0 OVER_PERIOD_LIMIT
a request --home "$W/P" --amount 1 --ttl 9999999 > "$W/late.json"
expect "mandate expired" "$("$BIN" pay --home "$W/A" --state "$S" --request "$W/late.json" --now 2026-02-02T00:00:01Z)" reasons.0 NO_POLICY
expect "mandate expiring exactly now is expired" "$("$BIN" pay --home "$W/A" --state "$S" --request "$W/late.json" --now 2026-02-01T00:00:00Z)" reasons.0 NO_POLICY

# --- fail-closed local state (on copies of A)
cp -Rp "$W/A" "$W/A_perm"; chmod 644 "$W/A_perm/secrets/identity.key"
a request --home "$W/P" --amount 1 --ttl 300 > "$W/y.json"
expect "insecure secret permissions" "$(a pay --home "$W/A_perm" --state "$S" --request "$W/y.json")" reasons.0 INSECURE_STATE
cp -Rp "$W/A" "$W/A_perm2"; chmod 666 "$W/A_perm2/ledger.jsonl"
expect "ledger writable by others" "$(a pay --home "$W/A_perm2" --state "$S" --request "$W/y.json")" reasons.0 INSECURE_STATE
cp -Rp "$W/A" "$W/A_torn"; printf '{"at":"2026-01-10T00:00:00Z","kind":"pay' >> "$W/A_torn/ledger.jsonl"
expect "torn ledger" "$(a pay --home "$W/A_torn" --state "$S" --request "$W/y.json")" reasons.0 CORRUPTED_STATE
cp -Rp "$W/A" "$W/A_noledger"; rm "$W/A_noledger/ledger.jsonl"
expect "missing ledger" "$(a pay --home "$W/A_noledger" --state "$S" --request "$W/y.json")" reasons.0 CORRUPTED_STATE
cp -Rp "$W/A" "$W/A_tamper"; sed -i '' 's/"seq":2/"seq":7/' "$W/A_tamper/identity.json"
expect "tampered identity" "$(a pay --home "$W/A_tamper" --state "$S" --request "$W/y.json")" reasons.0 INVALID_IDENTITY

# --- second agent B with a wildcard payee policy for crash, funding and concurrency tests
a init --home "$W/B" >/dev/null; WB=$(a wallet --home "$W/B" --state "$S"); BADDR=$(get "$WB" address)
BID=$(get "$(cat "$W/B/identity.json")" id); a set-operator --home "$W/B" --operator "$OP" >/dev/null
sed -e "s/$AID/$BID/" -e "s/\"payees\":\[\"$PADDR\"\]/\"payees\":[\"*\"]/" "$W/fields.json" > "$W/fieldsB.json"
a operator-policy --key "$W/op.key" --fields "$W/fieldsB.json" > "$W/policyB.json"
a install-policy --home "$W/B" --policy "$W/policyB.json" >/dev/null
a mint --state "$S" --address "$BADDR" --amount 30 >/dev/null
a request --home "$W/P" --amount 100 --ttl 300 > "$W/f.json"
out=$(a pay --home "$W/B" --state "$S" --request "$W/f.json"); expect "funding required" "$out" status funding-required
expect "funding operator request" "$out" operatorRequest.kind funding
expect "funding request amount is the payment amount" "$out" operatorRequest.amount 100
a mint --state "$S" --address "$BADDR" --amount 5000 >/dev/null

# crash after transfer -> pending; blocks repay; reconciliation turns it into a payment
a request --home "$W/P" --amount 100 --ttl 300 > "$W/c1.json"
AEZERO_TEST_CRASH=after-transfer "$BIN" pay --home "$W/B" --state "$S" --request "$W/c1.json" --now "$NOW" >/dev/null; echo "crash exit=$?"
expect "after-transfer crash reconciled -> duplicate" "$(a pay --home "$W/B" --state "$S" --request "$W/c1.json")" reasons.0 DUPLICATE_PAYMENT
grep '"kind":"payment"' "$W/B/ledger.jsonl" | tail -1 > "$W/last.json"; get "$(cat "$W/last.json")" receipt > "$W/rcc.json"
expect "reconciled receipt verifies" "$(a verify --home "$W/P" --state "$S" --receipt "$W/rcc.json")" ok true
# crash before transfer -> aborted by reconciliation, budget freed, then paid
a request --home "$W/P" --amount 100 --ttl 300 > "$W/c2.json"
AEZERO_TEST_CRASH=before-transfer "$BIN" pay --home "$W/B" --state "$S" --request "$W/c2.json" --now "$NOW" >/dev/null
grep -q '"kind":"pending"' "$W/B/ledger.jsonl" && ok "pending written before transfer" || bad "pending" "-"
expect "before-transfer crash aborted then repaid" "$(a pay --home "$W/B" --state "$S" --request "$W/c2.json")" status paid
grep -q '"kind":"aborted"' "$W/B/ledger.jsonl" && ok "aborted entry recorded" || bad "aborted" "-"

# concurrency: B has spent 200 of 1500; 8 parallel payments of 200 -> exactly 6 may settle (200+6*200=1400)
for n in 1 2 3 4 5 6 7 8; do a request --home "$W/P" --amount 200 --ttl 300 > "$W/k$n.json"; done
for n in 1 2 3 4 5 6 7 8; do (a pay --home "$W/B" --state "$S" --request "$W/k$n.json" > "$W/ko$n.json") & done; wait
PAID=$(cat "$W"/ko*.json | grep -c '"status":"paid"')
[ "$PAID" = 6 ] && ok "concurrent payments respect period limit (6 of 8)" || bad "concurrency" "paid=$PAID"

# clock: the period window rolls over; then an earlier clock is refused
"$BIN" request --home "$W/P" --amount 1 --ttl 300 --now 2026-01-11T00:00:01Z > "$W/z.json"
expect "period window rolls over next day" "$("$BIN" pay --home "$W/A" --state "$S" --request "$W/z.json" --now 2026-01-11T00:00:01Z)" status paid
a request --home "$W/P2" --amount 1 --ttl 300 > "$W/z2.json"
expect "clock earlier than the ledger -> CLOCK_ROLLBACK" "$(a pay --home "$W/A" --state "$S" --request "$W/z2.json")" reasons.0 CLOCK_ROLLBACK
expect "verify with an earlier clock -> CLOCK_ROLLBACK" "$(a verify --home "$W/P" --state "$S" --receipt "$W/rc2.json")" code CLOCK_ROLLBACK

# --- negative vectors through the CLI (SPEC 9 item 1): rejected at the stage the vector names
if [ -f "$VECTORS" ]; then
  mkdir -p "$W/neg"
  python3 -I -c 'import json,sys
v=json.load(open(sys.argv[1]))
for n,e in enumerate(v["negative"]):
    t=e["text"] if "text" in e else json.dumps(e["doc"],separators=(",",":"),ensure_ascii=False)
    open(sys.argv[2]+"/%02d.json"%n,"w").write(t)
    print("%02d\t%s\t%s\t%s"%(n,e["check"],e["type"],e["name"]))
for n,e in enumerate(v["documents"]):
    open(sys.argv[2]+"/pos%02d.json"%n,"w").write(json.dumps(e["signed"]))' "$VECTORS" "$W/neg" > "$W/neg/index.tsv"
  while IFS=$'\t' read -r n stage type name; do
    out=$("$BIN" check --doc "$W/neg/$n.json" --type "$type")
    expect "negative vector rejected at $stage: $name" "$out" stage "$stage"
  done < "$W/neg/index.tsv"
  OPV=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["keys"]["operator"]["id"])' "$VECTORS")
  for f in "$W"/neg/pos*.json; do
    expect "positive document accepted: $(basename "$f")" "$("$BIN" check --doc "$f" --operator "$OPV")" ok true
  done
else
  bad "vectors" "not found at $VECTORS"
fi

# mixed-order key vector (SPEC_ISSUES 58): parses, rejected at signature verification
expect "mixed-order key vector rejected at signature" "$("$BIN" check --doc "$HERE/mixed-order-vector.json" --type aezero/request)" stage signature
grep '"kind":"pending"' "$W/B/ledger.jsonl" | tail -1 > "$W/last.json"
expect "pending entry carries maxFee (null on aezsim)" "$(cat "$W/last.json")" maxFee null

# no secret in any CLI output or public file
SEEDS=$(cat "$W"/*/secrets/identity.key "$W"/*/secrets/wallets/*.key | tr -d ' ')
LEAK=0; for s in $SEEDS; do grep -rq "$s" "$W"/*.json "$W"/*/identity.json "$W"/*/ledger.jsonl "$W"/*/policy.json 2>/dev/null && LEAK=1; done
[ $LEAK = 0 ] && ok "no secrets in outputs or public files" || bad "secret leak" "-"

echo "RESULT passed=$PASS failed=$FAIL"
[ $FAIL = 0 ]
