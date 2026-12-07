#!/bin/bash
# Break the running kind cluster while payments flow, then check nothing was lost or paid twice.
# usage: scripts/chaos.sh [scenario ...]   scenarios: executors mongo stripe vault kafka (default: all)
#
# Each scenario files N payments with tests/load, injects one failure, waits for every payment to finish
# and checks:
#   - every payment settled (none stuck in flight, none unknown)
#   - the fund moved by exactly the deposit minus the payments, nothing held
#   - with Stripe: Stripe's own records hold one succeeded PaymentIntent per action, none twice
#   - every audit chain intact, no incidents, the ledger agrees with the executor
# Results are appended to results/chaos.txt. The Stripe key is read from config/local and never printed.
set -uo pipefail
cd "$(dirname "$0")/.."
N=${N:-300}
P=${P:-8}
L=config/local
K="kubectl --context kind-foresight"
OUT=results/chaos.txt
go build -o bin/load ./tests/load || exit 1
log() { echo "$*" | tee -a $OUT; }
# Prometheus is read from inside its pod: a port-forward does not survive the pod restarts these tests cause.
pq() { $K -n foresight-watch exec deploy/prometheus -- wget -qO- "http://localhost:9090/api/v1/$1" 2>/dev/null; }
prom() { pq "query?query=$(python3 -c 'import urllib.parse,sys; print(urllib.parse.quote(sys.argv[1]))' "$1")" | python3 -c 'import json,sys; r=json.load(sys.stdin)["data"]["result"]; print(max((float(x["value"][1]) for x in r), default=0))' 2>/dev/null || echo "?"; }
alerts() { pq alerts | python3 -c 'import json,sys; print(" ".join(sorted({a["labels"]["alertname"]+":"+a["state"] for a in json.load(sys.stdin)["data"]["alerts"]})) or "none")' 2>/dev/null || echo "?"; }
# retry reads: during a failover the first attempts may fail
q() { local out; for i in $(seq 30); do out=$(scripts/query.sh "$1"); [ -n "$out" ] && { echo "$out"; return; }; sleep 3; done; echo "?"; }
fund() { q 'var f=db.funds.findOne({_id:"main"}); print("@@"+f.available+" "+f.held)'; }
incidents() { q 'print("@@"+db.incidents.countDocuments({}))'; }
primary() { q 'print("@@"+db.hello().primary.split(".")[0])'; }
stripe_on() { [ -f $L/stripe_test_key ]; }

# stripe_check SINCE: one line, "stripe: <n> PaymentIntents for <m> actions, charged twice: <list>"
stripe_check() {
  python3 - "$L/stripe_test_key" "$1" <<'PY'
import json, sys, urllib.request, urllib.parse, base64, collections
key = open(sys.argv[1]).read().strip()
auth = "Basic " + base64.b64encode((key + ":").encode()).decode()
seen, after = collections.Counter(), None
while True:
    q = {"limit": "100", "created[gte]": sys.argv[2]}
    if after: q["starting_after"] = after
    r = urllib.request.Request("https://api.stripe.com/v1/payment_intents?" + urllib.parse.urlencode(q), headers={"Authorization": auth})
    d = json.load(urllib.request.urlopen(r, timeout=30))
    for p in d["data"]:
        if p["status"] == "succeeded": seen[p["metadata"].get("foresight_action")] += 1
    if not d["has_more"] or not d["data"]: break
    after = d["data"][-1]["id"]
print(f"stripe: {sum(seen.values())} PaymentIntents for {len(seen)} actions, charged twice: {[a for a, n in seen.items() if n > 1] or 'none'}")
PY
}

# run NAME INJECT [WAIT] [before]: file N payments, call INJECT in the background once they start (or, with
# "before", just before they are filed, for failures that only bite while sending), check the end state
run() {
  local name=$1 inject=$2 wait=${3:-300} when=${4:-during}
  log ""
  log "== $name ($(date -u +%FT%TZ), $N payments, $P at a time)"
  # a scenario that rightly stopped payments (an incident) must not spill into the next one
  local r=$(LOAD_RESUME=1 bin/load $L http://localhost:8090 1 1 2>&1 | tail -1)
  [ "$r" = resumed ] || log "could not lift stops: $r"
  read -r a0 h0 < <(fund)
  local i0=$(incidents) since=$(date +%s) lf=/tmp/.chaos_load.$$
  : > $lf
  # break things only once payments are being proposed, not while the test data is being filed
  if [ $when = before ]; then ( $inject ) & sleep 5; else
    ( for i in $(seq 600); do grep -q '^proposing' $lf && break; sleep 1; done; sleep 1; $inject ) &
  fi
  local inj=$!
  LOAD_ATTACKS=0 LOAD_WAIT=$wait bin/load $L http://localhost:8090 $N $P > $lf 2>&1
  wait $inj
  grep -E "^(proposed|final|audit|error|proposal error)" $lf | sort | uniq -c | sed 's/^ *1 //' | tee -a $OUT
  read -r a1 h1 < <(fund)
  local settled=$(grep -o 'settled:[0-9]*' $lf | cut -d: -f2)
  local want=$(( (N + 1) * 1000 - ${settled:-0} * 1000 ))
  log "fund: available moved $((a1 - a0)) (want $want), held $h0 -> $h1; new incidents $(( $(incidents) - i0 ))"
  stripe_on && log "$(stripe_check $since)"
  local t=0 lag
  until lag=$(prom 'max(foresight_ledger_lag)'); [ "$lag" = 0 ] || [ "$lag" = 0.0 ] || [ $t -ge 300 ]; do sleep 10; t=$((t + 10)); done
  sleep 20 # one ledger reconcile after it has caught up
  log "ledger lag $lag after ${t}s of waiting, mismatch $(prom 'max(foresight_ledger_mismatch)'); alerts now: $(alerts)"
  rm -f $lf
}

kill_executors() { for i in 1 2 3; do $K -n foresight-executor delete pod -l app=executor --grace-period=0 --force --wait=false >/dev/null 2>&1; echo "  killed both executors ($i)" | tee -a $OUT; sleep 6; done; }
kill_primary() { local p=$(primary); $K -n foresight-data delete pod $p --grace-period=0 --force --wait=false >/dev/null 2>&1; echo "  killed MongoDB primary $p" | tee -a $OUT; sleep 30; echo "  new primary $(primary)" | tee -a $OUT; }
cut_stripe() {
  $K -n foresight-executor delete networkpolicy stripe-egress >/dev/null
  # open connections outlive a policy change, so restart the executors to make them dial afresh
  $K -n foresight-executor rollout restart deploy/executor >/dev/null
  $K -n foresight-executor rollout status deploy/executor --timeout=180s >/dev/null
  echo "  cut the executor's route to Stripe for 7 minutes (executors restarted so no connection survives)" | tee -a $OUT
  sleep 400
  echo "  alerts while cut: $(alerts); oldest in flight $(prom 'max(foresight_oldest_open_intent_seconds)')s" | tee -a $OUT
  $K apply -f config/k8s/06-stripe-egress.yaml >/dev/null
  echo "  restored the route" | tee -a $OUT
}
seal_vault() {
  $K -n foresight-keys delete pod vault-0 --wait=false >/dev/null
  echo "  restarted Vault: it comes back sealed and no key can sign" | tee -a $OUT
  for i in $(seq 60); do $K -n foresight-keys exec vault-0 -- vault status >/dev/null 2>&1; [ $? -eq 2 ] && break; sleep 2; done
  sleep 60
  echo "  alerts while sealed: $(alerts)" | tee -a $OUT
  python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["unseal_keys_b64"][0])' $L/vault-init.json |
    $K -n foresight-keys exec -i vault-0 -- sh -c 'read -r k; vault operator unseal "$k" >/dev/null' && echo "  unsealed" | tee -a $OUT
}
stop_kafka() {
  $K -n foresight-data scale sts kafka --replicas=0 >/dev/null
  echo "  stopped Kafka for 2 minutes" | tee -a $OUT
  sleep 120
  echo "  ledger lag while stopped: $(prom 'max(foresight_ledger_lag)')" | tee -a $OUT
  $K -n foresight-data scale sts kafka --replicas=1 >/dev/null
  $K -n foresight-data rollout status sts/kafka --timeout=180s >/dev/null && echo "  Kafka back" | tee -a $OUT
}

for s in ${@:-executors mongo stripe vault kafka}; do
  case $s in
    executors) run "executors killed three times mid-run" kill_executors ;;
    mongo)     run "MongoDB primary killed mid-run" kill_primary ;;
    stripe)    stripe_on && run "Stripe unreachable for 7 minutes" cut_stripe 900 before || log "skip stripe: no test key" ;;
    vault)     run "Vault restarted and sealed mid-run" seal_vault 600 ;;
    kafka)     run "Kafka stopped mid-run" stop_kafka 600 ;;
    *) echo "unknown scenario $s"; exit 2 ;;
  esac
done
