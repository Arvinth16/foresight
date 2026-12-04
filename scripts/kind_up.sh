#!/bin/bash
# Build and deploy every service to a local kind cluster, using only images already on this machine.
set -euo pipefail
cd "$(dirname "$0")/.."
L=config/local; K="kubectl --context kind-foresight"; ARCH=$(go env GOARCH)
scripts/setup_local.sh; scripts/build.sh
CGO_ENABLED=0 GOOS=linux GOARCH=$ARCH go build -trimpath -ldflags "-s -w" -o bin/foresight-linux ./src/cmd/foresight
(cd console && npm run build >/dev/null)
docker build -q -t foresight:dev . >/dev/null
kind get clusters 2>/dev/null | grep -qx foresight || kind create cluster --config config/kind.yaml --image kindest/node:v1.37.0 --wait 120s
load() { docker save --platform "linux/$ARCH" "$1" | docker exec -i foresight-control-plane ctr -n k8s.io images import --snapshotter overlayfs - >/dev/null; }
load foresight:dev
for i in redis:8-alpine mongo:8 prom/prometheus:latest; do docker exec foresight-control-plane crictl images -o json | grep -q "$i\"" || load $i; done
$K apply -f config/k8s/00-namespaces.yaml -f config/k8s/05-network.yaml >/dev/null
sec() { ns=$1; n=$2; shift 2; $K -n $ns create secret generic $n "$@" --dry-run=client -o yaml | $K apply -f - >/dev/null; }
H=mongo-0.mongo.foresight-data.svc.cluster.local:27017,mongo-1.mongo.foresight-data.svc.cluster.local:27017,mongo-2.mongo.foresight-data.svc.cluster.local:27017
uri() { echo "mongodb://$1:$(cat $L/mongo.$1.pw)@$H/?replicaSet=rs0&authSource=admin&tls=true&tlsCAFile=/s/ca.crt"; }
T=$(mktemp -d); trap 'rm -rf $T' EXIT
sec foresight-data mongo --from-file=$L/mongo.keyfile --from-file=$L/tls/mongo.pem --from-file=$L/tls/ca.crt
printf 'port 0\ntls-port 6379\ntls-cert-file /s/redis.crt\ntls-key-file /s/redis.key\ntls-ca-cert-file /s/ca.crt\ntls-auth-clients no\nrequirepass %s\nsave ""\nmaxmemory 64mb\nmaxmemory-policy noeviction\nrename-command FLUSHALL ""\nrename-command CONFIG ""\n' "$(cat $L/redis.pw)" > $T/redis.conf
sec foresight-data redis --from-file=$T/redis.conf --from-file=$L/tls/redis.crt --from-file=$L/tls/redis.key --from-file=$L/tls/ca.crt
printf 'uri: "%s"\n' "$(uri backup)" > $T/backup.yaml
sec foresight-data backup --from-file=$T/backup.yaml --from-file=$L/tls/ca.crt
RED="rediss://:$(cat $L/redis.pw)@redis.foresight-data:6379"
env_() { printf '%s\n' "${@:3}" > $T/e; sec $1 $2 --from-env-file=$T/e; }
seed() { cat $L/seeds/$1; }
base=(--from-file=$L/registry.json --from-file=$L/tls/ca.crt)
env_ foresight-gateway gateway-env "MONGO_URI=$(uri gateway)" "REDIS_URL=$RED" "POLICY_TOKEN=$(cat $L/policy.token)" "TOKEN_SEED=$(cat $L/token.seed)"
sec foresight-gateway gateway-files "${base[@]}" --from-file=$L/clients.json
env_ foresight-policy policy-env "MONGO_URI=$(uri policy)" "POLICY_TOKEN=$(cat $L/policy.token)" "POLICY_SEED=$(seed policy)"
sec foresight-policy policy-files "${base[@]}" --from-file=$L/tls/policy.crt --from-file=$L/tls/policy.key
env_ foresight-executor executor-env "MONGO_URI=$(uri executor)" "REDIS_URL=$RED" "POLICY_TOKEN=$(cat $L/policy.token)" "EXECUTOR_SEED=$(seed executor)"
sec foresight-executor executor-files "${base[@]}"
env_ foresight-sealer sealer-env "MONGO_URI=$(uri sealer)" "SEALER_SEED=$(seed sealer)"
sec foresight-sealer sealer-files "${base[@]}"
env_ foresight-bank bank-env "NONE=1"
sec foresight-bank bank-files "${base[@]}" --from-file=$L/tls/bank.crt --from-file=$L/tls/bank.key
$K apply -f config/k8s/10-data.yaml >/dev/null
$K -n foresight-data rollout status sts/mongo --timeout=180s
$K -n foresight-data rollout status deploy/redis --timeout=90s
X="$K -n foresight-data exec -i mongo-0 --"
SH="mongosh --quiet --tls --tlsCAFile /s/ca.crt --host localhost"
if ! $X $SH --eval 'quit(db.hello().setName==="rs0"?0:1)' >/dev/null 2>&1; then
  for _ in $(seq 20); do $X $SH --eval 'rs.initiate({_id:"rs0",members:[0,1,2].map(i=>({_id:i,host:`mongo-${i}.mongo.foresight-data.svc.cluster.local:27017`,priority:i?1:2}))})' >/dev/null 2>&1 && break; sleep 2; done
  for _ in $(seq 40); do $X $SH --eval 'quit(db.hello().isWritablePrimary?0:1)' >/dev/null 2>&1 && break; sleep 2; done
  { printf 'const p=%s;\n' "$(python3 -c 'import json,sys;print(json.dumps(open(sys.argv[1]).read().strip()))' $L/mongo.root.pw)"; echo 'db.getSiblingDB("admin").createUser({user:"root",pwd:p,roles:["root"]})'; } > $T/root.js
  $X bash -c "cat > /tmp/r.js && $SH --file /tmp/r.js >/dev/null; rm /tmp/r.js" < $T/root.js
fi
tar -C $L -cf - $(cd $L && ls mongo.*.pw) | $X bash -c 'mkdir -p /tmp/pw && tar -C /tmp/pw -xf -'
{ echo "db.getSiblingDB('admin').auth('root', require('fs').readFileSync('/tmp/pw/mongo.root.pw','utf8').trim());"; cat config/k8s/mongo-init.js; } > $T/init.js
P=$($K -n foresight-data exec mongo-0 -- $SH --eval 'print(db.hello().primary.split(".")[0])' | tail -1)
[ "$P" = mongo-0 ] || { tar -C $L -cf - $(cd $L && ls mongo.*.pw) | $K -n foresight-data exec -i $P -- bash -c 'mkdir -p /tmp/pw && tar -C /tmp/pw -xf -'; }
$K -n foresight-data exec -i $P -- bash -c "cat > /tmp/i.js && $SH --file /tmp/i.js; rm -rf /tmp/i.js" < $T/init.js
for i in 0 1 2; do $K -n foresight-data exec mongo-$i -- rm -rf /tmp/pw; done
env_ foresight-data owner-env "MONGO_URI=$(uri owner)" "REGISTRY=/s/registry.json"
sec foresight-data owner-files "${base[@]}"
$K -n foresight-data delete pod init-db --ignore-not-found >/dev/null
cat <<Y | $K apply -f - >/dev/null
apiVersion: v1
kind: Pod
metadata: {name: init-db, namespace: foresight-data}
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  enableServiceLinks: false
  securityContext: {runAsNonRoot: true, runAsUser: 65532, fsGroup: 65532, seccompProfile: {type: RuntimeDefault}}
  containers: [{name: i, image: "foresight:dev", imagePullPolicy: Never, args: [init-db], envFrom: [{secretRef: {name: owner-env}}], securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}, volumeMounts: [{name: s, mountPath: /s, readOnly: true}]}]
  volumes: [{name: s, secret: {secretName: owner-files, defaultMode: 0440}}]
Y
$K -n foresight-data wait --for=jsonpath='{.status.phase}'=Succeeded pod/init-db --timeout=60s >/dev/null || { $K -n foresight-data logs init-db; exit 1; }
$K -n foresight-data delete pod init-db >/dev/null; $K -n foresight-data delete secret owner-env owner-files >/dev/null
$K apply -f config/k8s/20-services.yaml -f config/k8s/30-watch.yaml >/dev/null
for s in bank policy gateway executor sealer; do $K -n foresight-$s rollout restart deploy/$s >/dev/null; done
for s in bank policy gateway executor sealer; do $K -n foresight-$s rollout status deploy/$s --timeout=120s | tail -1; done
