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
for i in redis:8-alpine mongo:8 prom/prometheus:latest prom/alertmanager:latest grafana/grafana:latest hashicorp/vault:latest postgres:17-alpine apache/kafka:latest; do docker exec foresight-control-plane crictl images -o json | grep -q "$i\"" || load $i; done
$K apply -f config/k8s/00-namespaces.yaml -f config/k8s/05-network.yaml >/dev/null
# passwords and a certificate for the pieces added after first setup (relay, ledger, PostgreSQL)
for u in relay ledger; do [ -s $L/mongo.$u.pw ] || (umask 077; openssl rand -hex 24 > $L/mongo.$u.pw); done
for f in postgres ledger_app; do [ -s $L/$f.pw ] || (umask 077; openssl rand -hex 24 > $L/$f.pw); done
if [ ! -f $L/tls/postgres.crt ]; then
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=postgres" -keyout $L/tls/postgres.key -out $L/tls/postgres.csr 2>/dev/null
  openssl x509 -req -in $L/tls/postgres.csr -CA $L/tls/ca.crt -CAkey $L/tls/ca.key -CAcreateserial -days 365 -out $L/tls/postgres.crt \
    -extfile <(printf "subjectAltName=DNS:postgres.foresight-data\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE") 2>/dev/null
  chmod 600 $L/tls/postgres.key
fi
scripts/vault_setup.sh   # names Vault's keys in the registry and signs it again, before any service reads it
if [ "${CONSOLE_TLS:-}" = 1 ]; then   # passkeys may then also come from the HTTPS console
  python3 - $L/registry.json <<'P'
import json, sys
r = json.load(open(sys.argv[1]))
if "https://localhost:8090" not in r["origins"]:
    r["origins"].append("https://localhost:8090")
json.dump(r, open(sys.argv[1], "w"), indent=1)
P
  bin/foresight sign-registry $L/seeds/admin $L/registry.json
fi
ADMIN_KEY=$(bin/foresight pub $L/seeds/admin)   # pinned from the offline seed, never read from the registry
sec() { ns=$1; n=$2; shift 2; $K -n $ns create secret generic $n "$@" --dry-run=client -o yaml | $K apply --server-side --force-conflicts -f - >/dev/null; }  # server-side: no 256 KB annotation cap
H=mongo-0.mongo.foresight-data.svc.cluster.local:27017,mongo-1.mongo.foresight-data.svc.cluster.local:27017,mongo-2.mongo.foresight-data.svc.cluster.local:27017
uri() { echo "mongodb://$1:$(cat $L/mongo.$1.pw)@$H/?replicaSet=rs0&authSource=admin&tls=true&tlsCAFile=/s/ca.crt"; }
T=$(mktemp -d); trap 'rm -rf $T' EXIT
sec foresight-data mongo --from-file=$L/mongo.keyfile --from-file=$L/tls/mongo.pem --from-file=$L/tls/ca.crt
printf 'port 0\ntls-port 6379\ntls-cert-file /s/redis.crt\ntls-key-file /s/redis.key\ntls-ca-cert-file /s/ca.crt\ntls-auth-clients no\nrequirepass %s\nsave ""\nmaxmemory 64mb\nmaxmemory-policy noeviction\nrename-command FLUSHALL ""\nrename-command CONFIG ""\n' "$(cat $L/redis.pw)" > $T/redis.conf
sec foresight-data redis --from-file=$T/redis.conf --from-file=$L/tls/redis.crt --from-file=$L/tls/redis.key --from-file=$L/tls/ca.crt
printf 'uri: "%s"\n' "$(uri backup)" > $T/backup.yaml
# backups are encrypted to this certificate; its private key never enters the cluster
[ -f $L/backup.crt ] || { (umask 077; openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 -subj "/CN=foresight backups" -keyout $L/backup.key -out $L/backup.crt 2>/dev/null); }
sec foresight-data backup --from-file=$T/backup.yaml --from-file=$L/tls/ca.crt --from-file=backup-recipient.crt=$L/backup.crt
RED="rediss://:$(cat $L/redis.pw)@redis.foresight-data:6379"
env_() { printf '%s\n' "${@:3}" > $T/e; sec $1 $2 --from-env-file=$T/e; }
seed() { cat $L/seeds/$1; }
base=(--from-file=$L/registry.json --from-file=$L/tls/ca.crt)
env_ foresight-gateway gateway-env "ADMIN_KEY=$ADMIN_KEY" "MONGO_URI=$(uri gateway)" "REDIS_URL=$RED" "POLICY_TOKEN=$(cat $L/policy.token)" "TOKEN_SEED=$(cat $L/token.seed)"
sec foresight-gateway gateway-files "${base[@]}" --from-file=$L/clients.json
env_ foresight-policy policy-env "ADMIN_KEY=$ADMIN_KEY" "MONGO_URI=$(uri policy)" "POLICY_TOKEN=$(cat $L/policy.token)" "VAULT_ADDR=https://vault.foresight-keys:8200" "VAULT_TOKEN=$(cat $L/vault.policy.token)"
sec foresight-policy policy-files "${base[@]}" --from-file=$L/tls/policy.crt --from-file=$L/tls/policy.key
# With config/local/stripe_test_key (a Stripe test-mode key), payments go to Stripe's test mode and the
# executor alone may reach the internet on 443. Without it, the simulated bank as before.
STRIPE=(); XFILES=()
if [ -f $L/stripe_test_key ]; then
  # The image is FROM scratch with no CA bundle; give the executor this machine's public roots for Stripe.
  # Internal TLS pins config/local/tls/ca.crt explicitly, so this only affects the Stripe client.
  STRIPE=("STRIPE_KEY_FILE=/s/stripe_test_key" "SSL_CERT_FILE=/s/public_roots.pem")
  XFILES=(--from-file=$L/stripe_test_key --from-file=public_roots.pem=/etc/ssl/cert.pem)
  if [ -f $L/stripe_connect.json ]; then # supplier payouts through Stripe Connect (scripts/stripe_connect_setup.py)
    STRIPE+=("STRIPE_CONNECT_FILE=/s/stripe_connect.json"); XFILES+=(--from-file=$L/stripe_connect.json)
  fi
  $K apply -f config/k8s/06-stripe-egress.yaml >/dev/null
else
  $K -n foresight-executor delete networkpolicy stripe-egress --ignore-not-found >/dev/null
fi
env_ foresight-executor executor-env "ADMIN_KEY=$ADMIN_KEY" "MONGO_URI=$(uri executor)" "REDIS_URL=$RED" "POLICY_TOKEN=$(cat $L/policy.token)" "VAULT_ADDR=https://vault.foresight-keys:8200" "VAULT_TOKEN=$(cat $L/vault.executor.token)" ${STRIPE[@]+"${STRIPE[@]}"}
sec foresight-executor executor-files "${base[@]}" ${XFILES[@]+"${XFILES[@]}"}
env_ foresight-sealer sealer-env "ADMIN_KEY=$ADMIN_KEY" "MONGO_URI=$(uri sealer)" "VAULT_ADDR=https://vault.foresight-keys:8200" "VAULT_TOKEN=$(cat $L/vault.sealer.token)"
sec foresight-sealer sealer-files "${base[@]}"
env_ foresight-bank bank-env "ADMIN_KEY=$ADMIN_KEY"
sec foresight-bank bank-files "${base[@]}" --from-file=$L/tls/bank.crt --from-file=$L/tls/bank.key
$K apply -f config/k8s/10-data.yaml >/dev/null
$K -n foresight-data rollout status sts/mongo --timeout=180s
$K -n foresight-data rollout status deploy/redis --timeout=90s
sec foresight-data postgres --from-file=$L/postgres.pw --from-file=$L/tls/postgres.crt --from-file=$L/tls/postgres.key
$K apply -f config/k8s/12-stream.yaml >/dev/null
$K -n foresight-data rollout status sts/postgres --timeout=180s
$K -n foresight-data rollout status sts/kafka --timeout=180s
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
env_ foresight-data owner-env "ADMIN_KEY=$ADMIN_KEY" "MONGO_URI=$(uri owner)" "REGISTRY=/s/registry.json"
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
# the ledger's schema, created by the database owner; the service itself may only insert and read
PG="postgres.foresight-data:5432/ledger?sslmode=verify-full&sslrootcert=/s/ca.crt"
env_ foresight-data ledger-owner-env "LEDGER_OWNER_URL=postgres://postgres:$(cat $L/postgres.pw)@$PG" "LEDGER_APP_PASSWORD=$(cat $L/ledger_app.pw)"
sec foresight-data ledger-owner-files --from-file=$L/tls/ca.crt
$K -n foresight-data delete pod ledger-init --ignore-not-found >/dev/null
cat <<Y | $K apply -f - >/dev/null
apiVersion: v1
kind: Pod
metadata: {name: ledger-init, namespace: foresight-data}
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  enableServiceLinks: false
  securityContext: {runAsNonRoot: true, runAsUser: 65532, fsGroup: 65532, seccompProfile: {type: RuntimeDefault}}
  containers: [{name: i, image: "foresight:dev", imagePullPolicy: Never, args: [ledger-init], envFrom: [{secretRef: {name: ledger-owner-env}}], securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}, volumeMounts: [{name: s, mountPath: /s, readOnly: true}]}]
  volumes: [{name: s, secret: {secretName: ledger-owner-files, defaultMode: 0440}}]
Y
$K -n foresight-data wait --for=jsonpath='{.status.phase}'=Succeeded pod/ledger-init --timeout=90s >/dev/null || { $K -n foresight-data logs ledger-init; exit 1; }
$K -n foresight-data delete pod ledger-init >/dev/null; $K -n foresight-data delete secret ledger-owner-env ledger-owner-files >/dev/null
$K apply -f config/k8s/25-ledger.yaml >/dev/null
env_ foresight-ledger relay-env "ADMIN_KEY=$ADMIN_KEY" "MONGO_URI=$(uri relay)"
env_ foresight-ledger ledger-env "ADMIN_KEY=$ADMIN_KEY" "MONGO_URI=$(uri ledger)" "LEDGER_URL=postgres://ledger:$(cat $L/ledger_app.pw)@$PG"
sec foresight-ledger ledger-files "${base[@]}"
cm() { ns=$1; n=$2; shift 2; $K -n $ns create configmap $n "$@" --dry-run=client -o yaml | $K apply -f - >/dev/null; }
cm foresight-watch ca --from-file=$L/tls/ca.crt   # public: lets Prometheus check the policy service's certificate
cm foresight-watch grafana-dashboard --from-file=foresight.json=config/grafana/foresight.json
$K apply -f config/k8s/20-services.yaml -f config/k8s/30-watch.yaml >/dev/null
$K -n foresight-watch rollout restart deploy/prometheus deploy/grafana deploy/alertmanager deploy/alertlog >/dev/null
# Optional HTTPS console (CONSOLE_TLS=1): the port mapped to this machine serves TLS 1.3 with a localhost
# certificate from the local CA. Browsers allow passkeys over it only once that CA is trusted:
#   sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain config/local/tls/ca.crt
if [ "${CONSOLE_TLS:-}" = 1 ]; then
  if [ ! -f $L/tls/console.crt ]; then
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=localhost" -keyout $L/tls/console.key -out $L/tls/console.csr 2>/dev/null
    openssl x509 -req -in $L/tls/console.csr -CA $L/tls/ca.crt -CAkey $L/tls/ca.key -CAcreateserial -days 365 -out $L/tls/console.crt \
      -extfile <(printf "subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE") 2>/dev/null
    chmod 600 $L/tls/console.key
  fi
  sec foresight-gateway gateway-console --from-file=$L/tls/console.crt --from-file=$L/tls/console.key
  $K -n foresight-gateway patch deploy gateway --type=json -p '[{"op":"add","path":"/spec/template/spec/volumes/-","value":{"name":"console-tls","secret":{"secretName":"gateway-console","defaultMode":288}}},{"op":"add","path":"/spec/template/spec/containers/0/volumeMounts/-","value":{"name":"console-tls","mountPath":"/tls","readOnly":true}}]' >/dev/null
  $K -n foresight-gateway set env deploy/gateway CONSOLE_ADDR=:8443 CONSOLE_CERT=/tls/console.crt CONSOLE_KEY=/tls/console.key >/dev/null
  $K -n foresight-gateway patch svc gateway -p '{"spec":{"ports":[{"port":8088,"nodePort":30088,"targetPort":8443}]}}' >/dev/null
  echo "console: https://localhost:8090"
fi
for s in bank policy gateway executor sealer; do $K -n foresight-$s rollout restart deploy/$s >/dev/null; done
$K -n foresight-ledger rollout restart deploy/relay deploy/ledger >/dev/null
for s in bank policy gateway executor sealer; do $K -n foresight-$s rollout status deploy/$s --timeout=120s | tail -1; done
for s in relay ledger; do $K -n foresight-ledger rollout status deploy/$s --timeout=120s | tail -1; done
