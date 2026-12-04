#!/bin/bash
# Create local-only keys, certificates and passwords under config/local (never committed).
set -euo pipefail
cd "$(dirname "$0")/.."
L=config/local; umask 077
[ -e $L/registry.json ] && { echo "already set up"; exit 0; }
mkdir -p $L/tls; scripts/build.sh; bin/foresight keys $L
r() { openssl rand -hex 24; }
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 365 -subj "/CN=foresight local CA" -keyout $L/tls/ca.key -out $L/tls/ca.crt 2>/dev/null
cert() { # name, SANs
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$1" -keyout $L/tls/$1.key -out $L/tls/$1.csr 2>/dev/null
  openssl x509 -req -in $L/tls/$1.csr -CA $L/tls/ca.crt -CAkey $L/tls/ca.key -CAcreateserial -days 365 -out $L/tls/$1.crt -extfile <(printf "subjectAltName=$2\nextendedKeyUsage=serverAuth,clientAuth\nbasicConstraints=CA:FALSE") 2>/dev/null
  cat $L/tls/$1.crt $L/tls/$1.key > $L/tls/$1.pem; rm $L/tls/$1.csr
}
D=foresight-data.svc.cluster.local
cert mongo "DNS:localhost,IP:127.0.0.1,DNS:mongo-0.mongo.$D,DNS:mongo-1.mongo.$D,DNS:mongo-2.mongo.$D"
cert redis "DNS:redis.foresight-data"
cert policy "DNS:policy.foresight-policy"
cert bank "DNS:bank.foresight-bank"
openssl rand -base64 600 | tr -d '\n' > $L/mongo.keyfile
for u in root owner gateway policy executor sealer backup; do r > $L/mongo.$u.pw; done
r > $L/redis.pw; r > $L/policy.token; openssl rand -hex 32 > $L/token.seed
python3 - "$L" <<'P'
import hashlib, json, pathlib, secrets, sys
L = pathlib.Path(sys.argv[1]); out = {}
for c, s in {"bot": ["action:propose"], "app": ["contract:write"], "root": ["admin"], "ann": ["action:approve", "read", "stop"], "ben": ["action:approve", "read", "stop"],
             "po": ["evidence:write"], "vendor": ["evidence:write"], "bankcheck": ["evidence:write"]}.items():
    v = secrets.token_hex(24); (L / f"client.{c}.secret").write_text(v); out[c] = {"secret_sha256": hashlib.sha256(v.encode()).hexdigest(), "scopes": s}
(L / "clients.json").write_text(json.dumps(out, indent=1))
P
echo "created $L"
