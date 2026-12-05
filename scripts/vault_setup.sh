#!/bin/bash
# Start Vault in the kind cluster, unseal it, give the policy, executor and sealer services their own
# ed25519 transit keys and tokens, then name those keys in the registry and sign it again. Safe to rerun.
# The private keys exist only inside Vault; config/local keeps the unseal share, the root token and the
# three service tokens (git-ignored, mode 600).
set -euo pipefail
cd "$(dirname "$0")/.."
L=config/local; K="kubectl --context kind-foresight"; NS=foresight-keys
if [ ! -f $L/tls/vault.crt ]; then
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=vault" -keyout $L/tls/vault.key -out $L/tls/vault.csr 2>/dev/null
  openssl x509 -req -in $L/tls/vault.csr -CA $L/tls/ca.crt -CAkey $L/tls/ca.key -CAcreateserial -days 365 -out $L/tls/vault.crt \
    -extfile <(printf "subjectAltName=DNS:vault.foresight-keys,DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE") 2>/dev/null
  chmod 600 $L/tls/vault.key
fi
$K apply -f config/k8s/15-vault.yaml >/dev/null
$K -n $NS create secret generic vault-tls --from-file=$L/tls/vault.crt --from-file=$L/tls/vault.key --from-file=$L/tls/ca.crt --dry-run=client -o yaml | $K apply -f - >/dev/null
$K -n $NS rollout status sts/vault --timeout=180s | tail -1
for i in $(seq 1 30); do $K -n $NS exec vault-0 -- vault status -format=json >/dev/null 2>&1 && break; [ $? -eq 2 ] && break; sleep 2; done
field() { python3 -c "import json,sys; print(json.load(sys.stdin)$1)"; }
st=$($K -n $NS exec vault-0 -- vault status -format=json || true)   # exits 2 while sealed
if [ "$(echo "$st" | field '["initialized"]')" = False ]; then
  (umask 077; $K -n $NS exec vault-0 -- vault operator init -key-shares=1 -key-threshold=1 -format=json > $L/vault-init.json)
  st=$($K -n $NS exec vault-0 -- vault status -format=json || true)
fi
if [ "$(echo "$st" | field '["sealed"]')" = True ]; then
  field '["unseal_keys_b64"][0]' < $L/vault-init.json | $K -n $NS exec -i vault-0 -- sh -c 'read -r k; vault operator unseal "$k" >/dev/null'
fi
# vault as root: the token goes in on the first line of stdin, never on a command line
VR() { { field '["root_token"]' < $L/vault-init.json; cat; } | $K -n $NS exec -i vault-0 -- sh -c 'read -r VAULT_TOKEN; export VAULT_TOKEN; exec vault "$@"' vault "$@"; }
VR secrets list -format=json < /dev/null | grep -q '"transit/"' || VR secrets enable transit < /dev/null >/dev/null
for s in policy executor sealer; do
  VR read transit/keys/$s < /dev/null >/dev/null 2>&1 || VR write -f transit/keys/$s type=ed25519 exportable=false < /dev/null >/dev/null
  printf 'path "transit/sign/%s" { capabilities = ["update"] }\npath "transit/keys/%s" { capabilities = ["read"] }\n' $s $s | VR policy write $s - >/dev/null
  [ -s $L/vault.$s.token ] || (umask 077; VR token create -policy=$s -orphan -period=8760h -field=token < /dev/null > $L/vault.$s.token)
  pub=$(VR read -format=json transit/keys/$s < /dev/null | python3 -c 'import json,sys; d=json.load(sys.stdin)["data"]; print(d["keys"][str(d["latest_version"])]["public_key"])')
  python3 - "$L/registry.json" "$s" "$pub" <<'P'
import json, sys
p, role, pub = sys.argv[1:]
r = json.load(open(p)); r[role] = pub
json.dump(r, open(p, "w"), indent=1)
P
done
bin/foresight sign-registry $L/seeds/admin $L/registry.json
echo "vault: unsealed; policy, executor and sealer sign with keys held in Vault"
