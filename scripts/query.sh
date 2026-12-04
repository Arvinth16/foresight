#!/bin/bash
# Query the cluster database: scripts/query.sh '<mongosh expression>' [login, default backup]
set -euo pipefail
cd "$(dirname "$0")/.."
U=${2:-backup}
{ printf 'db.getSiblingDB("admin").auth("%s",%s);\n' "$U" "$(python3 -c 'import json,sys;print(json.dumps(open(sys.argv[1]).read().strip()))' config/local/mongo.$U.pw)"; echo "db=db.getSiblingDB('foresight');"; echo "$1"; } | tr '\n' ' ' |
  kubectl --context kind-foresight -n foresight-data exec -i mongo-0 -- mongosh --quiet --tls --tlsCAFile /s/ca.crt "mongodb://localhost/?readPreference=secondaryPreferred" 2>/dev/null | grep -o '@@.*' | sed 's/^@@//' || true
