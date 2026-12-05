#!/bin/bash
# Fetch the newest (or a named) encrypted backup from the cluster and decrypt it here, with the private
# key that never leaves config/local. Writes a mongodump archive; restoring it is a separate, deliberate step:
#   mongorestore --gzip --archive=<file> --uri <target>
# usage: scripts/restore_backup.sh [backup-name.cms] [out-file]
set -euo pipefail
cd "$(dirname "$0")/.."
L=config/local; K="kubectl --context kind-foresight -n foresight-data"
pod=backup-reader-$$
cat <<Y | $K apply -f - >/dev/null
apiVersion: v1
kind: Pod
metadata: {name: $pod}
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  securityContext: {runAsUser: 999, fsGroup: 999, runAsNonRoot: true, seccompProfile: {type: RuntimeDefault}}
  containers: [{name: r, image: "mongo:8", imagePullPolicy: Never, command: [sleep, "600"], securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}, volumeMounts: [{name: b, mountPath: /b, readOnly: true}]}]
  volumes: [{name: b, persistentVolumeClaim: {claimName: backups}}]
Y
trap '$K delete pod $pod --wait=false >/dev/null' EXIT
$K wait --for=condition=Ready pod/$pod --timeout=60s >/dev/null
name=${1:-$($K exec $pod -- sh -c 'ls -1t /b/*.cms | head -1 | xargs basename')}
out=${2:-$name.archive.gz}
$K exec $pod -- cat "/b/$name" | openssl cms -decrypt -binary -inform DER -inkey $L/backup.key -recip $L/backup.crt > "$out"
echo "decrypted $name to $out (authenticated: a changed backup fails to decrypt)"
