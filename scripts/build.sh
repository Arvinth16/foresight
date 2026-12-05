#!/bin/bash
# Build the WebAssembly guest, then the binary that embeds it.
set -euo pipefail
cd "$(dirname "$0")/.."
GOOS=wasip1 GOARCH=wasm go build -trimpath -ldflags "-s -w" -o src/sandbox/tool.wasm ./src/cmd/tool
[ "${1:-}" = guest ] || go build -o bin/foresight ./src/cmd/foresight
# The sandbox refuses to start unless the administrator signed this exact tool.
if [ "${1:-}" != guest ] && [ -f config/local/seeds/admin ]; then bin/foresight pin-guest config/local/seeds/admin config/local/registry.json; fi
# Services pin the administrator's public key apart from the registry: derive it from the offline seed.
if [ "${1:-}" != guest ] && [ -f config/local/seeds/admin ]; then bin/foresight pub config/local/seeds/admin > config/local/admin.pub; fi
