#!/bin/bash
# Dev/preview server: dry-run broker plus the web page on $PORT.
#   ~/bin/preview run -d rootgate/main -- ./scripts/dev.sh
# Then, in another shell:  . scripts/dev-env.sh; bin/rootgate enroll
#                          . scripts/dev-env.sh; bin/request-root --reason "test"
set -euo pipefail
cd "$(dirname "$0")/.."
. scripts/dev-env.sh
node bin/broker.js &
BROKER=$!
trap 'kill $BROKER 2>/dev/null' EXIT
for i in $(seq 50); do [ -S "$RG_RUN_DIR/control.sock" ] && break; sleep 0.1; done
PORT="${PORT:?set PORT}" node bin/server.js
