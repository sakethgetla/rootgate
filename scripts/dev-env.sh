# Source this for a dev/preview setup that never touches sudoers or systemd:
#   . scripts/dev-env.sh
# The broker writes a marker file instead of granting root.
export RG_DEV_DIR="${RG_DEV_DIR:-$HOME/.rootgate-dev}"
export RG_CONFIG="$RG_DEV_DIR/none.json"
export RG_RUN_DIR="$RG_DEV_DIR/run"
export RG_STATE_DIR="$RG_DEV_DIR/state"
export RG_LOG_FILE="$RG_DEV_DIR/rootgate.log"
export RG_SUDOERS_FILE="$RG_DEV_DIR/FAKE-sudoers-grant"
export RG_NTFY_TOPIC=""
export RG_DRY_GRANT=1
export RG_ALLOW_NONROOT=1
export RG_PUBLIC_URL="https://preview.sakethgetla.com/rootgate/main/"
mkdir -p "$RG_DEV_DIR"
