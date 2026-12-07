#!/usr/bin/env bash
# Host runner for Rex over Microsoft Dev Tunnels.
# Starts the loopback TCP->Unix bridge and `devtunnel host`, cleaning up both on exit.
set -euo pipefail

if [[ $# -ne 4 ]]; then
  echo "usage: $0 <devtunnel-bin> <tunnel-id> <port> <unix-socket>" >&2
  exit 2
fi

DEVTUNNEL_BIN="$1"
TUNNEL_ID="$2"
PORT="$3"
SOCK_PATH="$4"
DIR="$(cd "$(dirname "$0")" && pwd)"

BRIDGE_PID=""
HOST_PID=""
cleanup() {
  if [[ -n "$HOST_PID" ]]; then
    kill "$HOST_PID" 2>/dev/null || true
    wait "$HOST_PID" 2>/dev/null || true
  fi
  if [[ -n "$BRIDGE_PID" ]]; then
    kill "$BRIDGE_PID" 2>/dev/null || true
    wait "$BRIDGE_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT INT TERM HUP

python3 "$DIR/bridge.py" "$PORT" "$SOCK_PATH" &
BRIDGE_PID=$!

# Brief wait so the local port is bound before hosting.
sleep 0.3
if ! kill -0 "$BRIDGE_PID" 2>/dev/null; then
  echo "[devtunnel] bridge failed to start on 127.0.0.1:$PORT" >&2
  exit 1
fi

echo "[devtunnel] hosting tunnel $TUNNEL_ID (owner-only) -> 127.0.0.1:$PORT -> $SOCK_PATH"
"$DEVTUNNEL_BIN" host "$TUNNEL_ID" &
HOST_PID=$!
wait "$HOST_PID"
