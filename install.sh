#!/usr/bin/env bash
set -euo pipefail

SRC="$(cd "$(dirname "$0")" && pwd)"
CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/rex"
TARGET_DIR="$CONFIG_DIR/devtunnel"

mkdir -p "$TARGET_DIR"
chmod 700 "$TARGET_DIR"

cp "$SRC/devtunnel.lua" "$CONFIG_DIR/devtunnel.lua"
cp "$SRC/devtunnel/bridge.py" "$TARGET_DIR/bridge.py"
cp "$SRC/devtunnel/serve.sh" "$TARGET_DIR/serve.sh"
cp "$SRC/devtunnel/bench.py" "$TARGET_DIR/bench.py"
chmod 700 "$TARGET_DIR/bridge.py" "$TARGET_DIR/serve.sh" "$TARGET_DIR/bench.py"

INIT_LUA="$CONFIG_DIR/init.lua"
if [[ ! -f "$INIT_LUA" ]]; then
  echo 'require("devtunnel")' > "$INIT_LUA"
elif ! grep -q 'require("devtunnel")' "$INIT_LUA"; then
  printf '\nrequire("devtunnel")\n' >> "$INIT_LUA"
fi

echo "Installed rex-devtunnel into $CONFIG_DIR"
echo "Restart or reload Rex to pick up the Dev Tunnel actions."
