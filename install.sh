#!/usr/bin/env bash
set -euo pipefail

SRC="$(cd "$(dirname "$0")" && pwd)"
CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/rex"
PLUGIN_DIR="$CONFIG_DIR/plugins/devtunnel"
INIT_LUA="$CONFIG_DIR/init.lua"
START_MARK="-- >>> devtunnel >>>"
END_MARK="-- <<< devtunnel <<<"

strip_managed_block() {
  if [[ -f "$INIT_LUA" ]]; then
    local tmp
    tmp="$(mktemp)"
    awk -v s="$START_MARK" -v e="$END_MARK" '
      $0 == s { skip = 1; next }
      $0 == e { skip = 0; next }
      !skip && $0 != "require(\"devtunnel\")" { print }
    ' "$INIT_LUA" > "$tmp"
    mv "$tmp" "$INIT_LUA"
  fi
}

if [[ "${1:-}" == "--uninstall" ]]; then
  if [[ -f "$PLUGIN_DIR/rex_dev_tunnel.py" ]] && command -v python3 >/dev/null 2>&1; then
    python3 "$PLUGIN_DIR/rex_dev_tunnel.py" unshare >/dev/null 2>&1 || true
    python3 "$PLUGIN_DIR/rex_dev_tunnel.py" disconnect --all >/dev/null 2>&1 || true
  fi
  strip_managed_block
  rm -rf "$PLUGIN_DIR" "$CONFIG_DIR/devtunnel.lua"
  rm -f "$CONFIG_DIR/devtunnel/rex_dev_tunnel.py" "$CONFIG_DIR/devtunnel/bench.py" "$CONFIG_DIR/devtunnel/serve.sh" "$CONFIG_DIR/devtunnel/bridge.py"
  command -v rex >/dev/null 2>&1 && rex config reload >/dev/null 2>&1 || true
  echo "Uninstalled rex-dev-tunnels from $CONFIG_DIR"
  echo "State and cloud tunnels were left intact in $CONFIG_DIR/devtunnel (delete tunnels with: devtunnel delete <id>)."
  exit 0
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "Error: python3 is required." >&2
  exit 1
fi

if ! command -v devtunnel >/dev/null 2>&1; then
  echo "Warning: devtunnel was not found on PATH."
  if [[ "$(uname -s)" == "Darwin" ]]; then
    echo "  Install with: brew install --cask devtunnel"
  else
    echo "  Install with: curl -sL https://aka.ms/DevTunnelCliInstall | bash"
  fi
fi

mkdir -p "$PLUGIN_DIR"
chmod 700 "$PLUGIN_DIR"
cp -f "$SRC/plugin/init.lua" "$PLUGIN_DIR/init.lua"
cp -f "$SRC/plugin/rex_dev_tunnel.py" "$PLUGIN_DIR/rex_dev_tunnel.py"
chmod 700 "$PLUGIN_DIR/rex_dev_tunnel.py"

rm -f "$CONFIG_DIR/devtunnel.lua" "$CONFIG_DIR/devtunnel/rex_dev_tunnel.py" "$CONFIG_DIR/devtunnel/bench.py" "$CONFIG_DIR/devtunnel/serve.sh" "$CONFIG_DIR/devtunnel/bridge.py"

mkdir -p "$CONFIG_DIR"
strip_managed_block
{
  [[ -s "$INIT_LUA" ]] && printf '\n'
  printf '%s\n' "$START_MARK"
  printf '%s\n' "-- Managed by rex-dev-tunnels install.sh; ./install.sh --uninstall removes it."
  printf 'dofile("%s/init.lua").setup({})\n' "$PLUGIN_DIR"
  printf '%s\n' "$END_MARK"
} >> "$INIT_LUA"

command -v rex >/dev/null 2>&1 && rex config reload >/dev/null 2>&1 || true

echo "Installed rex-dev-tunnels into $PLUGIN_DIR"
echo "Sign in with: devtunnel user login -e"
