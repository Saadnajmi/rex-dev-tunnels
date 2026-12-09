#!/usr/bin/env bash
set -euo pipefail

SRC="$(cd "$(dirname "$0")" && pwd)"
REPO="${REX_DEVTUNNEL_REPO:-Saadnajmi/rex-dev-tunnels}"
BIN="${XDG_CONFIG_HOME:-$HOME/.config}/rex/plugins/devtunnel/rex-dev-tunnel"
BUILD_LOCAL="${BUILD_LOCAL:-0}"

for arg in "$@"; do
  [[ "$arg" == "--uninstall" ]] && { [[ -x "$BIN" ]] && "$BIN" uninstall; exit 0; }
  [[ "$arg" == "--build-local" ]] && BUILD_LOCAL=1
done

download_prebuilt() {
  local os arch asset tag base tmp sums expected actual
  case "$(uname -s)" in Darwin) os="darwin" ;; Linux) os="linux" ;; *) return 1 ;; esac
  case "$(uname -m)" in arm64|aarch64) arch="arm64" ;; x86_64|amd64) arch="amd64" ;; *) return 1 ;; esac
  asset="rex-dev-tunnel-${os}-${arch}"
  tag="$(git -C "$SRC" describe --tags --exact-match 2>/dev/null || true)"
  base="https://github.com/${REPO}/releases/latest/download"
  [[ -n "$tag" ]] && base="https://github.com/${REPO}/releases/download/${tag}"
  tmp="$(mktemp)" sums="$(mktemp)"
  trap 'rm -f "$tmp" "$sums"' RETURN
  curl -fsSL "${base}/${asset}" -o "$tmp" && curl -fsSL "${base}/SHA256SUMS.txt" -o "$sums" || return 1
  expected="$(awk -v a="$asset" '$2 == a { print $1 }' "$sums")"
  actual="$( (shasum -a 256 "$tmp" 2>/dev/null || sha256sum "$tmp") | awk '{ print $1 }' )"
  [[ -n "$expected" && "$actual" == "$expected" ]] || { echo "SHA256 mismatch for $asset" >&2; exit 1; }
  if command -v gh >/dev/null 2>&1 && gh auth status >/dev/null 2>&1; then
    gh attestation verify "$tmp" --repo "$REPO" >/dev/null 2>&1 || { echo "SLSA attestation failed for $asset" >&2; exit 1; }
  fi
  chmod 700 "$tmp"
  if [[ "$os" == "darwin" ]]; then
    xattr -d com.apple.quarantine "$tmp" >/dev/null 2>&1 || true
    command -v codesign >/dev/null 2>&1 && codesign --force --sign - "$tmp" >/dev/null 2>&1 || true
  fi
  "$tmp" install --src "$SRC"
}

if [[ "$BUILD_LOCAL" != "1" ]] && download_prebuilt; then
  exit 0
elif command -v bazel >/dev/null 2>&1; then
  (cd "$SRC" && bazel build //cmd/rex-dev-tunnel:rex-dev-tunnel)
  "$SRC/bazel-bin/cmd/rex-dev-tunnel/rex-dev-tunnel_/rex-dev-tunnel" install --src "$SRC"
elif command -v go >/dev/null 2>&1; then
  tmp="$(mktemp)"
  trap 'rm -f "$tmp"' EXIT
  (cd "$SRC" && CGO_ENABLED=0 go build -o "$tmp" ./cmd/rex-dev-tunnel)
  "$tmp" install --src "$SRC"
else
  echo "Error: could not download prebuilt binary and neither bazel nor go is installed." >&2
  exit 1
fi
