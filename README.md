# rex-devtunnel

A [Rex](https://rex.superlogical.com) plugin for sharing and connecting to Rex servers over **Microsoft Dev Tunnels**, authenticated with your own Entra ID (or Microsoft) account—plus a transport benchmark suite.

## How it works

- **Owner-only tunnels:** Tunnels are always created private to your own account (never `--allow-anonymous`, never org-wide).
- **No `--allow-anonymous` on Rex:** Because Dev Tunnels forwards TCP ports rather than Unix domain sockets directly, the host runs a small loopback-only TCP-to-Unix-socket bridge (`127.0.0.1:<port>` → Rex's Unix socket). Rex sees the forwarder's local UID instead of requiring an anonymous TCP listener.
- **Client side:** `devtunnel connect` forwards the tunnel to `127.0.0.1:<port>` on the client machine and registers it in Rex's host list.

## Security note

Unlike direct Unix-socket relays (such as Tailcat), bridging through `127.0.0.1:<port>` exposes a loopback TCP listener on the host machine while sharing is active. Any local process or local user on the host that can connect to that loopback port will be proxied to Rex's Unix socket as your UID.

## Prerequisites

- [Rex](https://rex.superlogical.com)
- [Microsoft Dev Tunnels CLI](https://learn.microsoft.com/en-us/azure/developer/dev-tunnels/get-started) (`brew install --cask devtunnel` on macOS)
- Python 3 (for the loopback bridge and benchmark suite)

Sign in on each machine before using the plugin:

```bash
devtunnel user login -e
```

## Install

```bash
./install.sh
```

This installs `devtunnel.lua` and `devtunnel/` into `~/.config/rex/` (mode `0700`) and ensures `require("devtunnel")` is in `~/.config/rex/init.lua`.

## Rex Actions

| Action | Description |
|---|---|
| `Dev Tunnel: Status` (`devtunnel_status`) | Show signed-in user, saved host tunnel ID, and saved remote hosts |
| `Dev Tunnel: Share This Server` (`devtunnel_share`) | Create/reuse an owner-only tunnel, start the bridge + `devtunnel host`, and copy the tunnel ID |
| `Dev Tunnel: Stop Sharing This Server` (`devtunnel_stop_share`) | Close the share tab and stop both the bridge and `devtunnel host` |
| `Dev Tunnel: Delete Host Tunnel` (`devtunnel_delete_tunnel`) | Stop sharing and delete the saved host tunnel |
| `Dev Tunnel: Connect to a Server…` (`devtunnel_connect`) | Connect to a remote tunnel ID and register it in Rex's hosts |
| `Dev Tunnel: Forget a Server…` (`devtunnel_forget`) | Remove a saved host and close its forwarding tab |

## Benchmark Suite

Compare Rex transports (Dev Tunnels, Tailscale, Tailcat, SSH tunnels, local Unix sockets) across persistent keep-alive RTT, cold `rex whoami`, interactive `rex run --wait`, and bulk `rex capture`:

```bash
python3 devtunnel/bench.py \
  -e "DevTunnel=http://127.0.0.1:17397" \
  -e "Other=https://example.ts.net"
```

Use `--readonly` to run latency checks without creating temporary sessions, or `--json` for machine-readable output.
