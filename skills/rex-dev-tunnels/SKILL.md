---
name: rex-dev-tunnels
description: Use the rex-dev-tunnel CLI to share a local Rex server over owner-only Microsoft Dev Tunnels, discover machines, connect/disconnect, inspect status and tunnel limits, or troubleshoot Dev Tunnel relays.
---

# rex-dev-tunnel CLI

`rex-dev-tunnel` manages owner-only Microsoft Dev Tunnels for Rex across macOS, Linux, and Windows.

Always pass `--json` when scripting or parsing output as an agent.

## Common commands

```bash
# Check sign-in, share status, active connections, device policy, and tunnel quota
rex-dev-tunnel status --json

# List online/offline shared Rex machines on your Microsoft account
rex-dev-tunnel ls --json

# Share this machine's local Rex server (auto-discovers Rex's Unix socket / named pipe)
rex-dev-tunnel share --name "Work Mac" --json

# Stop sharing (add --delete-tunnel to remove the cloud tunnel)
rex-dev-tunnel unshare --json

# Connect by machine name or tunnel ID (returns http://127.0.0.1:<port>)
rex-dev-tunnel connect "Work Mac" --json

# Disconnect one machine or all machines (add --forget to clear saved host_id pin)
rex-dev-tunnel disconnect "Work Mac" --json
rex-dev-tunnel disconnect --all --json

# Bring shares and connections back after a reboot or crash (macOS); omit the action to see what it restores
rex-dev-tunnel autostart enable --json
rex-dev-tunnel autostart disable --json
```

## Using a connected machine with `rex`

Once `connect` returns `endpoint` (for example `http://127.0.0.1:17397`):

```bash
rex --autostart=false -S http://127.0.0.1:17397 whoami --json
rex --autostart=false -S http://127.0.0.1:17397 sessions
```

## Security invariants (never violate)

- Tunnels are strictly **owner-only** (Entra ID). Never pass `--allow-anonymous`, `--allow-org`, or `--repo` to `devtunnel`.
- `rex server device-policy --json` is enforced fail-closed when supported by Rex.
- Never modify real Tailscale settings or personal tailnets when working with Dev Tunnels.
- Each connected tunnel pins the remote Rex `host_id` on first connect and aborts on mismatch.

## Troubleshooting

- **Not signed in:** Run `devtunnel user login -e` in an interactive terminal (Conditional Access blocks device-code `-d` flow on Intune-managed Macs).
- **Limits:** Default quota is 10 tunnels and 500 MB / 20 min. `rex-dev-tunnel status --json` reports `limits.tunnels` / `limits.max_tunnels` and `limits.limit_warning` if supervisor logs saw `429` or throttling.
- **Logs:** Inspect `~/.config/rex/devtunnel/*.log` (macOS/Linux) or `%APPDATA%\rex\devtunnel\*.log` (Windows).
