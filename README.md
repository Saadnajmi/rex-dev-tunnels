# rex-dev-tunnels

Connect [Rex](https://www.superlogical.com/rex) across your computers through [Microsoft Dev Tunnels](https://learn.microsoft.com/en-us/azure/developer/dev-tunnels/overview) using your Entra ID or Microsoft account. You do not need to open firewall ports or copy IP addresses.

## Setup

Install these tools on each computer first:

- [Rex](https://www.superlogical.com/rex)
- Python 3.9 or newer
- [Microsoft Dev Tunnels CLI](https://learn.microsoft.com/en-us/azure/developer/dev-tunnels/get-started)
	- macOS: `brew install --cask devtunnel`
	- Windows: `winget install Microsoft.devtunnel`
	- Linux: `curl -sL https://aka.ms/DevTunnelCliInstall | bash`

Then install the plugin:

1. Clone this repository and run the installer for your OS.
	- macOS and Linux: `./install.sh`
	- Windows (PowerShell): `.\install.ps1`
2. Sign in to Microsoft Dev Tunnels on each computer:
	```bash
	devtunnel user login -e
	```
3. Reload your Rex configuration:
	```bash
	rex config reload
	```

The installer places the plugin in `~/.config/rex/plugins/devtunnel` (or `%AppData%\rex\plugins\devtunnel` on Windows) and manages a fenced `-- >>> devtunnel >>>` block in `init.lua`. To update after pulling changes, run `./install.sh` (or `.\install.ps1`) again. To uninstall, run `./install.sh --uninstall` or `.\install.ps1 -Uninstall`.

## Configure

Pass options to `setup` in `~/.config/rex/init.lua` if you want to override tool paths:

```lua
dofile(os.getenv("HOME") .. "/.config/rex/plugins/devtunnel/init.lua").setup({
	python = "/opt/homebrew/bin/python3",
	devtunnel = "/opt/homebrew/bin/devtunnel",
	helper = "/custom/path/rex_dev_tunnel.py",
})
```

The plugin registers no default key bindings. Add your own in `init.lua` if you want shortcuts:

```lua
rex.bind("cmd+shift+t", "devtunnel_connect")
```

You can also pass action arguments from the CLI to skip prompts:

```bash
rex do devtunnel_share name="Work Mac"
rex do devtunnel_connect tunnel_id="<tunnel-id>"
rex do devtunnel_disconnect tunnel_id="<tunnel-id>" forget=true
```

## Daily use

1. On the computer you want to reach, open the Rex command palette and run **Dev Tunnel: Share This Computer**.
2. On your other computer, open the Rex command palette and run **Dev Tunnel: Connect to a Computer…**.
3. Pick the shared computer from the list. Rex connects to it over a local forwarded port.

If your sign-in expires, Rex prompts you to sign in again in your browser.

## Security

Read these limits before you use this plugin on a work machine:

- **Owner-only access.** Every tunnel is private to your account. The plugin never passes `--allow-anonymous`, `--allow-org`, or `--repo`.
- **Automatic ACL checks.** Before hosting and every 5 minutes while sharing, `rex_dev_tunnel.py` checks that the tunnel has only your Rex port and no non-owner access rules. If a check fails, sharing stops.
- **No anonymous Rex listener.** On the host, `rex_dev_tunnel.py` bridges `127.0.0.1` to Rex's local Unix socket on macOS and Linux, or named pipe on Windows. Rex still identifies callers by your OS account.
- **Single-user machines only.** While sharing or connected, any local process or other user on that machine can reach the `127.0.0.1` port and act as you on the host Rex server. Do not use this plugin on shared multi-user machines.
- **Destination pinning.** On first connect, `rex_dev_tunnel.py` runs `rex whoami --json` on the forwarded port and pins the remote server's `host_id` to that tunnel. Later reconnects reject a different server.
- **Post-quantum encryption note.** macOS's built-in Python uses `LibreSSL 2.8.3`, which does not support post-quantum key exchange (`X25519MLKEM768`). Post-quantum TLS 1.3 requires Python linked against OpenSSL 3.5 or newer (such as Homebrew Python) or the Go 1.24+ branch (see PR #1). See `SECURITY.md` for the full threat model.

## Platform support

| Platform | Connect | Share |
|---|---|---|
| macOS | Supported | Supported |
| Linux | Supported | Supported |
| Windows | Experimental | Experimental |

## Rex actions

| Command palette title | Action name | What it does |
|---|---|---|
| **Dev Tunnel: Share This Computer** | `devtunnel_share` | Start sharing this Rex server in the background |
| **Dev Tunnel: Stop Sharing This Computer** | `devtunnel_stop_share` | Stop sharing and close the local bridge |
| **Dev Tunnel: Connect to a Computer…** | `devtunnel_connect` | List your Rex computers and connect to one |
| **Dev Tunnel: Disconnect from a Computer…** | `devtunnel_disconnect` | Stop forwarding for one computer |
| **Dev Tunnel: Status** | `devtunnel_status` | Show sign-in state, installed tools, active tunnels, and recent errors |

## Benchmark and tests

Compare latency and capture speed across Rex endpoints:

```bash
python3 scripts/bench.py \
	-e "DevTunnel=http://127.0.0.1:17397" \
	-e "Other=https://example.ts.net"
```

Run the test suite:

```bash
python3 -X dev -m unittest discover -s tests -v
```

## License

MIT. See `LICENSE`. This is a community plugin and is not maintained or endorsed by Superlogical.
