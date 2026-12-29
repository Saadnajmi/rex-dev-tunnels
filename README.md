# rex-dev-tunnels

Connect [Rex](https://www.superlogical.com/rex) across your computers through [Microsoft Dev Tunnels](https://learn.microsoft.com/en-us/azure/developer/dev-tunnels/overview) using your Entra ID or Microsoft account. You do not need to open firewall ports or copy IP addresses.

## Setup

Install these tools on each computer first:

- [Rex](https://www.superlogical.com/rex)
- [Microsoft Dev Tunnels CLI](https://learn.microsoft.com/en-us/azure/developer/dev-tunnels/get-started)
	- macOS and Linux: `curl -sL https://aka.ms/DevTunnelCliInstall | bash` (or `brew install --cask devtunnel` on macOS)
	- Windows: `winget install Microsoft.devtunnel`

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

The installer downloads the prebuilt `rex-dev-tunnel` binary for your platform from GitHub Releases, verifies its SHA256 checksum (and SLSA build provenance when `gh` is installed), and installs the plugin into `~/.config/rex/plugins/devtunnel` (or `%AppData%\rex\plugins\devtunnel` on Windows) with a fenced `-- >>> devtunnel >>>` block in `init.lua`.

To build from source locally instead of downloading a prebuilt binary, pass `--build-local` (macOS and Linux) or `-BuildLocal` (Windows). Building locally requires Bazel or Go 1.27.

To update after pulling changes, run `./install.sh` (or `.\install.ps1`) again. To uninstall, run `./install.sh --uninstall` or `.\install.ps1 -Uninstall`.

## Configure

Pass options to `setup` in `~/.config/rex/init.lua` if you want to override tool paths:

```lua
dofile(os.getenv("HOME") .. "/.config/rex/plugins/devtunnel/init.lua").setup({
	devtunnel = "/opt/homebrew/bin/devtunnel",
	helper = "/custom/path/rex-dev-tunnel",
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

### CLI (terminal or agents)

`install.sh` symlinks `rex-dev-tunnel` into `~/.local/bin/rex-dev-tunnel`. Pass `--json` on any command for machine-readable output (see `skills/rex-dev-tunnels/SKILL.md` for agent usage):

```bash
rex-dev-tunnel status
rex-dev-tunnel share --name "Work Mac"
rex-dev-tunnel share --port 59180 --pin-port
rex-dev-tunnel ls
rex-dev-tunnel connect "Work Mac"
rex-dev-tunnel disconnect "Work Mac"
```

Passing `--port` remembers that port in `host.json` across future CLI and Rex palette shares. Add `--pin-port` to fail closed if the port is busy instead of falling back to an ephemeral port (pass `--pin-port=false` to unpin).

To keep Rex traffic on your own network when both machines can reach each other directly, run `rex-dev-tunnel direct --enable` on both. The Dev Tunnel still sets up the connection and stays the fallback. See [docs/direct-path.md](docs/direct-path.md).

To sign in through Company Portal on macOS or WAM on Windows instead of `devtunnel`'s own browser sign-in, run `rex-dev-tunnel auth --token-source az`. See [docs/entra-broker.md](docs/entra-broker.md).

`rex-dev-tunnel status --json` is a stable contract for other tools, such as `rex-stream`, that need to know whether a Rex host goes through a Dev Tunnel. Each entry in `connections` has `transport: "devtunnel"`, `tunnel_id`, `host_id`, and, while connected, `endpoint` (for example `http://127.0.0.1:17398`). `host.relay_usage` reports how much data the shared tunnel has relayed.

### Rex command palette

1. On the computer you want to reach, open the Rex command palette and run **Microsoft Dev Tunnels: Share**.
2. On your other computer, open the Rex command palette and run **Microsoft Dev Tunnels: Connect…**.
3. Pick the shared computer from the list. On first connect, the plugin copies the local URL and opens **Add Remote Host…**.

If your sign-in expires, Rex prompts you to sign in again in your browser.

### Connection recovery

Status, discovery, and Connect verify the forwarded Rex endpoint against its pinned host identity rather than trusting a running helper process.
The client supervisor checks health every 5 seconds, clears readiness when the relay disconnects, and restarts a connector that stays unhealthy for 30 seconds, using the existing retry backoff.
Brief interruptions can recover without replacing the connector. Session-level authentication errors are confirmed with a fresh service query before either supervisor reports expired credentials; ACL and device-policy checks still fail closed.
If reconnection selects a different local port, the supervisor updates only existing Rex host entries with the same pinned identity and previous loopback endpoint, preserving their labels and other addresses.

### After a reboot

The supervisors above stop when the machine restarts or you log out. To bring your shares and connections back at login, run this once on each machine:

```bash
rex-dev-tunnel autostart enable
```

This installs a per-user login agent (macOS only for now) that restarts the share and each connection you started, as soon as Rex and your sign-in are available. It also restarts any that stop later, for example after a crash. It skips anything you stopped with `unshare` or `disconnect`, and anything a supervisor stopped because a security check failed. Run `rex-dev-tunnel autostart` to see what it will restore and `rex-dev-tunnel autostart disable` to remove it. `uninstall` removes it too.

## Security

Read these limits before you use this plugin on a work machine:

- **Owner-only access.** Every tunnel is private to your account. The plugin never passes `--allow-anonymous`, `--allow-org`, or `--repo`.
- **Automatic ACL and device-policy checks.** Before hosting and every 5 minutes while sharing, `rex-dev-tunnel` checks that the tunnel has only your Rex port and no non-owner access rules. If that check fails, sharing stops. On Rex `1.0.2-preview.2+` it also checks every minute that `rex server device-policy --json` allows remote access. While the policy turns remote access off, sharing pauses (the tunnel host and the local bridge both stop) and resumes on its own within about a minute of the policy allowing it again.
- **No anonymous Rex listener.** On the host, `rex-dev-tunnel` bridges `127.0.0.1` to Rex's local Unix socket on macOS and Linux, or named pipe on Windows. Rex still identifies callers by your OS account.
- **Single-user machines only.** While sharing or connected, any local process or other user on that machine can reach the `127.0.0.1` port and act as you on the host Rex server. Do not use this plugin on shared multi-user machines.
- **Destination pinning.** On first connect, `rex-dev-tunnel` runs `rex whoami --json` on the forwarded port and pins the remote server's `host_id` to that tunnel. Later reconnects reject a different server.
- **Verified prebuilt releases.** Release binaries are built in GitHub Actions with Bazel and signed with SLSA build provenance (`actions/attest-build-provenance`). See `SECURITY.md` for the full threat model.

## Platform support

| Platform | Architectures | Connect | Share |
|---|---|---|---|
| macOS | arm64, amd64 | Supported | Supported |
| Linux | amd64, arm64 | Supported | Supported |
| Windows | amd64, arm64 | Experimental | Experimental |

`autostart` is macOS only for now.

## Rex actions

| Command palette title | Action name | What it does |
|---|---|---|
| **Microsoft Dev Tunnels: Share** | `devtunnel_share` | Start sharing this Rex server in the background |
| **Microsoft Dev Tunnels: Stop Sharing** | `devtunnel_stop_share` | Stop sharing and close the local bridge |
| **Microsoft Dev Tunnels: Connect…** | `devtunnel_connect` | List your Rex computers and connect to one |
| **Microsoft Dev Tunnels: Disconnect…** | `devtunnel_disconnect` | Stop forwarding for one computer |
| **Microsoft Dev Tunnels: Status** | `devtunnel_status` | Show sign-in state, active tunnels, and device policy |

## Build, benchmark, and tests

Run tests with Bazel or Go:

```bash
bazel test //...
go test -v ./...
```

Stage all 6 release binaries and `SHA256SUMS.txt`:

```bash
bazel run -c opt //tools/stage_release -- "$PWD/dist"
```

Compare latency and capture speed across Rex endpoints (requires Python 3):

```bash
python3 scripts/bench.py \
	-e "DevTunnel=http://127.0.0.1:17397" \
	-e "Other=https://example.ts.net"
```

## License

MIT. See `LICENSE`. This is a community plugin and is not maintained or endorsed by Superlogical.
