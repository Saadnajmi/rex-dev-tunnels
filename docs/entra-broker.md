# Entra sign-in through the platform broker

`devtunnel` signs in with its own browser-based MSAL flow. It doesn't use the
platform's authentication broker (Company Portal and Platform SSO on macOS, WAM on
Windows), so Conditional Access treats its tokens like an unmanaged public client and
prompts for sign-in far more often than Edge, Teams, or Office on the same machine.

`rex-dev-tunnel` can get its Entra token from Azure CLI instead. Azure CLI uses the
broker on Windows by default, and on macOS from version 2.91.0 when you opt in.

## How it works

1. `rex-dev-tunnel` runs `az account get-access-token --resource 46da2f7e-b5ef-422a-88d4-2a7f9de6a0b2`
   (the Dev Tunnels service) and caches the token in memory until 5 minutes before it expires.
2. Management calls (`show`, `token`, `port create`, and so on) get the Entra token
   on standard input with `devtunnel ... -t -`. Tokens never appear in process arguments or logs.
3. `devtunnel list` ignores `-t`, and `devtunnel access list` rejects the Entra token, so the
   helper reads both from the Dev Tunnels REST API with `Authorization: Bearer`. A missing
   `accessControl.entries` field is treated as unverified, so ACL checks still fail closed.
4. `devtunnel host` and `devtunnel connect` run with a host-scope or connect-scope
   tunnel token (valid about 24 hours) on standard input. The supervisor issues a fresh
   one and restarts the child every 20 hours. Restarting `devtunnel host` gives it a new SSH
   host key, so connected clients restart `devtunnel connect` as soon as they log the key change
   (about a 5-second blip).

`devtunnel user show` and `devtunnel user login` aren't used in this mode. The owner-only ACL
checks, device policy checks, and destination pinning are unchanged.

## Set up on macOS

Requirements: an Apple Silicon Mac enrolled in Intune with Company Portal and Platform SSO
registered (`app-sso platform -s` shows `registrationCompleted: true`).

```bash
brew uninstall azure-cli              # the Homebrew formula can't use the broker
brew install --cask azure-cli         # 2.91.0 or later
az config set core.enable_broker_on_mac=true
az account clear
az login                              # pick your account in the macOS account picker
rex-dev-tunnel auth --token-source az
rex-dev-tunnel unshare && rex-dev-tunnel share
```

`az account clear` signs Azure CLI out on that Mac, which affects anything else you use it for.

## Set up on Windows

Azure CLI 2.61.0 and later use WAM by default.

```powershell
az login
rex-dev-tunnel auth --token-source az
```

## Linux

Azure CLI doesn't support the Linux broker (Microsoft Identity Broker with Intune for Linux)
yet. Keep `--token-source devtunnel` on Linux.

## Switch back

```bash
rex-dev-tunnel auth --token-source devtunnel
```

## Open questions

- Azure CLI's client app (`04b07795-8ddb-461a-bbee-02f9e1bf7b46`) can get a Dev Tunnels token on the
  Microsoft tenant today. We should confirm with the Dev Tunnels team that they're comfortable with
  this until `devtunnel` supports the broker itself.
- We haven't yet measured how often Conditional Access prompts for brokered tokens over several days.

## Draft issue for `microsoft/dev-tunnels`

**Title:** Use the platform authentication broker for Entra sign-in (macOS, Windows, Linux)

**Body:**

`devtunnel user login -e` uses MSAL.NET's browser flow without a broker. With `-v`, the CLI logs
`IsBrokerConfigured - False` and `Found 1 cache accounts and 0 broker accounts` (CLI
1.0.2115+e16833f284, MSAL.NET 4.90.0.0, macOS 27.2.1).

On Intune-enrolled Macs with Company Portal and Platform SSO, and on Entra-joined Windows
devices, Conditional Access treats these tokens as coming from a non-brokered public client. Long-running
`devtunnel host` and `devtunnel connect` sessions therefore hit sign-in prompts and
`Login token expired.` errors much more often than broker-aware apps on the same device, and
device-compliance policies can't be satisfied at all (VS Code tunnels hit the same problem:
microsoft/vscode#343138).

MSAL.NET already supports the broker on all three platforms through
`Microsoft.Identity.Client.Broker` (`WithBroker(new BrokerOptions(OSX | Windows | Linux))`,
macOS from 4.73.1). Could the CLI:

1. Opt in to the broker, with the broker redirect URIs registered on the CLI's client app
   (`msauth.com.msauth.unsignedapp://auth` on macOS, `ms-appx-web://Microsoft.AAD.BrokerPlugin/<client id>`
   on Windows), falling back to the browser flow when no broker is present.
2. Make `devtunnel list` honor `--access-token`, and let `devtunnel access list` accept a user
   (Entra) token like `show` and `token` already do, so tools that get tokens from a broker
   (for example Azure CLI) can drive the whole CLI.

As a workaround, we get the Entra token from Azure CLI with the broker enabled and pass it with
`-t -`. Is using Azure CLI's client app for the Dev Tunnels service acceptable until the CLI
supports the broker?
