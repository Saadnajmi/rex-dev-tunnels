# Direct path

`rex-dev-tunnel direct --enable` keeps Rex traffic between two of your machines on your own
network when they can reach each other directly, and uses the Dev Tunnel only to set the
connection up and as a fallback. Entra stays in charge of who can connect.

## Goals

- **Data stays on premises.** Direct connections use only private (RFC 1918) and link-local
  (Thunderbolt bridge) addresses. Overlay networks such as Tailscale (`100.64.0.0/10`) can relay
  through third-party servers, so they're off unless both machines opt in with `--overlay=true`.
- **Compliant with Conditional Access.** Every authorization step needs a fresh Entra token for
  the Dev Tunnels service. A direct connection never outlives the Entra-backed grant that allowed it.
- **No new trust in Microsoft relays for data, and none in third-party relays.** When no direct
  path exists, traffic stays on the owner-only Dev Tunnel exactly as before.

## How it works

The handshake goes through the Dev Tunnels management API, as labels on the host's tunnel. Only
the tunnel owner can change them, and the owner-only ACL checks still run.

1. **Host offer.** While sharing, the host creates a fresh ECDSA certificate and listens with TLS 1.3
   on each of its on-premises addresses. It publishes `rexd-h-<pin>` (the first 128 bits of the
   certificate's SHA-256), `rexd-p-<port>`, and one `rexd-a-<address>` label per address. The
   labels are removed when sharing stops or the device policy pauses it.
2. **Client grant.** The connecting machine creates its own certificate and adds
   `rexd-c-<pin>-<expiry>` to the host's tunnel. The grant lasts one hour and is renewed every
   30 minutes. Renewing calls `devtunnel update`, so it needs a working Entra token.
3. **Host check.** The host reads the labels every minute, and right away when an unknown
   certificate connects. It accepts a TLS client certificate only while its pin has an unexpired
   grant. If it can't read the labels (for example its own Entra token expired), it treats every
   grant as revoked and closes all direct connections. Expired grants are removed.
4. **Direct connection.** The client dials the offered addresses, checks that the host's
   certificate matches the published pin, and runs a local proxy on `127.0.0.1`. It confirms with
   `rex whoami` that the proxy reaches the same pinned `host_id` as the Dev Tunnel.
5. **Rex picks the path.** The proxy's endpoint goes first in the saved Rex host entry, and the
   Dev Tunnel endpoint stays second. Rex tries them in order, so it falls back on its own.
6. **Fallback.** If the grant can't be renewed, the device policy turns remote access off, or the
   direct endpoint stops reaching the pinned host, the client closes the proxy and removes its
   endpoint from the host entry.

## Using it

Run on both machines:

```bash
rex-dev-tunnel direct --enable
rex-dev-tunnel unshare && rex-dev-tunnel share
rex-dev-tunnel disconnect <other> && rex-dev-tunnel connect <other>
rex-dev-tunnel status
```

`status` shows `direct on :PORT` for sharing and `direct via ADDRESS` for each connection that's
using the direct path.

## Known limits

- **TCP only, no NAT traversal.** The two machines need a routable on-premises path, such as the
  same office network, a Thunderbolt cable, or a corporate network that routes between subnets.
  Hole punching needs UDP (QUIC), which would add a dependency.
- **macOS Application Firewall.** With the firewall on, the system may block incoming connections
  to an ad-hoc signed helper. Allow it with
  `sudo /usr/libexec/ApplicationFirewall/socketfilterfw --add ~/.config/rex/plugins/devtunnel/rex-dev-tunnel`
  and `--unblockapp` for the same path, or sign it with a Developer ID.
- **Each direct stream is a new TLS connection.** That's simple and safe, but slower to open than a
  multiplexed connection.

## Future: Tailcat over Dev Tunnels

Real Tailcat (WireGuard, NAT traversal, and a DERP relay) would add UDP hole punching. The
compliant version would run `derper` on your own infrastructure, reachable through an owner-only
Dev Tunnel. The direct path's label handshake would carry the WireGuard keys, so Entra still
authorizes every peer. It needs the `tailscale.com` Go module and a STUN server on premises, so
it's a separate project.
