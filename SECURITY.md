# Threat model

This note describes what `rex-dev-tunnels` protects against and what it does not protect against.

## What is protected

- **Other people on the network or in your org.** Tunnels are created strictly owner-only (`accessControlEntries == []`). Both the host and client must sign in with `devtunnel user login -e` as the same Entra ID account. No anonymous, org-wide, or repo-based access is allowed.
- **Accidental ACL loosening.** Before hosting and every 5 minutes while sharing, `rex_dev_tunnel.py` checks that the tunnel has only your single Rex port and no non-owner access rules. If a check fails or cannot be verified, sharing stops.
- **Silent misrouting on port reuse.** On first connect, `rex_dev_tunnel.py` verifies `rex whoami --json` on the forwarded port and pins the remote server's `host_id` to that tunnel. Reconnects reject a different server.
- **Rex device policy enforcement.** On Rex `1.0.2-preview.2` and newer, `rex_dev_tunnel.py` checks `rex server device-policy --json` before sharing and every 5 minutes while sharing. If an administrator sets `allow_remote_access` to `false` (via `/etc/rex/device-policy.jsonc`, a macOS configuration profile, or the Windows registry) or if the policy cannot be trusted (exit status 1), sharing is refused or stopped.
- **No third-party relay.** Traffic uses Microsoft Dev Tunnels under your Entra ID account, not public Tailscale DERP servers.

## What is not protected (limits to know before using)

- **Local processes and other local users on either machine.** While sharing or connected, `127.0.0.1:<port>` accepts unauthenticated connections and forwards them to Rex as the host owner. Any other local process or user account on the host or client can use that loopback port to get a shell. Use this plugin on single-user, corporate-managed machines only.
- **Relay trust and encryption.** `devtunnel` encrypts traffic over TLS to Microsoft's relay (`*.devtunnels.ms`) and forwards an SSH channel between host and client, while Rex itself sends unencrypted frames over its local Unix socket or named pipe. Microsoft's Dev Tunnels relay is therefore inside your trust boundary.
- **Corporate policy.** Because an outbound relay reaches a machine whose inbound firewall is locked down, get security team approval before daily work use.

## Post-quantum encryption note

Post-quantum hybrid TLS 1.3 key exchange (`X25519MLKEM768`) is not available in macOS's built-in Python (`LibreSSL 2.8.3`). Achieving post-quantum end-to-end encryption requires either Python linked against OpenSSL 3.5 or newer (such as Homebrew Python) or the Go 1.24+ variant (see PR #1), which enables `X25519MLKEM768` in the standard library by default.
