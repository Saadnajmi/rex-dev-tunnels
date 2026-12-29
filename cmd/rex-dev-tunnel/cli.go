package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

func discoverLocalRexEndpoint(rexBin string) (string, string, error) {
	r := runCLI([]string{rexBin, "--autostart=false", "--timeout", "5s", "hosts", "--json"}, 6*time.Second)
	if r.ExitCode == 0 {
		var payload struct {
			Home struct {
				Endpoint string `json:"endpoint"`
			} `json:"home"`
		}
		if err := json.Unmarshal([]byte(r.Stdout), &payload); err == nil && payload.Home.Endpoint != "" {
			ep := payload.Home.Endpoint
			switch {
			case strings.HasPrefix(ep, "unix://"):
				raw := strings.TrimPrefix(ep, "unix://")
				if unesc, err := url.PathUnescape(raw); err == nil {
					raw = unesc
				}
				if raw != "" {
					return "unix", raw, nil
				}
			case strings.HasPrefix(ep, "pipe://"), strings.HasPrefix(ep, "npipe://"):
				raw := strings.TrimPrefix(strings.TrimPrefix(ep, "npipe://"), "pipe://")
				if raw != "" {
					return "pipe", raw, nil
				}
			}
		}
	}
	if runtime.GOOS == "darwin" {
		if home, err := os.UserHomeDir(); err == nil {
			cand := filepath.Join(home, "Library", "Application Support", "rex", "server.sock")
			if _, err := os.Stat(cand); err == nil {
				return "unix", cand, nil
			}
		}
	}
	return "", "", fmt.Errorf("could not discover local Rex socket; pass --socket explicitly")
}

func machineMaps(v any) []map[string]any {
	if ms, ok := v.([]map[string]any); ok {
		return ms
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	var ms []map[string]any
	if err := json.Unmarshal(raw, &ms); err != nil {
		return nil
	}
	return ms
}

func intField(m map[string]any, key string) int {
	switch n := m[key].(type) {
	case int:
		return n
	case float64:
		return int(n)
	}
	return 0
}

func resolveConnectTarget(devtunnelBin, rexBin, query string) (string, string, int, string, error) {
	q := strings.TrimSpace(query)
	if q == "" {
		return "", "", 0, "", fmt.Errorf("specify a tunnel ID or machine name")
	}
	res := cmdListMachines(devtunnelBin, rexBin, false)
	if ok, _ := res["ok"].(bool); !ok {
		return q, "", 0, "", nil
	}
	machines := machineMaps(res["machines"])
	qLow := strings.ToLower(q)
	var partial map[string]any
	partialCount := 0
	for _, m := range machines {
		tid, _ := m["tunnel_id"].(string)
		name, _ := m["name"].(string)
		if strings.EqualFold(tid, q) || strings.EqualFold(name, q) {
			hid, _ := m["host_id"].(string)
			return tid, name, intField(m, "remote_port"), hid, nil
		}
		if strings.Contains(strings.ToLower(name), qLow) || strings.Contains(strings.ToLower(tid), qLow) {
			partial = m
			partialCount++
		}
	}
	if partialCount == 1 {
		tid, _ := partial["tunnel_id"].(string)
		name, _ := partial["name"].(string)
		port := intField(partial, "remote_port")
		hid, _ := partial["host_id"].(string)
		return tid, name, port, hid, nil
	}
	if partialCount > 1 {
		return "", "", 0, "", fmt.Errorf("multiple machines match %q; pass the full tunnel_id", q)
	}
	return q, "", 0, "", nil
}

func resolveDisconnectTarget(query string) string {
	q := strings.TrimSpace(query)
	if q == "" {
		return ""
	}
	sd, err := stateDir()
	if err != nil {
		return q
	}
	qLow := strings.ToLower(q)
	for k, v := range loadClientsState(sd) {
		tid := firstNonEmpty(v.TunnelID, k)
		if strings.EqualFold(tid, q) || strings.EqualFold(v.Name, q) || strings.Contains(strings.ToLower(v.Name), qLow) {
			return tid
		}
	}
	return q
}

func formatHuman(cmd string, v map[string]any) string {
	if ok, _ := v["ok"].(bool); !ok {
		msg, _ := v["message"].(string)
		if msg == "" {
			msg = "command failed"
		}
		return "error: " + msg
	}
	switch cmd {
	case "status":
		var b strings.Builder
		auth, _ := v["authenticated"].(bool)
		user, _ := v["user"].(string)
		if auth && user != "" {
			if src, _ := v["token_source"].(string); src == tokenSourceAz {
				fmt.Fprintf(&b, "Account:       %s (via az)\n", user)
			} else {
				fmt.Fprintf(&b, "Account:       %s\n", user)
			}
		} else {
			fmt.Fprintf(&b, "Account:       not signed in\n")
		}
		h, _ := v["host"].(map[string]any)
		if sharing, _ := h["sharing"].(bool); sharing {
			name, _ := h["name"].(string)
			tid, _ := h["tunnel_id"].(string)
			port, _ := h["port"].(int)
			ready, _ := h["ready"].(bool)
			errStr, _ := h["last_error"].(string)
			if !ready && errStr != "" {
				fmt.Fprintf(&b, "Sharing:       %s (:%d, %s) [%s]\n", firstNonEmpty(name, "host"), port, tid, errStr)
			} else if dp, _ := h["direct_port"].(int); dp > 0 {
				fmt.Fprintf(&b, "Sharing:       %s (:%d, %s, direct on :%d)\n", firstNonEmpty(name, "host"), port, tid, dp)
			} else {
				fmt.Fprintf(&b, "Sharing:       %s (:%d, %s)\n", firstNonEmpty(name, "host"), port, tid)
			}
		} else {
			errStr, _ := h["last_error"].(string)
			fmt.Fprintf(&b, "Sharing:       %s\n", firstNonEmpty(errStr, "not sharing"))
		}
		if usage, ok := h["relay_usage"].(map[string]any); ok {
			up, _ := usage["upload"].(string)
			down, _ := usage["download"].(string)
			fmt.Fprintf(&b, "Relay Usage:   %s up / %s down\n", firstNonEmpty(up, "0 MB"), firstNonEmpty(down, "0 MB"))
		}
		conns, _ := v["connections"].([]map[string]any)
		if len(conns) == 0 {
			fmt.Fprintf(&b, "Connections:   none\n")
		} else {
			for i, c := range conns {
				prefix := "Connections:   "
				if i > 0 {
					prefix = "               "
				}
				name, _ := c["name"].(string)
				tid, _ := c["tunnel_id"].(string)
				connected, _ := c["connected"].(bool)
				lp, _ := c["local_port"].(int)
				errStr, _ := c["last_error"].(string)
				if connected && lp > 0 {
					if da, _ := c["direct_addr"].(string); da != "" {
						de, _ := c["direct_endpoint"].(string)
						fmt.Fprintf(&b, "%s%s -> %s direct via %s, fallback http://127.0.0.1:%d (%s)\n", prefix, firstNonEmpty(name, tid), de, da, lp, tid)
						continue
					}
					fmt.Fprintf(&b, "%s%s -> http://127.0.0.1:%d (%s)\n", prefix, firstNonEmpty(name, tid), lp, tid)
				} else if errStr != "" {
					fmt.Fprintf(&b, "%s%s (disconnected: %s, %s)\n", prefix, firstNonEmpty(name, tid), errStr, tid)
				} else {
					fmt.Fprintf(&b, "%s%s (disconnected, %s)\n", prefix, firstNonEmpty(name, tid), tid)
				}
			}
		}
		if dp, ok := v["device_policy"].(DevicePolicyResult); ok {
			if !dp.Supported {
				fmt.Fprintf(&b, "Device Policy: Rex 1.0.2+ only\n")
			} else if dp.Allowed {
				fmt.Fprintf(&b, "Device Policy: allowed\n")
			} else {
				fmt.Fprintf(&b, "Device Policy: blocked (%s)\n", dp.Error)
			}
		}
		if lim, ok := v["limits"].(map[string]any); ok {
			maxT, _ := lim["max_tunnels"].(int)
			if maxT == 0 {
				maxT = 10
			}
			if cur, ok := lim["tunnels"].(int); ok {
				line := fmt.Sprintf("%d / %d tunnels", cur, maxT)
				if warn, _ := lim["limit_warning"].(string); warn != "" {
					line += " (limit hit)"
				}
				fmt.Fprintf(&b, "Limits:        %s\n", line)
			}
		}
		return strings.TrimRight(b.String(), "\n")

	case "ls", "list-machines":
		machines := machineMaps(v["machines"])
		if len(machines) == 0 {
			return "No shared Rex machines found."
		}
		var b strings.Builder
		for _, m := range machines {
			name, _ := m["name"].(string)
			tid, _ := m["tunnel_id"].(string)
			online, _ := m["online"].(bool)
			connected, _ := m["connected"].(bool)
			lp := intField(m, "local_port")
			state := "offline"
			if connected && lp > 0 {
				state = fmt.Sprintf("connected -> http://127.0.0.1:%d", lp)
			} else if online {
				state = "online"
			}
			fmt.Fprintf(&b, "%-24s  %-32s  %s\n", firstNonEmpty(name, tid), tid, state)
		}
		return strings.TrimRight(b.String(), "\n")

	case "share":
		name, _ := v["name"].(string)
		tid, _ := v["tunnel_id"].(string)
		port, _ := v["port"].(int)
		return fmt.Sprintf("Sharing %s on :%d (%s)", firstNonEmpty(name, "host"), port, tid)

	case "unshare":
		if del, _ := v["deleted"].(bool); del {
			return "Stopped sharing and deleted tunnel."
		}
		return "Stopped sharing."

	case "connect":
		name, _ := v["name"].(string)
		ep, _ := v["endpoint"].(string)
		tid, _ := v["tunnel_id"].(string)
		return fmt.Sprintf("Connected to %s -> %s (%s)", firstNonEmpty(name, tid), ep, tid)

	case "disconnect":
		if disc, _ := v["disconnected"].(bool); !disc {
			return "No matching active connection."
		}
		if name, _ := v["name"].(string); name != "" {
			return fmt.Sprintf("Disconnected from %s.", name)
		}
		return "Disconnected."

	case "install":
		dir, _ := v["installed"].(string)
		return fmt.Sprintf("Installed rex-dev-tunnel to %s", dir)

	case "uninstall":
		return "Uninstalled rex-dev-tunnel."

	case "autostart":
		on, _ := v["enabled"].(bool)
		if !on {
			return "Autostart: off"
		}
		items, _ := v["restores"].([]map[string]any)
		if len(items) == 0 {
			return "Autostart: on (nothing to restore yet; share or connect to add)"
		}
		lines := []string{"Autostart: on. Restores:"}
		for _, it := range items {
			kind, _ := it["kind"].(string)
			name, _ := it["name"].(string)
			tid, _ := it["tunnel_id"].(string)
			lines = append(lines, fmt.Sprintf("  %-8s %s (%s)", kind, firstNonEmpty(name, tid), tid))
		}
		return strings.Join(lines, "\n")

	case "direct":
		on, _ := v["direct"].(bool)
		state := "off"
		if on {
			state = "on"
		}
		line := "Direct path: " + state
		if ov, _ := v["overlay"].(bool); ov {
			line += ", overlay networks allowed"
		}
		if addrs, ok := v["addresses"].([]string); ok && len(addrs) > 0 {
			line += " (on-premises addresses: " + strings.Join(addrs, ", ") + ")"
		} else {
			line += " (no on-premises address on this machine)"
		}
		if msg, _ := v["message"].(string); msg != "" {
			line += "\n" + msg
		}
		return line

	case "auth":
		src, _ := v["token_source"].(string)
		line := "Token source: " + src
		if src == tokenSourceAz {
			if ok, _ := v["authenticated"].(bool); ok {
				user, _ := v["user"].(string)
				detail, _ := v["detail"].(string)
				line += " (signed in as " + firstNonEmpty(user, "unknown")
				if detail != "" {
					line += ", " + detail
				}
				line += ")"
			} else {
				detail, _ := v["detail"].(string)
				line += " (not signed in: " + detail + ")"
			}
		}
		if msg, _ := v["message"].(string); msg != "" {
			line += "\n" + msg
		}
		return line

	default:
		b, _ := json.Marshal(v)
		return string(b)
	}
}

func printUsage() {
	fmt.Print(`rex-dev-tunnel - Owner-only Microsoft Dev Tunnels for Rex

Usage:
  rex-dev-tunnel [--json] <command> [flags]

Commands:
  status                    Show account, share, connections, device policy, and limits
  ls, list-machines         List shared Rex machines on your Microsoft account
  share [--name NAME]       Share this machine's local Rex server (owner-only)
  unshare [--delete-tunnel] Stop sharing this machine
  connect <name|tunnel-id>  Connect to a shared Rex machine and print its local URL
  disconnect [name|id|--all] Disconnect from a machine (or --all)
  install / uninstall       Install or remove the Rex plugin and ~/.local/bin symlink
  autostart [enable|disable] Show or set whether shares and connections come back after a reboot
                            or crash (macOS). Stop them with unshare or disconnect to keep them off.
  auth [--token-source SRC] Show or set where Entra tokens come from: devtunnel (default) or az
  direct [--enable|--disable] [--overlay=true|false]
                            Show or set the on-premises direct path (Dev Tunnel stays the fallback).
                            --overlay also allows 100.64.0.0/10 overlay networks such as Tailscale.

Flags:
  --json                    Emit machine-readable JSON output
`)
}
