package main

import (
	"errors"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

const (
	restoreInterval     = 30 * time.Second
	restoreFastInterval = 5 * time.Second
	restoreFastWindow   = 3 * time.Minute
	restoreMaxBackoff   = 5 * time.Minute
)

var errAutostartUnsupported = errors.New("autostart is only supported on macOS for now")

// restoreTarget is a share or connection the user started and hasn't stopped, whose supervisor is gone.
type restoreTarget struct {
	Share    bool
	TunnelID string
	Name     string
	HostID   string
}

func pendingRestores(st HostState, clients map[string]*ClientEntry, supervising func(int) bool) []restoreTarget {
	var out []restoreTarget
	if st.Restore && st.TunnelID != "" && !(st.PID > 0 && supervising(st.PID)) {
		out = append(out, restoreTarget{Share: true, TunnelID: st.TunnelID, Name: st.Name})
	}
	keys := make([]string, 0, len(clients))
	for k := range clients {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		e := clients[k]
		if e == nil || !e.Restore || (e.PID > 0 && supervising(e.PID)) {
			continue
		}
		out = append(out, restoreTarget{TunnelID: firstNonEmpty(e.TunnelID, k), Name: e.Name, HostID: e.HostID})
	}
	return out
}

// markRunningForRestore records everything that's running now as wanted after a restart. State from
// versions before the restore flag existed has none set.
func markRunningForRestore(sd string) {
	if lk, err := acquireFileLock(filepath.Join(sd, "host.lock")); err == nil {
		st := loadHostState(sd)
		if !st.Restore && st.TunnelID != "" && st.Running && isHelperPID(st.PID) {
			st.Restore = true
			_ = saveHostState(sd, st)
		}
		lk.Release()
	}
	if lk, err := acquireFileLock(filepath.Join(sd, "clients.lock")); err == nil {
		all := loadClientsState(sd)
		changed := false
		for _, e := range all {
			if e != nil && !e.Restore && e.Running && isHelperPID(e.PID) {
				e.Restore = true
				changed = true
			}
		}
		if changed {
			_ = saveClientsState(sd, all)
		}
		lk.Release()
	}
}

func restoreOnce(devtunnelBin, rexBin, sd string) (attempted int, failed int) {
	logPath := filepath.Join(sd, "restore.log")
	for _, t := range pendingRestores(loadHostState(sd), loadClientsState(sd), isHelperPID) {
		attempted++
		var res map[string]any
		if t.Share {
			res = shareTunnel(devtunnelBin, rexBin, "", "", "", nil, nil, defaultExpiration, 20*time.Second, t.TunnelID)
		} else {
			res = connectTunnel(devtunnelBin, rexBin, t.TunnelID, t.Name, t.HostID, 0, 25*time.Second, true)
		}
		what := "connect " + firstNonEmpty(t.Name, t.TunnelID)
		if t.Share {
			what = "share " + firstNonEmpty(t.Name, t.TunnelID)
		}
		if ok, _ := res["ok"].(bool); ok {
			appendBoundedLog(logPath, "restored "+what)
			continue
		}
		if code, _ := res["error"].(string); code == errNotRestoring {
			continue
		}
		failed++
		msg, _ := res["message"].(string)
		code, _ := res["error"].(string)
		appendBoundedLog(logPath, "restore "+what+" failed: "+strings.TrimSpace(firstNonEmpty(code+" "+msg, "unknown error")))
	}
	return attempted, failed
}

// runRestoreDaemon brings back shares and connections whose supervisors stopped, such as after a
// reboot or crash. It retries quickly right after login, while Rex and the network come up, then
// backs off on repeated failures such as an expired sign-in.
func runRestoreDaemon(devtunnelBin, rexBin string) int {
	sd, err := stateDir()
	if err != nil {
		return 1
	}
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	started := time.Now()
	backoff := restoreInterval
	for {
		_, failed := restoreOnce(devtunnelBin, rexBin, sd)
		delay := restoreInterval
		if failed > 0 {
			if time.Since(started) < restoreFastWindow {
				delay = restoreFastInterval
			} else {
				delay = backoff
				backoff = min(backoff*2, restoreMaxBackoff)
			}
		} else {
			backoff = restoreInterval
		}
		select {
		case <-sigCh:
			return 0
		case <-time.After(delay):
		}
	}
}

func restoreSummary(sd string) []map[string]any {
	var out []map[string]any
	if st := loadHostState(sd); st.Restore && st.TunnelID != "" {
		out = append(out, map[string]any{"kind": "share", "tunnel_id": st.TunnelID, "name": st.Name})
	}
	all := loadClientsState(sd)
	keys := make([]string, 0, len(all))
	for k := range all {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if e := all[k]; e != nil && e.Restore {
			out = append(out, map[string]any{"kind": "connect", "tunnel_id": firstNonEmpty(e.TunnelID, k), "name": e.Name})
		}
	}
	return out
}

func cmdAutostart(action, devtunnelBin, rexBin string) map[string]any {
	sd, err := stateDir()
	if err != nil {
		return map[string]any{"ok": false, "message": err.Error()}
	}
	switch action {
	case "", "status":
	case "enable":
		bin, err := autostartBinary()
		if err != nil {
			return map[string]any{"ok": false, "message": err.Error()}
		}
		markRunningForRestore(sd)
		if err := autostartInstall([]string{bin, "--devtunnel", devtunnelBin, "--rex", rexBin, "_restore-daemon"}); err != nil {
			return map[string]any{"ok": false, "message": err.Error()}
		}
	case "disable":
		if err := autostartRemove(); err != nil {
			return map[string]any{"ok": false, "message": err.Error()}
		}
	default:
		return map[string]any{"ok": false, "message": "usage: autostart [status|enable|disable]"}
	}
	enabled, err := autostartEnabled()
	if err != nil {
		return map[string]any{"ok": false, "enabled": false, "message": err.Error()}
	}
	return map[string]any{"ok": true, "enabled": enabled, "restores": restoreSummary(sd)}
}

// autostartBinary prefers the installed plugin binary, which install replaces in place, over
// wherever this copy happens to run from.
func autostartBinary() (string, error) {
	if cfg, err := rexConfigDir(); err == nil {
		name := "rex-dev-tunnel"
		if isWindows() {
			name += ".exe"
		}
		p := filepath.Join(cfg, "plugins", "devtunnel", name)
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p, nil
		}
	}
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	return exe, nil
}
