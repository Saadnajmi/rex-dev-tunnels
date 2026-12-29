package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ---------------------------------------------------------------------------
// Atomic private state & bounded logging
// ---------------------------------------------------------------------------

type HostState struct {
	TunnelID   string `json:"tunnel_id,omitempty"`
	Name       string `json:"name,omitempty"`
	Port       int    `json:"port,omitempty"`
	PinnedPort bool   `json:"pinned_port,omitempty"`
	Socket     string `json:"socket,omitempty"`
	Transport  string `json:"transport,omitempty"`
	User       string `json:"user,omitempty"`
	Running    bool   `json:"running"`
	Ready      bool   `json:"ready"`
	PID        int    `json:"pid,omitempty"`
	ChildPID   int    `json:"child_pid,omitempty"`
	LastError  string `json:"last_error,omitempty"`
	DirectPort int    `json:"direct_port,omitempty"`
	// Restore records that the user wants this share back after the supervisor stops for any reason
	// other than unshare or a fail-closed security check.
	Restore bool `json:"restore,omitempty"`
}

type ClientEntry struct {
	TunnelID       string `json:"tunnel_id"`
	Name           string `json:"name,omitempty"`
	PID            int    `json:"pid,omitempty"`
	ChildPID       int    `json:"child_pid,omitempty"`
	Running        bool   `json:"running"`
	Ready          bool   `json:"ready"`
	LocalPort      int    `json:"local_port,omitempty"`
	Endpoint       string `json:"endpoint,omitempty"`
	HostID         string `json:"host_id,omitempty"`
	LastError      string `json:"last_error,omitempty"`
	DirectEndpoint string `json:"direct_endpoint,omitempty"`
	DirectAddr     string `json:"direct_addr,omitempty"`
	Restore        bool   `json:"restore,omitempty"`
}

func clientConnectionHealth(rexBin string, entry *ClientEntry) (bool, error) {
	if entry == nil || !entry.Running || !entry.Ready || entry.LocalPort <= 0 || !isHelperPID(entry.PID) {
		return false, nil
	}
	_, err := verifyRexDestinationWithin(rexBin, entry.LocalPort, entry.HostID, 2*time.Second)
	return err == nil, err
}

func syncClientEndpoint(rexBin string, previous ClientEntry, info DestinationInfo) error {
	if previous.Endpoint == "" || previous.Endpoint == info.Endpoint || !strings.HasPrefix(previous.Endpoint, "http://127.0.0.1:") {
		return nil
	}
	argv := []string{rexBin, "--autostart=false", "--timeout", "2s", "api", "call", "hosts.list"}
	r := runCLI(argv, 2*time.Second)
	if r.ExitCode != 0 {
		return fmt.Errorf("list saved Rex hosts: %s", strings.TrimSpace(firstNonEmpty(r.Stderr, r.Stdout)))
	}
	var listing struct {
		Hosts []map[string]any `json:"hosts"`
	}
	if err := json.Unmarshal([]byte(r.Stdout), &listing); err != nil {
		return fmt.Errorf("parse saved Rex hosts: %w", err)
	}
	for _, host := range listing.Hosts {
		if host["host_id"] != info.HostID {
			continue
		}
		endpoints, _ := host["endpoints"].([]any)
		changed := false
		for i, endpoint := range endpoints {
			if endpoint == previous.Endpoint {
				endpoints[i] = info.Endpoint
				changed = true
			}
		}
		if !changed {
			continue
		}
		payload, err := json.Marshal(map[string]any{"host": host})
		if err != nil {
			return err
		}
		put := append(append([]string{}, argv[:6]...), "hosts.put", string(payload))
		r := runCLI(put, 2*time.Second)
		if r.ExitCode != 0 {
			return fmt.Errorf("update saved Rex host endpoint: %s", strings.TrimSpace(firstNonEmpty(r.Stderr, r.Stdout)))
		}
	}
	return nil
}

func waitForConnectionRecovery(done <-chan struct{}, ticks <-chan time.Time, grace time.Duration, check func() error) error {
	var unhealthySince time.Time
	for {
		select {
		case <-done:
			return nil
		case now, ok := <-ticks:
			if !ok {
				return nil
			}
			if err := check(); err != nil {
				if unhealthySince.IsZero() {
					unhealthySince = now
				} else if now.Sub(unhealthySince) >= grace {
					return err
				}
			} else {
				unhealthySince = time.Time{}
			}
		}
	}
}

func writePrivateJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writePrivateBytes(path, append(data, '\n'))
}

func loadHostState(sd string) HostState {
	var st HostState
	data, err := os.ReadFile(filepath.Join(sd, "host.json"))
	if err != nil {
		return st
	}
	_ = json.Unmarshal(data, &st)
	return st
}

func saveHostState(sd string, st HostState) error {
	return writePrivateJSON(filepath.Join(sd, "host.json"), st)
}

func loadClientsState(sd string) map[string]*ClientEntry {
	out := map[string]*ClientEntry{}
	data, err := os.ReadFile(filepath.Join(sd, "clients.json"))
	if err != nil {
		return out
	}
	_ = json.Unmarshal(data, &out)
	return out
}

func saveClientsState(sd string, m map[string]*ClientEntry) error {
	return writePrivateJSON(filepath.Join(sd, "clients.json"), m)
}

func appendBoundedLog(path, line string) {
	ts := time.Now().UTC().Format(time.RFC3339)
	entry := fmt.Sprintf("[%s] %s\n", ts, strings.TrimRight(line, "\r\n"))
	if info, err := os.Stat(path); err == nil && info.Size() > maxLogBytes {
		if data, err := os.ReadFile(path); err == nil && len(data) > maxLogBytes/2 {
			_ = os.WriteFile(path, data[len(data)-maxLogBytes/2:], 0o600)
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	_, _ = f.WriteString(entry)
	_ = f.Close()
}

// ---------------------------------------------------------------------------
// Host supervisor & commands
// ---------------------------------------------------------------------------

func ensureHostTunnel(bin, name string, port int, expiration, savedTID string) (string, error) {
	if savedTID != "" {
		r := runCLI([]string{bin, "show", savedTID, "-j"}, 15*time.Second)
		if r.ExitCode == 0 {
			showData, err := decodeDevtunnelJSON(r.Stdout, r.Stderr)
			if err != nil {
				return "", err
			}
			existingPorts, err := extractTunnelPorts(showData)
			if err != nil {
				return "", err
			}
			hasTarget := false
			for _, oldPort := range existingPorts {
				if oldPort == port {
					hasTarget = true
				} else {
					_ = runCLI([]string{bin, "port", "delete", savedTID, "-p", strconv.Itoa(oldPort)}, 15*time.Second)
				}
			}
			if !hasTarget {
				rPort := runCLI(buildPortCreateArgv(bin, savedTID, port), 20*time.Second)
				if rPort.ExitCode != 0 {
					return "", fmt.Errorf("devtunnel port create failed: %s", strings.TrimSpace(firstNonEmpty(rPort.Stderr, rPort.Stdout)))
				}
			}
			if err := verifyOwnerOnly(bin, savedTID, port); err != nil {
				return "", err
			}
			return savedTID, nil
		}
	}
	rCreate := runCLI(buildCreateArgv(bin, name, expiration), 25*time.Second)
	if rCreate.ExitCode != 0 {
		return "", fmt.Errorf("devtunnel create failed: %s", strings.TrimSpace(firstNonEmpty(rCreate.Stderr, rCreate.Stdout)))
	}
	data, err := decodeDevtunnelJSON(rCreate.Stdout, rCreate.Stderr)
	if err != nil {
		return "", err
	}
	tunnel, _ := data["tunnel"].(map[string]any)
	tid, _ := tunnel["tunnelId"].(string)
	if tid == "" {
		return "", errors.New("devtunnel create did not return tunnelId")
	}
	rPort := runCLI(buildPortCreateArgv(bin, tid, port), 20*time.Second)
	if rPort.ExitCode != 0 {
		return "", fmt.Errorf("devtunnel port create failed: %s", strings.TrimSpace(firstNonEmpty(rPort.Stderr, rPort.Stdout)))
	}
	if err := verifyOwnerOnly(bin, tid, port); err != nil {
		return "", err
	}
	return tid, nil
}

func runServeDaemon(devtunnelBin, rexBin, tunnelID string, port int, transport, sock string) int {
	sd, err := stateDir()
	if err != nil {
		return 1
	}
	logPath := filepath.Join(sd, "share.log")
	stopCh := make(chan struct{})
	var stopOnce sync.Once
	stop := func() { stopOnce.Do(func() { close(stopCh) }) }

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-sigCh
		stop()
	}()

	updateState := func(fn func(*HostState)) {
		lk, err := acquireFileLock(filepath.Join(sd, "host.lock"))
		if err != nil {
			return
		}
		defer lk.Release()
		st := loadHostState(sd)
		fn(&st)
		_ = saveHostState(sd, st)
	}

	job, err := newChildJob()
	if err != nil {
		appendBoundedLog(logPath, "job object failed: "+err.Error())
		updateState(func(s *HostState) { s.Running = false; s.PID = 0; s.LastError = err.Error() })
		return 1
	}
	defer job.Close()

	var bridge *LocalBridge
	startBridge := func() error {
		if bridge != nil {
			return nil
		}
		b := &LocalBridge{Port: port, TargetTransport: transport, TargetAddr: sock}
		if err := b.Start(); err != nil {
			return err
		}
		bridge = b
		appendBoundedLog(logPath, fmt.Sprintf("bridge listening 127.0.0.1:%d -> %s://%s", port, transport, sock))
		return nil
	}
	stopBridge := func() {
		if bridge != nil {
			bridge.Stop()
			bridge = nil
		}
	}
	var direct *directHost
	startDirect := func() {
		if direct != nil || !directEnabled() {
			return
		}
		h, err := startDirectHost(devtunnelBin, tunnelID, transport, sock, logPath)
		if err != nil {
			appendBoundedLog(logPath, "direct path unavailable: "+err.Error())
			return
		}
		direct = h
		updateState(func(s *HostState) { s.DirectPort = h.port })
	}
	stopDirect := func() {
		if direct != nil {
			direct.Stop()
			direct = nil
			updateState(func(s *HostState) { s.DirectPort = 0 })
		}
	}
	defer func() {
		stopDirect()
		stopBridge()
		updateState(func(s *HostState) {
			if s.PID == os.Getpid() {
				s.Running = false
				s.Ready = false
				s.PID = 0
				s.ChildPID = 0
			}
		})
	}()

	backoff := 2 * time.Second
	authBackoff := authRecoveryMinBackoff
	for {
		select {
		case <-stopCh:
			return 0
		default:
		}

		if _, err := checkDevicePolicy(rexBin); err != nil {
			stopDirect()
			stopBridge()
			appendBoundedLog(logPath, fmt.Sprintf("paused by device policy (%v); rechecking in %s", err, policyRecheckInterval))
			updateState(func(s *HostState) {
				s.Running = true
				s.Ready = false
				s.ChildPID = 0
				s.LastError = "policy_violation: " + err.Error()
			})
			select {
			case <-stopCh:
				return 0
			case <-time.After(policyRecheckInterval):
			}
			continue
		}
		if err := startBridge(); err != nil {
			appendBoundedLog(logPath, "bridge failed: "+err.Error())
			updateState(func(s *HostState) { s.Running = false; s.PID = 0; s.LastError = "bridge_error: " + err.Error() })
			return 1
		}
		if err := verifyOwnerOnly(devtunnelBin, tunnelID, port); err != nil {
			if errors.Is(err, ErrACLViolation) {
				appendBoundedLog(logPath, "ACL violation: "+err.Error())
				updateState(func(s *HostState) {
					s.Running = false
					s.Ready = false
					s.PID = 0
					s.Restore = false
					s.LastError = "acl_violation: " + err.Error()
				})
				return 2
			}
			if looksLikeAuthError(err.Error()) {
				appendBoundedLog(logPath, fmt.Sprintf("auth expired (%v); waiting %s for recovery", err, authBackoff))
				updateState(func(s *HostState) {
					s.Running = true
					s.Ready = false
					s.ChildPID = 0
					s.LastError = "auth_expired: Sign in again with " + signInHint()
				})
				select {
				case <-stopCh:
					return 0
				case <-time.After(authBackoff):
				}
				authBackoff = minDuration(authBackoff*2, authRecoveryMaxBackoff)
				continue
			}
			// Fail closed on any inconclusive ACL check.
			appendBoundedLog(logPath, fmt.Sprintf("ACL check inconclusive (%v); retrying in %s", err, backoff))
			updateState(func(s *HostState) { s.Running = true; s.Ready = false; s.LastError = "acl_unverified: " + err.Error() })
			select {
			case <-stopCh:
				return 0
			case <-time.After(backoff):
			}
			backoff = minDuration(backoff*2, 30*time.Second)
			continue
		}

		startDirect()

		argv, childStdin, tokErr := childTokenArgs(devtunnelBin, tunnelID, "host", buildHostArgv(devtunnelBin, tunnelID))
		if tokErr != nil {
			appendBoundedLog(logPath, fmt.Sprintf("host token unavailable (%v); retrying in %s", tokErr, authBackoff))
			updateState(func(s *HostState) {
				s.Running = true
				s.Ready = false
				s.ChildPID = 0
				s.LastError = "auth_expired: " + tokErr.Error()
			})
			select {
			case <-stopCh:
				return 0
			case <-time.After(authBackoff):
			}
			authBackoff = minDuration(authBackoff*2, authRecoveryMaxBackoff)
			continue
		}
		appendBoundedLog(logPath, "starting: "+strings.Join(argv, " "))
		cmd := exec.Command(argv[0], argv[1:]...)
		configureChildCmd(cmd)
		if childStdin != "" {
			cmd.Stdin = strings.NewReader(childStdin)
		}
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			return 1
		}
		cmd.Stderr = cmd.Stdout
		if err := cmd.Start(); err != nil {
			appendBoundedLog(logPath, "start failed: "+err.Error())
			select {
			case <-stopCh:
				return 0
			case <-time.After(backoff):
			}
			backoff = minDuration(backoff*2, 30*time.Second)
			continue
		}
		if err := job.Assign(cmd); err != nil {
			appendBoundedLog(logPath, "job assign failed: "+err.Error())
			_ = cmd.Wait()
			return 1
		}

		childPID := cmd.Process.Pid
		updateState(func(s *HostState) {
			s.Running = true
			s.Ready = false
			s.PID = os.Getpid()
			s.ChildPID = childPID
			s.LastError = ""
		})

		childDone := make(chan struct{})
		go func() {
			var refresh <-chan time.Time
			if childStdin != "" {
				refresh = time.After(tunnelTokenRefreshInterval)
			}
			select {
			case <-stopCh:
				terminatePID(childPID, 3*time.Second, false)
			case <-refresh:
				appendBoundedLog(logPath, "refreshing host tunnel token; restarting devtunnel host")
				terminatePID(childPID, 3*time.Second, false)
			case <-childDone:
			}
		}()

		go func() {
			ticker := time.NewTicker(aclRecheckInterval)
			defer ticker.Stop()
			policyTicker := time.NewTicker(policyRecheckInterval)
			defer policyTicker.Stop()
			inconclusive := 0
			hostOffline := 0
			for {
				select {
				case <-stopCh:
					return
				case <-childDone:
					return
				case <-policyTicker.C:
					if _, err := checkDevicePolicy(rexBin); err != nil {
						appendBoundedLog(logPath, "periodic policy violation: "+err.Error())
						updateState(func(s *HostState) {
							s.Running = true
							s.Ready = false
							s.LastError = "policy_violation: " + err.Error()
						})
						terminatePID(childPID, 3*time.Second, false)
						return
					}
				case <-ticker.C:
					hostConns, hasHostConns, err := verifyOwnerOnlyWithStatus(devtunnelBin, tunnelID, port)
					if err == nil {
						inconclusive = 0
						if hasHostConns && hostConns == 0 {
							hostOffline++
							appendBoundedLog(logPath, fmt.Sprintf("periodic host check: 0 active host connections (%d/2)", hostOffline))
							if hostOffline >= 2 {
								updateState(func(s *HostState) { s.Running = true; s.Ready = false; s.LastError = "reconnecting" })
								terminatePID(childPID, 3*time.Second, false)
								return
							}
						} else {
							hostOffline = 0
						}
						continue
					}
					if errors.Is(err, ErrACLViolation) {
						appendBoundedLog(logPath, "periodic ACL violation: "+err.Error())
						updateState(func(s *HostState) {
							s.Running = false
							s.Ready = false
							s.Restore = false
							s.LastError = "acl_violation: " + err.Error()
						})
						stop()
						terminatePID(childPID, 3*time.Second, false)
						return
					}
					inconclusive++
					appendBoundedLog(logPath, fmt.Sprintf("periodic ACL inconclusive (%d/2): %v", inconclusive, err))
					if inconclusive >= 2 {
						updateState(func(s *HostState) { s.Running = true; s.Ready = false; s.LastError = "acl_unverified: " + err.Error() })
						terminatePID(childPID, 3*time.Second, false)
						return
					}
				}
			}
		}()

		authFailed := false
		scanner := bufio.NewScanner(stdout)
		for scanner.Scan() {
			line := scanner.Text()
			appendBoundedLog(logPath, line)
			if strings.Contains(line, "Ready to accept connections") {
				backoff = 2 * time.Second
				authBackoff = authRecoveryMinBackoff
				updateState(func(s *HostState) { s.Running = true; s.Ready = true; s.LastError = "" })
			}
			if isHostSessionAuthError(line) {
				appendBoundedLog(logPath, "host tunnel token refresh failed; restarting devtunnel host")
				updateState(func(s *HostState) { s.Running = true; s.Ready = false; s.LastError = "reconnecting" })
				terminatePID(childPID, 3*time.Second, false)
			}
			if looksLikeAuthError(line) {
				authFailed = true
			}
		}
		_ = cmd.Wait()
		close(childDone)

		select {
		case <-stopCh:
			return 0
		default:
		}
		if authFailed && tunnelAuthenticationFailed(devtunnelBin, tunnelID, logPath) {
			appendBoundedLog(logPath, fmt.Sprintf("auth expired; waiting %s for recovery", authBackoff))
			updateState(func(s *HostState) {
				s.Running = true
				s.Ready = false
				s.ChildPID = 0
				s.LastError = "auth_expired: Sign in again with " + signInHint()
			})
			select {
			case <-stopCh:
				return 0
			case <-time.After(authBackoff):
			}
			authBackoff = minDuration(authBackoff*2, authRecoveryMaxBackoff)
			continue
		}
		appendBoundedLog(logPath, fmt.Sprintf("devtunnel host exited; retrying in %s", backoff))
		updateState(func(s *HostState) { s.Running = true; s.Ready = false; s.LastError = "reconnecting" })
		select {
		case <-stopCh:
			return 0
		case <-time.After(backoff):
		}
		backoff = minDuration(backoff*2, 30*time.Second)
	}
}

func resolveSharePort(st HostState, requested *int, pinFlag *bool) (int, bool, error) {
	pinned := st.PinnedPort
	if pinFlag != nil {
		pinned = *pinFlag
	}
	if requested != nil {
		if *requested < 0 || *requested > 65535 {
			return 0, false, fmt.Errorf("port %d must be between 0 and 65535", *requested)
		}
		if *requested == 0 {
			if pinned {
				return 0, false, errors.New("cannot pin ephemeral port 0")
			}
			return 0, false, nil
		}
		return *requested, pinned, nil
	}
	if st.Port > 0 {
		return st.Port, pinned, nil
	}
	return defaultPort, pinned, nil
}

func cmdShare(devtunnelBin, rexBin, sock, transport, name string, requestedPort *int, pinFlag *bool, expiration string, timeout time.Duration) map[string]any {
	return shareTunnel(devtunnelBin, rexBin, sock, transport, name, requestedPort, pinFlag, expiration, timeout, "")
}

// errNotRestoring means the user stopped a share or connection after the restore loop decided to
// bring it back.
const errNotRestoring = "not_restoring"

// shareTunnel with restoreTunnelID set only restarts that saved share, and only while it is still
// marked for restore. The check runs under host.lock, so a concurrent unshare wins.
func shareTunnel(devtunnelBin, rexBin, sock, transport, name string, requestedPort *int, pinFlag *bool, expiration string, timeout time.Duration, restoreTunnelID string) map[string]any {
	if strings.TrimSpace(sock) == "" {
		tr, addr, err := discoverLocalRexEndpoint(rexBin)
		if err != nil {
			return map[string]any{"ok": false, "error": "socket_missing", "message": err.Error()}
		}
		transport = tr
		sock = addr
	}
	sd, err := stateDir()
	if err != nil {
		return map[string]any{"ok": false, "message": err.Error()}
	}
	if _, err := checkDevicePolicy(rexBin); err != nil {
		return map[string]any{"ok": false, "error": "policy_denied", "message": err.Error()}
	}
	auth := checkAuth(devtunnelBin)
	if !auth.Authenticated {
		return authRequired(devtunnelBin, "Sign in with Microsoft ("+signInHint()+") first.")
	}

	lk, err := acquireFileLock(filepath.Join(sd, "host.lock"))
	if err != nil {
		return map[string]any{"ok": false, "message": err.Error()}
	}
	st := loadHostState(sd)
	if restoreTunnelID != "" && (!st.Restore || st.TunnelID != restoreTunnelID) {
		lk.Release()
		return map[string]any{"ok": false, "error": errNotRestoring, "message": "sharing was stopped before it could be restored"}
	}
	preferredPort, pinned, err := resolveSharePort(st, requestedPort, pinFlag)
	if err != nil {
		lk.Release()
		return map[string]any{"ok": false, "message": err.Error()}
	}
	if st.Running && isHelperPID(st.PID) {
		lk.Release()
		if requestedPort != nil && *requestedPort > 0 && st.Port != *requestedPort {
			return map[string]any{"ok": false, "message": fmt.Sprintf("already sharing port %d; stop sharing before switching to port %d", st.Port, *requestedPort)}
		}
		return map[string]any{
			"ok": true, "already_sharing": true, "user": auth.User,
			"tunnel_id": st.TunnelID, "name": st.Name, "port": st.Port, "pinned_port": st.PinnedPort, "pid": st.PID,
		}
	}
	if st.PID > 0 {
		terminatePID(st.PID, 3*time.Second, true)
	}
	if name == "" {
		if st.Name != "" {
			name = st.Name
		} else {
			name, _ = os.Hostname()
		}
	}
	port, err := pickFreeLoopbackPort(preferredPort, pinned)
	if err != nil {
		lk.Release()
		return map[string]any{"ok": false, "message": err.Error()}
	}
	tid, err := ensureHostTunnel(devtunnelBin, name, port, expiration, st.TunnelID)
	if err != nil {
		lk.Release()
		return map[string]any{"ok": false, "error": "share_failed", "message": err.Error()}
	}

	selfExe, err := os.Executable()
	if err != nil {
		lk.Release()
		return map[string]any{"ok": false, "message": err.Error()}
	}
	pid, err := spawnDetached([]string{
		selfExe, "_serve-daemon",
		"--devtunnel", devtunnelBin,
		"--rex", rexBin,
		"--tunnel-id", tid,
		"--port", strconv.Itoa(port),
		"--transport", transport,
		"--socket", sock,
	})
	if err != nil {
		lk.Release()
		return map[string]any{"ok": false, "message": err.Error()}
	}

	st = HostState{
		TunnelID:   tid,
		Name:       name,
		Port:       port,
		PinnedPort: pinned,
		Socket:     sock,
		Transport:  transport,
		User:       auth.User,
		Running:    true,
		Ready:      false,
		PID:        pid,
		Restore:    true,
	}
	_ = saveHostState(sd, st)
	lk.Release()

	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		cur := loadHostState(sd)
		if cur.Ready {
			return map[string]any{
				"ok": true, "sharing": true, "user": auth.User,
				"tunnel_id": tid, "name": name, "port": port, "pid": pid,
			}
		}
		if !pidAlive(pid) {
			cur = loadHostState(sd)
			return map[string]any{
				"ok": false, "error": "share_failed",
				"message": firstNonEmpty(cur.LastError, "Host supervisor exited before becoming ready."),
				"log":     filepath.Join(sd, "share.log"),
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	return map[string]any{
		"ok": true, "sharing": true, "ready": false, "user": auth.User,
		"tunnel_id": tid, "name": name, "port": port, "pid": pid,
		"note": "Still connecting to Dev Tunnels relay; check status shortly.",
	}
}

func cmdUnshare(devtunnelBin string, deleteTunnel bool) map[string]any {
	sd, err := stateDir()
	if err != nil {
		return map[string]any{"ok": false, "message": err.Error()}
	}
	lk, err := acquireFileLock(filepath.Join(sd, "host.lock"))
	if err != nil {
		return map[string]any{"ok": false, "message": err.Error()}
	}
	st := loadHostState(sd)
	pid := st.PID
	if st.Restore {
		st.Restore = false
		_ = saveHostState(sd, st)
	}
	lk.Release()

	if pid > 0 {
		terminatePID(pid, 5*time.Second, true)
	}
	if lk2, err := acquireFileLock(filepath.Join(sd, "host.lock")); err == nil {
		st = loadHostState(sd)
		if st.PID == pid || !isHelperPID(st.PID) {
			st.Running = false
			st.Ready = false
			st.PID = 0
			st.ChildPID = 0
			_ = saveHostState(sd, st)
		}
		lk2.Release()
	}
	if deleteTunnel && st.TunnelID != "" {
		r := runCLI([]string{devtunnelBin, "delete", st.TunnelID, "-f"}, 20*time.Second)
		if r.ExitCode != 0 {
			return map[string]any{"ok": false, "sharing": false, "deleted": false, "tunnel_id": st.TunnelID, "message": strings.TrimSpace(firstNonEmpty(r.Stderr, r.Stdout))}
		}
		deleted := st.TunnelID
		if lk3, err := acquireFileLock(filepath.Join(sd, "host.lock")); err == nil {
			st = loadHostState(sd)
			st.TunnelID = ""
			_ = saveHostState(sd, st)
			lk3.Release()
		}
		return map[string]any{"ok": true, "sharing": false, "deleted": true, "tunnel_id": deleted}
	}
	return map[string]any{"ok": true, "sharing": false, "tunnel_id": st.TunnelID}
}

// ---------------------------------------------------------------------------
// Client discovery, connect supervisor & disconnect
// ---------------------------------------------------------------------------

func cmdListMachines(devtunnelBin, rexBin string, excludeSelf bool) map[string]any {
	auth := checkAuth(devtunnelBin)
	if !auth.Authenticated {
		return authRequired(devtunnelBin, "Sign in with Microsoft ("+signInHint()+") first.")
	}
	r := runCLI([]string{devtunnelBin, "list", "--labels", rexLabel, "-j"}, 20*time.Second)
	if r.ExitCode != 0 {
		msg := strings.TrimSpace(firstNonEmpty(r.Stderr, r.Stdout))
		if looksLikeAuthError(msg) {
			return authRequired(devtunnelBin, "Sign in again with Microsoft ("+signInHint()+").")
		}
		return map[string]any{"ok": false, "error": "list_failed", "message": msg}
	}
	payload, err := decodeDevtunnelJSON(r.Stdout, r.Stderr)
	if err != nil {
		return map[string]any{"ok": false, "error": "parse_failed", "message": err.Error()}
	}
	sd, _ := stateDir()
	ownTID := ""
	if excludeSelf {
		ownTID = loadHostState(sd).TunnelID
	}
	clients := loadClientsState(sd)

	type machine struct {
		TunnelID        string `json:"tunnel_id"`
		Name            string `json:"name"`
		Online          bool   `json:"online"`
		HostConnections int    `json:"host_connections"`
		Expiration      string `json:"expiration,omitempty"`
		Connected       bool   `json:"connected"`
		LocalPort       int    `json:"local_port,omitempty"`
		HostID          string `json:"host_id,omitempty"`
	}
	var list []machine
	if rawList, ok := payload["tunnels"].([]any); ok {
		for _, item := range rawList {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			tid, _ := m["tunnelId"].(string)
			if tid == "" || (ownTID != "" && tid == ownTID) {
				continue
			}
			desc, _ := m["description"].(string)
			desc = strings.TrimSpace(desc)
			if desc == "" {
				desc = tid
			}
			hc := 0
			if f, ok := m["hostConnections"].(float64); ok {
				hc = int(f)
			}
			exp, _ := m["tunnelExpiration"].(string)
			saved := clients[tid]
			active, _ := clientConnectionHealth(rexBin, saved)
			lp := 0
			hid := ""
			if saved != nil {
				hid = saved.HostID
				if active {
					lp = saved.LocalPort
				}
			}
			list = append(list, machine{
				TunnelID:        tid,
				Name:            desc,
				Online:          hc > 0,
				HostConnections: hc,
				Expiration:      exp,
				Connected:       active,
				LocalPort:       lp,
				HostID:          hid,
			})
		}
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Online != list[j].Online {
			return list[i].Online
		}
		if list[i].Connected != list[j].Connected {
			return list[i].Connected
		}
		li, lj := strings.ToLower(list[i].Name), strings.ToLower(list[j].Name)
		if li != lj {
			return li < lj
		}
		return list[i].TunnelID < list[j].TunnelID
	})
	return map[string]any{"ok": true, "user": auth.User, "machines": list}
}

func runConnectDaemon(devtunnelBin, rexBin, tunnelID, expectedHostID string, remotePort int) int {
	sd, err := stateDir()
	if err != nil {
		return 1
	}
	key := tunnelID
	logPath := filepath.Join(sd, "connect-"+sanitizeFilename(tunnelID)+".log")

	stopCh := make(chan struct{})
	var stopOnce sync.Once
	stop := func() { stopOnce.Do(func() { close(stopCh) }) }
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-sigCh
		stop()
	}()

	updateEntry := func(fn func(*ClientEntry)) {
		lk, err := acquireFileLock(filepath.Join(sd, "clients.lock"))
		if err != nil {
			return
		}
		defer lk.Release()
		all := loadClientsState(sd)
		e := all[key]
		if e == nil {
			e = &ClientEntry{TunnelID: tunnelID}
			all[key] = e
		}
		fn(e)
		_ = saveClientsState(sd, all)
	}

	job, err := newChildJob()
	if err != nil {
		updateEntry(func(e *ClientEntry) { e.Running = false; e.PID = 0; e.LastError = err.Error() })
		return 1
	}
	defer func() {
		job.Close()
		updateEntry(func(e *ClientEntry) {
			if e.PID == os.Getpid() {
				e.Running = false
				e.Ready = false
				e.PID = 0
				e.ChildPID = 0
				e.LocalPort = 0
			}
		})
	}()

	if directEnabled() {
		directDone := make(chan struct{})
		defer func() {
			stop()
			<-directDone
		}()
		go func() {
			defer close(directDone)
			runDirectClient(stopCh, devtunnelBin, rexBin, tunnelID, logPath, func() ClientEntry {
				if e := loadClientsState(sd)[key]; e != nil {
					return *e
				}
				return ClientEntry{}
			}, updateEntry)
		}()
	}

	backoff := 2 * time.Second
	authBackoff := authRecoveryMinBackoff
	for {
		select {
		case <-stopCh:
			return 0
		default:
		}

		argv, childStdin, tokErr := childTokenArgs(devtunnelBin, tunnelID, "connect", buildConnectArgv(devtunnelBin, tunnelID))
		if tokErr != nil {
			appendBoundedLog(logPath, fmt.Sprintf("connect token unavailable (%v); retrying in %s", tokErr, authBackoff))
			updateEntry(func(e *ClientEntry) {
				e.Running = true
				e.Ready = false
				e.ChildPID = 0
				e.LocalPort = 0
				e.LastError = "auth_expired: " + tokErr.Error()
			})
			select {
			case <-stopCh:
				return 0
			case <-time.After(authBackoff):
			}
			authBackoff = minDuration(authBackoff*2, authRecoveryMaxBackoff)
			continue
		}
		appendBoundedLog(logPath, "starting: "+strings.Join(argv, " "))
		cmd := exec.Command(argv[0], argv[1:]...)
		configureChildCmd(cmd)
		if childStdin != "" {
			cmd.Stdin = strings.NewReader(childStdin)
		}
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			return 1
		}
		cmd.Stderr = cmd.Stdout
		if err := cmd.Start(); err != nil {
			appendBoundedLog(logPath, "start failed: "+err.Error())
			select {
			case <-stopCh:
				return 0
			case <-time.After(backoff):
			}
			backoff = minDuration(backoff*2, 30*time.Second)
			continue
		}
		if err := job.Assign(cmd); err != nil {
			appendBoundedLog(logPath, "job assign failed: "+err.Error())
			_ = cmd.Wait()
			return 1
		}

		childPID := cmd.Process.Pid
		updateEntry(func(e *ClientEntry) {
			e.Running = true
			e.Ready = false
			e.PID = os.Getpid()
			e.ChildPID = childPID
			e.LocalPort = 0
			e.LastError = ""
		})

		childDone := make(chan struct{})
		go func() {
			var refresh <-chan time.Time
			if childStdin != "" {
				refresh = time.After(tunnelTokenRefreshInterval)
			}
			select {
			case <-stopCh:
				terminatePID(childPID, 3*time.Second, false)
			case <-refresh:
				appendBoundedLog(logPath, "refreshing connect tunnel token; restarting devtunnel connect")
				terminatePID(childPID, 3*time.Second, false)
			case <-childDone:
			}
		}()
		monitorDone := make(chan struct{})
		go func() {
			defer close(monitorDone)
			ticker := time.NewTicker(connectionHealthInterval)
			defer ticker.Stop()
			port := 0
			err := waitForConnectionRecovery(childDone, ticker.C, connectionRecoveryGrace, func() error {
				entry := loadClientsState(sd)[key]
				if entry == nil || entry.ChildPID != childPID || entry.PID != os.Getpid() {
					return nil
				}
				if entry.LocalPort > 0 {
					port = entry.LocalPort
				}
				if port <= 0 {
					return errors.New(firstNonEmpty(entry.LastError, "waiting for a verified local forward"))
				}
				info, err := verifyRexDestinationWithin(rexBin, port, entry.HostID, 2*time.Second)
				if err == nil {
					err = syncClientEndpoint(rexBin, *entry, info)
				}
				if err != nil || !entry.Ready || entry.Endpoint != info.Endpoint {
					updateEntry(func(e *ClientEntry) {
						if e.ChildPID != childPID || e.LocalPort != entry.LocalPort || e.Ready != entry.Ready {
							return
						}
						if err != nil {
							e.Ready = false
							e.LocalPort = 0
							e.LastError = err.Error()
						} else {
							e.Ready = true
							e.LocalPort = port
							e.Endpoint = info.Endpoint
							e.HostID = info.HostID
							e.LastError = ""
						}
					})
				}
				return err
			})
			if err != nil {
				appendBoundedLog(logPath, "restarting unresponsive connector: "+err.Error())
				terminatePID(childPID, 3*time.Second, false)
			}
		}()

		authFailed := false
		hostChanged := false
		scanner := bufio.NewScanner(stdout)
		for scanner.Scan() {
			line := scanner.Text()
			appendBoundedLog(logPath, line)
			if looksLikeAuthError(line) {
				authFailed = true
			}
			if !hostChanged && isClientSessionHostChanged(line) {
				hostChanged = true
				appendBoundedLog(logPath, "host restarted with a new session key; restarting devtunnel connect")
				terminatePID(childPID, 3*time.Second, false)
			}
			if strings.Contains(strings.ToLower(line), "connection to client tunnel relay closed") {
				updateEntry(func(e *ClientEntry) {
					e.Ready = false
					e.LocalPort = 0
					e.LastError = line
				})
			}
			if port, ok := parseForwardingLine(line, remotePort); ok {
				pinned := expectedHostID
				if pinned == "" {
					if saved := loadClientsState(sd)[key]; saved != nil {
						pinned = saved.HostID
					}
				}
				info, err := verifyRexDestination(rexBin, port, pinned)
				if err == nil {
					if saved := loadClientsState(sd)[key]; saved != nil {
						err = syncClientEndpoint(rexBin, *saved, info)
					}
				}
				if err != nil {
					appendBoundedLog(logPath, fmt.Sprintf("forward verification failed on port %d: %v", port, err))
					updateEntry(func(e *ClientEntry) {
						e.Ready = false
						e.LocalPort = 0
						if info.HostID != "" {
							e.LocalPort = port
						}
						e.LastError = err.Error()
					})
					if strings.Contains(err.Error(), "destination mismatch") || strings.Contains(err.Error(), "empty host_id") {
						updateEntry(func(e *ClientEntry) { e.Restore = false })
						stop()
						terminatePID(childPID, 3*time.Second, false)
						break
					}
					continue
				}
				backoff = 2 * time.Second
				authBackoff = authRecoveryMinBackoff
				updateEntry(func(e *ClientEntry) {
					e.Running = true
					e.Ready = true
					e.LocalPort = port
					e.Endpoint = info.Endpoint
					e.HostID = info.HostID
					e.LastError = ""
				})
				appendBoundedLog(logPath, fmt.Sprintf("verified %s host_id=%s", info.Endpoint, info.HostID))
			}
		}
		_ = cmd.Wait()
		close(childDone)
		<-monitorDone

		select {
		case <-stopCh:
			return 0
		default:
		}
		if authFailed && tunnelAuthenticationFailed(devtunnelBin, tunnelID, logPath) {
			appendBoundedLog(logPath, fmt.Sprintf("auth expired; waiting %s for recovery", authBackoff))
			updateEntry(func(e *ClientEntry) {
				e.Running = true
				e.Ready = false
				e.ChildPID = 0
				e.LocalPort = 0
				e.LastError = "auth_expired: Sign in again with " + signInHint()
			})
			select {
			case <-stopCh:
				return 0
			case <-time.After(authBackoff):
			}
			authBackoff = minDuration(authBackoff*2, authRecoveryMaxBackoff)
			continue
		}
		appendBoundedLog(logPath, fmt.Sprintf("devtunnel connect exited; retrying in %s", backoff))
		updateEntry(func(e *ClientEntry) { e.Running = true; e.Ready = false; e.LocalPort = 0; e.LastError = "reconnecting" })
		select {
		case <-stopCh:
			return 0
		case <-time.After(backoff):
		}
		backoff = minDuration(backoff*2, 30*time.Second)
	}
}

func cmdConnect(devtunnelBin, rexBin, tunnelID, name, expectedHostID string, remotePort int, timeout time.Duration) map[string]any {
	return connectTunnel(devtunnelBin, rexBin, tunnelID, name, expectedHostID, remotePort, timeout, false)
}

// connectTunnel with restoreOnly set reconnects only a saved connection that is still marked for
// restore. The check runs under clients.lock, so a concurrent disconnect or --forget wins.
func connectTunnel(devtunnelBin, rexBin, tunnelID, name, expectedHostID string, remotePort int, timeout time.Duration, restoreOnly bool) map[string]any {
	auth := checkAuth(devtunnelBin)
	if !auth.Authenticated {
		return authRequired(devtunnelBin, "Sign in with Microsoft ("+signInHint()+") first.")
	}
	sd, err := stateDir()
	if err != nil {
		return map[string]any{"ok": false, "message": err.Error()}
	}
	key := tunnelID
	var lk *FileLock
	var all map[string]*ClientEntry
	var entry *ClientEntry
	for {
		lk, err = acquireFileLock(filepath.Join(sd, "clients.lock"))
		if err != nil {
			return map[string]any{"ok": false, "message": err.Error()}
		}
		all = loadClientsState(sd)
		entry = all[key]
		if restoreOnly && (entry == nil || !entry.Restore) {
			lk.Release()
			return map[string]any{"ok": false, "error": errNotRestoring, "message": "connection was stopped before it could be restored"}
		}
		if entry == nil {
			entry = &ClientEntry{TunnelID: tunnelID}
			all[key] = entry
		}
		if !entry.Running || !entry.Ready || !isHelperPID(entry.PID) || entry.LocalPort <= 0 {
			break
		}
		lk.Release()
		if connected, err := clientConnectionHealth(rexBin, entry); connected {
			return map[string]any{
				"ok": true, "already_connected": true, "tunnel_id": tunnelID,
				"name": firstNonEmpty(entry.Name, firstNonEmpty(name, tunnelID)),
				"port": entry.LocalPort, "endpoint": entry.Endpoint, "host_id": entry.HostID, "pid": entry.PID,
			}
		} else if err != nil {
			appendBoundedLog(filepath.Join(sd, "connect-"+sanitizeFilename(tunnelID)+".log"), "discarding stale connection: "+err.Error())
		}
		// The daemon needs clients.lock to finish shutting down.
		terminatePID(entry.PID, 3*time.Second, true)
	}
	var pid int
	if entry.Running && isHelperPID(entry.PID) {
		pid = entry.PID
		name = firstNonEmpty(entry.Name, firstNonEmpty(name, tunnelID))
	} else {
		if entry.PID > 0 {
			terminatePID(entry.PID, 3*time.Second, true)
		}
		name = firstNonEmpty(name, firstNonEmpty(entry.Name, tunnelID))
		pinned := firstNonEmpty(entry.HostID, expectedHostID)
		selfExe, err := os.Executable()
		if err != nil {
			lk.Release()
			return map[string]any{"ok": false, "message": err.Error()}
		}
		argv := []string{
			selfExe, "_connect-daemon",
			"--devtunnel", devtunnelBin,
			"--rex", rexBin,
			"--tunnel-id", tunnelID,
		}
		if pinned != "" {
			argv = append(argv, "--expected-host-id", pinned)
		}
		if remotePort > 0 {
			argv = append(argv, "--remote-port", strconv.Itoa(remotePort))
		}
		pid, err = spawnDetached(argv)
		if err != nil {
			lk.Release()
			return map[string]any{"ok": false, "message": err.Error()}
		}
		entry.Name = name
		entry.PID = pid
		entry.Running = true
		entry.Restore = true
		entry.Ready = false
		entry.LocalPort = 0
		entry.LastError = ""
		_ = saveClientsState(sd, all)
	}
	lk.Release()

	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		cur := loadClientsState(sd)[key]
		if connected, _ := clientConnectionHealth(rexBin, cur); connected {
			return map[string]any{
				"ok": true, "connected": true, "tunnel_id": tunnelID,
				"name": name, "port": cur.LocalPort, "endpoint": cur.Endpoint,
				"host_id": cur.HostID, "pid": pid,
			}
		}
		if !pidAlive(pid) {
			cur = loadClientsState(sd)[key]
			msg := "Connector exited before tunnel became ready."
			if cur != nil && cur.LastError != "" {
				msg = cur.LastError
			}
			return map[string]any{
				"ok": false, "error": "connect_failed", "message": msg,
				"log": filepath.Join(sd, "connect-"+sanitizeFilename(tunnelID)+".log"),
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	return map[string]any{
		"ok": false, "error": "timeout",
		"message": fmt.Sprintf("Timed out waiting for %s to forward a local port (is the host online?).", name),
		"log":     filepath.Join(sd, "connect-"+sanitizeFilename(tunnelID)+".log"),
	}
}

func cmdDisconnect(tunnelID string, disconnectAll, forget bool) map[string]any {
	sd, err := stateDir()
	if err != nil {
		return map[string]any{"ok": false, "message": err.Error()}
	}
	lk, err := acquireFileLock(filepath.Join(sd, "clients.lock"))
	if err != nil {
		return map[string]any{"ok": false, "message": err.Error()}
	}
	all := loadClientsState(sd)
	killed := map[string]int{}
	var removedName string
	for k, v := range all {
		if disconnectAll || v.TunnelID == tunnelID || k == tunnelID {
			killed[k] = v.PID
			removedName = v.Name
			v.Restore = false
		}
	}
	if len(killed) > 0 {
		_ = saveClientsState(sd, all)
	}
	lk.Release()

	for _, p := range killed {
		if p > 0 {
			terminatePID(p, 5*time.Second, true)
		}
	}
	if lk2, err := acquireFileLock(filepath.Join(sd, "clients.lock")); err == nil {
		all = loadClientsState(sd)
		for k, oldPID := range killed {
			cur, ok := all[k]
			if !ok {
				continue
			}
			if cur.PID != oldPID && isHelperPID(cur.PID) {
				continue
			}
			if forget {
				delete(all, k)
			} else {
				cur.Running = false
				cur.Ready = false
				cur.PID = 0
				cur.ChildPID = 0
				cur.LocalPort = 0
			}
		}
		_ = saveClientsState(sd, all)
		lk2.Release()
	}
	return map[string]any{"ok": true, "disconnected": len(killed) > 0, "forgotten": forget, "name": removedName}
}

func collectLimits(devtunnelBin, sd string, authenticated bool) map[string]any {
	lim := map[string]any{"max_tunnels": 10}
	if authenticated {
		r := runCLI([]string{devtunnelBin, "list", "-j"}, 5*time.Second)
		if r.ExitCode == 0 {
			if data, err := decodeDevtunnelJSON(r.Stdout, r.Stderr); err == nil {
				if tunnels, ok := data["tunnels"].([]any); ok {
					lim["tunnels"] = len(tunnels)
				}
			}
		}
	}
	if matches, err := filepath.Glob(filepath.Join(sd, "*.log")); err == nil {
		var latest string
		for _, path := range matches {
			raw, err := os.ReadFile(path)
			if err != nil {
				continue
			}
			for _, line := range strings.Split(string(raw), "\n") {
				low := strings.ToLower(line)
				if strings.Contains(low, "429") || strings.Contains(low, "rate limit") || strings.Contains(low, "quota") || strings.Contains(low, "throttl") || strings.Contains(low, "bandwidth limit") {
					latest = strings.TrimSpace(line)
				}
			}
		}
		if latest != "" {
			lim["limit_warning"] = latest
		}
	}
	return lim
}

func cmdStatus(devtunnelBin, rexBin string) map[string]any {
	auth := checkAuth(devtunnelBin)
	dp, _ := checkDevicePolicy(rexBin)
	sd, _ := stateDir()
	host := loadHostState(sd)
	hostAlive := host.Running && isHelperPID(host.PID)
	clients := loadClientsState(sd)
	conns := make([]map[string]any, 0, len(clients))
	for k, v := range clients {
		connected, healthErr := clientConnectionHealth(rexBin, v)
		tid := firstNonEmpty(v.TunnelID, k)
		item := map[string]any{
			"tunnel_id": tid,
			"connected": connected,
		}
		if v.Name != "" {
			item["name"] = v.Name
		}
		if connected {
			item["local_port"] = v.LocalPort
			item["endpoint"] = fmt.Sprintf("http://127.0.0.1:%d", v.LocalPort)
		}
		item["transport"] = "devtunnel"
		if connected && v.DirectEndpoint != "" {
			item["direct_endpoint"] = v.DirectEndpoint
			item["direct_addr"] = v.DirectAddr
		}
		if v.HostID != "" {
			item["host_id"] = v.HostID
		}
		if healthErr != nil {
			item["last_error"] = healthErr.Error()
		} else if v.LastError != "" {
			item["last_error"] = v.LastError
		}
		conns = append(conns, item)
	}
	hostMap := map[string]any{
		"sharing": hostAlive,
		"ready":   hostAlive && host.Ready,
	}
	if host.TunnelID != "" {
		hostMap["tunnel_id"] = host.TunnelID
	}
	if host.Name != "" {
		hostMap["name"] = host.Name
	}
	if host.Port > 0 {
		hostMap["port"] = host.Port
	}
	if host.LastError != "" {
		hostMap["last_error"] = host.LastError
	}
	if hostAlive && host.DirectPort > 0 {
		hostMap["direct_port"] = host.DirectPort
	}
	if auth.Authenticated && host.TunnelID != "" {
		if usage := tunnelRelayUsage(devtunnelBin, host.TunnelID); usage != nil {
			hostMap["relay_usage"] = usage
		}
	}
	return map[string]any{
		"ok":            true,
		"authenticated": auth.Authenticated,
		"user":          auth.User,
		"token_source":  activeTokenSource(),
		"device_policy": dp,
		"host":          hostMap,
		"connections":   conns,
		"limits":        collectLimits(devtunnelBin, sd, auth.Authenticated),
	}
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}

func emitJSON(v map[string]any) {
	b, _ := json.Marshal(v)
	fmt.Println(string(b))
	if ok, _ := v["ok"].(bool); !ok {
		os.Exit(1)
	}
}

func emit(cmd string, asJSON bool, v map[string]any) {
	if asJSON {
		emitJSON(v)
		return
	}
	fmt.Println(formatHuman(cmd, v))
	if ok, _ := v["ok"].(bool); !ok {
		os.Exit(1)
	}
}

func stripJSONFlag(args []string) (bool, []string) {
	found := false
	out := make([]string, 0, len(args))
	for _, a := range args {
		if a == "--json" {
			found = true
			continue
		}
		out = append(out, a)
	}
	return found, out
}

func parseGlobalFlags(args []string) (devtunnelBin, rexBin, cmd string, rest []string) {
	i := 0
	for i < len(args) {
		switch {
		case args[i] == "--devtunnel" && i+1 < len(args):
			devtunnelBin = args[i+1]
			i += 2
		case strings.HasPrefix(args[i], "--devtunnel="):
			devtunnelBin = strings.TrimPrefix(args[i], "--devtunnel=")
			i++
		case args[i] == "--rex" && i+1 < len(args):
			rexBin = args[i+1]
			i += 2
		case strings.HasPrefix(args[i], "--rex="):
			rexBin = strings.TrimPrefix(args[i], "--rex=")
			i++
		default:
			return devtunnelBin, rexBin, args[i], args[i+1:]
		}
	}
	return devtunnelBin, rexBin, "", nil
}

func main() {
	asJSON, cleanedArgs := stripJSONFlag(os.Args[1:])
	globalDT, globalRex, cmd, rest := parseGlobalFlags(cleanedArgs)
	if cmd == "" || cmd == "help" || cmd == "-h" || cmd == "--help" {
		if asJSON && cmd == "" {
			emitJSON(map[string]any{"ok": false, "message": "missing subcommand"})
		}
		printUsage()
		return
	}

	switch cmd {
	case "auth-status":
		fs := flag.NewFlagSet(cmd, flag.ExitOnError)
		dt := fs.String("devtunnel", globalDT, "")
		_ = fs.Parse(rest)
		st := checkAuth(findDevtunnel(*dt))
		emit(cmd, asJSON, map[string]any{"ok": true, "authenticated": st.Authenticated, "user": st.User, "provider": st.Provider, "detail": st.Detail})

	case "ls", "list-machines":
		fs := flag.NewFlagSet(cmd, flag.ExitOnError)
		dt := fs.String("devtunnel", globalDT, "")
		rx := fs.String("rex", globalRex, "")
		includeSelf := fs.Bool("include-self", false, "")
		_ = fs.Parse(rest)
		emit(cmd, asJSON, cmdListMachines(findDevtunnel(*dt), findRex(*rx), !*includeSelf))

	case "share":
		fs := flag.NewFlagSet(cmd, flag.ExitOnError)
		dt := fs.String("devtunnel", globalDT, "")
		rx := fs.String("rex", globalRex, "")
		sock := fs.String("socket", "", "")
		defaultTr := "unix"
		if isWindows() {
			defaultTr = "pipe"
		}
		tr := fs.String("transport", defaultTr, "")
		name := fs.String("name", "", "")
		port := fs.Int("port", defaultPort, "")
		pinPort := fs.Bool("pin-port", false, "")
		exp := fs.String("expiration", defaultExpiration, "")
		to := fs.Float64("timeout", 20.0, "")
		_ = fs.Parse(rest)
		var reqPort *int
		var reqPin *bool
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "port" {
				reqPort = port
			}
			if f.Name == "pin-port" {
				reqPin = pinPort
			}
		})
		emit(cmd, asJSON, cmdShare(findDevtunnel(*dt), findRex(*rx), *sock, *tr, *name, reqPort, reqPin, *exp, time.Duration(*to*float64(time.Second))))

	case "unshare":
		fs := flag.NewFlagSet(cmd, flag.ExitOnError)
		dt := fs.String("devtunnel", globalDT, "")
		del := fs.Bool("delete-tunnel", false, "")
		_ = fs.Parse(rest)
		emit(cmd, asJSON, cmdUnshare(findDevtunnel(*dt), *del))

	case "connect":
		fs := flag.NewFlagSet(cmd, flag.ExitOnError)
		dt := fs.String("devtunnel", globalDT, "")
		rx := fs.String("rex", globalRex, "")
		tid := fs.String("tunnel-id", "", "")
		name := fs.String("name", "", "")
		hid := fs.String("expected-host-id", "", "")
		rp := fs.Int("remote-port", 0, "")
		to := fs.Float64("timeout", 25.0, "")
		_ = fs.Parse(rest)
		dtBin, rxBin := findDevtunnel(*dt), findRex(*rx)
		targetTID, targetName, targetPort, targetHID := *tid, *name, *rp, *hid
		if targetTID == "" && fs.NArg() > 0 {
			rtid, rname, rport, rhid, err := resolveConnectTarget(dtBin, rxBin, fs.Arg(0))
			if err != nil {
				emit(cmd, asJSON, map[string]any{"ok": false, "message": err.Error()})
			}
			targetTID = rtid
			if targetName == "" {
				targetName = rname
			}
			if targetPort == 0 {
				targetPort = rport
			}
			if targetHID == "" {
				targetHID = rhid
			}
		}
		emit(cmd, asJSON, cmdConnect(dtBin, rxBin, targetTID, targetName, targetHID, targetPort, time.Duration(*to*float64(time.Second))))

	case "disconnect":
		fs := flag.NewFlagSet(cmd, flag.ExitOnError)
		tid := fs.String("tunnel-id", "", "")
		all := fs.Bool("all", false, "")
		forget := fs.Bool("forget", false, "")
		_ = fs.Parse(rest)
		targetTID := *tid
		if targetTID == "" && !*all && fs.NArg() > 0 {
			targetTID = resolveDisconnectTarget(fs.Arg(0))
		}
		emit(cmd, asJSON, cmdDisconnect(targetTID, *all, *forget))

	case "status":
		fs := flag.NewFlagSet(cmd, flag.ExitOnError)
		dt := fs.String("devtunnel", globalDT, "")
		rx := fs.String("rex", globalRex, "")
		_ = fs.Bool("fast", false, "")
		_ = fs.Parse(rest)
		emit(cmd, asJSON, cmdStatus(findDevtunnel(*dt), findRex(*rx)))

	case "install":
		fs := flag.NewFlagSet(cmd, flag.ExitOnError)
		rx := fs.String("rex", globalRex, "")
		src := fs.String("src", "", "")
		_ = fs.Parse(rest)
		emit(cmd, asJSON, cmdInstall(*src, findRex(*rx)))

	case "direct":
		fs := flag.NewFlagSet(cmd, flag.ExitOnError)
		enable := fs.Bool("enable", false, "")
		disable := fs.Bool("disable", false, "")
		overlay := fs.Bool("overlay", false, "")
		_ = fs.Parse(rest)
		var overlayFlag *bool
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "overlay" {
				overlayFlag = overlay
			}
		})
		emit(cmd, asJSON, cmdDirect(*enable, *disable, overlayFlag))

	case "auth":
		fs := flag.NewFlagSet(cmd, flag.ExitOnError)
		src := fs.String("token-source", "", "")
		_ = fs.Parse(rest)
		emit(cmd, asJSON, cmdAuth(*src))

	case "autostart":
		fs := flag.NewFlagSet(cmd, flag.ExitOnError)
		dt := fs.String("devtunnel", globalDT, "")
		rx := fs.String("rex", globalRex, "")
		_ = fs.Parse(rest)
		emit(cmd, asJSON, cmdAutostart(fs.Arg(0), findDevtunnel(*dt), findRex(*rx)))

	case "_restore-daemon":
		fs := flag.NewFlagSet(cmd, flag.ExitOnError)
		dt := fs.String("devtunnel", globalDT, "")
		rx := fs.String("rex", globalRex, "")
		_ = fs.Parse(rest)
		os.Exit(runRestoreDaemon(findDevtunnel(*dt), findRex(*rx)))

	case "uninstall":
		fs := flag.NewFlagSet(cmd, flag.ExitOnError)
		dt := fs.String("devtunnel", globalDT, "")
		rx := fs.String("rex", globalRex, "")
		_ = fs.Parse(rest)
		emit(cmd, asJSON, cmdUninstall(findDevtunnel(*dt), findRex(*rx)))

	case "_serve-daemon":
		fs := flag.NewFlagSet(cmd, flag.ExitOnError)
		dt := fs.String("devtunnel", globalDT, "")
		rx := fs.String("rex", globalRex, "")
		tid := fs.String("tunnel-id", "", "")
		port := fs.Int("port", defaultPort, "")
		tr := fs.String("transport", "unix", "")
		sock := fs.String("socket", "", "")
		_ = fs.Parse(rest)
		os.Exit(runServeDaemon(*dt, findRex(*rx), *tid, *port, *tr, *sock))

	case "_connect-daemon":
		fs := flag.NewFlagSet(cmd, flag.ExitOnError)
		dt := fs.String("devtunnel", globalDT, "")
		rx := fs.String("rex", globalRex, "")
		tid := fs.String("tunnel-id", "", "")
		hid := fs.String("expected-host-id", "", "")
		rp := fs.Int("remote-port", 0, "")
		_ = fs.Parse(rest)
		os.Exit(runConnectDaemon(*dt, *rx, *tid, *hid, *rp))

	default:
		emit(cmd, asJSON, map[string]any{"ok": false, "message": "unknown subcommand: " + cmd})
	}
}
