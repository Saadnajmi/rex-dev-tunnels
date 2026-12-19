package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const bannerPrefix = `Welcome to dev tunnels!
CLI version: 1.0.2115+e16833f284

By using the software, you agree to
  - the dev tunnels License Terms: https://aka.ms/devtunnels/tos
  - the Microsoft Privacy Statement: https://privacy.microsoft.com/privacystatement

Report issues on GitHub: https://aka.ms/devtunnels/issues
Use 'devtunnel --help' to see available commands or visit: https://aka.ms/devtunnels/docs

`

func TestMain(m *testing.M) {
	if os.Getenv("REX_DEVTUNNEL_TEST_PROCESS") == "1" && len(os.Args) > 1 {
		switch os.Args[1] {
		case "stale-connector":
			fmt.Println("fixture-ready")
			time.Sleep(time.Minute)
			os.Exit(0)
		case "_connect-daemon":
			if os.Getenv("REX_DEVTUNNEL_TEST_DAEMON") == "1" {
				main()
			}
			os.Exit(0)
		case "connect":
			sd, _ := stateDir()
			started := filepath.Join(sd, "mock-started")
			offline := filepath.Join(sd, "mock-offline")
			_, err := os.Stat(started)
			first := os.IsNotExist(err)
			_ = os.WriteFile(started, []byte("started"), 0o600)
			if !first {
				_ = os.Remove(offline)
			}
			fmt.Println("SSH: Forwarding from 127.0.0.1:17398 to host port 17397.")
			if first {
				deadline := time.Now().Add(5 * time.Second)
				for time.Now().Before(deadline) {
					if entry := loadClientsState(sd)["studio.tunnel"]; entry != nil && entry.Ready {
						break
					}
					time.Sleep(10 * time.Millisecond)
				}
				_ = os.WriteFile(offline, []byte("offline"), 0o600)
				fmt.Println("Unauthorized: client-session token refresh failed")
				fmt.Println("Connection to client tunnel relay closed. Connection lost.")
			}
			time.Sleep(time.Minute)
			os.Exit(0)
		case "show":
			fmt.Println(`{"tunnel":{"tunnelId":"studio.tunnel"}}`)
			os.Exit(0)
		case "--autostart=false":
			sd, _ := stateDir()
			if _, err := os.Stat(filepath.Join(sd, "mock-offline")); err == nil {
				fmt.Fprintln(os.Stderr, "connection refused")
				os.Exit(1)
			}
			fmt.Println(`{"host_id":"studio"}`)
			os.Exit(0)
		}
	}
	os.Exit(m.Run())
}

func TestBannerSafeJSON(t *testing.T) {
	got, err := decodeDevtunnelJSON(bannerPrefix+`{"tunnels":[{"tunnelId":"abc.usw2","hostConnections":1}]}`+"\nDone.\n", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	tunnels, ok := got["tunnels"].([]any)
	if !ok || len(tunnels) != 1 {
		t.Fatalf("expected 1 tunnel, got %#v", got)
	}
	if _, err := decodeDevtunnelJSON("", "Unauthorized"); err == nil {
		t.Fatal("expected error on empty output")
	}
	if _, err := decodeDevtunnelJSON(bannerPrefix+"No tunnels found.\n", ""); err == nil {
		t.Fatal("expected error on non-JSON output")
	}
}

func TestGeneratedArgvNeverEmitsForbiddenFlags(t *testing.T) {
	argvs := [][]string{
		buildCreateArgv("devtunnel", "Work Mac", "30d"),
		buildPortCreateArgv("devtunnel", "abc.usw2", 17397),
		buildHostArgv("devtunnel", "abc.usw2"),
		buildConnectArgv("devtunnel", "abc.usw2"),
	}
	for _, argv := range argvs {
		for _, flag := range argv {
			if forbiddenFlags[flag] {
				t.Fatalf("forbidden flag %q in %v", flag, argv)
			}
		}
	}
}

func TestDevicePolicyGate(t *testing.T) {
	orig := runCLI
	defer func() { runCLI = orig }()

	// Older Rex (exit 2 with Cobra usage stderr) skips gracefully.
	runCLI = func(_ []string, _ time.Duration) CLIResult {
		return CLIResult{ExitCode: 2, Stderr: "Error: unknown flag: --json\n\nUsage:\n  rex server [command] [flags]\n"}
	}
	res, err := checkDevicePolicy("rex")
	if err != nil || res.Supported || !res.Allowed {
		t.Fatalf("expected older Rex skip, got %+v %v", res, err)
	}

	// Exit 1 with overlapping text still fails closed.
	runCLI = func(_ []string, _ time.Duration) CLIResult {
		return CLIResult{ExitCode: 1, Stderr: `error: unknown command "device-policy" in untrusted policy`}
	}
	if _, err := checkDevicePolicy("rex"); !errors.Is(err, ErrACLViolation) {
		t.Fatalf("expected fail closed on exit 1, got %v", err)
	}

	// Missing, false, or non-boolean allow_remote_access fails closed.
	for _, raw := range []string{
		`{}`,
		`{"allow_remote_access":false}`,
		`{"policy":{"allow_remote_access":false}}`,
		`{"allow_remote_access":"false"}`,
		`{"allow_remote_access":1}`,
	} {
		runCLI = func(_ []string, _ time.Duration) CLIResult { return CLIResult{ExitCode: 0, Stdout: raw} }
		if _, err := checkDevicePolicy("rex"); !errors.Is(err, ErrACLViolation) {
			t.Fatalf("expected fail closed for %s, got %v", raw, err)
		}
	}

	// Tailscale disabled with allow_remote_access true passes.
	runCLI = func(_ []string, _ time.Duration) CLIResult {
		return CLIResult{ExitCode: 0, Stdout: `{"allow_remote_access":true,"allow_tailscale":false}`}
	}
	res, err = checkDevicePolicy("rex")
	if err != nil || !res.Supported || !res.Allowed {
		t.Fatalf("expected allowed when allow_remote_access=true, got %+v %v", res, err)
	}
}

func TestDevicePolicyRemoteAccess(t *testing.T) {
	orig := runCLI
	t.Cleanup(func() { runCLI = orig })

	tests := []struct {
		name    string
		policy  string
		allowed bool
	}{
		{"allowed", `{"remote_access":{"allowed":true}}`, true},
		{"wrapped_allowed", `{"policy":{"remote_access":{"allowed":true}}}`, true},
		{"denied", `{"remote_access":{"allowed":false}}`, false},
		{"missing_allowed", `{"remote_access":{}}`, false},
		{"null_allowed", `{"remote_access":{"allowed":null}}`, false},
		{"non_boolean_allowed", `{"remote_access":{"allowed":"true"}}`, false},
		{"non_object_remote_access", `{"remote_access":true}`, false},
		{"legacy_denied", `{"allow_remote_access":false,"remote_access":{"allowed":true}}`, false},
		{"nested_denied_overrides_legacy_true", `{"allow_remote_access":true,"remote_access":{"allowed":false}}`, false},
		{"invalid_legacy", `{"allow_remote_access":"false","remote_access":{"allowed":true}}`, false},
		{"wrapped_legacy_denied", `{"policy":{"allow_remote_access":false},"remote_access":{"allowed":true}}`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runCLI = func(_ []string, _ time.Duration) CLIResult {
				return CLIResult{ExitCode: 0, Stdout: tt.policy}
			}
			res, err := checkDevicePolicy("rex")
			if tt.allowed {
				if err != nil || !res.Supported || !res.Allowed {
					t.Fatalf("expected remote access allowed, got %+v %v", res, err)
				}
			} else if !errors.Is(err, ErrACLViolation) || !res.Supported || res.Allowed {
				t.Fatalf("expected remote access denied, got %+v %v", res, err)
			}
		})
	}
}

func TestCollectLimitsCountsTunnelsAndDetectsQuotaLogs(t *testing.T) {
	orig := runCLI
	t.Cleanup(func() { runCLI = orig })
	runCLI = func(_ []string, _ time.Duration) CLIResult {
		return CLIResult{ExitCode: 0, Stdout: `{"tunnels":[{"tunnelId":"a.usw2"},{"tunnelId":"b.usw2"}]}`}
	}
	sd := t.TempDir()
	if err := os.WriteFile(filepath.Join(sd, "share.log"), []byte("[12:00:00] HTTP 429 Too Many Requests: rate limit exceeded\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	lim := collectLimits("devtunnel", sd, true)
	if lim["tunnels"] != 2 || lim["max_tunnels"] != 10 {
		t.Fatalf("expected 2/10 tunnels, got %#v", lim)
	}
	if warn, _ := lim["limit_warning"].(string); !strings.Contains(warn, "429") {
		t.Fatalf("expected 429 limit_warning, got %#v", lim)
	}
}

func TestFailClosedACLAndSinglePort(t *testing.T) {
	if err := validateACLPayload(map[string]any{"accessControlEntries": []any{}}, "tunnel"); err != nil {
		t.Fatalf("owner-only ACL should pass: %v", err)
	}
	if err := validateACLPayload(map[string]any{"accessControlEntries": []any{map[string]any{"type": "Anonymous"}}}, "tunnel"); !errors.Is(err, ErrACLViolation) {
		t.Fatalf("expected ErrACLViolation for anonymous entry, got %v", err)
	}
	if err := validateACLPayload(map[string]any{}, "tunnel"); !errors.Is(err, ErrACLViolation) {
		t.Fatalf("expected ErrACLViolation for missing key, got %v", err)
	}
	if err := validateSinglePort(map[string]any{"tunnel": map[string]any{"ports": []any{map[string]any{"portNumber": float64(17397)}}}}, 17397); err != nil {
		t.Fatalf("single expected port should pass: %v", err)
	}
	if err := validateSinglePort(map[string]any{"tunnel": map[string]any{"ports": []any{
		map[string]any{"portNumber": float64(17397)},
		map[string]any{"portNumber": float64(8080)},
	}}}, 17397); !errors.Is(err, ErrACLViolation) {
		t.Fatalf("expected ErrACLViolation for extra port, got %v", err)
	}
	for _, bad := range []map[string]any{
		{},
		{"tunnel": map[string]any{}},
		{"tunnel": map[string]any{"ports": []any{}}},
		{"tunnel": map[string]any{"ports": []any{map[string]any{"portNumber": "17397"}}}},
	} {
		if err := validateSinglePort(bad, 17397); !errors.Is(err, ErrACLViolation) {
			t.Fatalf("expected ErrACLViolation for malformed ports %#v, got %v", bad, err)
		}
	}
}

func TestSavedTunnelReplacesOldPort(t *testing.T) {
	orig := runCLI
	defer func() { runCLI = orig }()
	ports := []int{17397}
	runCLI = func(argv []string, _ time.Duration) CLIResult {
		if argv[1] == "show" {
			ps := make([]map[string]any, 0, len(ports))
			for _, p := range ports {
				ps = append(ps, map[string]any{"portNumber": p})
			}
			b, _ := json.Marshal(map[string]any{"tunnel": map[string]any{"ports": ps}})
			return CLIResult{ExitCode: 0, Stdout: string(b)}
		}
		if len(argv) >= 5 && argv[1] == "port" && argv[2] == "delete" {
			ports = nil
			return CLIResult{ExitCode: 0}
		}
		if len(argv) >= 5 && argv[1] == "port" && argv[2] == "create" {
			ports = append(ports, 54321)
			return CLIResult{ExitCode: 0, Stdout: "{}"}
		}
		return CLIResult{ExitCode: 0, Stdout: `{"accessControlEntries":[]}`}
	}
	tid, err := ensureHostTunnel("devtunnel", "Work", 54321, "30d", "saved.usw2")
	if err != nil || tid != "saved.usw2" || len(ports) != 1 || ports[0] != 54321 {
		t.Fatalf("expected port replacement to [54321], got tid=%q ports=%v err=%v", tid, ports, err)
	}
}

func TestVerifyOwnerOnlyChecksShowTunnelAndPort(t *testing.T) {
	orig := runCLI
	defer func() { runCLI = orig }()

	calls := 0
	runCLI = func(argv []string, _ time.Duration) CLIResult {
		calls++
		if argv[1] == "show" {
			return CLIResult{ExitCode: 0, Stdout: `{"tunnel":{"ports":[{"portNumber":17397}]}}`}
		}
		for _, a := range argv {
			if a == "-p" {
				return CLIResult{ExitCode: 0, Stdout: `{"accessControlEntries":[{"type":"Anonymous"}]}`}
			}
		}
		return CLIResult{ExitCode: 0, Stdout: bannerPrefix + `{"accessControlEntries":[]}`}
	}
	err := verifyOwnerOnly("devtunnel", "tid.usw2", 17397)
	if !errors.Is(err, ErrACLViolation) {
		t.Fatalf("expected ErrACLViolation on leaked port ACL, got %v", err)
	}
}

func TestDynamicPortAndDestinationIdentity(t *testing.T) {
	lp, ok := parseForwardingLine("SSH: Forwarding from 127.0.0.1:17398 to host port 17397.", 17397)
	if !ok || lp != 17398 {
		t.Fatalf("expected port 17398, got %d (%v)", lp, ok)
	}
	if _, ok := parseForwardingLine("SSH: Forwarding from 127.0.0.1:17398 to host port 17397.", 9999); ok {
		t.Fatal("mismatched remote port must be ignored")
	}

	holder, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()
	busyPort := holder.Addr().(*net.TCPAddr).Port
	if port, err := pickFreeLoopbackPort(busyPort, true); err == nil || port != 0 {
		t.Fatalf("occupied pinned port must fail without falling back, got %d (%v)", port, err)
	}
	allocated, err := pickFreeLoopbackPort(busyPort, false)
	if err != nil || allocated == busyPort || allocated <= 0 {
		t.Fatalf("expected fallback port != %d, got %d (err=%v)", busyPort, allocated, err)
	}

	orig := runCLI
	defer func() { runCLI = orig }()
	runCLI = func(_ []string, _ time.Duration) CLIResult {
		b, _ := json.Marshal(map[string]any{"host_id": "host-B", "account": "alice"})
		return CLIResult{ExitCode: 0, Stdout: string(b)}
	}
	info, err := verifyRexDestination("rex", 17397, "")
	if err != nil || info.HostID != "host-B" {
		t.Fatalf("TOFU verify failed: %+v %v", info, err)
	}
	if _, err := verifyRexDestination("rex", 17397, "host-A"); err == nil || !strings.Contains(err.Error(), "destination mismatch") {
		t.Fatalf("expected destination mismatch error, got %v", err)
	}
	// Missing host_id must fail closed even on first connect (TOFU).
	runCLI = func(_ []string, _ time.Duration) CLIResult {
		return CLIResult{ExitCode: 0, Stdout: `{"account":"alice"}`}
	}
	if _, err := verifyRexDestination("rex", 17397, ""); err == nil {
		t.Fatal("expected failure when host_id is missing on first connect")
	}
	if _, err := verifyRexDestination("rex", 17397, "host-A"); err == nil {
		t.Fatal("expected failure when host_id is missing on pinned destination")
	}
}

func TestInstallAndUninstallIdempotent(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX XDG_CONFIG_HOME test")
	}
	orig := runCLI
	defer func() { runCLI = orig }()
	runCLI = func(_ []string, _ time.Duration) CLIResult { return CLIResult{ExitCode: 0} }

	td := t.TempDir()
	src := filepath.Join(td, "src")
	_ = os.MkdirAll(filepath.Join(src, "plugin"), 0o755)
	_ = os.WriteFile(filepath.Join(src, "plugin", "init.lua"), []byte("return { setup = function() end }\n"), 0o644)

	xdg := filepath.Join(td, "cfg")
	_ = os.MkdirAll(filepath.Join(xdg, "rex"), 0o700)
	initPath := filepath.Join(xdg, "rex", "init.lua")
	_ = os.WriteFile(initPath, []byte("require(\"tailcat\")\nrequire(\"devtunnel\")\n"), 0o600)
	t.Setenv("XDG_CONFIG_HOME", xdg)
	t.Setenv("REX_DEVTUNNEL_STATE_DIR", filepath.Join(td, "state"))

	if res := cmdInstall(src, "rex"); res["ok"] != true {
		t.Fatalf("first install failed: %v", res)
	}
	if res := cmdInstall(src, "rex"); res["ok"] != true {
		t.Fatalf("second install failed: %v", res)
	}
	raw, _ := os.ReadFile(initPath)
	s := string(raw)
	if strings.Count(s, initStartMark) != 1 || strings.Contains(s, `require("devtunnel")`) || !strings.Contains(s, `require("tailcat")`) {
		t.Fatalf("unexpected init.lua after double install:\n%s", s)
	}

	if res := cmdUninstall("devtunnel", "rex"); res["ok"] != true {
		t.Fatalf("uninstall failed: %v", res)
	}
	rawAfter, _ := os.ReadFile(initPath)
	if strings.Contains(string(rawAfter), "devtunnel") || !strings.Contains(string(rawAfter), `require("tailcat")`) {
		t.Fatalf("unexpected init.lua after uninstall:\n%s", string(rawAfter))
	}
}

func TestGlobalFlagsBeforeSubcommand(t *testing.T) {
	dt, rx, cmd, rest := parseGlobalFlags([]string{"--devtunnel", "/opt/bin/devtunnel", "--rex=/custom/rex", "share", "--socket", "/tmp/rex.sock"})
	if dt != "/opt/bin/devtunnel" || rx != "/custom/rex" || cmd != "share" || len(rest) != 2 {
		t.Fatalf("unexpected parse result: dt=%q rx=%q cmd=%q rest=%v", dt, rx, cmd, rest)
	}
}

func TestUnshareDeleteTunnel(t *testing.T) {
	td := t.TempDir()
	t.Setenv("REX_DEVTUNNEL_STATE_DIR", td)
	if err := saveHostState(td, HostState{TunnelID: "tid-123.usw2"}); err != nil {
		t.Fatal(err)
	}
	orig := runCLI
	defer func() { runCLI = orig }()
	deleted := false
	runCLI = func(argv []string, _ time.Duration) CLIResult {
		if len(argv) >= 3 && argv[1] == "delete" && argv[2] == "tid-123.usw2" {
			deleted = true
			return CLIResult{ExitCode: 0}
		}
		return CLIResult{ExitCode: 1}
	}
	res := cmdUnshare("devtunnel", true)
	if !deleted || res["deleted"] != true || loadHostState(td).TunnelID != "" {
		t.Fatalf("expected tunnel deletion, got deleted=%v res=%v state=%+v", deleted, res, loadHostState(td))
	}
}

func TestLocalBridgeTCPToUnixRoundTrip(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix socket echo test runs on POSIX")
	}
	td, err := os.MkdirTemp("/tmp", "rex-dev-tunnel-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(td) })
	sockPath := filepath.Join(td, "e.sock")
	unixLn, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer unixLn.Close()
	go func() {
		conn, err := unixLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.Copy(conn, conn)
	}()

	port, err := pickFreeLoopbackPort(0, false)
	if err != nil {
		t.Fatal(err)
	}
	bridge := &LocalBridge{Port: port, TargetTransport: "unix", TargetAddr: sockPath}
	if err := bridge.Start(); err != nil {
		t.Fatal(err)
	}
	defer bridge.Stop()

	c, err := net.DialTimeout("tcp", bridge.ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	msg := "hello-rex-devtunnel"
	if _, err := c.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	_ = c.(*net.TCPConn).CloseWrite()
	got, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != msg {
		t.Fatalf("expected %q, got %q", msg, string(got))
	}
}

func TestAuthDetectionAndFileLock(t *testing.T) {
	if !looksLikeAuthError("Tunnel service response status code: Unauthorized") {
		t.Fatal("expected Unauthorized to trigger auth circuit breaker")
	}
	if looksLikeAuthError("Connection to host tunnel relay restored.") {
		t.Fatal("normal reconnect log should not trigger auth circuit breaker")
	}
	lk, err := acquireFileLock(filepath.Join(t.TempDir(), "test.lock"))
	if err != nil {
		t.Fatal(err)
	}
	lk.Release()
}

func TestSessionAuthErrorRequiresFreshAuthenticationFailure(t *testing.T) {
	for _, tc := range []struct {
		name   string
		result CLIResult
		failed bool
	}{
		{"valid-account", CLIResult{Stdout: `{"tunnel":{"tunnelId":"studio.tunnel"}}`}, false},
		{"confirmed-unauthorized", CLIResult{ExitCode: 1, Stderr: "Unauthorized"}, true},
		{"signed-out", CLIResult{ExitCode: 1, Stderr: "Not logged in"}, true},
		{"service-timeout", CLIResult{ExitCode: -1, Stderr: "context deadline exceeded"}, false},
		{"host-offline", CLIResult{ExitCode: 1, Stderr: "The tunnel or port is not found (404)."}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			orig := runCLI
			t.Cleanup(func() { runCLI = orig })
			runCLI = func(argv []string, _ time.Duration) CLIResult {
				if len(argv) != 4 || argv[1] != "show" || argv[2] != "studio.tunnel" {
					t.Fatalf("expected a fresh service query for the same tunnel, got %v", argv)
				}

				return tc.result
			}
			if got := tunnelAuthenticationFailed("devtunnel", "studio.tunnel", filepath.Join(t.TempDir(), "test.log")); got != tc.failed {
				t.Fatalf("authentication failed=%v, want %v", got, tc.failed)
			}
		})
	}
}

func TestReconnectUpdatesOnlyTheExistingPinnedEndpoint(t *testing.T) {
	for _, failUpdate := range []bool{false, true} {
		t.Run(fmt.Sprint(failUpdate), func(t *testing.T) {
			orig := runCLI
			t.Cleanup(func() { runCLI = orig })
			updates := 0
			runCLI = func(argv []string, _ time.Duration) CLIResult {
				if argv[6] == "hosts.list" {
					return CLIResult{Stdout: `{"hosts":[
						{"id":"studio-entry","label":"My Studio","host_id":"studio","endpoints":["http://127.0.0.1:17398","https://other-address"]},
						{"id":"other-entry","host_id":"other","endpoints":["http://127.0.0.1:17398"]},
						{"id":"manual-entry","host_id":"studio","endpoints":["https://manual-address"]}
					]}`}
				}
				var request struct {
					Host struct {
						ID        string   `json:"id"`
						Label     string   `json:"label"`
						Endpoints []string `json:"endpoints"`
					} `json:"host"`
				}
				if err := json.Unmarshal([]byte(argv[7]), &request); err != nil {
					t.Fatal(err)
				}
				if request.Host.ID != "studio-entry" || request.Host.Label != "My Studio" || strings.Join(request.Host.Endpoints, ",") != "http://127.0.0.1:17401,https://other-address" {
					t.Fatalf("reconnect changed unrelated host data: %s", argv[7])
				}
				updates++
				if failUpdate {
					return CLIResult{ExitCode: 1, Stderr: "update rejected"}
				}
				return CLIResult{}
			}
			err := syncClientEndpoint("rex", ClientEntry{Endpoint: "http://127.0.0.1:17398", HostID: "studio"}, DestinationInfo{Endpoint: "http://127.0.0.1:17401", HostID: "studio"})
			if (err != nil) != failUpdate || updates != 1 {
				t.Fatalf("endpoint update count=%d, error=%v", updates, err)
			}
		})
	}
}

func startCachedConnector(t *testing.T) int {
	t.Helper()
	t.Setenv("REX_DEVTUNNEL_TEST_PROCESS", "1")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	name := "rex-dev-tunnel-fixture"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	fixture := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(fixture, data, 0o700); err != nil {
		t.Fatal(err)
	}
	child := exec.Command(fixture, "stale-connector")
	configureChildCmd(child)
	stdout, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	child.Stderr = os.Stderr
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = child.Process.Kill()
		_ = child.Wait()
	})
	ready := make(chan error, 1)
	go func() {
		line, err := bufio.NewReader(stdout).ReadString('\n')
		if err == nil && strings.TrimSpace(line) != "fixture-ready" {
			err = fmt.Errorf("unexpected fixture startup: %q", line)
		}
		ready <- err
	}()
	select {
	case err := <-ready:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("connector fixture did not become ready")
	}
	if !isHelperPID(child.Process.Pid) {
		t.Fatal("running fixture was not recognized as a plugin helper")
	}
	return child.Process.Pid
}

func TestConnectReplacesOnlyAnUnusableCachedConnector(t *testing.T) {
	for _, healthy := range []bool{true, false} {
		t.Run(fmt.Sprint(healthy), func(t *testing.T) {
			sd := t.TempDir()
			t.Setenv("REX_DEVTUNNEL_STATE_DIR", sd)
			pid := startCachedConnector(t)
			if err := saveClientsState(sd, map[string]*ClientEntry{
				"studio.tunnel": {TunnelID: "studio.tunnel", Name: "Studio", Running: true, Ready: true, PID: pid, LocalPort: 17398, Endpoint: "http://127.0.0.1:17398", HostID: "studio"},
			}); err != nil {
				t.Fatal(err)
			}
			orig := runCLI
			t.Cleanup(func() { runCLI = orig })
			runCLI = func(argv []string, _ time.Duration) CLIResult {
				if argv[1] == "user" {
					return CLIResult{Stdout: "Logged in as test@example.com using Microsoft."}
				}
				if healthy {
					return CLIResult{Stdout: `{"host_id":"studio"}`}
				}
				return CLIResult{ExitCode: 1, Stderr: "connection refused"}
			}
			result := cmdConnect("devtunnel", "rex", "studio.tunnel", "Studio", "", 0, time.Second)
			if healthy {
				if result["already_connected"] != true || !pidAlive(pid) {
					t.Fatalf("healthy connector should be reused: %v", result)
				}
			} else {
				if result["ok"] != false || result["already_connected"] == true || pidAlive(pid) {
					t.Fatalf("dead forward must not be reused, even while its helper lives: %v", result)
				}
				entry := loadClientsState(sd)["studio.tunnel"]
				if entry.HostID != "studio" || entry.PID == pid {
					t.Fatalf("replacement must retain the identity pin: %+v", entry)
				}
				terminatePID(entry.PID, time.Second, true)
			}
		})
	}
}

func TestDaemonRecoversWhenDisconnectedCLIStaysAlive(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("subprocess signal teardown requires POSIX")
	}
	sd := t.TempDir()
	t.Setenv("REX_DEVTUNNEL_STATE_DIR", sd)
	t.Setenv("REX_DEVTUNNEL_TEST_PROCESS", "1")
	t.Setenv("REX_DEVTUNNEL_TEST_DAEMON", "1")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	daemon := exec.Command(exe, "_connect-daemon", "--devtunnel", exe, "--rex", exe, "--tunnel-id", "studio.tunnel", "--expected-host-id", "studio")
	configureChildCmd(daemon)
	if err := daemon.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		terminatePID(daemon.Process.Pid, 3*time.Second, true)
		_ = daemon.Wait()
	})
	var disconnected *ClientEntry
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		entry := loadClientsState(sd)["studio.tunnel"]
		if entry != nil && !entry.Ready && entry.LocalPort == 0 && strings.Contains(entry.LastError, "relay closed") {
			disconnected = entry
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if disconnected == nil || !pidAlive(disconnected.ChildPID) {
		t.Fatal("relay loss must invalidate readiness before the hung CLI exits")
	}
	deadline = time.Now().Add(connectionRecoveryGrace + 25*time.Second)
	for time.Now().Before(deadline) {
		entry := loadClientsState(sd)["studio.tunnel"]
		if entry != nil && entry.Ready && entry.ChildPID != disconnected.ChildPID {
			if entry.HostID != "studio" || entry.LocalPort != 17398 || entry.LastError != "" {
				t.Fatalf("recovery lost identity or readiness: %+v", entry)
			}
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	log, _ := os.ReadFile(filepath.Join(sd, "connect-studio.tunnel.log"))
	t.Fatalf("hung connector was not replaced and reverified:\n%s", log)
}

func TestConnectionRecoveryGrace(t *testing.T) {
	broken := errors.New("connection refused")
	for _, tc := range []struct {
		name    string
		checks  []error
		wantErr bool
	}{
		{"hung-connector", []error{broken, broken, broken}, true},
		{"brief-interruption", []error{broken, nil, nil}, false},
		{"recovery-resets-grace", []error{broken, nil, broken, broken, broken}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ticks := make(chan time.Time, len(tc.checks))
			start := time.Now()
			for i := range tc.checks {
				ticks <- start.Add(time.Duration(i) * time.Second)
			}
			close(ticks)
			calls := 0
			err := waitForConnectionRecovery(make(chan struct{}), ticks, 2*time.Second, func() error {
				err := tc.checks[calls]
				calls++
				return err
			})
			if (err != nil) != tc.wantErr || calls != len(tc.checks) {
				t.Fatalf("err=%v, checks=%d; want failure=%v after %d checks", err, calls, tc.wantErr, len(tc.checks))
			}
		})
	}
	done := make(chan struct{})
	close(done)
	if err := waitForConnectionRecovery(done, make(chan time.Time), time.Second, func() error {
		t.Fatal("shutdown must not probe or restart the connector")
		return broken
	}); err != nil {
		t.Fatal(err)
	}
}

func TestClientStatusAndDiscoveryVerifyConnection(t *testing.T) {
	for _, tc := range []struct {
		name      string
		ready     bool
		handshake CLIResult
		connected bool
	}{
		{"healthy", true, CLIResult{Stdout: `{"host_id":"studio"}`}, true},
		{"closed-forward", true, CLIResult{ExitCode: 1, Stderr: "connection refused"}, false},
		{"reused-port", true, CLIResult{Stdout: `{"host_id":"another-machine"}`}, false},
		{"still-connecting", false, CLIResult{Stdout: `{"host_id":"studio"}`}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sd := t.TempDir()
			t.Setenv("REX_DEVTUNNEL_STATE_DIR", sd)
			pid := startCachedConnector(t)
			if err := saveClientsState(sd, map[string]*ClientEntry{
				"studio.tunnel": {TunnelID: "studio.tunnel", Name: "Studio", Running: true, Ready: tc.ready, PID: pid, LocalPort: 17398, HostID: "studio"},
			}); err != nil {
				t.Fatal(err)
			}
			orig := runCLI
			t.Cleanup(func() { runCLI = orig })
			runCLI = func(argv []string, _ time.Duration) CLIResult {
				switch argv[1] {
				case "user":
					return CLIResult{Stdout: "Logged in as test@example.com using Microsoft."}
				case "server":
					return CLIResult{Stdout: `{"allow_remote_access":true}`}
				case "list":
					return CLIResult{Stdout: `{"tunnels":[{"tunnelId":"studio.tunnel","hostConnections":1}]}`}
				default:
					return tc.handshake
				}
			}
			status := cmdStatus("devtunnel", "rex")
			conn := status["connections"].([]map[string]any)[0]
			if conn["connected"] != tc.connected {
				t.Errorf("status connected=%v, want %v", conn["connected"], tc.connected)
			}
			if _, ok := conn["local_port"]; ok != tc.connected {
				t.Errorf("status advertised a port without a verified connection: %v", conn)
			}
			if tc.ready && !tc.connected && conn["last_error"] == nil {
				t.Error("status must explain why a previously ready connection is unusable")
			}
			listing, err := json.Marshal(cmdListMachines("devtunnel", "rex", true))
			if err != nil {
				t.Fatal(err)
			}
			var decoded struct {
				Machines []struct {
					Connected bool `json:"connected"`
					LocalPort int  `json:"local_port"`
				} `json:"machines"`
			}
			if err := json.Unmarshal(listing, &decoded); err != nil {
				t.Fatal(err)
			}
			if len(decoded.Machines) != 1 || decoded.Machines[0].Connected != tc.connected {
				t.Fatalf("discovery advertised the wrong connection state: %s", listing)
			}
			if !tc.connected && decoded.Machines[0].LocalPort != 0 {
				t.Fatalf("discovery advertised a stale port: %s", listing)
			}
		})
	}
}

func TestDiscoverLocalRexEndpointAndCLIFormatting(t *testing.T) {
	orig := runCLI
	t.Cleanup(func() { runCLI = orig })
	runCLI = func(_ []string, _ time.Duration) CLIResult {
		return CLIResult{ExitCode: 0, Stdout: `{"home":{"endpoint":"unix:///Users/alice/Library/Application%20Support/rex/server.sock"}}`}
	}
	tr, addr, err := discoverLocalRexEndpoint("rex")
	if err != nil || tr != "unix" || addr != "/Users/alice/Library/Application Support/rex/server.sock" {
		t.Fatalf("expected unescaped unix socket, got tr=%q addr=%q err=%v", tr, addr, err)
	}
	runCLI = func(_ []string, _ time.Duration) CLIResult {
		return CLIResult{ExitCode: 1, Stderr: "server not running"}
	}
	t.Setenv("HOME", t.TempDir())
	if _, _, err := discoverLocalRexEndpoint("rex"); err == nil {
		t.Fatal("expected fail-closed error when local Rex socket cannot be discovered")
	}

	out := formatHuman("status", map[string]any{
		"ok":            true,
		"authenticated": true,
		"user":          "alice@contoso.com",
		"host":          map[string]any{"sharing": true, "name": "Work Mac", "port": 17397, "tunnel_id": "abc.usw2"},
		"connections":   []map[string]any{{"name": "Mini", "tunnel_id": "def.usw2", "connected": true, "local_port": 59180}},
		"device_policy": DevicePolicyResult{Supported: true, Allowed: true},
		"limits":        map[string]any{"tunnels": 2, "max_tunnels": 10},
	})
	for _, want := range []string{"alice@contoso.com", "Work Mac (:17397, abc.usw2)", "http://127.0.0.1:59180", "2 / 10 tunnels"} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in status output:\n%s", want, out)
		}
	}
}

func TestStickyAndPinnedSharePort(t *testing.T) {
	intPtr := func(v int) *int { return &v }
	boolPtr := func(v bool) *bool { return &v }

	p, pin, err := resolveSharePort(HostState{}, nil, nil)
	if err != nil || p != defaultPort || pin {
		t.Fatalf("fresh state should use defaultPort unpinned, got (%d, %v, %v)", p, pin, err)
	}
	p, pin, err = resolveSharePort(HostState{Port: 59180}, nil, nil)
	if err != nil || p != 59180 || pin {
		t.Fatalf("saved port should stick across restarts, got (%d, %v, %v)", p, pin, err)
	}
	p, pin, err = resolveSharePort(HostState{Port: 59180, PinnedPort: true}, nil, nil)
	if err != nil || p != 59180 || !pin {
		t.Fatalf("pinned port should stay pinned when omitted, got (%d, %v, %v)", p, pin, err)
	}
	p, pin, err = resolveSharePort(HostState{Port: 59180, PinnedPort: true}, nil, boolPtr(false))
	if err != nil || p != 59180 || pin {
		t.Fatalf("--pin-port=false should unpin saved port, got (%d, %v, %v)", p, pin, err)
	}
	p, pin, err = resolveSharePort(HostState{Port: 59180}, intPtr(22442), boolPtr(true))
	if err != nil || p != 22442 || !pin {
		t.Fatalf("explicit --port --pin-port should override and pin, got (%d, %v, %v)", p, pin, err)
	}
	if _, _, err := resolveSharePort(HostState{}, intPtr(0), boolPtr(true)); err == nil {
		t.Fatal("pinning ephemeral port 0 must fail")
	}
}

func TestHostSessionAuthAndStatusRecoveryFormatting(t *testing.T) {
	if !isHostSessionAuthError("devtunnel: Error connecting host tunnel session: Not authorizedUnauthorized. Refreshed tunnel access token is not valid. Tunnel service response status code: Unauthorized") {
		t.Fatal("expected refreshed tunnel access token error to trigger host restart")
	}
	if isHostSessionAuthError("Connection to host tunnel relay restored.") {
		t.Fatal("normal reconnect line should not trigger host restart")
	}
	if count, ok := tunnelHostConnectionCount(map[string]any{
		"tunnel": map[string]any{
			"status": map[string]any{"hostConnectionCount": float64(0)},
		},
	}); !ok || count != 0 {
		t.Fatalf("expected hostConnectionCount=0, got (%d, %v)", count, ok)
	}
	if count, ok := tunnelHostConnectionCount(map[string]any{
		"tunnel": map[string]any{
			"status": map[string]any{"hostConnectionCount": float64(1)},
		},
	}); !ok || count != 1 {
		t.Fatalf("expected hostConnectionCount=1, got (%d, %v)", count, ok)
	}
	out := formatHuman("status", map[string]any{
		"ok":            true,
		"authenticated": true,
		"user":          "alice@contoso.com",
		"host": map[string]any{
			"sharing":    true,
			"ready":      false,
			"name":       "Dark",
			"port":       17397,
			"tunnel_id":  "abc.usw2",
			"last_error": "auth_expired: Sign in again with `devtunnel user login -e`",
		},
		"connections": []map[string]any{
			{
				"name":       "Light",
				"tunnel_id":  "xyz.usw2",
				"connected":  false,
				"last_error": "auth_expired: Sign in again with `devtunnel user login -e`",
			},
		},
	})
	if !strings.Contains(out, "[auth_expired:") || !strings.Contains(out, "disconnected: auth_expired:") {
		t.Fatalf("expected status output to surface auth_expired while recovering, got:\n%s", out)
	}
}

func TestVerifyOwnerOnlyUsesShowAccessControlWhenPresent(t *testing.T) {
	orig := runCLI
	defer func() { runCLI = orig }()

	for _, tc := range []struct {
		name      string
		show      string
		wantCalls int
		violation bool
	}{
		{"owner-only", `{"tunnel":{"hostConnections":1,"ports":[{"portNumber":17397}],"accessControl":[]}}`, 2, false},
		{"tenant-entry", `{"tunnel":{"hostConnections":1,"ports":[{"portNumber":17397}],"accessControl":[{"type":"Tenant"}]}}`, 1, true},
		{"no-acl-field", `{"tunnel":{"hostConnections":1,"ports":[{"portNumber":17397}]}}`, 3, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			runCLI = func(argv []string, _ time.Duration) CLIResult {
				calls++
				if argv[1] == "show" {
					return CLIResult{Stdout: tc.show}
				}
				return CLIResult{Stdout: `{"accessControlEntries":[]}`}
			}
			hc, ok, err := verifyOwnerOnlyWithStatus("devtunnel", "tid.usw2", 17397)
			if errors.Is(err, ErrACLViolation) != tc.violation || (!tc.violation && err != nil) {
				t.Fatalf("violation=%v, got err=%v", tc.violation, err)
			}
			if calls != tc.wantCalls {
				t.Fatalf("devtunnel calls=%d, want %d", calls, tc.wantCalls)
			}
			if !ok || hc != 1 {
				t.Fatalf("hostConnections=(%d, %v), want (1, true)", hc, ok)
			}
		})
	}
}

func TestStatusReportsRelayUsageAndConnectionContract(t *testing.T) {
	orig := runCLI
	defer func() { runCLI = orig }()
	runCLI = func(argv []string, _ time.Duration) CLIResult {
		return CLIResult{Stdout: `{"tunnel":{"uploadTotal":"44 MB","downloadTotal":"79 MB"}}`}
	}
	usage := tunnelRelayUsage("devtunnel", "tid.usw2")
	if usage["upload"] != "44 MB" || usage["download"] != "79 MB" {
		t.Fatalf("unexpected relay usage %v", usage)
	}
	out := formatHuman("status", map[string]any{
		"ok":            true,
		"authenticated": true,
		"user":          "alice@contoso.com",
		"host": map[string]any{
			"sharing": true, "ready": true, "name": "Dark", "port": 17397, "tunnel_id": "abc.usw2",
			"relay_usage": usage,
		},
		"connections": []map[string]any{},
	})
	if !strings.Contains(out, "Relay Usage:   44 MB up / 79 MB down") {
		t.Fatalf("expected relay usage line, got:\n%s", out)
	}
}

func TestListMachinesHumanOutputReadsTypedSlice(t *testing.T) {
	type machine struct {
		TunnelID  string `json:"tunnel_id"`
		Name      string `json:"name"`
		Online    bool   `json:"online"`
		Connected bool   `json:"connected"`
		LocalPort int    `json:"local_port,omitempty"`
	}
	out := formatHuman("ls", map[string]any{"ok": true, "machines": []machine{
		{TunnelID: "dark.usw2", Name: "Dark Dev Tunnel", Online: true, Connected: true, LocalPort: 17398},
		{TunnelID: "light.usw2", Name: "Light Dev Tunnel", Online: true},
	}})
	if !strings.Contains(out, "Dark Dev Tunnel") || !strings.Contains(out, "connected -> http://127.0.0.1:17398") || !strings.Contains(out, "light.usw2") {
		t.Fatalf("ls output lost the machine list:\n%s", out)
	}
}

func TestClientSessionHostChangedDetection(t *testing.T) {
	for _, line := range []string{
		"SSH: SshClientSession:15126536 reconnection failed: The server host key is different.",
		"devtunnel: Error connecting client tunnel session: Not authorized0. Refreshing tunnel access token failed with error Refreshing tunnel access token is allowed only when connecting.",
	} {
		if !isClientSessionHostChanged(line) {
			t.Fatalf("expected host change detection for %q", line)
		}
	}
	if isClientSessionHostChanged("Connection to client tunnel relay restored.") {
		t.Fatal("normal reconnect line must not restart the connector")
	}
}
