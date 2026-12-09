package main

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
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
		{"denied", `{"remote_access":{"allowed":false}}`, false},
		{"missing_allowed", `{"remote_access":{}}`, false},
		{"null_allowed", `{"remote_access":{"allowed":null}}`, false},
		{"non_boolean_allowed", `{"remote_access":{"allowed":"true"}}`, false},
		{"non_object_remote_access", `{"remote_access":true}`, false},
		{"legacy_denied", `{"allow_remote_access":false,"remote_access":{"allowed":true}}`, false},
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
	allocated, err := pickFreeLoopbackPort(busyPort)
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

	port, err := pickFreeLoopbackPort(0)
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
