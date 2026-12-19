package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	defaultPort              = 17397
	defaultExpiration        = "30d"
	rexLabel                 = "rex"
	aclRecheckInterval       = 5 * time.Minute
	maxLogBytes              = 65536
	connectionHealthInterval = 5 * time.Second
	connectionRecoveryGrace  = 30 * time.Second
	authRecoveryMinBackoff   = 30 * time.Second
	authRecoveryMaxBackoff   = 2 * time.Minute
	policyRecheckInterval    = time.Minute
)

var forbiddenFlags = map[string]bool{
	"--allow-anonymous": true,
	"-a":                true,
	"--allow-org":       true,
	"--org":             true,
	"--repo":            true,
	"-r":                true,
}

var authErrorPatterns = []string{
	"unauthorized",
	"not logged in",
	"token expired",
	"login required",
	"authentication failed",
	"invalid_grant",
	"aadsts",
}

var (
	loggedInRe           = regexp.MustCompile(`Logged in as (\S+) using ([^.\r\n]+)`)
	forwardingRe         = regexp.MustCompile(`Forwarding from 127\.0\.0\.1:(\d+)\s+to host port\s+(\d+)`)
	forwardingFallbackRe = regexp.MustCompile(`Forwarding from 127\.0\.0\.1:(\d+)`)
	unsafeNameRe         = regexp.MustCompile(`[^A-Za-z0-9._-]`)
)

// ErrACLViolation indicates a fail-closed security rejection of a tunnel or port ACL.
var ErrACLViolation = errors.New("acl violation")

// CLIResult captures the output of a CLI invocation.
type CLIResult struct {
	ExitCode int
	Stdout   string
	Stderr   string
	Err      error
}

// runCLI is a package-level var so tests can substitute a deterministic fake.
var runCLI = defaultRunCLI

func defaultRunCLI(argv []string, timeout time.Duration) CLIResult {
	if activeTokenSource() == tokenSourceAz && servedByREST(argv) {
		return runViaREST(argv)
	}
	argv, stdin, err := applyTokenSource(argv)
	if err != nil {
		return CLIResult{ExitCode: 1, Stderr: err.Error(), Err: err}
	}
	return execCLI(argv, timeout, stdin)
}

func execCLI(argv []string, timeout time.Duration, stdin string) CLIResult {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	configureCLICmd(cmd)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			code = exitErr.ExitCode()
		} else {
			code = -1
		}
	}
	return CLIResult{
		ExitCode: code,
		Stdout:   outBuf.String(),
		Stderr:   errBuf.String(),
		Err:      err,
	}
}

func findDevtunnel(explicit string) string {
	if explicit != "" {
		if _, err := os.Stat(explicit); err == nil {
			return explicit
		}
	}
	if p, err := exec.LookPath("devtunnel"); err == nil {
		return p
	}
	var candidates []string
	if runtime.GOOS == "windows" {
		localApp := os.Getenv("LOCALAPPDATA")
		candidates = []string{
			filepath.Join(localApp, "Microsoft", "WinGet", "Links", "devtunnel.exe"),
			`C:\Program Files\Microsoft\DevTunnels\devtunnel.exe`,
		}
	} else {
		home, _ := os.UserHomeDir()
		candidates = []string{
			filepath.Join(home, "bin", "devtunnel"),
			"/opt/homebrew/bin/devtunnel",
			"/usr/local/bin/devtunnel",
			"/usr/bin/devtunnel",
		}
	}
	for _, c := range candidates {
		if c != "" {
			if _, err := os.Stat(c); err == nil {
				return c
			}
		}
	}
	if runtime.GOOS == "windows" {
		return "devtunnel.exe"
	}
	return "devtunnel"
}

func findRex(explicit string) string {
	if explicit != "" {
		if _, err := os.Stat(explicit); err == nil {
			return explicit
		}
	}
	if p, err := exec.LookPath("rex"); err == nil {
		return p
	}
	if runtime.GOOS == "darwin" {
		home, _ := os.UserHomeDir()
		macRex := filepath.Join(
			home, "Library", "Application Support", "com.superlogical.rex",
			"RexServer", "Versions", "Current", "Rex Server.app", "Contents", "MacOS", "rex",
		)
		if _, err := os.Stat(macRex); err == nil {
			return macRex
		}
	}
	if runtime.GOOS == "windows" {
		return "rex.exe"
	}
	return "rex"
}

func sanitizeFilename(s string) string {
	return unsafeNameRe.ReplaceAllString(s, "_")
}

func looksLikeAuthError(text string) bool {
	low := strings.ToLower(text)
	for _, pat := range authErrorPatterns {
		if strings.Contains(low, pat) {
			return true
		}
	}
	return false
}

func isClientSessionHostChanged(line string) bool {
	low := strings.ToLower(line)
	return strings.Contains(low, "server host key is different") ||
		strings.Contains(low, "refreshing tunnel access token is allowed only when connecting")
}

func isHostSessionAuthError(line string) bool {
	low := strings.ToLower(line)
	return strings.Contains(low, "refreshed tunnel access token is not valid") ||
		strings.Contains(low, "error connecting host tunnel session: not authorized")
}

func tunnelRelayUsage(bin, tunnelID string) map[string]any {
	r := runCLI([]string{bin, "show", tunnelID, "-j"}, 10*time.Second)
	if r.ExitCode != 0 {
		return nil
	}
	data, err := decodeDevtunnelJSON(r.Stdout, r.Stderr)
	if err != nil {
		return nil
	}
	tunnel, _ := data["tunnel"].(map[string]any)
	if tunnel == nil {
		return nil
	}
	up, _ := tunnel["uploadTotal"].(string)
	down, _ := tunnel["downloadTotal"].(string)
	if up == "" && down == "" {
		return nil
	}
	return map[string]any{"upload": up, "download": down}
}

func tunnelHostConnectionCount(payload map[string]any) (int, bool) {
	tunnel, _ := payload["tunnel"].(map[string]any)
	if tunnel == nil {
		return 0, false
	}
	if status, ok := tunnel["status"].(map[string]any); ok {
		if f, ok := status["hostConnectionCount"].(float64); ok {
			return int(f), true
		}
	}
	if f, ok := tunnel["hostConnections"].(float64); ok {
		return int(f), true
	}
	return 0, false
}

func tunnelAuthenticationFailed(bin, tunnelID, logPath string) bool {
	// Session-level auth errors do not establish that the account's credentials expired.
	r := runCLI([]string{bin, "show", tunnelID, "-j"}, 15*time.Second)
	if r.ExitCode == 0 {
		appendBoundedLog(logPath, "fresh tunnel access succeeded after session authentication error; retrying")
		return false
	}
	detail := strings.TrimSpace(firstNonEmpty(r.Stderr, r.Stdout))
	appendBoundedLog(logPath, fmt.Sprintf("fresh tunnel access check failed (exit %d): %s", r.ExitCode, detail))
	return looksLikeAuthError(detail)
}

// decodeDevtunnelJSON decodes JSON from `devtunnel ... -j`, tolerating any leading
// multi-line "Welcome to dev tunnels!" banner and trailing prose.
func decodeDevtunnelJSON(stdout, stderr string) (map[string]any, error) {
	if strings.TrimSpace(stdout) == "" {
		return nil, fmt.Errorf("empty JSON output from devtunnel (stderr=%q)", strings.TrimSpace(stderr))
	}

	idx := -1
	pos := 0
	for _, line := range strings.SplitAfter(stdout, "\n") {
		trimmed := strings.TrimLeft(line, " \t\r")
		if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
			idx = pos + (len(line) - len(trimmed))
			break
		}
		pos += len(line)
	}
	if idx < 0 {
		iObj := strings.IndexByte(stdout, '{')
		if iObj >= 0 {
			idx = iObj
		}
	}
	if idx < 0 {
		return nil, fmt.Errorf("no JSON object in devtunnel output (stdout=%q stderr=%q)",
			truncate(strings.TrimSpace(stdout), 300), truncate(strings.TrimSpace(stderr), 200))
	}

	dec := json.NewDecoder(strings.NewReader(stdout[idx:]))
	var out map[string]any
	if err := dec.Decode(&out); err != nil {
		return nil, fmt.Errorf("decode devtunnel JSON: %w (stdout=%q stderr=%q)",
			err, truncate(strings.TrimSpace(stdout), 300), truncate(strings.TrimSpace(stderr), 200))
	}
	return out, nil
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max]
}

func assertNoForbiddenFlags(argv []string) {
	for _, a := range argv {
		if forbiddenFlags[a] {
			panic("forbidden devtunnel flag: " + a)
		}
	}
}

func buildCreateArgv(bin, name, expiration string) []string {
	argv := []string{bin, "create", "-e", expiration, "-d", name, "-l", rexLabel, "-j"}
	assertNoForbiddenFlags(argv)
	return argv
}

func buildPortCreateArgv(bin, tunnelID string, port int) []string {
	argv := []string{bin, "port", "create", tunnelID, "-p", strconv.Itoa(port), "--protocol", "auto", "-j"}
	assertNoForbiddenFlags(argv)
	return argv
}

func buildHostArgv(bin, tunnelID string) []string {
	argv := []string{bin, "host", tunnelID}
	assertNoForbiddenFlags(argv)
	return argv
}

func buildConnectArgv(bin, tunnelID string) []string {
	argv := []string{bin, "connect", tunnelID}
	assertNoForbiddenFlags(argv)
	return argv
}

type AuthStatus struct {
	Authenticated bool   `json:"authenticated"`
	User          string `json:"user,omitempty"`
	Provider      string `json:"provider,omitempty"`
	Detail        string `json:"detail,omitempty"`
}

type DevicePolicyResult struct {
	Supported bool           `json:"supported"`
	Allowed   bool           `json:"allowed"`
	Policy    map[string]any `json:"policy,omitempty"`
	Error     string         `json:"error,omitempty"`
}

func checkDevicePolicy(rexBin string) (DevicePolicyResult, error) {
	r := runCLI([]string{rexBin, "server", "device-policy", "--json"}, 10*time.Second)
	if r.ExitCode == -1 && r.Err != nil {
		return DevicePolicyResult{Supported: true, Allowed: false, Error: r.Err.Error()},
			fmt.Errorf("%w: Rex device policy check failed: %v", ErrACLViolation, r.Err)
	}
	stderrLow := strings.TrimLeft(strings.ToLower(r.Stderr), " \t\r\n")
	if r.ExitCode == 2 && strings.TrimSpace(r.Stdout) == "" &&
		(strings.HasPrefix(stderrLow, `error: unknown command "device-policy"`) ||
			(strings.HasPrefix(stderrLow, "error: unknown flag: --json") && strings.Contains(stderrLow, "usage:\n  rex server"))) {
		return DevicePolicyResult{Supported: false, Allowed: true}, nil
	}
	if r.ExitCode != 0 {
		msg := fmt.Sprintf("Rex device policy could not be trusted (exit %d): %s", r.ExitCode, strings.TrimSpace(firstNonEmpty(r.Stderr, r.Stdout)))
		return DevicePolicyResult{Supported: true, Allowed: false, Error: msg}, fmt.Errorf("%w: %s", ErrACLViolation, msg)
	}
	var data map[string]any
	if err := json.Unmarshal([]byte(r.Stdout), &data); err != nil || data == nil {
		msg := fmt.Sprintf("Rex device policy output is not valid JSON object (fail closed): %v", err)
		return DevicePolicyResult{Supported: true, Allowed: false, Error: msg}, fmt.Errorf("%w: %s", ErrACLViolation, msg)
	}
	found := 0
	checkObj := func(obj map[string]any) error {
		if v, ok := obj["allow_remote_access"]; ok {
			found++
			b, isBool := v.(bool)
			if !isBool {
				return fmt.Errorf("Rex device policy allow_remote_access is not boolean (fail closed)")
			}
			if !b {
				return fmt.Errorf("remote access is disabled by this machine's Rex device policy")
			}
		}
		if raw, ok := obj["remote_access"]; ok {
			found++
			remote, isMap := raw.(map[string]any)
			if !isMap {
				return fmt.Errorf("Rex device policy remote_access is not an object (fail closed)")
			}
			b, isBool := remote["allowed"].(bool)
			if !isBool {
				return fmt.Errorf("Rex device policy remote_access.allowed is not boolean (fail closed)")
			}
			if !b {
				return fmt.Errorf("remote access is disabled by this machine's Rex device policy")
			}
		}
		return nil
	}
	if err := checkObj(data); err != nil {
		return DevicePolicyResult{Supported: true, Allowed: false, Error: err.Error()}, fmt.Errorf("%w: %s", ErrACLViolation, err.Error())
	}
	for _, k := range []string{"policy", "effective"} {
		if sub, ok := data[k].(map[string]any); ok {
			if err := checkObj(sub); err != nil {
				return DevicePolicyResult{Supported: true, Allowed: false, Error: err.Error()}, fmt.Errorf("%w: %s", ErrACLViolation, err.Error())
			}
		}
	}
	if found == 0 {
		msg := "Rex device policy output is missing boolean allow_remote_access or remote_access.allowed (fail closed)"
		return DevicePolicyResult{Supported: true, Allowed: false, Error: msg}, fmt.Errorf("%w: %s", ErrACLViolation, msg)
	}
	return DevicePolicyResult{Supported: true, Allowed: true, Policy: data}, nil
}

func checkAuth(bin string) AuthStatus {
	if activeTokenSource() == tokenSourceAz {
		return checkAzAuth()
	}
	r := runCLI([]string{bin, "user", "show"}, 15*time.Second)
	combined := strings.TrimSpace(r.Stdout + "\n" + r.Stderr)
	if r.ExitCode == 0 {
		if m := loggedInRe.FindStringSubmatch(combined); len(m) == 3 {
			return AuthStatus{
				Authenticated: true,
				User:          m[1],
				Provider:      strings.TrimSpace(m[2]),
			}
		}
	}
	return AuthStatus{Authenticated: false, Detail: combined}
}

func validateACLPayload(payload map[string]any, scope string) error {
	if payload == nil {
		return fmt.Errorf("%w: %s ACL payload is nil", ErrACLViolation, scope)
	}
	raw, ok := payload["accessControlEntries"]
	if !ok {
		return fmt.Errorf("%w: %s ACL payload missing accessControlEntries", ErrACLViolation, scope)
	}
	entries, ok := raw.([]any)
	if !ok {
		return fmt.Errorf("%w: %s ACL accessControlEntries is not a list", ErrACLViolation, scope)
	}
	if len(entries) > 0 {
		return fmt.Errorf("%w: %s ACL is not owner-only (%d non-owner entries)", ErrACLViolation, scope, len(entries))
	}
	return nil
}

func extractTunnelPorts(payload map[string]any) ([]int, error) {
	tunnel, _ := payload["tunnel"].(map[string]any)
	if tunnel == nil {
		return nil, fmt.Errorf("%w: tunnel show payload missing tunnel object", ErrACLViolation)
	}
	rawPorts, ok := tunnel["ports"].([]any)
	if !ok {
		return nil, fmt.Errorf("%w: tunnel show payload missing ports list", ErrACLViolation)
	}
	ports := make([]int, 0, len(rawPorts))
	for _, item := range rawPorts {
		m, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%w: malformed port entry in tunnel payload", ErrACLViolation)
		}
		num, ok := m["portNumber"].(float64)
		if !ok {
			return nil, fmt.Errorf("%w: port entry missing numeric portNumber", ErrACLViolation)
		}
		ports = append(ports, int(num))
	}
	return ports, nil
}

func validateSinglePort(payload map[string]any, expectedPort int) error {
	ports, err := extractTunnelPorts(payload)
	if err != nil {
		return err
	}
	foundExpected := false
	var extra []int
	for _, p := range ports {
		if p == expectedPort {
			foundExpected = true
		} else {
			extra = append(extra, p)
		}
	}
	if len(extra) > 0 {
		return fmt.Errorf("%w: tunnel exposes unexpected extra port(s) %v alongside Rex port %d", ErrACLViolation, extra, expectedPort)
	}
	if !foundExpected {
		return fmt.Errorf("%w: tunnel does not expose expected Rex port %d", ErrACLViolation, expectedPort)
	}
	return nil
}

func verifyOwnerOnly(bin, tunnelID string, port int) error {
	_, _, err := verifyOwnerOnlyWithStatus(bin, tunnelID, port)
	return err
}

func verifyOwnerOnlyWithStatus(bin, tunnelID string, port int) (int, bool, error) {
	rShow := runCLI([]string{bin, "show", tunnelID, "-j"}, 15*time.Second)
	if rShow.ExitCode != 0 {
		return 0, false, fmt.Errorf("inspect tunnel %s failed: %s", tunnelID, strings.TrimSpace(firstNonEmpty(rShow.Stderr, rShow.Stdout)))
	}
	showData, err := decodeDevtunnelJSON(rShow.Stdout, rShow.Stderr)
	if err != nil {
		return 0, false, err
	}
	if err := validateSinglePort(showData, port); err != nil {
		return 0, false, err
	}
	hostConns, hasHostConns := tunnelHostConnectionCount(showData)

	if tunnel, _ := showData["tunnel"].(map[string]any); tunnel != nil {
		if entries, ok := tunnel["accessControl"].([]any); ok {
			if err := validateACLPayload(map[string]any{"accessControlEntries": entries}, "tunnel "+tunnelID); err != nil {
				return hostConns, hasHostConns, err
			}
			return hostConns, hasHostConns, verifyPortACL(bin, tunnelID, port)
		}
	}

	rTun := runCLI([]string{bin, "access", "list", tunnelID, "-j"}, 15*time.Second)
	if rTun.ExitCode != 0 {
		return hostConns, hasHostConns, fmt.Errorf("verify tunnel ACL for %s failed: %s", tunnelID, strings.TrimSpace(firstNonEmpty(rTun.Stderr, rTun.Stdout)))
	}
	tunData, err := decodeDevtunnelJSON(rTun.Stdout, rTun.Stderr)
	if err != nil {
		return hostConns, hasHostConns, err
	}
	if err := validateACLPayload(tunData, "tunnel "+tunnelID); err != nil {
		return hostConns, hasHostConns, err
	}
	return hostConns, hasHostConns, verifyPortACL(bin, tunnelID, port)
}

func verifyPortACL(bin, tunnelID string, port int) error {
	rPort := runCLI([]string{bin, "access", "list", tunnelID, "-p", strconv.Itoa(port), "-j"}, 15*time.Second)
	if rPort.ExitCode != 0 {
		return fmt.Errorf("verify port %d ACL for %s failed: %s", port, tunnelID, strings.TrimSpace(firstNonEmpty(rPort.Stderr, rPort.Stdout)))
	}
	portData, err := decodeDevtunnelJSON(rPort.Stdout, rPort.Stderr)
	if err != nil {
		return err
	}
	return validateACLPayload(portData, fmt.Sprintf("port %d on %s", port, tunnelID))
}

func pickFreeLoopbackPort(preferred int, pinned bool) (int, error) {
	for _, cand := range []int{preferred, 0} {
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", cand))
		if err == nil {
			port := ln.Addr().(*net.TCPAddr).Port
			_ = ln.Close()
			return port, nil
		}
		if pinned {
			return 0, fmt.Errorf("pinned share port %d is unavailable: %w", preferred, err)
		}
		if cand == 0 {
			return 0, err
		}
	}
	return 0, errors.New("unable to allocate loopback port")
}

func parseForwardingLine(line string, expectedRemotePort int) (int, bool) {
	if m := forwardingRe.FindStringSubmatch(line); len(m) == 3 {
		lp, _ := strconv.Atoi(m[1])
		rp, _ := strconv.Atoi(m[2])
		if expectedRemotePort > 0 && rp != expectedRemotePort {
			return 0, false
		}
		return lp, true
	}
	if expectedRemotePort <= 0 {
		if m := forwardingFallbackRe.FindStringSubmatch(line); len(m) == 2 {
			lp, _ := strconv.Atoi(m[1])
			return lp, true
		}
	}
	return 0, false
}

type DestinationInfo struct {
	Endpoint   string `json:"endpoint"`
	HostID     string `json:"host_id"`
	InstanceID string `json:"instance_id"`
	Account    string `json:"account"`
}

func verifyRexDestination(rexBin string, port int, expectedHostID string) (DestinationInfo, error) {
	return verifyRexDestinationWithin(rexBin, port, expectedHostID, 10*time.Second)
}

func verifyRexDestinationWithin(rexBin string, port int, expectedHostID string, timeout time.Duration) (DestinationInfo, error) {
	endpoint := fmt.Sprintf("http://127.0.0.1:%d", port)
	r := runCLI([]string{rexBin, "--autostart=false", "--timeout", timeout.String(), "-S", endpoint, "whoami", "--json"}, timeout)
	if r.ExitCode != 0 {
		return DestinationInfo{}, fmt.Errorf("Rex handshake failed on %s: %s", endpoint, strings.TrimSpace(firstNonEmpty(r.Stderr, r.Stdout)))
	}
	var payload struct {
		HostID     string `json:"host_id"`
		InstanceID string `json:"instance_id"`
		Account    string `json:"account"`
	}
	if err := json.Unmarshal([]byte(r.Stdout), &payload); err != nil {
		return DestinationInfo{}, fmt.Errorf("parse Rex whoami JSON: %w", err)
	}
	if payload.HostID == "" {
		return DestinationInfo{}, fmt.Errorf("Rex whoami on %s returned empty host_id (fail closed)", endpoint)
	}
	if expectedHostID != "" && payload.HostID != expectedHostID {
		return DestinationInfo{}, fmt.Errorf("destination mismatch on %s: expected host_id=%q, got %q", endpoint, expectedHostID, payload.HostID)
	}
	return DestinationInfo{
		Endpoint:   endpoint,
		HostID:     payload.HostID,
		InstanceID: payload.InstanceID,
		Account:    payload.Account,
	}, nil
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}
