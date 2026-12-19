package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	tokenSourceDevtunnel        = "devtunnel"
	tokenSourceAz               = "az"
	devTunnelsServiceAppID      = "46da2f7e-b5ef-422a-88d4-2a7f9de6a0b2"
	entraTokenRefreshMargin     = 5 * time.Minute
	tunnelTokenRefreshInterval  = 20 * time.Hour
	settingsFile                = "settings.json"
	azTokenMissingLoginGuidance = "az login required: run `az login` (with `az config set core.enable_broker_on_mac=true` on macOS to use Company Portal)"
)

type Settings struct {
	TokenSource   string `json:"token_source,omitempty"`
	Direct        bool   `json:"direct,omitempty"`
	DirectOverlay bool   `json:"direct_overlay,omitempty"`
}

var tokenSourceOverride string

func loadSettings(sd string) Settings {
	var s Settings
	raw, err := os.ReadFile(filepath.Join(sd, settingsFile))
	if err != nil {
		return s
	}
	_ = json.Unmarshal(raw, &s)
	return s
}

func saveSettings(sd string, s Settings) error {
	if err := os.MkdirAll(sd, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(sd, settingsFile), append(b, '\n'), 0o600)
}

func normalizeTokenSource(v string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", tokenSourceDevtunnel:
		return tokenSourceDevtunnel, nil
	case tokenSourceAz:
		return tokenSourceAz, nil
	}
	return "", fmt.Errorf("unknown token source %q (use devtunnel or az)", v)
}

func activeTokenSource() string {
	if tokenSourceOverride != "" {
		return tokenSourceOverride
	}
	sd, err := stateDir()
	if err != nil {
		return tokenSourceDevtunnel
	}
	src, err := normalizeTokenSource(loadSettings(sd).TokenSource)
	if err != nil {
		return tokenSourceDevtunnel
	}
	return src
}

func findAz() string {
	if p, err := exec.LookPath("az"); err == nil {
		return p
	}
	var candidates []string
	if runtime.GOOS == "windows" {
		candidates = []string{
			`C:\Program Files\Microsoft SDKs\Azure\CLI2\wbin\az.cmd`,
			`C:\Program Files (x86)\Microsoft SDKs\Azure\CLI2\wbin\az.cmd`,
		}
	} else {
		candidates = []string{"/opt/homebrew/bin/az", "/usr/local/bin/az", "/usr/bin/az"}
	}
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return "az"
}

type entraToken struct {
	value   string
	expires time.Time
}

var (
	entraMu    sync.Mutex
	entraCache entraToken
)

var fetchEntraToken = func() (entraToken, error) {
	r := execCLI([]string{findAz(), "account", "get-access-token", "--resource", devTunnelsServiceAppID, "-o", "json"}, 60*time.Second, "")
	if r.ExitCode != 0 {
		detail := strings.TrimSpace(firstNonEmpty(r.Stderr, r.Stdout))
		if r.ExitCode == -1 {
			return entraToken{}, fmt.Errorf("az is not available (%v); install Azure CLI or switch back with `rex-dev-tunnel auth --token-source devtunnel`", r.Err)
		}
		return entraToken{}, fmt.Errorf("%s (%s)", azTokenMissingLoginGuidance, detail)
	}
	var payload struct {
		AccessToken string `json:"accessToken"`
		ExpiresOn   int64  `json:"expires_on"`
	}
	if err := json.Unmarshal([]byte(r.Stdout), &payload); err != nil || payload.AccessToken == "" {
		return entraToken{}, errors.New("az returned no Dev Tunnels access token")
	}
	exp := time.Unix(payload.ExpiresOn, 0)
	if payload.ExpiresOn == 0 {
		exp = time.Now().Add(30 * time.Minute)
	}
	return entraToken{value: payload.AccessToken, expires: exp}, nil
}

func currentEntraToken() (string, error) {
	entraMu.Lock()
	defer entraMu.Unlock()
	if entraCache.value != "" && time.Until(entraCache.expires) > entraTokenRefreshMargin {
		return entraCache.value, nil
	}
	tok, err := fetchEntraToken()
	if err != nil {
		return "", err
	}
	entraCache = tok
	return tok.value, nil
}

func isDevtunnelBinary(path string) bool {
	return strings.Contains(strings.ToLower(filepath.Base(path)), "devtunnel")
}

func acceptsAccessToken(argv []string) bool {
	if len(argv) < 2 || !isDevtunnelBinary(argv[0]) {
		return false
	}
	switch argv[1] {
	case "user", "login", "logout", "--version", "-h", "--help":
		return false
	}
	for _, a := range argv[2:] {
		if a == "-t" || a == "--access-token" {
			return false
		}
	}
	return true
}

func applyTokenSource(argv []string) ([]string, string, error) {
	if activeTokenSource() != tokenSourceAz || !acceptsAccessToken(argv) {
		return argv, "", nil
	}
	tok, err := currentEntraToken()
	if err != nil {
		return argv, "", err
	}
	out := append(append([]string{}, argv...), "-t", "-")
	return out, tok + "\n", nil
}

func mintTunnelToken(devtunnelBin, tunnelID, scope string) (string, error) {
	r := runCLI([]string{devtunnelBin, "token", tunnelID, "--scopes", scope, "-j"}, 30*time.Second)
	if r.ExitCode != 0 {
		return "", fmt.Errorf("issue %s token for %s: %s", scope, tunnelID, strings.TrimSpace(firstNonEmpty(r.Stderr, r.Stdout)))
	}
	data, err := decodeDevtunnelJSON(r.Stdout, r.Stderr)
	if err != nil {
		return "", err
	}
	tok, _ := data["token"].(string)
	if tok == "" {
		return "", fmt.Errorf("devtunnel issued no %s token for %s", scope, tunnelID)
	}
	return tok, nil
}

func childTokenArgs(devtunnelBin, tunnelID, scope string, argv []string) ([]string, string, error) {
	if activeTokenSource() != tokenSourceAz {
		return argv, "", nil
	}
	tok, err := mintTunnelToken(devtunnelBin, tunnelID, scope)
	if err != nil {
		return argv, "", err
	}
	return append(append([]string{}, argv...), "-t", "-"), tok + "\n", nil
}

func signInCommand(devtunnelBin string) []string {
	if activeTokenSource() == tokenSourceAz {
		return []string{findAz(), "login"}
	}
	return []string{devtunnelBin, "user", "login", "-e"}
}

func signInHint() string {
	if activeTokenSource() == tokenSourceAz {
		return "`az login`"
	}
	return "`devtunnel user login -e`"
}

func authRequired(devtunnelBin, message string) map[string]any {
	return map[string]any{"ok": false, "error": "auth_required", "message": message, "sign_in": signInCommand(devtunnelBin)}
}

func checkAzAuth() AuthStatus {
	if _, err := currentEntraToken(); err != nil {
		return AuthStatus{Authenticated: false, Detail: err.Error()}
	}
	r := execCLI([]string{findAz(), "account", "show", "--query", "[user.name, tenantId]", "-o", "tsv"}, 30*time.Second, "")
	fields := strings.Fields(r.Stdout)
	st := AuthStatus{Authenticated: true, Provider: "Azure CLI"}
	if len(fields) > 0 {
		st.User = fields[0]
	}
	if len(fields) > 1 {
		st.Detail = "tenant " + fields[1]
	}
	return st
}

func cmdAuth(requested string) map[string]any {
	sd, err := stateDir()
	if err != nil {
		return map[string]any{"ok": false, "message": err.Error()}
	}
	if requested != "" {
		src, err := normalizeTokenSource(requested)
		if err != nil {
			return map[string]any{"ok": false, "message": err.Error()}
		}
		settings := loadSettings(sd)
		settings.TokenSource = src
		if err := saveSettings(sd, settings); err != nil {
			return map[string]any{"ok": false, "message": err.Error()}
		}
	}
	src := activeTokenSource()
	res := map[string]any{"ok": true, "token_source": src}
	if src == tokenSourceAz {
		st := checkAzAuth()
		res["authenticated"] = st.Authenticated
		res["user"] = st.User
		res["detail"] = st.Detail
	}
	if requested != "" {
		res["message"] = "Restart sharing and connections (unshare/share, disconnect/connect) to use the new token source."
	}
	return res
}
