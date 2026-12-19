package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const devTunnelsAPIVersion = "2023-09-27-preview"

var (
	devTunnelsGlobalURL  = "https://global.rel.tunnels.api.visualstudio.com"
	devTunnelsClusterURL = func(cluster string) string {
		return "https://" + cluster + ".rel.tunnels.api.visualstudio.com"
	}
	devTunnelsHTTP = &http.Client{Timeout: 20 * time.Second}
)

func servedByREST(argv []string) bool {
	if len(argv) < 2 || !isDevtunnelBinary(argv[0]) {
		return false
	}
	return argv[1] == "list" || (argv[1] == "access" && len(argv) > 2 && argv[2] == "list")
}

func restGet(rawURL, entra string) (map[string]any, error) {
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+entra)
	req.Header.Set("User-Agent", "rex-dev-tunnel")
	resp, err := devTunnelsHTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return nil, fmt.Errorf("Tunnel service response status code: Unauthorized (%d)", resp.StatusCode)
	}
	if resp.StatusCode == http.StatusNotFound {
		return nil, errors.New("The tunnel or port is not found (404).")
	}
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("Tunnel service response status code: %d", resp.StatusCode)
	}
	var out map[string]any
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("tunnel service returned invalid JSON: %w", err)
	}
	return out, nil
}

func flagValue(argv []string, names ...string) string {
	for i := 0; i < len(argv)-1; i++ {
		for _, n := range names {
			if argv[i] == n {
				return argv[i+1]
			}
		}
	}
	return ""
}

func splitTunnelID(id string) (string, string, error) {
	i := strings.LastIndex(id, ".")
	if i <= 0 || i == len(id)-1 {
		return "", "", fmt.Errorf("tunnel ID %q has no cluster suffix", id)
	}
	return id[:i], id[i+1:], nil
}

func restList(argv []string, entra string) (map[string]any, error) {
	q := url.Values{"global": {"true"}, "includePorts": {"true"}, "api-version": {devTunnelsAPIVersion}}
	if labels := flagValue(argv, "--labels", "-l"); labels != "" {
		q.Set("labels", labels)
	}
	data, err := restGet(devTunnelsGlobalURL+"/tunnels?"+q.Encode(), entra)
	if err != nil {
		return nil, err
	}
	var tunnels []any
	groups, _ := data["value"].([]any)
	for _, g := range groups {
		group, _ := g.(map[string]any)
		items, _ := group["value"].([]any)
		for _, it := range items {
			t, _ := it.(map[string]any)
			name, _ := t["tunnelId"].(string)
			cluster, _ := t["clusterId"].(string)
			if name == "" || cluster == "" {
				continue
			}
			entry := map[string]any{
				"tunnelId":    name + "." + cluster,
				"description": t["description"],
				"labels":      t["labels"],
			}
			if status, ok := t["status"].(map[string]any); ok {
				if hc, ok := status["hostConnectionCount"].(float64); ok {
					entry["hostConnections"] = hc
				}
			}
			if exp, ok := t["expiration"].(string); ok {
				entry["tunnelExpiration"] = exp
			}
			tunnels = append(tunnels, entry)
		}
	}
	if tunnels == nil {
		tunnels = []any{}
	}
	return map[string]any{"tunnels": tunnels}, nil
}

func accessEntries(obj map[string]any) ([]any, bool) {
	ac, ok := obj["accessControl"].(map[string]any)
	if !ok {
		return nil, false
	}
	entries, ok := ac["entries"].([]any)
	return entries, ok
}

func restAccessList(argv []string, entra string) (map[string]any, error) {
	if len(argv) < 4 {
		return nil, errors.New("access list needs a tunnel ID")
	}
	name, cluster, err := splitTunnelID(argv[3])
	if err != nil {
		return nil, err
	}
	q := url.Values{"includePorts": {"true"}, "api-version": {devTunnelsAPIVersion}}
	data, err := restGet(devTunnelsClusterURL(cluster)+"/tunnels/"+url.PathEscape(name)+"?"+q.Encode(), entra)
	if err != nil {
		return nil, err
	}
	target := data
	if p := flagValue(argv, "-p", "--port-number"); p != "" {
		want, err := strconv.Atoi(p)
		if err != nil {
			return nil, fmt.Errorf("invalid port %q", p)
		}
		target = nil
		ports, _ := data["ports"].([]any)
		for _, it := range ports {
			port, _ := it.(map[string]any)
			if n, ok := port["portNumber"].(float64); ok && int(n) == want {
				target = port
				break
			}
		}
		if target == nil {
			return nil, fmt.Errorf("The tunnel or port is not found (404): port %d", want)
		}
	}
	entries, ok := accessEntries(target)
	if !ok {
		return nil, errors.New("tunnel service response is missing accessControl.entries")
	}
	return map[string]any{"accessControlEntries": entries}, nil
}

func runViaREST(argv []string) CLIResult {
	entra, err := currentEntraToken()
	if err != nil {
		return CLIResult{ExitCode: 1, Stderr: err.Error(), Err: err}
	}
	var out map[string]any
	if argv[1] == "list" {
		out, err = restList(argv, entra)
	} else {
		out, err = restAccessList(argv, entra)
	}
	if err != nil {
		return CLIResult{ExitCode: 1, Stderr: err.Error(), Err: err}
	}
	b, _ := json.Marshal(out)
	return CLIResult{Stdout: string(b)}
}
