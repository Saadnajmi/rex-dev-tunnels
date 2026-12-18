package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func withFakeTunnelService(t *testing.T, handler http.HandlerFunc) {
	t.Helper()
	srv := httptest.NewServer(handler)
	origGlobal, origCluster, origHTTP := devTunnelsGlobalURL, devTunnelsClusterURL, devTunnelsHTTP
	t.Cleanup(func() {
		srv.Close()
		devTunnelsGlobalURL, devTunnelsClusterURL, devTunnelsHTTP = origGlobal, origCluster, origHTTP
	})
	devTunnelsGlobalURL = srv.URL
	devTunnelsClusterURL = func(string) string { return srv.URL }
	devTunnelsHTTP = srv.Client()
	withAzTokenSource(t, func() (entraToken, error) {
		return entraToken{value: "entra", expires: time.Now().Add(time.Hour)}, nil
	})
}

func TestRESTListMatchesCLIShape(t *testing.T) {
	withFakeTunnelService(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer entra" || r.URL.Query().Get("labels") != "rex" {
			t.Errorf("unexpected request %s %v", r.URL, r.Header)
		}
		w.Write([]byte(`{"value":[{"clusterId":"usw2","value":[{"tunnelId":"dark","clusterId":"usw2","description":"Dark","status":{"hostConnectionCount":1},"expiration":"2027-01-14T23:27:06Z"}]}]}`))
	})
	r := defaultRunCLI([]string{"devtunnel", "list", "--labels", "rex", "-j"}, time.Second)
	data, err := decodeDevtunnelJSON(r.Stdout, r.Stderr)
	if r.ExitCode != 0 || err != nil {
		t.Fatalf("list failed: %+v %v", r, err)
	}
	tunnels := data["tunnels"].([]any)
	first := tunnels[0].(map[string]any)
	if len(tunnels) != 1 || first["tunnelId"] != "dark.usw2" || first["hostConnections"] != float64(1) || first["description"] != "Dark" {
		t.Fatalf("unexpected list payload %v", data)
	}
}

func TestRESTAccessListFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name, body, port string
		wantErr          bool
		wantEntries      int
	}{
		{"tunnel-owner-only", `{"accessControl":{"entries":[]},"ports":[]}`, "", false, 0},
		{"port-anonymous", `{"accessControl":{"entries":[]},"ports":[{"portNumber":17397,"accessControl":{"entries":[{"type":"Anonymous"}]}}]}`, "17397", false, 1},
		{"missing-acl", `{"ports":[{"portNumber":17397}]}`, "17397", true, 0},
		{"missing-port", `{"accessControl":{"entries":[]},"ports":[]}`, "17397", true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withFakeTunnelService(t, func(w http.ResponseWriter, r *http.Request) {
				if !strings.HasSuffix(r.URL.Path, "/tunnels/dark") {
					t.Errorf("unexpected path %s", r.URL.Path)
				}
				w.Write([]byte(tc.body))
			})
			argv := []string{"devtunnel", "access", "list", "dark.usw2", "-j"}
			if tc.port != "" {
				argv = []string{"devtunnel", "access", "list", "dark.usw2", "-p", tc.port, "-j"}
			}
			r := defaultRunCLI(argv, time.Second)
			if (r.ExitCode != 0) != tc.wantErr {
				t.Fatalf("wantErr=%v got %+v", tc.wantErr, r)
			}
			if tc.wantErr {
				return
			}
			data, _ := decodeDevtunnelJSON(r.Stdout, r.Stderr)
			if got := len(data["accessControlEntries"].([]any)); got != tc.wantEntries {
				t.Fatalf("entries=%d, want %d", got, tc.wantEntries)
			}
		})
	}
}

func TestRESTUnauthorizedLooksLikeAuthError(t *testing.T) {
	withFakeTunnelService(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	})
	r := defaultRunCLI([]string{"devtunnel", "list", "-j"}, time.Second)
	if r.ExitCode == 0 || !looksLikeAuthError(r.Stderr) {
		t.Fatalf("401 must surface as an auth error, got %+v", r)
	}
}
