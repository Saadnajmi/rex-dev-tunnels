package main

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func withAzTokenSource(t *testing.T, fetch func() (entraToken, error)) *int {
	t.Helper()
	calls := 0
	origFetch, origOverride, origRun := fetchEntraToken, tokenSourceOverride, runCLI
	t.Cleanup(func() {
		fetchEntraToken, tokenSourceOverride, runCLI = origFetch, origOverride, origRun
		entraCache = entraToken{}
	})
	entraCache = entraToken{}
	tokenSourceOverride = tokenSourceAz
	fetchEntraToken = func() (entraToken, error) {
		calls++
		return fetch()
	}
	return &calls
}

func TestAuthSettingsRoundTrip(t *testing.T) {
	t.Setenv("REX_DEVTUNNEL_STATE_DIR", t.TempDir())
	if got := activeTokenSource(); got != tokenSourceDevtunnel {
		t.Fatalf("default token source = %q", got)
	}
	if res := cmdAuth("bogus"); res["ok"] == true {
		t.Fatalf("unknown token source must be rejected: %v", res)
	}
	orig := fetchEntraToken
	t.Cleanup(func() { fetchEntraToken = orig; entraCache = entraToken{} })
	fetchEntraToken = func() (entraToken, error) { return entraToken{}, errors.New(azTokenMissingLoginGuidance) }
	res := cmdAuth("AZ")
	if res["ok"] != true || res["token_source"] != tokenSourceAz || res["authenticated"] != false {
		t.Fatalf("unexpected auth result %v", res)
	}
	if got := activeTokenSource(); got != tokenSourceAz {
		t.Fatalf("persisted token source = %q", got)
	}
}

func TestApplyTokenSourceAddsEntraTokenOnStdin(t *testing.T) {
	calls := withAzTokenSource(t, func() (entraToken, error) {
		return entraToken{value: "entra-secret", expires: time.Now().Add(time.Hour)}, nil
	})

	argv, stdin, err := applyTokenSource([]string{"/opt/homebrew/bin/devtunnel", "show", "abc.usw2", "-j"})
	if err != nil || strings.Join(argv, " ") != "/opt/homebrew/bin/devtunnel show abc.usw2 -j -t -" || stdin != "entra-secret\n" {
		t.Fatalf("got argv=%v stdin=%q err=%v", argv, stdin, err)
	}
	for _, unchanged := range [][]string{
		{"devtunnel", "user", "show"},
		{"rex", "whoami", "--json"},
		{"devtunnel", "host", "abc.usw2", "-t", "-"},
	} {
		got, in, err := applyTokenSource(unchanged)
		if err != nil || strings.Join(got, " ") != strings.Join(unchanged, " ") || in != "" {
			t.Fatalf("%v must be unchanged, got %v %q %v", unchanged, got, in, err)
		}
	}
	if _, _, err := applyTokenSource([]string{"devtunnel", "list", "-j"}); err != nil {
		t.Fatal(err)
	}
	if *calls != 1 {
		t.Fatalf("entra token should be cached, fetched %d times", *calls)
	}
	if strings.Contains(strings.Join(argv, " "), "entra-secret") {
		t.Fatal("token must never appear in argv")
	}
}

func TestEntraTokenRefreshesNearExpiry(t *testing.T) {
	calls := withAzTokenSource(t, func() (entraToken, error) {
		return entraToken{value: "short", expires: time.Now().Add(time.Minute)}, nil
	})
	for i := 0; i < 2; i++ {
		if _, err := currentEntraToken(); err != nil {
			t.Fatal(err)
		}
	}
	if *calls != 2 {
		t.Fatalf("token inside the refresh margin must be re-fetched, fetched %d times", *calls)
	}
}

func TestAzFailureSurfacesAsAuthError(t *testing.T) {
	withAzTokenSource(t, func() (entraToken, error) {
		return entraToken{}, errors.New(azTokenMissingLoginGuidance + " (AADSTS50173)")
	})
	r := defaultRunCLI([]string{"devtunnel", "show", "abc.usw2", "-j"}, time.Second)
	if r.ExitCode == 0 || !looksLikeAuthError(r.Stderr) {
		t.Fatalf("az failure must look like an auth error, got %+v", r)
	}
}

func TestChildTokenArgsMintsScopedTunnelToken(t *testing.T) {
	withAzTokenSource(t, func() (entraToken, error) {
		return entraToken{value: "entra", expires: time.Now().Add(time.Hour)}, nil
	})
	runCLI = func(argv []string, _ time.Duration) CLIResult {
		if strings.Join(argv, " ") != "devtunnel token abc.usw2 --scopes host -j" {
			t.Fatalf("unexpected mint argv %v", argv)
		}
		return CLIResult{Stdout: `{"tunneldId":"abc.usw2","scope":"host","token":"host-token"}`}
	}
	argv, stdin, err := childTokenArgs("devtunnel", "abc.usw2", "host", buildHostArgv("devtunnel", "abc.usw2"))
	if err != nil || strings.Join(argv, " ") != "devtunnel host abc.usw2 -t -" || stdin != "host-token\n" {
		t.Fatalf("got argv=%v stdin=%q err=%v", argv, stdin, err)
	}

	tokenSourceOverride = tokenSourceDevtunnel
	argv, stdin, err = childTokenArgs("devtunnel", "abc.usw2", "host", buildHostArgv("devtunnel", "abc.usw2"))
	if err != nil || strings.Join(argv, " ") != "devtunnel host abc.usw2" || stdin != "" {
		t.Fatalf("devtunnel token source must leave argv alone, got %v %q %v", argv, stdin, err)
	}
}

func TestSignInGuidanceFollowsTokenSource(t *testing.T) {
	orig := tokenSourceOverride
	t.Cleanup(func() { tokenSourceOverride = orig })

	tokenSourceOverride = tokenSourceDevtunnel
	res := authRequired("/opt/homebrew/bin/devtunnel", "Sign in with Microsoft ("+signInHint()+") first.")
	if cmd := res["sign_in"].([]string); strings.Join(cmd, " ") != "/opt/homebrew/bin/devtunnel user login -e" || !strings.Contains(res["message"].(string), "devtunnel user login -e") {
		t.Fatalf("devtunnel source should point at devtunnel sign-in, got %v", res)
	}

	tokenSourceOverride = tokenSourceAz
	res = authRequired("/opt/homebrew/bin/devtunnel", "Sign in with Microsoft ("+signInHint()+") first.")
	cmd := res["sign_in"].([]string)
	base := strings.TrimSuffix(strings.ToLower(filepath.Base(cmd[0])), ".cmd")
	if len(cmd) != 2 || cmd[1] != "login" || base != "az" || !strings.Contains(res["message"].(string), "az login") {
		t.Fatalf("az source should point at az login, got %v", res)
	}
}
