package main

import (
	"reflect"
	"testing"
	"time"
)

func TestPendingRestoresSkipsStoppedAndSupervised(t *testing.T) {
	supervising := func(pid int) bool { return pid == 100 || pid == 200 }
	host := HostState{TunnelID: "host.tunnel", Name: "studio", Restore: true, PID: 42}
	clients := map[string]*ClientEntry{
		"z.tunnel": {TunnelID: "z.tunnel", Name: "work", HostID: "z-host", Restore: true, PID: 7},
		"a.tunnel": {TunnelID: "a.tunnel", Name: "mini", HostID: "a-host", Restore: true},
		"live":     {TunnelID: "live", Restore: true, Running: true, PID: 200},
		"stopped":  {TunnelID: "stopped", Restore: false, PID: 9},
		"nil":      nil,
	}
	want := []restoreTarget{
		{Share: true, TunnelID: "host.tunnel", Name: "studio"},
		{TunnelID: "a.tunnel", Name: "mini", HostID: "a-host"},
		{TunnelID: "z.tunnel", Name: "work", HostID: "z-host"},
	}
	if got := pendingRestores(host, clients, supervising); !reflect.DeepEqual(got, want) {
		t.Fatalf("pendingRestores = %#v, want %#v", got, want)
	}

	host.PID = 100
	if got := pendingRestores(host, nil, supervising); len(got) != 0 {
		t.Fatalf("a supervised share should not be restored, got %#v", got)
	}
	if got := pendingRestores(HostState{Restore: true}, nil, supervising); len(got) != 0 {
		t.Fatalf("a share without a tunnel should not be restored, got %#v", got)
	}
}

func TestStoppingClearsRestore(t *testing.T) {
	sd := t.TempDir()
	t.Setenv("REX_DEVTUNNEL_STATE_DIR", sd)
	if err := saveHostState(sd, HostState{TunnelID: "host.tunnel", Restore: true}); err != nil {
		t.Fatal(err)
	}
	if err := saveClientsState(sd, map[string]*ClientEntry{
		"mini.tunnel": {TunnelID: "mini.tunnel", Restore: true},
		"work.tunnel": {TunnelID: "work.tunnel", Restore: true},
	}); err != nil {
		t.Fatal(err)
	}

	cmdUnshare("devtunnel", false)
	cmdDisconnect("mini.tunnel", false, false)

	if loadHostState(sd).Restore {
		t.Fatal("unshare should stop the share from coming back")
	}
	clients := loadClientsState(sd)
	if clients["mini.tunnel"].Restore {
		t.Fatal("disconnect should stop the connection from coming back")
	}
	if !clients["work.tunnel"].Restore {
		t.Fatal("disconnect should leave other connections alone")
	}
	if got := pendingRestores(loadHostState(sd), clients, func(int) bool { return false }); len(got) != 1 || got[0].TunnelID != "work.tunnel" {
		t.Fatalf("pendingRestores after stop = %#v", got)
	}
}

func TestRestoreDoesNotUndoAStopThatLandsFirst(t *testing.T) {
	sd := t.TempDir()
	t.Setenv("REX_DEVTUNNEL_STATE_DIR", sd)
	orig := runCLI
	t.Cleanup(func() { runCLI = orig })
	runCLI = func(argv []string, _ time.Duration) CLIResult {
		switch {
		case len(argv) > 1 && argv[1] == "user":
			return CLIResult{Stdout: "Logged in as test@example.com using Microsoft."}
		case len(argv) > 2 && argv[1] == "server" && argv[2] == "device-policy":
			return CLIResult{Stdout: `{"allow_remote_access":true}`}
		}
		t.Fatalf("restore should stop before %v", argv)
		return CLIResult{}
	}

	// The user stopped sharing after the restore loop picked the share.
	if err := saveHostState(sd, HostState{TunnelID: "host.tunnel", Port: 17397}); err != nil {
		t.Fatal(err)
	}
	if res := shareTunnel("devtunnel", "rex", "/tmp/rex.sock", "unix", "", nil, nil, defaultExpiration, time.Second, "host.tunnel"); res["error"] != errNotRestoring {
		t.Fatalf("stopped share was restarted: %v", res)
	}
	// unshare --delete-tunnel cleared the tunnel, so restoring must not create a new one.
	if err := saveHostState(sd, HostState{Restore: true}); err != nil {
		t.Fatal(err)
	}
	if res := shareTunnel("devtunnel", "rex", "/tmp/rex.sock", "unix", "", nil, nil, defaultExpiration, time.Second, "host.tunnel"); res["error"] != errNotRestoring {
		t.Fatalf("deleted share was recreated: %v", res)
	}

	if err := saveClientsState(sd, map[string]*ClientEntry{"mini.tunnel": {TunnelID: "mini.tunnel"}}); err != nil {
		t.Fatal(err)
	}
	if res := connectTunnel("devtunnel", "rex", "mini.tunnel", "Mini", "mini", 0, time.Second, true); res["error"] != errNotRestoring {
		t.Fatalf("disconnected connection was restarted: %v", res)
	}
	if res := connectTunnel("devtunnel", "rex", "gone.tunnel", "Gone", "gone", 0, time.Second, true); res["error"] != errNotRestoring {
		t.Fatalf("forgotten connection was restarted: %v", res)
	}
	if _, ok := loadClientsState(sd)["gone.tunnel"]; ok {
		t.Fatal("restore recreated a forgotten connection")
	}
}
