package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

type memLabelStore struct {
	mu     sync.Mutex
	labels []string
	fail   bool
}

func (m *memLabelStore) Labels(string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail {
		return nil, errLabelStoreDown
	}
	return append([]string{}, m.labels...), nil
}

func (m *memLabelStore) Add(_ string, l string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.labels = append(m.labels, l)
	return nil
}

func (m *memLabelStore) Remove(_ string, l string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := m.labels[:0]
	for _, x := range m.labels {
		if x != l {
			out = append(out, x)
		}
	}
	m.labels = out
	return nil
}

func (m *memLabelStore) has(prefix string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, x := range m.labels {
		if strings.HasPrefix(x, prefix) {
			return true
		}
	}
	return false
}

var errLabelStoreDown = errors.New("tunnel service unavailable")

var devTunnelLabelRe = regexp.MustCompile(`^[\w\-=]{1,50}$`)

func TestDirectLabelsRoundTripAndFitDevTunnelRules(t *testing.T) {
	pin := strings.Repeat("ab", 32)
	labels := offerLabels(pin, 54321, []string{"10.12.144.201", "169.254.25.101"})
	labels = append(labels, grantLabelFor(pin, time.Now().Add(directGrantTTL)))
	for _, l := range labels {
		if !devTunnelLabelRe.MatchString(l) {
			t.Fatalf("label %q breaks the Dev Tunnels label rules", l)
		}
	}
	offer, ok := parseDirectOffer(append(labels, "rex", "rexd-a-8-8-8-8"))
	if !ok || offer.PinPrefix != pin[:32] || offer.Port != 54321 || strings.Join(offer.Addrs, ",") != "10.12.144.201,169.254.25.101" {
		t.Fatalf("unexpected offer %+v (public addresses must be dropped)", offer)
	}
	if _, ok := parseDirectOffer([]string{"rex", directPortLabel + "1"}); ok {
		t.Fatal("an offer without a pin or addresses must be rejected")
	}
}

func TestParseGrantsRejectsExpiredMalformedAndOverlongGrants(t *testing.T) {
	now := time.Now()
	pin := strings.Repeat("cd", 32)
	valid, expired := parseGrants([]string{
		"rex",
		grantLabelFor(pin, now.Add(30*time.Minute)),
		grantLabelFor(strings.Repeat("01", 32), now.Add(-time.Minute)),
		grantLabelFor(strings.Repeat("02", 32), now.Add(30*24*time.Hour)),
		directGrantLabel + "short-zz",
	}, now)
	if len(valid) != 1 || valid[pin[:32]].IsZero() {
		t.Fatalf("expected exactly one valid grant, got %v", valid)
	}
	if len(expired) != 3 {
		t.Fatalf("expected 3 expired or malformed grants, got %v", expired)
	}
}

func TestIsOnPremIP(t *testing.T) {
	for ip, want := range map[string]bool{
		"10.1.2.3": true, "172.16.0.1": true, "172.31.255.1": true, "172.32.0.1": false,
		"192.168.1.1": true, "169.254.25.101": true, "100.81.55.69": false, "100.128.0.1": false,
		"8.8.8.8": false, "127.0.0.1": false, "::1": false,
	} {
		if got := isOnPremIP(net.ParseIP(ip)); got != want {
			t.Errorf("isOnPremIP(%s) = %v, want %v", ip, got, want)
		}
	}
}

func TestOverlayAddressesNeedOptIn(t *testing.T) {
	t.Setenv("REX_DEVTUNNEL_STATE_DIR", t.TempDir())
	ip := net.ParseIP("100.81.55.69")
	if allowedDirectAddr(ip) {
		t.Fatal("overlay addresses must be off by default")
	}
	on := true
	if res := cmdDirect(true, false, &on); res["ok"] != true || res["overlay"] != true {
		t.Fatalf("unexpected direct result %v", res)
	}
	if !allowedDirectAddr(ip) || !allowedDirectAddr(net.ParseIP("10.1.2.3")) || allowedDirectAddr(net.ParseIP("8.8.8.8")) {
		t.Fatal("overlay opt-in must allow 100.64.0.0/10 and still reject public addresses")
	}
}

func startEchoUnixServer(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "rdt")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "rex.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				sc := bufio.NewScanner(c)
				for sc.Scan() {
					_, _ = c.Write([]byte("echo:" + sc.Text() + "\n"))
				}
			}()
		}
	}()
	return sock
}

func roundTrip(conn net.Conn, msg string) (string, error) {
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte(msg + "\n")); err != nil {
		return "", err
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	return strings.TrimSpace(line), err
}

func TestDirectHostRequiresLiveGrant(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a Unix socket as the Rex target")
	}
	store := &memLabelStore{labels: []string{"rex"}}
	origStore, origAddrs, origAllow := newLabelStore, interfaceAddrs, isDirectAddr
	t.Cleanup(func() { newLabelStore, interfaceAddrs, isDirectAddr = origStore, origAddrs, origAllow })
	newLabelStore = func(string) labelStore { return store }
	interfaceAddrs = func() ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: net.IPv4(127, 0, 0, 1), Mask: net.CIDRMask(8, 32)}}, nil
	}
	isDirectAddr = func(ip net.IP) bool { return ip.IsLoopback() }

	h, err := startDirectHost("devtunnel", "t.usw2", "unix", startEchoUnixServer(t), filepath.Join(t.TempDir(), "share.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer h.Stop()
	labels, _ := store.Labels("")
	offer, ok := parseDirectOffer(labels)
	if !ok {
		t.Fatalf("host did not publish an offer: %v", labels)
	}
	addr := net.JoinHostPort(offer.Addrs[0], itoa(offer.Port))
	cert, pin, _ := newEphemeralCert()

	if conn, err := dialDirect(addr, offer.PinPrefix, cert); err == nil {
		if _, err := roundTrip(conn, "hi"); err == nil {
			t.Fatal("a client without a grant must not reach Rex")
		}
		conn.Close()
	}

	_ = store.Add("", grantLabelFor(pin, time.Now().Add(directGrantTTL)))
	h.mu.Lock()
	h.lastRefresh = time.Time{}
	h.mu.Unlock()
	conn, err := dialDirect(addr, offer.PinPrefix, cert)
	if err != nil {
		t.Fatalf("granted client could not connect: %v", err)
	}
	defer conn.Close()
	if got, err := roundTrip(conn, "hi"); err != nil || got != "echo:hi" {
		t.Fatalf("granted client round trip = %q, %v", got, err)
	}

	if _, err := dialDirect(addr, strings.Repeat("0", directPinChars), cert); err == nil {
		t.Fatal("client must reject a host whose certificate doesn't match the published pin")
	}

	store.mu.Lock()
	store.fail = true
	store.mu.Unlock()
	h.refresh()
	if _, err := roundTrip(conn, "again"); err == nil {
		t.Fatal("direct connections must close when grants can't be verified")
	}
}

func TestDirectHostRemovesOfferOnStop(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a Unix socket as the Rex target")
	}
	store := &memLabelStore{labels: []string{"rex", grantLabelFor(strings.Repeat("ef", 32), time.Now().Add(-time.Minute))}}
	origStore, origAddrs, origAllow := newLabelStore, interfaceAddrs, isDirectAddr
	t.Cleanup(func() { newLabelStore, interfaceAddrs, isDirectAddr = origStore, origAddrs, origAllow })
	newLabelStore = func(string) labelStore { return store }
	interfaceAddrs = func() ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: net.IPv4(127, 0, 0, 1), Mask: net.CIDRMask(8, 32)}}, nil
	}
	isDirectAddr = func(ip net.IP) bool { return ip.IsLoopback() }
	h, err := startDirectHost("devtunnel", "t.usw2", "unix", startEchoUnixServer(t), filepath.Join(t.TempDir(), "share.log"))
	if err != nil {
		t.Fatal(err)
	}
	if store.has(directGrantLabel) {
		t.Fatal("expired grants must be cleaned up")
	}
	h.Stop()
	if store.has(directHostLabel) || store.has(directPortLabel) || store.has(directAddrLabel) {
		labels, _ := store.Labels("")
		t.Fatalf("offer labels must be removed on stop, got %v", labels)
	}
}

func TestSetDirectEndpointOrdersDirectFirstAndRemovesIt(t *testing.T) {
	orig := runCLI
	t.Cleanup(func() { runCLI = orig })
	endpoints := []any{"http://127.0.0.1:17398", "https://other"}
	runCLI = func(argv []string, _ time.Duration) CLIResult {
		if argv[6] == "hosts.list" {
			b, _ := json.Marshal(map[string]any{"hosts": []any{
				map[string]any{"id": "h1", "host_id": "dark", "endpoints": endpoints},
				map[string]any{"id": "h2", "host_id": "dark", "endpoints": []any{"https://manual"}},
			}})
			return CLIResult{Stdout: string(b)}
		}
		var req struct {
			Host struct {
				ID        string `json:"id"`
				Endpoints []any  `json:"endpoints"`
			} `json:"host"`
		}
		if err := json.Unmarshal([]byte(argv[7]), &req); err != nil || req.Host.ID != "h1" {
			t.Fatalf("unexpected hosts.put %v (%v)", argv, err)
		}
		endpoints = req.Host.Endpoints
		return CLIResult{}
	}
	if err := setDirectEndpoint("rex", "dark", "http://127.0.0.1:17398", "http://127.0.0.1:40001", ""); err != nil {
		t.Fatal(err)
	}
	if got := endpoints; len(got) != 3 || got[0] != "http://127.0.0.1:40001" || got[1] != "http://127.0.0.1:17398" {
		t.Fatalf("direct endpoint must come first, got %v", got)
	}
	if err := setDirectEndpoint("rex", "dark", "http://127.0.0.1:17398", "", "http://127.0.0.1:40001"); err != nil {
		t.Fatal(err)
	}
	if got := endpoints; len(got) != 2 || got[0] != "http://127.0.0.1:17398" {
		t.Fatalf("falling back must remove the direct endpoint, got %v", got)
	}
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func TestDirectClientBacksOffQuietlyAndKeepsNoGrantWithoutOffer(t *testing.T) {
	t.Setenv("REX_DEVTUNNEL_STATE_DIR", t.TempDir())
	origRun := runCLI
	t.Cleanup(func() { runCLI = origRun })
	runCLI = func(argv []string, _ time.Duration) CLIResult {
		return CLIResult{ExitCode: 2, Stderr: "Error: unknown flag: --json\n\nUsage:\n  rex server [command] [flags]\n"}
	}
	store := &memLabelStore{labels: []string{"rex"}}
	logPath := filepath.Join(t.TempDir(), "connect.log")
	c := &directClient{
		rexBin: "rex", tunnelID: "t.usw2", logPath: logPath, store: store, pin: strings.Repeat("ab", 32),
		current: func() ClientEntry { return ClientEntry{HostID: "h", Endpoint: "http://127.0.0.1:1"} },
		update:  func(func(*ClientEntry)) {}, delay: directHealthInterval,
		grant: grantLabelFor(strings.Repeat("ab", 32), time.Now().Add(time.Hour)),
	}
	_ = store.Add("", c.grant)
	entry := c.current()
	for i := 0; i < 4; i++ {
		c.retryAt = time.Time{}
		c.step(entry)
	}
	if store.has(directGrantLabel) || c.grant != "" {
		t.Fatal("the client must not keep a grant while the host offers no direct path")
	}
	if c.delay != directMaxRetry {
		t.Fatalf("after four misses the retry delay should reach %s, got %s", directMaxRetry, c.delay)
	}
	raw, _ := os.ReadFile(logPath)
	if n := strings.Count(string(raw), "not offering"); n != 1 {
		t.Fatalf("an unchanged state must be logged once, got %d lines:\n%s", n, raw)
	}
}
