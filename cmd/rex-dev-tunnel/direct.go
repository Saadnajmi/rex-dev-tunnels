package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	directHostLabel      = "rexd-h-"
	directPortLabel      = "rexd-p-"
	directAddrLabel      = "rexd-a-"
	directGrantLabel     = "rexd-c-"
	directPinChars       = 32
	directGrantTTL       = time.Hour
	directGrantRenew     = 30 * time.Minute
	directPollInterval   = time.Minute
	directOnDemandRetry  = 5 * time.Second
	directDialTimeout    = 3 * time.Second
	maxDirectCandidates  = 6
	directHealthInterval = time.Minute
	directMaxRetry       = 15 * time.Minute
	directClockSkew      = 5 * time.Minute
)

func directEnabled() bool {
	sd, err := stateDir()
	if err != nil {
		return false
	}
	return loadSettings(sd).Direct
}

func cmdDirect(enable, disable bool, overlay *bool) map[string]any {
	sd, err := stateDir()
	if err != nil {
		return map[string]any{"ok": false, "message": err.Error()}
	}
	if enable && disable {
		return map[string]any{"ok": false, "message": "pass only one of --enable or --disable"}
	}
	s := loadSettings(sd)
	changed := enable || disable || overlay != nil
	if enable || disable {
		s.Direct = enable
	}
	if overlay != nil {
		s.DirectOverlay = *overlay
	}
	if changed {
		if err := saveSettings(sd, s); err != nil {
			return map[string]any{"ok": false, "message": err.Error()}
		}
	}
	res := map[string]any{"ok": true, "direct": s.Direct, "overlay": s.DirectOverlay, "addresses": onPremCandidates()}
	if changed {
		res["message"] = "Restart sharing and connections (unshare/share, disconnect/connect) on both machines to apply."
	}
	return res
}

type labelStore interface {
	Labels(tunnelID string) ([]string, error)
	Add(tunnelID, label string) error
	Remove(tunnelID, label string) error
}

type cliLabelStore struct{ bin string }

func (s cliLabelStore) Labels(tunnelID string) ([]string, error) {
	r := runCLI([]string{s.bin, "show", tunnelID, "-j"}, 15*time.Second)
	if r.ExitCode != 0 {
		return nil, fmt.Errorf("read labels for %s: %s", tunnelID, strings.TrimSpace(firstNonEmpty(r.Stderr, r.Stdout)))
	}
	data, err := decodeDevtunnelJSON(r.Stdout, r.Stderr)
	if err != nil {
		return nil, err
	}
	tunnel, _ := data["tunnel"].(map[string]any)
	raw, ok := tunnel["labels"].([]any)
	if !ok {
		return nil, fmt.Errorf("tunnel %s has no labels list", tunnelID)
	}
	labels := make([]string, 0, len(raw))
	for _, l := range raw {
		if s, ok := l.(string); ok {
			labels = append(labels, s)
		}
	}
	return labels, nil
}

func (s cliLabelStore) update(tunnelID, flag, label string) error {
	r := runCLI([]string{s.bin, "update", tunnelID, flag, label, "-j"}, 15*time.Second)
	if r.ExitCode != 0 {
		return fmt.Errorf("update labels on %s: %s", tunnelID, strings.TrimSpace(firstNonEmpty(r.Stderr, r.Stdout)))
	}
	return nil
}

func (s cliLabelStore) Add(tunnelID, label string) error {
	return s.update(tunnelID, "--add-labels", label)
}

func (s cliLabelStore) Remove(tunnelID, label string) error {
	return s.update(tunnelID, "--remove-labels", label)
}

var newLabelStore = func(devtunnelBin string) labelStore { return cliLabelStore{bin: devtunnelBin} }

func newEphemeralCert() (tls.Certificate, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, "", err
	}
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "rex-dev-tunnel-direct"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(7 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	sum := sha256.Sum256(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, hex.EncodeToString(sum[:]), nil
}

func certPin(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func pinLabel(pin string) string {
	if len(pin) < directPinChars {
		return pin
	}
	return pin[:directPinChars]
}

func isOnPremIP(ip net.IP) bool {
	ip4 := ip.To4()
	if ip4 == nil || ip4.IsLoopback() {
		return false
	}
	switch {
	case ip4[0] == 10:
		return true
	case ip4[0] == 172 && ip4[1]&0xf0 == 16:
		return true
	case ip4[0] == 192 && ip4[1] == 168:
		return true
	case ip4[0] == 169 && ip4[1] == 254:
		return true
	}
	return false
}

func isOverlayIP(ip net.IP) bool {
	ip4 := ip.To4()
	return ip4 != nil && ip4[0] == 100 && ip4[1]&0xc0 == 64
}

func directOverlayAllowed() bool {
	sd, err := stateDir()
	if err != nil {
		return false
	}
	return loadSettings(sd).DirectOverlay
}

func allowedDirectAddr(ip net.IP) bool {
	return isOnPremIP(ip) || (isOverlayIP(ip) && directOverlayAllowed())
}

var (
	interfaceAddrs = net.InterfaceAddrs
	isDirectAddr   = allowedDirectAddr
)

func onPremCandidates() []string {
	addrs, err := interfaceAddrs()
	if err != nil {
		return nil
	}
	var out []string
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok || !isDirectAddr(ipNet.IP) {
			continue
		}
		out = append(out, ipNet.IP.To4().String())
	}
	sort.SliceStable(out, func(i, j int) bool { return candidateRank(out[i]) < candidateRank(out[j]) })
	if len(out) > maxDirectCandidates {
		out = out[:maxDirectCandidates]
	}
	return out
}

func candidateRank(ip string) int {
	switch {
	case strings.HasPrefix(ip, "169.254."):
		return 0
	case strings.HasPrefix(ip, "100."):
		return 2
	}
	return 1
}

type directOffer struct {
	PinPrefix string
	Port      int
	Addrs     []string
}

func offerLabels(pin string, port int, addrs []string) []string {
	labels := []string{directHostLabel + pinLabel(pin), directPortLabel + strconv.Itoa(port)}
	for _, a := range addrs {
		labels = append(labels, directAddrLabel+strings.ReplaceAll(a, ".", "-"))
	}
	return labels
}

func parseDirectOffer(labels []string) (directOffer, bool) {
	var o directOffer
	for _, l := range labels {
		switch {
		case strings.HasPrefix(l, directHostLabel):
			o.PinPrefix = strings.TrimPrefix(l, directHostLabel)
		case strings.HasPrefix(l, directPortLabel):
			o.Port, _ = strconv.Atoi(strings.TrimPrefix(l, directPortLabel))
		case strings.HasPrefix(l, directAddrLabel):
			ip := net.ParseIP(strings.ReplaceAll(strings.TrimPrefix(l, directAddrLabel), "-", "."))
			if ip != nil && isDirectAddr(ip) {
				o.Addrs = append(o.Addrs, ip.To4().String())
			}
		}
	}
	if len(o.PinPrefix) != directPinChars || o.Port <= 0 || o.Port > 65535 || len(o.Addrs) == 0 {
		return directOffer{}, false
	}
	return o, true
}

func grantLabelFor(pin string, expires time.Time) string {
	return directGrantLabel + pinLabel(pin) + "-" + strconv.FormatInt(expires.Unix(), 36)
}

func parseGrants(labels []string, now time.Time) (map[string]time.Time, []string) {
	valid := map[string]time.Time{}
	var expired []string
	for _, l := range labels {
		if !strings.HasPrefix(l, directGrantLabel) {
			continue
		}
		rest := strings.TrimPrefix(l, directGrantLabel)
		i := strings.LastIndex(rest, "-")
		if i != directPinChars {
			expired = append(expired, l)
			continue
		}
		secs, err := strconv.ParseInt(rest[i+1:], 36, 64)
		exp := time.Unix(secs, 0)
		if err != nil || !exp.After(now) || exp.Sub(now) > directGrantTTL+directClockSkew {
			expired = append(expired, l)
			continue
		}
		if cur, ok := valid[rest[:i]]; !ok || exp.After(cur) {
			valid[rest[:i]] = exp
		}
	}
	return valid, expired
}

type directHost struct {
	tunnelID string
	store    labelStore
	bridge   *LocalBridge
	logPath  string
	cert     tls.Certificate
	pin      string
	port     int
	offer    []string

	listeners []net.Listener
	stopCh    chan struct{}
	stopOnce  sync.Once
	wg        sync.WaitGroup

	mu          sync.Mutex
	allowed     map[string]time.Time
	lastRefresh time.Time
	conns       map[net.Conn]string
}

func startDirectHost(devtunnelBin, tunnelID, transport, sock, logPath string) (*directHost, error) {
	addrs := onPremCandidates()
	if len(addrs) == 0 {
		return nil, errors.New("no on-premises address to offer for a direct connection")
	}
	cert, pin, err := newEphemeralCert()
	if err != nil {
		return nil, err
	}
	h := &directHost{
		tunnelID: tunnelID,
		store:    newLabelStore(devtunnelBin),
		bridge:   &LocalBridge{TargetTransport: transport, TargetAddr: sock},
		logPath:  logPath,
		cert:     cert,
		pin:      pin,
		stopCh:   make(chan struct{}),
		allowed:  map[string]time.Time{},
		conns:    map[net.Conn]string{},
	}
	var offered []string
	for _, a := range addrs {
		ln, err := net.Listen("tcp4", net.JoinHostPort(a, strconv.Itoa(h.port)))
		if err != nil {
			continue
		}
		if h.port == 0 {
			h.port = ln.Addr().(*net.TCPAddr).Port
		}
		h.listeners = append(h.listeners, ln)
		offered = append(offered, a)
	}
	if len(h.listeners) == 0 {
		return nil, errors.New("could not listen on any on-premises address")
	}
	h.offer = offerLabels(pin, h.port, offered)
	for _, l := range h.offer {
		if err := h.store.Add(tunnelID, l); err != nil {
			h.Stop()
			return nil, err
		}
	}
	h.refresh()
	for _, ln := range h.listeners {
		h.wg.Add(1)
		go h.acceptLoop(ln)
	}
	h.wg.Add(1)
	go h.pollLoop()
	appendBoundedLog(logPath, fmt.Sprintf("direct path listening on %v port %d (pin %s)", offered, h.port, pinLabel(pin)))
	return h, nil
}

func (h *directHost) refresh() {
	labels, err := h.store.Labels(h.tunnelID)
	now := time.Now()
	h.mu.Lock()
	h.lastRefresh = now
	if err != nil {
		h.allowed = map[string]time.Time{}
	} else {
		h.allowed, _ = parseGrants(labels, now)
	}
	var revoke []net.Conn
	for c, pin := range h.conns {
		if exp, ok := h.allowed[pin]; !ok || !exp.After(now) {
			revoke = append(revoke, c)
		}
	}
	h.mu.Unlock()
	if err != nil {
		appendBoundedLog(h.logPath, "direct path: could not verify grants, closing direct connections: "+err.Error())
	}
	for _, c := range revoke {
		_ = c.Close()
	}
	if err == nil {
		_, expired := parseGrants(labels, now)
		for _, l := range expired {
			_ = h.store.Remove(h.tunnelID, l)
		}
	}
}

func (h *directHost) granted(pinPrefix string) bool {
	h.mu.Lock()
	exp, ok := h.allowed[pinPrefix]
	stale := time.Since(h.lastRefresh) > directOnDemandRetry
	h.mu.Unlock()
	if ok && exp.After(time.Now()) {
		return true
	}
	if !stale {
		return false
	}
	h.refresh()
	h.mu.Lock()
	exp, ok = h.allowed[pinPrefix]
	h.mu.Unlock()
	return ok && exp.After(time.Now())
}

func (h *directHost) pollLoop() {
	defer h.wg.Done()
	t := time.NewTicker(directPollInterval)
	defer t.Stop()
	for {
		select {
		case <-h.stopCh:
			return
		case <-t.C:
			h.refresh()
		}
	}
}

func (h *directHost) tlsConfig() *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{h.cert},
		MinVersion:   tls.VersionTLS13,
		ClientAuth:   tls.RequireAnyClientCert,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("no client certificate")
			}
			if !h.granted(pinLabel(certPin(raw[0]))) {
				return errors.New("client certificate is not granted on the tunnel")
			}
			return nil
		},
	}
}

func (h *directHost) acceptLoop(ln net.Listener) {
	defer h.wg.Done()
	cfg := h.tlsConfig()
	for {
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			conn := tls.Server(raw, cfg)
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			if err := conn.Handshake(); err != nil {
				_ = conn.Close()
				return
			}
			_ = conn.SetDeadline(time.Time{})
			state := conn.ConnectionState()
			pin := pinLabel(certPin(state.PeerCertificates[0].Raw))
			h.mu.Lock()
			select {
			case <-h.stopCh:
				h.mu.Unlock()
				_ = conn.Close()
				return
			default:
			}
			h.conns[conn] = pin
			h.mu.Unlock()
			defer func() {
				h.mu.Lock()
				delete(h.conns, conn)
				h.mu.Unlock()
			}()
			h.bridge.handleConn(conn)
		}()
	}
}

func (h *directHost) Stop() {
	h.stopOnce.Do(func() {
		close(h.stopCh)
		for _, ln := range h.listeners {
			_ = ln.Close()
		}
		h.mu.Lock()
		for c := range h.conns {
			_ = c.Close()
		}
		h.mu.Unlock()
		for _, l := range h.offer {
			_ = h.store.Remove(h.tunnelID, l)
		}
	})
	h.wg.Wait()
}

type directClient struct {
	devtunnelBin string
	rexBin       string
	tunnelID     string
	logPath      string
	store        labelStore
	cert         tls.Certificate
	pin          string

	current func() ClientEntry
	update  func(func(*ClientEntry))

	grant     string
	proxy     net.Listener
	endpoint  string
	addr      string
	lastGrant time.Time
	offerPin  string
	retryAt   time.Time
	delay     time.Duration
	lastState string
}

func dialDirect(addr, pinPrefix string, cert tls.Certificate) (net.Conn, error) {
	cfg := &tls.Config{
		Certificates:       []tls.Certificate{cert},
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 || pinLabel(certPin(raw[0])) != pinPrefix {
				return errors.New("direct host certificate does not match the pin published on the tunnel")
			}
			return nil
		},
	}
	d := &net.Dialer{Timeout: directDialTimeout}
	conn, err := tls.DialWithDialer(d, "tcp4", addr, cfg)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

func (c *directClient) renewGrant() error {
	label := grantLabelFor(c.pin, time.Now().Add(directGrantTTL))
	if err := c.store.Add(c.tunnelID, label); err != nil {
		return err
	}
	if c.grant != "" && c.grant != label {
		_ = c.store.Remove(c.tunnelID, c.grant)
	}
	c.grant = label
	return nil
}

func (c *directClient) startProxy(offer directOffer) error {
	var target string
	var lastErr error
	for _, a := range offer.Addrs {
		addr := net.JoinHostPort(a, strconv.Itoa(offer.Port))
		conn, err := dialDirect(addr, offer.PinPrefix, c.cert)
		if err != nil {
			lastErr = err
			continue
		}
		_ = conn.Close()
		target = addr
		break
	}
	if target == "" {
		if lastErr == nil {
			lastErr = errors.New("no direct address answered")
		}
		return lastErr
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	pinPrefix, cert := offer.PinPrefix, c.cert
	go func() {
		for {
			local, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer local.Close()
				remote, err := dialDirect(target, pinPrefix, cert)
				if err != nil {
					return
				}
				defer remote.Close()
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(remote, local); done <- struct{}{} }()
				go func() { _, _ = io.Copy(local, remote); done <- struct{}{} }()
				<-done
			}()
		}
	}()
	c.proxy = ln
	c.addr = target
	c.endpoint = fmt.Sprintf("http://127.0.0.1:%d", ln.Addr().(*net.TCPAddr).Port)
	return nil
}

func (c *directClient) stopProxy() {
	if c.proxy != nil {
		_ = c.proxy.Close()
		c.proxy = nil
	}
}

func runDirectClient(stop <-chan struct{}, devtunnelBin, rexBin, tunnelID, logPath string, current func() ClientEntry, update func(func(*ClientEntry))) {
	cert, pin, err := newEphemeralCert()
	if err != nil {
		appendBoundedLog(logPath, "direct path disabled: "+err.Error())
		return
	}
	c := &directClient{
		devtunnelBin: devtunnelBin, rexBin: rexBin, tunnelID: tunnelID, logPath: logPath,
		store: newLabelStore(devtunnelBin), cert: cert, pin: pin,
		current: current, update: update, delay: directHealthInterval,
	}
	defer func() {
		c.fallBack("connector stopping")
		c.dropGrant()
	}()
	tick := time.NewTicker(directHealthInterval)
	defer tick.Stop()
	for {
		if entry := current(); entry.HostID != "" && entry.Endpoint != "" {
			c.step(entry)
		}
		select {
		case <-stop:
			return
		case <-tick.C:
		}
	}
}

func (c *directClient) logState(state, detail string) {
	if state != c.lastState {
		appendBoundedLog(c.logPath, "direct path "+detail)
		c.lastState = state
	}
}

func (c *directClient) later() {
	c.retryAt = time.Now().Add(c.delay)
	c.delay = minDuration(c.delay*2, directMaxRetry)
}

func (c *directClient) dropGrant() {
	if c.grant != "" {
		_ = c.store.Remove(c.tunnelID, c.grant)
		c.grant = ""
	}
}

func (c *directClient) fallBack(reason string) {
	if c.proxy == nil {
		return
	}
	old := c.endpoint
	c.stopProxy()
	entry := c.current()
	_ = setDirectEndpoint(c.rexBin, entry.HostID, entry.Endpoint, "", old)
	c.update(func(e *ClientEntry) { e.DirectEndpoint = ""; e.DirectAddr = "" })
	c.logState("closed", "closed, using the Dev Tunnel: "+reason)
	c.retryAt = time.Time{}
}

func (c *directClient) step(entry ClientEntry) {
	if _, err := checkDevicePolicy(c.rexBin); err != nil {
		c.fallBack("device policy: " + err.Error())
		c.dropGrant()
		c.logState("policy", "paused by device policy: "+err.Error())
		return
	}
	if c.proxy != nil {
		if time.Since(c.lastGrant) >= directGrantRenew {
			labels, err := c.store.Labels(c.tunnelID)
			if err != nil {
				c.fallBack("could not read the tunnel with Entra: " + err.Error())
				return
			}
			if offer, ok := parseDirectOffer(labels); !ok || offer.PinPrefix != c.offerPin {
				c.fallBack("the host stopped or changed its direct offer")
				return
			}
			if err := c.renewGrant(); err != nil {
				c.fallBack("could not renew the direct grant with Entra: " + err.Error())
				return
			}
			c.lastGrant = time.Now()
		}
		if _, err := verifyRexDestinationWithin(c.rexBin, c.proxy.Addr().(*net.TCPAddr).Port, entry.HostID, 3*time.Second); err != nil {
			c.fallBack(err.Error())
		}
		return
	}
	if time.Now().Before(c.retryAt) {
		return
	}
	labels, err := c.store.Labels(c.tunnelID)
	if err != nil {
		c.logState("unreadable", "unavailable: could not read the tunnel: "+err.Error())
		c.later()
		return
	}
	offer, ok := parseDirectOffer(labels)
	if !ok {
		c.dropGrant()
		c.logState("no-offer", "unavailable: the host is not offering one")
		c.later()
		return
	}
	if c.grant == "" || time.Since(c.lastGrant) >= directGrantRenew {
		if err := c.renewGrant(); err != nil {
			c.logState("no-grant", "unavailable: could not add the direct grant with Entra: "+err.Error())
			c.later()
			return
		}
		c.lastGrant = time.Now()
	}
	if err := c.startProxy(offer); err != nil {
		c.logState("unreachable", "unavailable: "+err.Error())
		c.later()
		return
	}
	port := c.proxy.Addr().(*net.TCPAddr).Port
	if _, err := verifyRexDestinationWithin(c.rexBin, port, entry.HostID, 5*time.Second); err != nil {
		c.stopProxy()
		c.logState("rejected", "rejected: "+err.Error())
		c.later()
		return
	}
	if err := setDirectEndpoint(c.rexBin, entry.HostID, entry.Endpoint, c.endpoint, ""); err != nil {
		appendBoundedLog(c.logPath, "direct path: "+err.Error())
	}
	c.offerPin = offer.PinPrefix
	c.delay = directHealthInterval
	endpoint, addr := c.endpoint, c.addr
	c.update(func(e *ClientEntry) { e.DirectEndpoint = endpoint; e.DirectAddr = addr })
	c.logState("up", fmt.Sprintf("up: %s -> %s", endpoint, addr))
}

func setDirectEndpoint(rexBin, hostID, tunnelEndpoint, directEndpoint, oldDirect string) error {
	if hostID == "" || tunnelEndpoint == "" {
		return nil
	}
	argv := []string{rexBin, "--autostart=false", "--timeout", "2s", "api", "call", "hosts.list"}
	r := runCLI(argv, 3*time.Second)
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
		if host["host_id"] != hostID {
			continue
		}
		endpoints, _ := host["endpoints"].([]any)
		hasTunnel := false
		for _, e := range endpoints {
			if e == tunnelEndpoint {
				hasTunnel = true
			}
		}
		if !hasTunnel {
			continue
		}
		next := []any{}
		if directEndpoint != "" {
			next = append(next, directEndpoint)
		}
		for _, e := range endpoints {
			if e == directEndpoint || (oldDirect != "" && e == oldDirect) {
				continue
			}
			next = append(next, e)
		}
		host["endpoints"] = next
		payload, err := json.Marshal(map[string]any{"host": host})
		if err != nil {
			return err
		}
		put := append(append([]string{}, argv[:6]...), "hosts.put", string(payload))
		if r := runCLI(put, 3*time.Second); r.ExitCode != 0 {
			return fmt.Errorf("update saved Rex host endpoints: %s", strings.TrimSpace(firstNonEmpty(r.Stderr, r.Stdout)))
		}
	}
	return nil
}
