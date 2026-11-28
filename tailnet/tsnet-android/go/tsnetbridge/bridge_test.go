package tsnetbridge

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/key"
)

// ---------- log redaction ----------

func TestRedact(t *testing.T) {
	cases := []struct{ in, want string }{
		{"login key hskey-auth-AbC123-xYz used", "login key hskey-auth-*** used"},
		{"url http://admin:secretpw@headscale:8080/ts2021", "url http://***:***@headscale:8080/ts2021"},
		{"nodekey 0123abcd0123abcd0123abcd0123abcd0123abcd", "nodekey 0123ab***"},
		{"plain log line stays", "plain log line stays"},
		{"short hex beef not masked", "short hex beef not masked"},
	}
	for _, c := range cases {
		if got := redact(c.in, ""); got != c.want {
			t.Errorf("redact(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	// Empty extraKey must not corrupt the line (regression: strings.ReplaceAll
	// with an empty pattern inserts separators between every character).
	if got := redact("empty extraKey leaves words intact", ""); got != "empty extraKey leaves words intact" {
		t.Errorf("empty extraKey corrupted: %q", got)
	}
	// Non-empty extraKey masks the configured key verbatim (belt and braces).
	if got := redact("auth via custom-key-xyz now", "custom-key-xyz"); got != "auth via *** now" {
		t.Errorf("redact with extraKey = %q, want %q", got, "auth via *** now")
	}
	// URL without credentials is untouched; URL with only user (no pass) is
	// also masked (regex requires both, so a bare user@ stays — acceptable,
	// but the password-less case must not crash).
	if got := redact("url https://headscale.example/ts2021", ""); got != "url https://headscale.example/ts2021" {
		t.Errorf("plain url corrupted: %q", got)
	}
	// Auth key variant without the hskey-auth- prefix (raw key) is masked via
	// the hex rule when long enough.
	if got := redact("node key abcdef0123456789abcdef0123456789", ""); got != "node key abcdef***" {
		t.Errorf("raw long key not masked: %q", got)
	}
}

// The OnLog callback must never carry the configured auth key verbatim.
func TestLogfRedactsConfiguredKey(t *testing.T) {
	n := &Node{state: StateIdle}
	key := "hskey-auth-SecretToken-abcdef123456"
	n.redactKey = key
	var got []string
	n.SetCallbacks(nil, logFunc(func(line string) { got = append(got, line) }))
	n.logf("registering with %s at http://u:p@host/x and nodekey %064x", key, 0xdeadbeef)
	if len(got) != 1 {
		t.Fatalf("expected 1 log line, got %d", len(got))
	}
	if strings.Contains(got[0], key) {
		t.Errorf("auth key leaked: %q", got[0])
	}
	if !strings.Contains(got[0], "hskey-auth-***") {
		t.Errorf("expected masked key, got %q", got[0])
	}
}

type logFunc func(string)

func (f logFunc) OnLog(line string) { f(line) }

// ---------- error codes ----------

func TestBridgeErrorCode(t *testing.T) {
	if errorCode(ErrNotRunning) != CodeNotRunning {
		t.Errorf("ErrNotRunning code = %s", errorCode(ErrNotRunning))
	}
	if errorCode(ErrAlreadyStart) != CodeAlreadyRun {
		t.Errorf("ErrAlreadyStart code = %s", errorCode(ErrAlreadyStart))
	}
	cases := []struct{ text, code string }{
		{"dial: context deadline exceeded", CodeTimeout},
		{"resolve \"x\": no peer matched (3 peers known)", CodeDNSNoMatch},
		{"start failed: auth key invalid", CodeAuthFailed},
		{"socks listen: address in use", CodeListenFail},
		{"dataDir is required", CodeBadParam},
		{"something else", CodeIO},
	}
	for _, c := range cases {
		if got := classifyText(c.text); got != c.code {
			t.Errorf("classifyText(%q) = %s, want %s", c.text, got, c.code)
		}
	}
	// BridgeError round trip.
	be := bridgeErr(CodeTimeout, "waiting", errors.New("deadline"))
	if errorCode(be) != CodeTimeout || !strings.Contains(be.Error(), "tsnetbridge[E_TIMEOUT]") {
		t.Errorf("BridgeError formatting/wrapping broken: %v", be)
	}
	if errorCode(nil) != "" {
		t.Error("errorCode(nil) should be empty")
	}
}

// ---------- SOCKS5 token auth over real sockets ----------

// socksHandshake performs greeting + optional auth + CONNECT against a
// SOCKS5 server and returns the CONNECT reply code (or an error).
func socksHandshake(t *testing.T, addr, user, pass, targetHost string, targetPort int) (byte, error) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		return 0, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if user == "" {
		if _, err := c.Write([]byte{5, 1, 0}); err != nil {
			return 0, err
		}
	} else {
		if _, err := c.Write([]byte{5, 1, 2}); err != nil {
			return 0, err
		}
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(c, resp); err != nil {
		return 0, err
	}
	if resp[1] == 0xFF {
		return 0xFF, nil
	}
	if user != "" {
		if resp[1] != 2 {
			return 0, errors.New("server did not select userpass")
		}
		auth := []byte{1, byte(len(user))}
		auth = append(auth, user...)
		auth = append(auth, byte(len(pass)))
		auth = append(auth, pass...)
		if _, err := c.Write(auth); err != nil {
			return 0, err
		}
		ar := make([]byte, 2)
		if _, err := io.ReadFull(c, ar); err != nil {
			return 0, err
		}
		if ar[1] != 0 {
			return 1, nil // auth failure signal
		}
	}
	host := targetHost
	req := []byte{5, 1, 0, 3, byte(len(host))}
	req = append(req, host...)
	req = append(req, byte(targetPort>>8), byte(targetPort&0xff))
	if _, err := c.Write(req); err != nil {
		return 0, err
	}
	rep := make([]byte, 4)
	if _, err := io.ReadFull(c, rep); err != nil {
		return 0, err
	}
	rest := make([]byte, 6)
	if _, err := io.ReadFull(c, rest); err != nil {
		return 0, err
	}
	return rep[1], nil
}

func TestSocks5TokenAuth(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("listen unavailable: %v", err)
	}
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()

	n := NewNodeForTest(echo.Addr().(*net.TCPAddr).Port)
	port, err := n.StartSocks5(0, "tsnet", "token123")
	if err != nil {
		t.Fatal(err)
	}
	defer n.StopSocks5()
	addr := "127.0.0.1:" + strconv.Itoa(port)

	// Correct token → CONNECT succeeds (reply 0x00).
	if code, err := socksHandshake(t, addr, "tsnet", "token123", "redirect.test", 80); err != nil || code != 0 {
		t.Fatalf("valid token: code=%d err=%v", code, err)
	}
	// Wrong token → auth failure (server replies status 1).
	if code, err := socksHandshake(t, addr, "tsnet", "wrong", "redirect.test", 80); err != nil || code != 1 {
		t.Fatalf("wrong token: code=%d err=%v (want auth failure)", code, err)
	}
	// Client offering only no-auth against token server → no acceptable method.
	if code, err := socksHandshake(t, addr, "", "", "redirect.test", 80); err != nil || code != 0xFF {
		t.Fatalf("no-auth offer: code=%d err=%v (want 0xFF)", code, err)
	}
}

// ---------- Resolve peer matching ----------

func mustAddr(s string) netip.Addr {
	a, err := netip.ParseAddr(s)
	if err != nil {
		panic(err)
	}
	return a
}

func peerState(peers ...*ipnstate.PeerStatus) *ipnstate.Status {
	st := &ipnstate.Status{Peer: map[key.NodePublic]*ipnstate.PeerStatus{}}
	for i, p := range peers {
		// Distinct map keys so entries do not overwrite each other; the
		// zero NodePublic is used only when a single peer is supplied.
		var k key.NodePublic
		if i > 0 {
			// Binary form: "np" prefix + 32 raw bytes.
			raw := append([]byte("np"), make([]byte, 32)...)
			raw[2] = byte(i + 1)
			_ = k.UnmarshalBinary(raw)
		}
		st.Peer[k] = p
	}
	return st
}

func TestResolveMatching(t *testing.T) {
	online := func(dns string, ip string) *ipnstate.PeerStatus {
		return &ipnstate.PeerStatus{DNSName: dns, Online: true,
			TailscaleIPs: []netip.Addr{mustAddr(ip)}}
	}
	offline := func(dns string, ip string) *ipnstate.PeerStatus {
		return &ipnstate.PeerStatus{DNSName: dns, Online: false,
			TailscaleIPs: []netip.Addr{mustAddr(ip)}}
	}
	st := peerState(
		offline("peer-echo.tailnet.local", "100.64.0.1"),
		online("peer-echo-1.tailnet.local", "100.64.0.3"),
		online("other.tailnet.local", "100.64.0.9"),
	)

	// Short name must match the online duplicate (trailing -1 stripped).
	if ip, ok := matchPeerIP(st, "peer-echo"); !ok || ip != "100.64.0.3" {
		t.Errorf("short name match = %q,%v; want 100.64.0.3", ip, ok)
	}
	// FQDN exact.
	if ip, ok := matchPeerIP(st, "other.tailnet.local"); !ok || ip != "100.64.0.9" {
		t.Errorf("fqdn match = %q,%v", ip, ok)
	}
	// No match.
	if _, ok := matchPeerIP(st, "absent"); ok {
		t.Error("absent host should not match")
	}
	// IP literal passthrough happens before the table; nil status is fine for IP.
	if _, ok := matchPeerIP(nil, "x"); ok {
		t.Error("nil status should not match")
	}
	// Offline-only match is still returned as last resort.
	st2 := peerState(offline("only.tailnet.local", "100.64.0.7"))
	if ip, ok := matchPeerIP(st2, "only"); !ok || ip != "100.64.0.7" {
		t.Errorf("offline fallback = %q,%v", ip, ok)
	}
}

// TestResolveMatchingExtra covers edge cases: trailing dot, case folding,
// IPv6 peers, multi-digit -N suffixes, and mixed IPv4/IPv6 preference.
func TestResolveMatchingExtra(t *testing.T) {
	online := func(dns string, ip string) *ipnstate.PeerStatus {
		return &ipnstate.PeerStatus{DNSName: dns, Online: true,
			TailscaleIPs: []netip.Addr{mustAddr(ip)}}
	}
	offline := func(dns string, ip string) *ipnstate.PeerStatus {
		return &ipnstate.PeerStatus{DNSName: dns, Online: false,
			TailscaleIPs: []netip.Addr{mustAddr(ip)}}
	}
	st := peerState(
		online("peer-echo-12.tailnet.local", "100.64.0.12"),
		online("peer-echo.tailnet.local", "100.64.0.2"),
		online("v6only.tailnet.local", "fd7a:115c:a1e0::5"),
		offline("stale-1.tailnet.local", "100.64.0.99"),
	)
	cases := []struct {
		host string
		want string
		ok   bool
	}{
		{"peer-echo-12", "100.64.0.12", true},            // multi-digit -N exact short
		{"PEER-ECHO.tailnet.local.", "100.64.0.2", true}, // case + trailing dot
		{"v6only", "fd7a:115c:a1e0::5", true},            // IPv6 peer
		{"stale-1", "100.64.0.99", true},                 // offline duplicate matched
		{"missing", "", false},                           // no match
	}
	for _, c := range cases {
		got, ok := matchPeerIP(st, c.host)
		if ok != c.ok || (ok && got != c.want) {
			t.Errorf("matchPeerIP(%q) = %q,%v; want %q,%v", c.host, got, ok, c.want, c.ok)
		}
	}
}

// TestPickPeerIP verifies IPv4 preference and fallbacks for multi-IP peers.
func TestPickPeerIP(t *testing.T) {
	cases := []struct {
		name string
		ips  []string
		want string
	}{
		{"v4+v6 prefers v4", []string{"fd7a:115c:a1e0::5", "100.64.0.5"}, "100.64.0.5"},
		{"v6 only", []string{"fd7a:115c:a1e0::5"}, "fd7a:115c:a1e0::5"},
		{"empty", nil, ""},
	}
	for _, c := range cases {
		p := &ipnstate.PeerStatus{}
		for _, s := range c.ips {
			p.TailscaleIPs = append(p.TailscaleIPs, mustAddr(s))
		}
		if got := pickPeerIP(p); got != c.want {
			t.Errorf("%s: pickPeerIP = %q, want %q", c.name, got, c.want)
		}
	}
	if got := pickPeerIP(nil); got != "" {
		t.Errorf("nil peer = %q, want empty", got)
	}
}

func TestTailnetPrefsBeforeStart(t *testing.T) {
	n := &Node{state: StateIdle, acceptRoutes: true}
	if !n.AcceptRoutes() {
		t.Fatal("acceptRoutes should default true")
	}
	if err := n.SetAcceptRoutes(false); err != nil {
		t.Fatalf("SetAcceptRoutes before start: %v", err)
	}
	if n.AcceptRoutes() {
		t.Fatal("acceptRoutes should be false after setter")
	}
	if err := n.SetExitNode("node-123"); err != nil {
		t.Fatalf("SetExitNode before start: %v", err)
	}
	if n.exitNodeID != "node-123" || !n.exitNodeSet {
		t.Fatalf("exit pref = %q/%v, want node-123/true", n.exitNodeID, n.exitNodeSet)
	}
}
