package tsnetbridge

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync"
	"testing"
	"time"
)

// startEchoServer accepts one connection and echoes bytes back until EOF.
func startEchoServer(t *testing.T) (addr string, port int, done chan struct{}) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("listen unavailable: %v", err)
	}
	done = make(chan struct{})
	go func() {
		defer close(done)
		defer ln.Close()
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		io.Copy(c, c)
	}()
	return ln.Addr().String(), ln.Addr().(*net.TCPAddr).Port, done
}

// TestSocks5TargetGate pins the defense-in-depth invariant: the SOCKS5
// listener applies the same target filter as the HTTP proxy, so without an
// exit node it cannot be used for public egress.
func TestSocks5TargetGate(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("listen unavailable: %v", err)
	}
	n := &Node{acceptRoutes: true}
	s := &socksServer{ln: ln, node: n, conns: make(map[net.Conn]struct{})}
	s.wg.Add(1)
	go s.serve()
	t.Cleanup(func() {
		s.Close()
		s.wg.Wait()
	})
	addr := ln.Addr().String()

	// Public target without an exit node: rejected by the ruleset (0x02)
	// before any dial is attempted.
	if code, err := socksHandshake(t, addr, "", "", "203.0.113.9", 80); err != nil || code != 2 {
		t.Fatalf("public target: code=%d err=%v (want 2)", code, err)
	}
	// Tailnet target passes the gate and reaches the dial, which fails on a
	// node without a server (reply 0x05, connection refused) — proving the
	// gate itself let it through.
	if code, err := socksHandshake(t, addr, "", "", "100.64.0.1", 80); err != nil || code != 5 {
		t.Fatalf("tailnet target: code=%d err=%v (want 5)", code, err)
	}
}

// TestUDPSendToTargetGate extends the same invariant to UDP datagrams.
func TestUDPSendToTargetGate(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("udp listen unavailable: %v", err)
	}
	defer pc.Close()
	n := &Node{}
	s := &UDPSocket{id: 1, node: n, pc: pc}
	defer s.Close()

	if err := s.SendTo("8.8.8.8", 9, []byte("x")); err == nil || errorCode(err) != CodeAccessDenied {
		t.Fatalf("public udp target = %v (want %s)", err, CodeAccessDenied)
	}
	// A name that cannot resolve through the node fails closed before send.
	if err := s.SendTo("missing.invalid", 9, []byte("x")); err == nil {
		t.Fatal("unresolved udp target must not send")
	}
}

// TestHTTPProxySkips1xxInterim proves an interim "100 Continue" from the
// origin is consumed by the proxy and never forwarded as a final response.
func TestHTTPProxySkips1xxInterim(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		buf.WriteString("HTTP/1.1 100 Continue\r\n\r\n")
		buf.WriteString("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi")
		buf.Flush()
	}))
	defer upstream.Close()
	u, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	upstreamPort, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}

	n := NewNodeForTest(upstreamPort)
	proxyPort, err := n.StartHTTPProxy(0)
	if err != nil {
		t.Fatal(err)
	}
	defer n.StopHTTPProxy()

	c, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(proxyPort)))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	req := "GET http://upstream.test/hello HTTP/1.1\r\nHost: upstream.test\r\nOrigin: http://100.64.0.1\r\nExpect: 100-continue\r\n\r\n"
	if _, err := c.Write([]byte(req)); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("first response status = %d (want 200; 1xx must not leak)", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "hi" {
		t.Fatalf("body = %q (want %q)", body, "hi")
	}
}

// TestPipeBothHalfClose proves a half-closed side converges: both pipe
// goroutines finish and the driver observes EOF instead of idling until the
// proxy idle timeout.
func TestPipeBothHalfClose(t *testing.T) {
	echoAddr, _, serverDone := startEchoServer(t)
	ln1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("listen unavailable: %v", err)
	}
	defer ln1.Close()
	sideA := make(chan net.Conn, 1)
	go func() {
		c, err := ln1.Accept()
		if err != nil {
			sideA <- nil
			return
		}
		sideA <- c
	}()
	driver, err := net.Dial("tcp", ln1.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer driver.Close()
	proxySideA := <-sideA
	if proxySideA == nil {
		t.Fatal("accept failed")
	}
	proxySideB, err := net.Dial("tcp", echoAddr)
	if err != nil {
		t.Fatal(err)
	}
	piped := make(chan struct{})
	go func() {
		pipeBoth(proxySideA, proxySideB)
		close(piped)
	}()

	if _, err := driver.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	tc, ok := driver.(*net.TCPConn)
	if !ok {
		t.Skip("no half-close support")
	}
	if err := tc.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	driver.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, err := io.ReadAll(driver)
	if err != nil {
		t.Fatalf("read after half-close: %v (data=%q)", err, got)
	}
	if string(got) != "ping" {
		t.Fatalf("echo = %q (want ping)", got)
	}
	select {
	case <-piped:
	case <-time.After(5 * time.Second):
		t.Fatal("pipeBoth did not converge after half-close")
	}
	select {
	case <-serverDone:
	case <-time.After(5 * time.Second):
		t.Fatal("echo server did not observe EOF")
	}
}

// TestSocks5CloseTearsDownTunnel proves StopSocks5 closes established
// tunnels, not just the listener.
func TestSocks5CloseTearsDownTunnel(t *testing.T) {
	_, echoPort, _ := startEchoServer(t)
	n := NewNodeForTest(echoPort)
	port, err := n.StartSocks5(0, "", "")
	if err != nil {
		t.Fatal(err)
	}
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))

	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	m := make([]byte, 2)
	if _, err := io.ReadFull(c, m); err != nil {
		t.Fatal(err)
	}
	if m[1] != 0 {
		t.Fatalf("method = %d", m[1])
	}
	host := "redirect.test"
	req := []byte{5, 1, 0, 3, byte(len(host))}
	req = append(req, host...)
	req = append(req, 0, 80)
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	rep := make([]byte, 10)
	if _, err := io.ReadFull(c, rep); err != nil {
		t.Fatal(err)
	}
	if rep[1] != 0 {
		t.Fatalf("connect rep = %d", rep[1])
	}
	c.SetDeadline(time.Time{})
	if _, err := c.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "hello" {
		t.Fatalf("echo = %q", buf)
	}

	n.StopSocks5()
	// The tunnel must die promptly with EOF; if it survived the close, the
	// read would instead block until the deadline (deadline-exceeded error).
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Read(buf); !errors.Is(err, io.EOF) {
		t.Fatalf("tunnel read after StopSocks5 = %v (want EOF)", err)
	}
}

// TestSocks5ConnectionCap proves accepted connections beyond the bound are
// closed promptly instead of accumulating without limit.
func TestSocks5ConnectionCap(t *testing.T) {
	n := NewNodeForTest(1)
	port, err := n.StartSocks5(0, "", "")
	if err != nil {
		t.Fatal(err)
	}
	defer n.StopSocks5()
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))

	var conns []net.Conn
	defer func() {
		for _, c := range conns {
			c.Close()
		}
	}()
	for i := 0; i < maxSocksConns; i++ {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatalf("conn %d: %v", i, err)
		}
		conns = append(conns, c)
	}
	// Wait until the server has actually tracked the cap: dial order does
	// not determine accept order, so extras dialed too early could still
	// find a free slot.
	waitDeadline := time.Now().Add(2 * time.Second)
	for {
		n.mu.Lock()
		srv := n.socks
		tracked := 0
		if srv != nil {
			srv.mu.Lock()
			tracked = len(srv.conns)
			srv.mu.Unlock()
		}
		n.mu.Unlock()
		if tracked >= maxSocksConns {
			break
		}
		if time.Now().After(waitDeadline) {
			t.Fatalf("server tracked %d/%d connections", tracked, maxSocksConns)
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Beyond the cap: accepted conns are closed immediately (EOF), not
	// parked in the silent handshake phase (which would time out instead).
	closedFast := 0
	for i := 0; i < 8; i++ {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			closedFast++
			continue
		}
		conns = append(conns, c)
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Read(make([]byte, 1)); errors.Is(err, io.EOF) {
			closedFast++
		}
	}
	if closedFast == 0 {
		t.Fatal("connections beyond the cap were never closed")
	}
}

// TestHTTPProxyOriginPolicy proves plain HTTP forwarding is limited to
// internal page origins, browser navigation, or the app's session token; a
// public page (including one suppressing Referer) cannot borrow the proxy.
func TestHTTPProxyOriginPolicy(t *testing.T) {
	var (
		mu         sync.Mutex
		seenTokens []string
	)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenTokens = append(seenTokens, r.Header.Get(proxyOriginTokenHeader))
		mu.Unlock()
		io.WriteString(w, "ok")
	}))
	defer origin.Close()
	n := NewNodeForTest(origin.Listener.Addr().(*net.TCPAddr).Port)
	n.SetProxyOriginToken("session-token")
	port, err := n.StartHTTPProxy(0)
	if err != nil {
		t.Fatal(err)
	}
	defer n.StopHTTPProxy()
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))

	statusFor := func(headers string) int {
		t.Helper()
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		request := "GET http://origin.test/ HTTP/1.1\r\nHost: origin.test\r\n" + headers + "\r\n"
		if _, err := io.WriteString(c, request); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode
	}

	t.Run("app token is accepted and stripped before upstream", func(t *testing.T) {
		if got := statusFor("X-Median-Tailnet-Internal: session-token\r\n"); got != http.StatusOK {
			t.Fatalf("status = %d, want %d", got, http.StatusOK)
		}
		mu.Lock()
		defer mu.Unlock()
		for _, token := range seenTokens {
			if token != "" {
				t.Fatalf("upstream received the origin token %q; it must be stripped", token)
			}
		}
	})

	cases := []struct {
		name    string
		headers string
		want    int
	}{
		{"internal origin", "Origin: http://100.64.0.1\r\n", http.StatusOK},
		{"browser navigation", "Sec-Fetch-Mode: navigate\r\nSec-Fetch-Dest: document\r\n", http.StatusOK},
		{"no origin at all", "", http.StatusForbidden},
		{"public referer", "Referer: http://public.example/page\r\n", http.StatusForbidden},
		{"wrong token", "X-Median-Tailnet-Internal: guessed\r\n", http.StatusForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := statusFor(tc.headers); got != tc.want {
				t.Fatalf("status = %d, want %d", got, tc.want)
			}
		})
	}
}
