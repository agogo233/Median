package tsnetbridge

import (
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// serveEcho echoes every accepted connection back to itself.
func serveEcho(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			io.Copy(c, c)
			c.Close()
		}()
	}
}

func TestCaptureLoginURL(t *testing.T) {
	n := &Node{state: StateIdle}
	// Not keyless: nothing captured.
	n.state = StateStarting
	n.authKey = "some-key"
	n.logf("tsnet: To authenticate, visit https://login.tailscale.com/a/abc")
	if got := n.GetLoginURL(); got != "" {
		t.Fatalf("with authKey, login URL must stay empty, got %q", got)
	}
	// Keyless while starting: captured.
	n.authKey = ""
	n.logf("tsnet: To authenticate, visit https://login.tailscale.com/a/abc.")
	if got := n.GetLoginURL(); got != "https://login.tailscale.com/a/abc" {
		t.Fatalf("got %q", got)
	}
	// Unrelated lines never pollute the URL.
	n.logf("tsnet: hello world")
	if got := n.GetLoginURL(); got != "https://login.tailscale.com/a/abc" {
		t.Fatalf("unrelated log polluted URL: %q", got)
	}
	// After going online the URL is no longer remembered.
	n.state = StateRunning
	n.logf("tsnet: To authenticate, visit https://login.tailscale.com/a/stale")
	if got := n.GetLoginURL(); got != "https://login.tailscale.com/a/abc" {
		t.Fatalf("stale URL captured after online: %q", got)
	}
}

func TestDataPlaneRebuild(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo listen: %v", err)
	}
	go serveEcho(echo)
	defer echo.Close()

	n := NewNodeForTest(echo.Addr().(*net.TCPAddr).Port)
	n.mu.Lock()
	n.state = StateRunning
	n.mu.Unlock()

	sport, err := n.StartSocks5(0, "", "")
	if err != nil {
		t.Fatalf("socks start: %v", err)
	}
	if _, err := n.StartHTTPProxy(0); err != nil {
		t.Fatalf("http start: %v", err)
	}
	fport, err := n.OpenLocalForward(0, "redirect.test", 80)
	if err != nil {
		t.Fatalf("forward open: %v", err)
	}
	// A fake UDP handle that cannot be reattached (no live tsnet server):
	// it exercises the failure + cap path.
	ghost := &UDPSocket{node: n, id: 99}
	n.mu.Lock()
	n.wantUdp = map[int]*UDPSocket{99: ghost}
	s := n.socks
	h := n.httpProxy
	ft := n.fwd
	n.mu.Unlock()
	// Tear the data plane down WITHOUT clearing the desired state (what a
	// watcher restart does), so the rebuild has work to do.
	s.Close()
	h.Close()
	ft.Close(fport)
	n.mu.Lock()
	n.socks, n.httpProxy = nil, nil // stopLocked semantics
	n.mu.Unlock()

	n.rebuildDataPlane()
	if !n.socksRunning() || !n.httpRunning() || !n.forwardRunning(fport) {
		t.Fatalf("data plane pieces not restored: socks=%v http=%v fwd=%v",
			n.socksRunning(), n.httpRunning(), n.forwardRunning(fport))
	}
	if n.DataPlaneLastError() == "" {
		t.Fatalf("expected the udp failure to be recorded")
	}
	if !n.dataPlaneIncomplete() {
		t.Fatalf("data plane should be incomplete")
	}
	// A re-running piece is skipped, so the counter climbs on the ghost.
	n.rebuildDataPlane()
	n.rebuildDataPlane()
	n.mu.Lock()
	fatal := n.dataPlaneFatal
	n.mu.Unlock()
	if !fatal {
		t.Fatalf("expected the data plane to go fatal after 3 failures")
	}
	// A manual (re)start resets the bookkeeping: stop the running proxy
	// first (the while-running guard refuses the restart), then start it.
	n.StopSocks5()
	if _, err := n.StartSocks5(sport, "", ""); err != nil {
		t.Fatalf("manual socks restart: %v", err)
	}
	n.mu.Lock()
	if n.dataPlaneFatal || n.dataPlaneFails != 0 {
		t.Fatalf("manual restart should reset the failure bookkeeping")
	}
	n.mu.Unlock()
}

func TestReattachUdpNotRunning(t *testing.T) {
	n := &Node{state: StateIdle}
	s := &UDPSocket{node: n, id: 1}
	if err := n.reattachUdp(s); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("expected ErrNotRunning, got %v", err)
	}
}

// closePC (teardown path) must keep the handle reattachable: pc nil,
// closed still false. A user Close() marks closed, so reattach refuses it.
func TestUdpClosePCVsClose(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	s := &UDPSocket{node: &Node{}, id: 5, pcs: map[string]net.PacketConn{"udp4": pc}}
	s.closePC()
	s.mu.Lock()
	closed, hasPC := s.closed, len(s.pcs) > 0
	s.mu.Unlock()
	if closed || hasPC {
		t.Fatalf("closePC must keep the handle reattachable (closed=%v pcSet=%v)", closed, hasPC)
	}

	pc2, _ := net.ListenPacket("udp", "127.0.0.1:0")
	s2 := &UDPSocket{node: &Node{}, id: 6, pcs: map[string]net.PacketConn{"udp4": pc2}}
	if err := s2.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	s2.mu.Lock()
	closed = s2.closed
	s2.mu.Unlock()
	if !closed {
		t.Fatalf("user Close must set closed so reattach cannot revive it")
	}
}

// scriptedListener injects transient Accept errors before delegating, to
// verify the forward accept loop survives fd blips instead of dying.
type scriptedListener struct {
	net.Listener
	mu   sync.Mutex
	errs []error
	i    int
}

func (l *scriptedListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.i < len(l.errs) {
		e := l.errs[l.i]
		l.i++
		return nil, e
	}
	return l.Listener.Accept()
}

func TestForwardAcceptBackoff(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo listen: %v", err)
	}
	go serveEcho(echo)
	defer echo.Close()

	n := NewNodeForTest(echo.Addr().(*net.TCPAddr).Port)
	f := newForwardTableForNode(nil, n)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("forward listen: %v", err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	scripted := &scriptedListener{Listener: ln, errs: []error{errors.New("too many open files")}}
	go f.acceptLoop(port, scripted, "redirect.test", 80)

	time.Sleep(300 * time.Millisecond) // let the backoff retry land
	c, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("client dial: %v", err)
	}
	defer c.Close()
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatalf("write: %v", err)
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 16)
	nr, err := c.Read(buf)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf[:nr]) != "ping" {
		t.Fatalf("round trip = %q", string(buf[:nr]))
	}
}
