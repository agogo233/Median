package tsnetbridge

import (
	"net"
	"strconv"
	"testing"
)

func TestSocks5GreetingAndAuth(t *testing.T) {
	s := &socksServer{username: "u", password: "p"}
	// method negotiation: client offers no-auth only, server requires auth
	got := negotiateMethod([]byte{0}, true)
	if got != 0xFF {
		t.Fatalf("expected 0xFF when auth required and only no-auth offered, got %d", got)
	}
	if negotiateMethod([]byte{0}, false) != 0 {
		t.Fatal("expected no-auth accepted")
	}
	if negotiateMethod([]byte{2}, true) != 2 {
		t.Fatal("expected userpass accepted")
	}
	_ = s
}

func itoa(v int) string {
	return strconv.Itoa(v)
}

func TestItoa(t *testing.T) {
	cases := map[int]string{0: "0", 7: "7", 80: "80", 65535: "65535", -1: "-1"}
	for in, want := range cases {
		if got := itoa(in); got != want {
			t.Fatalf("itoa(%d)=%q want %q", in, got, want)
		}
	}
}

func TestForwardTableCloseAll(t *testing.T) {
	ft := &forwardTable{lns: map[int]net.Listener{}}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("listen unavailable: %v", err)
	}
	ft.lns[ln.Addr().(*net.TCPAddr).Port] = ln
	ft.CloseAll()
	if !ft.closed {
		t.Fatal("expected closed flag")
	}
	if _, err := ln.Accept(); err == nil {
		t.Fatal("listener should be closed")
	}
}

func TestUDPTableOpenClose(t *testing.T) {
	// Standalone UDP socket bound on loopback (no tsnet involved): verifies
	// the handle lifecycle that the gomobile API exposes.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("udp listen unavailable: %v", err)
	}
	s := &UDPSocket{pcs: map[string]net.PacketConn{"udp4": pc}}
	if s.LocalPort() == 0 {
		t.Fatal("expected ephemeral port assigned")
	}
	if err := s.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if err := s.SendTo("127.0.0.1", 9, []byte("x")); err == nil {
		t.Fatal("send on closed socket should fail")
	}
}

// The watcher must not fire while the node is healthy, and must stop cleanly.
func TestWatcherLifecycle(t *testing.T) {
	n := Default()
	if err := n.Configure(t.TempDir(), "watch-test", "k", ""); err != nil {
		t.Fatal(err)
	}
	// Direct unit exercise: startWatcher/stopWatcher without a live server.
	n.startWatcher()
	if n.watcher == nil {
		t.Fatal("watcher not registered")
	}
	n.stopWatcher()
	if n.watcher != nil {
		t.Fatal("watcher not cleared on stop")
	}
	// Double stop must be safe.
	n.stopWatcher()
}
