package tsnetbridge

import (
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"tailscale.com/tsnet"
)

// UDPSocket is a per-app UDP handle. SendTo routes datagrams through the
// tsnet node's tailnet UDP path (ListenPacket on the node's netstack).
type UDPSocket struct {
	id     int
	node   *Node
	pcs    map[string]net.PacketConn // "udp4"/"udp6" → socket bound on the node's own tailnet IPs
	last   net.PacketConn            // socket of the last SendTo; the reply arrives on it
	mu     sync.Mutex
	closed bool
}

// udpTable tracks open UDP handles so Stop can release them.
type udpTable struct {
	mu    sync.Mutex
	next  int
	socks map[int]*UDPSocket
}

func newUDPTable() *udpTable {
	return &udpTable{socks: map[int]*UDPSocket{}}
}

// OpenUDP binds a UDP socket on 127.0.0.1:listenPort (0 = ephemeral).
// Datagrams sent to tailnet destinations are routed via tsnet.
func (n *Node) OpenUDP(listenPort int) (*UDPSocket, error) {
	srv := n.runningServer()
	if srv == nil {
		return nil, ErrNotRunning
	}
	// Bind on the tailnet via tsnet's packet conn so outbound datagrams ride
	// the userspace stack. We do not listen for inbound flows here (app is
	// client-only per requirements), but the same handle could be extended.
	// tsnet.ListenPacket requires a valid IP (no wildcard) and maps "udp" to
	// udp4/udp6 by the bind address family, so a single dual-stack socket is
	// unavailable: bind one socket per family so targets resolved to either
	// family have a matching source socket.
	// UDP over tsnet needs an established disco/DERP path to the peer before
	// datagrams flow. A quick TCP round trip to the same node warms it up.
	// Best effort: UDP still works between nodes that already share paths.
	n.warmupDial(srv)
	pcs, err := openUDPConns(srv)
	if err != nil {
		return nil, fmt.Errorf("tsnetbridge: udp open: %w", err)
	}
	s := &UDPSocket{node: n, pcs: pcs}
	t := n.udpTable()
	t.mu.Lock()
	t.next++
	s.id = t.next
	t.socks[s.id] = s
	t.mu.Unlock()
	// Remember the handle so a watcher node restart can re-bind it (same id),
	// keeping the app's existing handle valid.
	n.mu.Lock()
	if n.wantUdp == nil {
		n.wantUdp = map[int]*UDPSocket{}
	}
	n.wantUdp[s.id] = s
	n.mu.Unlock()
	n.resetDataPlaneErrors()
	// Local echo port is not used; LocalPort reports the tailnet-side port.
	return s, nil
}

// openUDPConns binds one packet conn per tailnet address family the node
// owns (v4 and v6), so a target resolved to either family has a matching
// source socket. At least one socket must bind.
func openUDPConns(srv *tsnet.Server) (map[string]net.PacketConn, error) {
	ips, err := tailnetSelfIPs(srv)
	if err != nil {
		return nil, err
	}
	pcs := make(map[string]net.PacketConn, len(ips))
	var firstErr error
	for _, ip := range ips {
		parsed := net.ParseIP(ip)
		if parsed == nil {
			continue
		}
		network := "udp4"
		if parsed.To4() == nil {
			network = "udp6"
		}
		pc, lerr := srv.ListenPacket(network, net.JoinHostPort(ip, "0"))
		if lerr != nil {
			if firstErr == nil {
				firstErr = lerr
			}
			continue
		}
		pcs[network] = pc
	}
	if len(pcs) == 0 {
		if firstErr == nil {
			firstErr = fmt.Errorf("tsnetbridge: no udp socket could be bound")
		}
		return nil, firstErr
	}
	return pcs, nil
}

func (n *Node) udpTable() *udpTable {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.udp == nil {
		n.udp = newUDPTable()
	}
	return n.udp
}

// ID returns the handle id.
func (s *UDPSocket) ID() int { return s.id }

// isRunning reports whether the handle is bound to a live packet connection.
func (s *UDPSocket) isRunning() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.closed && len(s.pcs) > 0
}

// anyPCLocked returns a representative socket (IPv4 preferred). Caller holds s.mu.
func (s *UDPSocket) anyPCLocked() net.PacketConn {
	if pc := s.pcs["udp4"]; pc != nil {
		return pc
	}
	for _, pc := range s.pcs {
		if pc != nil {
			return pc
		}
	}
	return nil
}

// LocalPort returns the tailnet-side bound port.
func (s *UDPSocket) LocalPort() int {
	s.mu.Lock()
	pc := s.anyPCLocked()
	s.mu.Unlock()
	if pc == nil {
		return 0
	}
	if ap, ok := pc.LocalAddr().(interface{ Port() int }); ok {
		return ap.Port()
	}
	if ua, ok := pc.LocalAddr().(*net.UDPAddr); ok {
		return ua.Port
	}
	return 0
}

// SendTo sends one datagram to host:port via the tailnet. The host is
// resolved through the node (peers + split DNS, never the system resolver)
// and gated by the same target filter as the HTTP/SOCKS proxies: without an
// exit node, datagrams may only leave for tailnet-reachable destinations.
func (s *UDPSocket) SendTo(host string, port int, payload []byte) (err error) {
	defer func() {
		if r := recover(); r != nil && s.node != nil {
			s.node.logf("udp send: panic recovered: %v", r)
			err = errors.New("tsnetbridge: udp send panicked")
		}
	}()
	s.mu.Lock()
	closed := s.closed
	open := len(s.pcs) > 0
	s.mu.Unlock()
	if closed || !open {
		return errors.New("tsnetbridge: udp socket closed")
	}
	if s.node == nil {
		return errors.New("tsnetbridge: udp socket detached")
	}
	ip, err := s.node.resolveForProxy(host)
	if err != nil {
		return err
	}
	if err := s.node.checkProxyTarget(ip); err != nil {
		return err
	}
	addrIP := net.ParseIP(ip)
	if addrIP == nil {
		return errors.New("tsnetbridge: udp target did not resolve to an IP")
	}
	network := udpNetworkForTarget(addrIP)
	s.mu.Lock()
	pc := s.pcs[network]
	if pc != nil && !s.closed {
		// Replies to this datagram arrive on the socket that sent it.
		s.last = pc
	}
	s.mu.Unlock()
	if pc == nil {
		return fmt.Errorf("tsnetbridge: udp: no %s tailnet socket", network)
	}
	_, err = pc.WriteTo(payload, &net.UDPAddr{IP: addrIP, Port: port})
	return err
}

// udpNetworkForTarget picks the socket family for a resolved target IP.
func udpNetworkForTarget(ip net.IP) string {
	if ip.To4() == nil {
		return "udp6"
	}
	return "udp4"
}

// UDPRcv is the result of a single UDP receive: the received payload and the
// source "ip:port". x/mobile passes []byte by value (a caller buffer's
// contents would never reach Java), so the payload is returned instead; the
// struct is returned by pointer because x/mobile binds at most one
// non-error return value.
type UDPRcv struct {
	Data []byte // received datagram
	Src  string // source "ip:port"
}

// RecvFrom waits up to timeoutMs (0 blocks) for one datagram and returns its
// payload and source address.
func (s *UDPSocket) RecvFrom(timeoutMs int) (rcv *UDPRcv, err error) {
	defer func() {
		if r := recover(); r != nil && s.node != nil {
			s.node.logf("udp recv: panic recovered: %v", r)
			rcv, err = nil, errors.New("tsnetbridge: udp recv panicked")
		}
	}()
	s.mu.Lock()
	closed := s.closed
	pc := s.last
	if pc == nil {
		pc = s.anyPCLocked()
	}
	s.mu.Unlock()
	if closed || pc == nil {
		return nil, errors.New("tsnetbridge: udp socket closed")
	}
	if timeoutMs > 0 {
		pc.SetReadDeadline(time.Now().Add(time.Duration(timeoutMs) * time.Millisecond))
	} else {
		pc.SetReadDeadline(time.Time{})
	}
	buf := make([]byte, 65536)
	n, addr, rerr := pc.ReadFrom(buf)
	if rerr != nil {
		return nil, rerr
	}
	return &UDPRcv{Data: buf[:n], Src: addr.String()}, nil
}

// Close releases the socket and excludes it from data-plane rebuilds.
func (s *UDPSocket) Close() (err error) {
	defer func() {
		if r := recover(); r != nil && s.node != nil {
			s.node.logf("udp close: panic recovered: %v", r)
			err = errors.New("tsnetbridge: udp close panicked")
		}
	}()
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	pcs := s.pcs
	s.pcs = nil
	s.last = nil
	s.mu.Unlock()
	if s.node != nil {
		s.node.dropUDPWant(s.id)
	}
	var firstErr error
	for _, pc := range pcs {
		if pc != nil {
			if cerr := pc.Close(); cerr != nil && firstErr == nil {
				firstErr = cerr
			}
		}
	}
	return firstErr
}

// closePC releases the current packet conns without touching desired-state
// bookkeeping or the closed flag: node teardown before a restart must keep
// the handle wanted so rebuildDataPlane can re-bind it. Only an empty pc map
// marks the transient down window; s.closed stays reserved for user Close().
func (s *UDPSocket) closePC() {
	s.mu.Lock()
	pcs := s.pcs
	s.pcs = nil
	s.last = nil
	s.mu.Unlock()
	for _, pc := range pcs {
		if pc != nil {
			pc.Close()
		}
	}
}

// readd re-registers a reattached socket under its original id after a node
// restart, so Stop/CloseAll keeps working on it.
func (t *udpTable) readd(id int, s *UDPSocket) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.socks[id] = s
	if id >= t.next {
		t.next = id
	}
}

// drop removes a user-closed socket from the table.
func (t *udpTable) drop(id int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.socks, id)
}

func (t *udpTable) CloseAll() {
	t.mu.Lock()
	socks := t.socks
	t.socks = map[int]*UDPSocket{}
	t.mu.Unlock()
	for _, s := range socks {
		// closePC keeps the desired-state bookkeeping intact so a node
		// restart can re-bind these handles; a user Close() drops the want.
		s.closePC()
	}
}
