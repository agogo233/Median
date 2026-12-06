package tsnetbridge

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

// socksServer implements a minimal SOCKS5 server bound to 127.0.0.1 that
// forwards CONNECT commands through the tsnet node. It supports username/
// password auth (token) and an unauthenticated mode for WebView usage.

// socksHandshakeTimeout caps the handshake phase so a stuck client cannot pin
// a goroutine forever.
const socksHandshakeTimeout = 30 * time.Second

// maxSocksConns bounds accepted-but-unfinished SOCKS connections so a local
// port scanner cannot exhaust file descriptors or goroutines.
const maxSocksConns = 256

type socksServer struct {
	ln       net.Listener
	node     *Node
	username string
	password string
	wg       sync.WaitGroup
	mu       sync.Mutex
	closed   bool
	conns    map[net.Conn]struct{}
}

// StartSocks5 starts a local SOCKS5 proxy on 127.0.0.1:listenPort.
// If username is empty the server accepts unauthenticated clients (demo mode).
// Returns the actual bound port (0 picks an ephemeral port).
func (n *Node) StartSocks5(listenPort int, username, password string) (int, error) {
	port, err := n.startSocks5Inner(listenPort, username, password)
	if err != nil {
		return 0, err
	}
	n.resetDataPlaneErrors()
	return port, nil
}

func (n *Node) startSocks5Inner(listenPort int, username, password string) (int, error) {
	if n.dialOverride == nil && n.runningServer() == nil {
		return 0, ErrNotRunning
	}
	// Hold n.mu across the liveness check, listener creation, and install so
	// a concurrent user Stop cannot slip in between and leak the listener or
	// orphan the desired state (lock discipline proven by opencode-mobile).
	n.mu.Lock()
	if n.state != StateRunning && n.dialOverride == nil {
		n.mu.Unlock()
		return 0, ErrNotRunning
	}
	if n.socks != nil {
		n.mu.Unlock()
		return 0, bridgeErr(CodeAlreadyRun, "socks server already running", nil)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(listenPort))
	if err != nil {
		n.mu.Unlock()
		return 0, bridgeErr(CodeListenFail, "socks listen", err)
	}
	s := &socksServer{ln: ln, node: n, username: username, password: password, conns: make(map[net.Conn]struct{})}
	n.socks = s
	n.wantSocks = true
	n.wantSocksPort = ln.Addr().(*net.TCPAddr).Port
	n.wantSocksUser = username
	n.wantSocksPass = password
	n.mu.Unlock()
	s.wg.Add(1)
	go s.serve()
	return ln.Addr().(*net.TCPAddr).Port, nil
}

// StopSocks5 stops the local SOCKS5 server if running.
func (n *Node) StopSocks5() {
	n.mu.Lock()
	s := n.socks
	n.socks = nil
	n.wantSocks = false
	n.wantSocksPort = 0
	n.wantSocksUser, n.wantSocksPass = "", ""
	n.mu.Unlock()
	if s != nil {
		s.Close()
	}
}

func (s *socksServer) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	ln := s.ln
	conns := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.mu.Unlock()
	if ln != nil {
		ln.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
}

func (s *socksServer) track(c net.Conn) bool {
	s.mu.Lock()
	if s.closed || len(s.conns) >= maxSocksConns {
		s.mu.Unlock()
		_ = c.Close()
		return false
	}
	s.conns[c] = struct{}{}
	s.mu.Unlock()
	return true
}

func (s *socksServer) untrack(c net.Conn) {
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
}

func (s *socksServer) serve() {
	defer s.wg.Done()
	const minBackoff = 100 * time.Millisecond
	const maxBackoff = time.Second
	backoff := minBackoff
	logged := false
	for {
		c, err := s.ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			// Transient accept failures (fd exhaustion and friends) must not
			// kill the proxy: the app would keep dialing a port nothing
			// serves, with no way to notice or recover.
			if !logged && s.node != nil {
				s.node.logf("socks5: transient accept error: %v", err)
				logged = true
			}
			time.Sleep(backoff)
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
			continue
		}
		logged = false
		backoff = minBackoff
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer func() {
				if r := recover(); r != nil && s.node != nil {
					s.node.logf("socks5: handle panic: %v", r)
				}
			}()
			s.handle(c)
		}()
	}
}

func (s *socksServer) handle(c net.Conn) {
	if !s.track(c) {
		return
	}
	defer s.untrack(c)
	defer c.Close()
	// Wrap once at the entry point: handshake reads are capped by the
	// handshake timeout, writes get the write deadline, and the forwarding
	// phase widens the idle window to the proxy idle timeout.
	cd := newDeadlineConn(c, proxyWriteTimeout, socksHandshakeTimeout)
	br := bufio.NewReader(cd)
	// greeting
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil {
		return
	}
	if hdr[0] != 5 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	wantAuth := s.username != ""
	method := negotiateMethod(methods, wantAuth)
	if method == 0xFF {
		cd.Write([]byte{5, 0xFF})
		return
	}
	if _, err := cd.Write([]byte{5, method}); err != nil {
		return
	}
	if method == 2 {
		// RFC 1929 username/password subnegotiation:
		// VER | ULEN | UNAME | PLEN | PASSWD
		ver := make([]byte, 1)
		if _, err := io.ReadFull(br, ver); err != nil {
			return
		}
		if ver[0] != 1 {
			return
		}
		ul := make([]byte, 1)
		if _, err := io.ReadFull(br, ul); err != nil {
			return
		}
		u := make([]byte, ul[0])
		if _, err := io.ReadFull(br, u); err != nil {
			return
		}
		pl := make([]byte, 1)
		if _, err := io.ReadFull(br, pl); err != nil {
			return
		}
		p := make([]byte, pl[0])
		if _, err := io.ReadFull(br, p); err != nil {
			return
		}
		if string(u) != s.username || string(p) != s.password {
			// Do not echo the username into the log (some clients embed
			// credentials in it).
			if s.node != nil {
				s.node.logf("socks5: auth rejected for a configured user")
			}
			cd.Write([]byte{1, 1})
			return
		}
		cd.Write([]byte{1, 0})
	}
	// request
	req := make([]byte, 4)
	if _, err := io.ReadFull(br, req); err != nil {
		return
	}
	if req[0] != 5 || req[1] != 1 { // only CONNECT
		cd.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	var host string
	switch req[3] {
	case 1:
		b := make([]byte, 4)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 3:
		l := make([]byte, 1)
		if _, err := io.ReadFull(br, l); err != nil {
			return
		}
		b := make([]byte, l[0])
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = string(b)
	case 4:
		b := make([]byte, 16)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = net.IP(b).String()
	default:
		cd.Write([]byte{5, 8, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(br, pb); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(pb))
	// Handshake done: widen the idle window from the handshake cap to the
	// forwarding idle timeout before the (long) tailnet dial and pipe.
	cd.idle = proxyIdleTimeout

	// The tsnet netstack may not resolve MagicDNS short names on its own
	// dial path; resolve through the node (peers + split DNS) first.
	resolved, rerr := s.node.resolveForProxy(host)
	if rerr != nil {
		if s.node != nil {
			s.node.logf("socks5: resolve %s failed: %v", host, rerr)
		}
		cd.Write([]byte{5, 4, 0, 1, 0, 0, 0, 0, 0, 0}) // host unreachable
		return
	}
	host = resolved
	// Same target gate as the HTTP proxy: without an exit node the listener
	// must not become public egress. Reject with "not allowed by ruleset".
	if perr := s.node.checkProxyTarget(resolved); perr != nil {
		if s.node != nil {
			s.node.logf("socks5: target %s denied: %v", host, perr)
		}
		cd.Write([]byte{5, 2, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	target, err := s.node.Dial(host, port, 15000)
	if err != nil {
		if s.node != nil {
			s.node.logf("socks5: dial %s:%d failed: %v", host, port, err)
		}
		cd.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0}) // connection refused
		return
	}
	defer target.Close()
	ok := []byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	if _, err := cd.Write(ok); err != nil {
		return
	}
	pipeBoth(&bufferedConn{Conn: cd, r: br}, newDeadlineConn(target.raw(), proxyWriteTimeout, proxyIdleTimeout))
}

// bufferedConn lets the tunnel consume bytes already buffered by bufio during
// protocol detection (SOCKS handshake / HTTP CONNECT / Upgrade) instead of
// dropping a coalesced first payload.
type bufferedConn struct {
	net.Conn
	r io.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// CloseWrite propagates a graceful half-close through the wrapper to the
// underlying conn when it supports one; see deadlineConn.CloseWrite.
func (c *bufferedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errCloseWriteUnsupported
}

// negotiateMethod selects the SOCKS5 auth method to use. It returns 0
// (no auth), 2 (user/pass) or 0xFF when no acceptable method is offered.
func negotiateMethod(offered []byte, wantAuth bool) byte {
	if wantAuth {
		for _, m := range offered {
			if m == 2 {
				return 2
			}
		}
		return 0xFF
	}
	for _, m := range offered {
		if m == 0 {
			return 0
		}
	}
	return 0xFF
}

func pipeBoth(a, b net.Conn) {
	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn) {
		// A pipe panic must not take down the serving goroutine.
		defer func() {
			recover()
			done <- struct{}{}
		}()
		_, _ = io.Copy(dst, src)
		// Either direction finished: signal EOF to the peer when the
		// conn supports a graceful half-close, so a client that shut
		// down its write side still receives the pending response and
		// the peer's close propagates. Error paths end the same way —
		// the deadlineConn idle windows bound a stalled peer.
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}
	go cp(a, b)
	go cp(b, a)
	<-done
	<-done
	// Both directions finished: release the sockets. A tunnel that was
	// half-closed on both ends has nothing left to move, and an errored
	// one must not linger until the idle timeout.
	_ = a.Close()
	_ = b.Close()
}
