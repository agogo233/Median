package tsnetbridge

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"
)

// forwardTable manages local TCP port-forwarding entries.
type forwardTable struct {
	srv       serverDialer
	mu        sync.Mutex
	lns       map[int]net.Listener
	closed    bool
	onDialErr func(error)
}

type serverDialer interface {
	DialTailnet(host string, port int) (net.Conn, error)
}

// fwdSpec is one desired local forward: the actual bound port plus the
// tailnet target it pipes to.
type fwdSpec struct {
	port   int
	host   string
	target int
}

// OpenLocalForward listens on 127.0.0.1:listenPort and forwards every
// accepted TCP connection to host:port over the tailnet. listenPort 0 picks
// an ephemeral port; the actual bound port is returned.
func (n *Node) OpenLocalForward(listenPort int, host string, targetPort int) (int, error) {
	// Same lock discipline as startSocks5Inner: state check, open, and
	// desired-state recording under one n.mu hold. The table lock (f.mu)
	// nests inside consistently (no code path takes n.mu while holding f.mu).
	n.mu.Lock()
	running := n.state == StateRunning || n.dialOverride != nil
	if !running {
		n.mu.Unlock()
		return 0, ErrNotRunning
	}
	ft := n.fwd
	if ft == nil {
		ft = newForwardTableForNode(nil, n)
		n.fwd = ft
	}
	port, err := ft.Open(listenPort, host, targetPort)
	if err != nil {
		n.mu.Unlock()
		return 0, err
	}
	n.wantFwd = append(n.wantFwd, fwdSpec{port: port, host: host, target: targetPort})
	n.mu.Unlock()
	n.resetDataPlaneErrors()
	return port, nil
}

// openForwardInner opens one forward without touching the desired-state book
// keeping, so data-plane rebuilds can reuse it.
func (n *Node) openForwardInner(spec fwdSpec) (int, error) {
	n.mu.Lock()
	running := n.state == StateRunning || n.dialOverride != nil
	ft := n.fwd
	if !running {
		n.mu.Unlock()
		return 0, ErrNotRunning
	}
	if ft == nil {
		ft = newForwardTableForNode(nil, n)
		n.fwd = ft
	}
	n.mu.Unlock()
	return ft.Open(spec.port, spec.host, spec.target)
}

// CloseLocalForward removes one forwarding entry.
func (n *Node) CloseLocalForward(listenPort int) {
	n.mu.Lock()
	ft := n.fwd
	kept := n.wantFwd[:0]
	for _, f := range n.wantFwd {
		if f.port != listenPort {
			kept = append(kept, f)
		}
	}
	n.wantFwd = kept
	n.mu.Unlock()
	if ft != nil {
		ft.Close(listenPort)
	}
}

func (f *forwardTable) Open(listenPort int, host string, targetPort int) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return 0, ErrNotRunning
	}
	if _, exists := f.lns[listenPort]; exists {
		return 0, fmt.Errorf("tsnetbridge: forward port %d already in use", listenPort)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(listenPort))
	if err != nil {
		return 0, fmt.Errorf("tsnetbridge: forward listen: %w", err)
	}
	f.lns[ln.Addr().(*net.TCPAddr).Port] = ln
	port := ln.Addr().(*net.TCPAddr).Port
	go f.acceptLoop(port, ln, host, targetPort)
	return port, nil
}

// acceptLoop serves one forward entry. A closed listener removes the entry;
// transient accept errors back off (100ms -> 1s) so an fd blip does not kill
// the forward.
func (f *forwardTable) acceptLoop(port int, ln net.Listener, host string, targetPort int) {
	defer func() {
		if r := recover(); r != nil && f.onDialErr != nil {
			f.onDialErr(fmt.Errorf("forward %d: accept loop panic: %v", port, r))
		}
	}()
	const minBackoff = 100 * time.Millisecond
	const maxBackoff = time.Second
	backoff := minBackoff
	logged := false
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				f.removeIf(port, ln)
				return
			}
			if !logged && f.onDialErr != nil {
				f.onDialErr(fmt.Errorf("forward %d: transient accept error: %w", port, err))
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
		go func(client net.Conn) {
			defer client.Close()
			defer func() {
				if r := recover(); r != nil && f.onDialErr != nil {
					f.onDialErr(fmt.Errorf("forward %d: conn panic: %v", port, r))
				}
			}()
			up, err := f.srv.DialTailnet(host, targetPort)
			if err != nil {
				if f.onDialErr != nil {
					f.onDialErr(err)
				}
				return
			}
			defer up.Close()
			pipeBoth(client, up)
		}(c)
	}
}

// removeIf removes the entry only when it still points to the listener that
// observed the close; a forward re-opened under the same port by a rebuild
// must not be deleted by the old accept loop.
func (f *forwardTable) removeIf(port int, ln net.Listener) {
	f.mu.Lock()
	if f.lns[port] == ln {
		delete(f.lns, port)
	}
	f.mu.Unlock()
}

// Has reports whether a forward on the given local port is open.
func (f *forwardTable) Has(port int) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.lns[port]
	return ok
}

func (f *forwardTable) Close(port int) {
	f.mu.Lock()
	ln, ok := f.lns[port]
	delete(f.lns, port)
	f.mu.Unlock()
	if ok {
		ln.Close()
	}
}

func (f *forwardTable) CloseAll() {
	f.mu.Lock()
	lns := f.lns
	f.lns = map[int]net.Listener{}
	f.closed = true
	f.mu.Unlock()
	for _, ln := range lns {
		ln.Close()
	}
}
