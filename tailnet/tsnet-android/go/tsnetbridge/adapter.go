package tsnetbridge

import (
	"context"
	"net"
	"strconv"
	"time"

	"tailscale.com/tsnet"
)

// tsnetDialerAdapter adapts *tsnet.Server to the serverDialer interface used
// by the forward table, keeping that file testable without tsnet.
type tsnetDialerAdapter struct {
	srv  *tsnet.Server
	node *Node
}

func newForwardTable(srv *tsnet.Server) *forwardTable {
	return newForwardTableForNode(srv, nil)
}

// newForwardTableForNode binds the forward table to a specific node so test
// instances (dialOverride) resolve through their own dial path.
func newForwardTableForNode(srv *tsnet.Server, n *Node) *forwardTable {
	ft := &forwardTable{srv: &tsnetDialerAdapter{srv: srv, node: n}, lns: map[int]net.Listener{}}
	if n != nil {
		ft.onDialErr = func(err error) { n.logf("forward dial: %v", err) }
	}
	return ft
}

func (a *tsnetDialerAdapter) DialTailnet(host string, port int) (net.Conn, error) {
	node := a.node
	if node == nil {
		node = defaultNode
	}
	if node.dialOverride != nil {
		c, err := node.dialOverride(host, port, 15000)
		if err != nil {
			return nil, err
		}
		return c.raw(), nil
	}
	if node == nil || node.runningServer() == nil {
		return nil, ErrNotRunning
	}
	// Resolve MagicDNS and split-DNS names through the node before dialing;
	// the netstack dial path does not reliably resolve short names, and the
	// Android system resolver must never see internal names.
	resolved, rerr := node.resolveForProxy(host)
	if rerr != nil {
		return nil, rerr
	}
	host = resolved
	ctx, cancel := context.WithTimeout(node.dialCtx(), 15*time.Second)
	defer cancel()
	return a.srv.Dial(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
}
