package tsnetbridge

import (
	"net"
	"time"
)

// proxyWriteTimeout bounds each write to a forwarded peer so a consumer that
// has stopped reading cannot pin a proxy goroutine forever.
const proxyWriteTimeout = 60 * time.Second

// proxyIdleTimeout closes a forwarded tunnel when no data flows in either
// direction for the duration.
const proxyIdleTimeout = 120 * time.Second

// deadlineConn wraps a net.Conn with per-operation deadlines: every Read is
// bounded by an idle deadline and every Write by a write deadline. The idle
// window is tightened during protocol handshakes and widened to
// proxyIdleTimeout once forwarding starts.
type deadlineConn struct {
	net.Conn
	write time.Duration
	idle  time.Duration
}

func newDeadlineConn(c net.Conn, write, idle time.Duration) *deadlineConn {
	return &deadlineConn{Conn: c, write: write, idle: idle}
}

func (d *deadlineConn) Read(p []byte) (int, error) {
	if d.idle > 0 {
		_ = d.Conn.SetReadDeadline(time.Now().Add(d.idle))
	}
	return d.Conn.Read(p)
}

func (d *deadlineConn) Write(p []byte) (int, error) {
	if d.write > 0 {
		_ = d.Conn.SetWriteDeadline(time.Now().Add(d.write))
	}
	return d.Conn.Write(p)
}
