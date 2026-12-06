package tsnetbridge

import (
	"errors"
	"net"
	"time"
)

// errCloseWriteUnsupported reports a half-close on a conn without one.
var errCloseWriteUnsupported = errors.New("tsnetbridge: close-write unsupported")

// proxyWriteTimeout bounds each write to a forwarded peer so a consumer that
// has stopped reading cannot pin a proxy goroutine forever.
const proxyWriteTimeout = 60 * time.Second

// proxyIdleTimeout closes a forwarded tunnel when no data flows in either
// direction for the duration.
const proxyIdleTimeout = 120 * time.Second

// defaultConnReadIdle is the rolling read idle window applied to Conn
// handles whose caller never set an explicit read deadline: every read
// re-arms the window, so active transfers are unaffected while a silent
// peer surfaces as a deadline error instead of a hang.
const defaultConnReadIdle = 5 * time.Minute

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

// CloseWrite propagates a graceful half-close to the underlying conn when it
// supports one (real TCP does; net.Pipe does not). The explicit method makes
// the wrapper satisfy pipeBoth's CloseWrite assertion — embedding the
// net.Conn interface alone never promotes it.
func (d *deadlineConn) CloseWrite() error {
	if cw, ok := d.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errCloseWriteUnsupported
}
