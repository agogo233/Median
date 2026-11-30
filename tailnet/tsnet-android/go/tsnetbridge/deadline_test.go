package tsnetbridge

import (
	"io"
	"net"
	"testing"
	"time"
)

const (
	testWriteTimeout = 20 * time.Millisecond
	testIdleTimeout  = 20 * time.Millisecond
)

func TestDeadlineConnWriteTimeout(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	cd := newDeadlineConn(a, testWriteTimeout, 0)
	done := make(chan error, 1)
	go func() {
		// b never reads; the write must fail on the write deadline instead of
		// blocking forever.
		_, err := cd.Write(make([]byte, 4096))
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("write to a stalled peer returned a nil error")
		}
	case <-time.After(time.Second):
		t.Fatal("write deadline did not fire for a stalled peer")
	}
}

func TestDeadlineConnIdleReadTimeout(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	cd := newDeadlineConn(a, 0, testIdleTimeout)
	done := make(chan error, 1)
	go func() {
		// b never writes; the read must fail on the idle deadline instead of
		// blocking forever.
		_, err := cd.Read(make([]byte, 1))
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("read from a silent peer returned a nil error")
		}
	case <-time.After(time.Second):
		t.Fatal("idle read deadline did not fire for a silent peer")
	}
}

func TestDeadlineConnZeroTimeoutsPassData(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	// Zero durations disable deadlines; data written after a delay must still
	// arrive (no premature deadline, no missed data).
	cd := newDeadlineConn(a, 0, 0)
	go func() {
		time.Sleep(50 * time.Millisecond)
		_, _ = b.Write([]byte("ping"))
	}()
	buf := make([]byte, 4)
	if _, err := io.ReadFull(cd, buf); err != nil {
		t.Fatalf("read with disabled deadlines failed: %v", err)
	}
	if string(buf) != "ping" {
		t.Fatalf("unexpected payload %q", buf)
	}
}

func TestDeadlineConnRoundTrip(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	cd := newDeadlineConn(a, time.Second, time.Second)
	go func() {
		_, _ = b.Write([]byte("ping"))
	}()
	buf := make([]byte, 4)
	if _, err := io.ReadFull(cd, buf); err != nil {
		t.Fatalf("read through deadlineConn failed: %v", err)
	}
	if string(buf) != "ping" {
		t.Fatalf("unexpected payload %q", buf)
	}
	// net.Pipe writes block until the peer reads, so start the read back
	// before writing the response.
	buf2 := make([]byte, 4)
	read := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(b, buf2)
		read <- err
	}()
	if _, err := cd.Write([]byte("pong")); err != nil {
		t.Fatalf("write through deadlineConn failed: %v", err)
	}
	if err := <-read; err != nil {
		t.Fatalf("read back through deadlineConn failed: %v", err)
	}
	if string(buf2) != "pong" {
		t.Fatalf("unexpected payload %q", buf2)
	}
}

func TestPipeBothExitsOnStalledPeers(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	// Both ends stall with no data; the idle deadlines must let pipeBoth
	// return instead of pinning the caller forever.
	wa := newDeadlineConn(a, testWriteTimeout, testIdleTimeout)
	wb := newDeadlineConn(b, testWriteTimeout, testIdleTimeout)
	done := make(chan struct{})
	go func() {
		pipeBoth(wa, wb)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("pipeBoth did not exit when peers stalled")
	}
}
