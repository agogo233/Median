package tsnetbridge

import (
	"bufio"
	"fmt"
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

// TestHTTPProxyCONNECT verifies the HTTP CONNECT tunnel against the test
// node's dial override (a local echo server). It exercises:
//   - CONNECT success, data round trip through the tunnel
//   - CONNECT to an unreachable target returns 502
func TestHTTPProxyCONNECT(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			c, e := echo.Accept()
			if e != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	n := NewNodeForTest(echo.Addr().(*net.TCPAddr).Port)
	port, err := n.StartHTTPProxy(0)
	if err != nil {
		t.Fatal(err)
	}
	defer n.StopHTTPProxy()
	addr := "127.0.0.1:" + strconv.Itoa(port)

	t.Run("connect round trip", func(t *testing.T) {
		if err := httpConnectEcho(addr, "through-tunnel"); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("bad target returns 502", func(t *testing.T) {
		// A node whose dial always fails.
		n2 := NewNodeForTest(1) // port 1 on loopback is refused
		p2, err := n2.StartHTTPProxy(0)
		if err != nil {
			t.Fatal(err)
		}
		defer n2.StopHTTPProxy()
		c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(p2))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		fmt.Fprintf(c, "CONNECT 127.0.0.1:1 HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\r\n")
		br := bufio.NewReader(c)
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != 502 {
			t.Fatalf("bad target status = %d, want 502", resp.StatusCode)
		}
	})
}

// TestHTTPProxyOnLoopback verifies the hardened controller can bind a random
// loopback address instead of always sharing 127.0.0.1, and that non-loopback
// bindings are rejected.
func TestHTTPProxyOnLoopback(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			c, e := echo.Accept()
			if e != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	n := NewNodeForTest(echo.Addr().(*net.TCPAddr).Port)
	host := "127.42.0.9"
	port, err := n.StartHTTPProxyOn(host, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer n.StopHTTPProxy()
	if err := httpConnectEcho(net.JoinHostPort(host, strconv.Itoa(port)), "random-loopback"); err != nil {
		t.Fatal(err)
	}

	n2 := NewNodeForTest(1)
	if _, err := n2.StartHTTPProxyOn("0.0.0.0", 0); err == nil {
		n2.StopHTTPProxy()
		t.Fatal("non-loopback HTTP proxy host was accepted")
	}
	if _, err := n2.StartHTTPProxyOn("::1", 0); err == nil {
		n2.StopHTTPProxy()
		t.Fatal("IPv6 HTTP proxy host was accepted")
	}
}

// TestHTTPProxyPlain verifies absolute-form HTTP requests are forwarded with
// an origin-form request and that https:// absolute-form is rejected (WebView
// uses CONNECT for https).
func TestHTTPProxyPlain(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.RequestURI != "/plain" {
			t.Errorf("origin RequestURI = %q, want /plain", r.RequestURI)
		}
		w.Header().Set("Content-Type", "text/plain")
		io.WriteString(w, "plain-ok")
	}))
	defer origin.Close()

	n := NewNodeForTest(origin.Listener.Addr().(*net.TCPAddr).Port)
	port, err := n.StartHTTPProxy(0)
	if err != nil {
		t.Fatal(err)
	}
	defer n.StopHTTPProxy()

	proxyURL, err := url.Parse("http://127.0.0.1:" + strconv.Itoa(port))
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   5 * time.Second,
	}
	req, err := http.NewRequest(http.MethodGet, "http://origin.test/plain", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", "http://100.64.0.1")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || string(body) != "plain-ok" {
		t.Fatalf("status/body = %d %q, want 200 plain-ok", resp.StatusCode, body)
	}

	c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(c, "GET https://secure.test/ HTTP/1.1\r\nHost: secure.test\r\nOrigin: http://100.64.0.1\r\n\r\n")
	br := bufio.NewReader(c)
	resp2, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusBadRequest {
		t.Fatalf("https absolute status = %d, want 400", resp2.StatusCode)
	}
}

// TestHTTPProxyUpstreamFailureReturns502 pins the best-effort 502 written to
// the client when the upstream hangs up without answering: a bare EOF would
// leave the client unable to tell a proxy failure from an origin failure.
func TestHTTPProxyUpstreamFailureReturns502(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, e := ln.Accept()
			if e != nil {
				return
			}
			c.Close()
		}
	}()
	n := NewNodeForTest(ln.Addr().(*net.TCPAddr).Port)
	port, err := n.StartHTTPProxy(0)
	if err != nil {
		t.Fatal(err)
	}
	defer n.StopHTTPProxy()

	c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(c, "GET http://origin.test/plain HTTP/1.1\r\nHost: origin.test\r\nOrigin: http://100.64.0.1\r\n\r\n")
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("upstream failure status = %d, want 502", resp.StatusCode)
	}
}

// TestHTTPProxyLifecycle verifies start/repeat-start/stop semantics.
func TestHTTPProxyLifecycle(t *testing.T) {
	n := NewNodeForTest(0)
	port, err := n.StartHTTPProxy(0)
	if err != nil {
		t.Fatal(err)
	}
	if port <= 0 {
		t.Fatalf("port = %d, want > 0", port)
	}
	// Second start on the same node must fail with E_ALREADY_RUNNING.
	if _, err := n.StartHTTPProxy(0); err == nil {
		t.Fatal("second start should fail")
	} else if errorCode(err) != CodeAlreadyRun {
		t.Fatalf("second start code = %q, want %q", errorCode(err), CodeAlreadyRun)
	}
	n.StopHTTPProxy()
	// Restart after stop works.
	port2, err := n.StartHTTPProxy(0)
	if err != nil {
		t.Fatal(err)
	}
	if port2 <= 0 {
		t.Fatalf("port2 = %d", port2)
	}
	n.StopHTTPProxy()
}

// httpConnectEcho performs a CONNECT tunnel to the proxy's dial override
// (echo server) and verifies a payload round trip. Read uses br because the
// CONNECT response reader may have buffered tunnel bytes.
func httpConnectEcho(addr, payload string) error {
	c, err := net.Dial("tcp", addr)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(c, "CONNECT redirect.test:80 HTTP/1.1\r\nHost: redirect.test:80\r\n\r\n")
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return err
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("CONNECT status = %d, want 200", resp.StatusCode)
	}
	if _, err := io.WriteString(c, payload); err != nil {
		return err
	}
	buf := make([]byte, len(payload))
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, rerr := io.ReadFull(br, buf); rerr != nil {
		return rerr
	}
	if got := string(buf); got != payload {
		return fmt.Errorf("tunnel data = %q, want %q", got, payload)
	}
	return nil
}

// TestProxyConcurrent runs several HTTP CONNECT clients against one proxy at
// the same time (race detector in CI makes this a real concurrency check).
func TestProxyConcurrent(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			c, e := echo.Accept()
			if e != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	n := NewNodeForTest(echo.Addr().(*net.TCPAddr).Port)
	port, err := n.StartHTTPProxy(0)
	if err != nil {
		t.Fatal(err)
	}
	defer n.StopHTTPProxy()
	addr := "127.0.0.1:" + strconv.Itoa(port)

	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			errs <- httpConnectEcho(addr, fmt.Sprintf("payload-%d", id))
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent CONNECT failed: %v", err)
		}
	}
}
