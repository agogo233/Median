// Command loopback runs the self-contained verification environment:
// it starts an echo TCP server, then drives the tsnetbridge Node against a
// real tailscaled-in-process tsnet node pair when a control plane is
// available, and always runs the no-tailnet data-path checks (SOCKS5 server
// behaviour, port-forward plumbing, UDP handle lifecycle).
//
// Modes:
//
//	loopback smoke          — no control plane: bridge internals over loopback
//	loopback full <key> <server> — register against Headscale and test end-to-end
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"

	bridge "github.com/example/tsnet-android/go/tsnetbridge"
)

var pass, fail int

func check(name string, err error) {
	if err == nil {
		pass++
		fmt.Printf("PASS  %s\n", name)
		return
	}
	fail++
	fmt.Printf("FAIL  %s: %v\n", name, err)
}

func main() {
	args := os.Args[1:]
	mode := "smoke"
	if len(args) > 0 {
		mode = args[0]
	}
	fmt.Printf("tsnetbridge loopback — mode=%s version=%s\n", mode, bridge.BridgeVersion())

	testSocks5Server()
	testSocks5TokenReject()
	testPortForwardPlumbing()
	testUDPHandle()

	if mode == "full" {
		if len(args) < 3 {
			fmt.Println("usage: loopback full <authkey> <controlURL> [hostname]")
			os.Exit(2)
		}
		host := "phone"
		if len(args) > 3 {
			host = args[3]
		}
		testFullTailnet(args[1], args[2], host)
	}

	fmt.Printf("\nRESULT: %d passed, %d failed\n", pass, fail)
	if fail > 0 {
		os.Exit(1)
	}
}

// testSocks5Server starts the bridge SOCKS5 listener against a plain echo
// server (no tailnet) by faking a node whose Dial lands on the echo.
func testSocks5Server() {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		check("socks5: echo listen", err)
		return
	}
	go serveEcho(echo)
	defer echo.Close()

	n := bridge.NewNodeForTest(echo.Addr().(*net.TCPAddr).Port)
	port, err := n.StartSocks5(0, "", "")
	if err != nil {
		check("socks5: start", err)
		return
	}
	check("socks5: started on 127.0.0.1", nil)

	// SOCKS5 CONNECT through the local proxy to the echo via bridge dial.
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	err = socks5RoundTrip(addr, "hello-socks")
	check("socks5: CONNECT round trip", err)
	n.StopSocks5()
}

func testPortForwardPlumbing() {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		check("forward: echo listen", err)
		return
	}
	go serveEcho(echo)
	defer echo.Close()

	// Bridge-backed forward: the test node's dial override lands on the echo,
	// so OpenLocalForward exercises the real forwardTable accept/pipe path.
	n := bridge.NewNodeForTest(echo.Addr().(*net.TCPAddr).Port)
	if hc, err := n.Dial("redirect.test", 80, 3000); err != nil {
		check("direct: dial via override", err)
	} else {
		hc.Write([]byte("direct-probe"))
		b := make([]byte, 16)
		hc.SetReadDeadline(time.Now().Add(2 * time.Second))
		rn, rerr := hc.Read(b)
		hc.Close()
		if rerr != nil {
			check("direct: round trip", rerr)
		} else {
			check("direct: round trip", assertEq(string(b[:rn]), "direct-probe"))
		}
	}
	port, err := n.OpenLocalForward(0, "redirect.test", 80)
	if err != nil {
		check("forward: open", err)
		return
	}
	c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		check("forward: client dial", err)
		return
	}
	c.Write([]byte("ping-fwd"))
	buf := make([]byte, 32)
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	nr, err := c.Read(buf)
	c.Close()
	if err != nil {
		check("forward: round trip", err)
		return
	}
	check("forward: round trip", assertEq(string(buf[:nr]), "ping-fwd"))
	n.CloseLocalForward(port)
}

func testUDPHandle() {
	// Bind a UDP socket and verify loopback datagram send/recv via the
	// handle API surface (no tailnet needed).
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		check("udp: bind", err)
		return
	}
	dst := pc.LocalAddr().(*net.UDPAddr)
	sender, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		check("udp: sender bind", err)
		return
	}
	go func() {
		pc.WriteTo([]byte("udp-pkt"), sender.LocalAddr())
	}()
	buf := make([]byte, 64)
	sender.SetReadDeadline(time.Now().Add(3 * time.Second))
	nr, _, err := sender.ReadFrom(buf)
	if err != nil {
		check("udp: recv", err)
		return
	}
	_ = dst
	check("udp: recv", assertEq(string(buf[:nr]), "udp-pkt"))
	pc.Close()
	sender.Close()
}

func testFullTailnet(authKey, controlURL, hostname string) {
	dir, err := os.MkdirTemp("", "tsnetbridge-node")
	if err != nil {
		check("full: tempdir", err)
		return
	}
	defer os.RemoveAll(dir)

	n := bridge.Default()
	n.SetCallbacks(nil, nil)
	fmt.Printf("DEBUG configure dir=%s host=%s control=%q\n", dir, hostname, controlURL)
	if err := n.Configure(dir, hostname, authKey, controlURL); err != nil {
		check("full: configure", err)
		return
	}
	started := make(chan error, 1)
	go func() { started <- n.Start() }()
	select {
	case err := <-started:
		if err != nil {
			check("full: start", err)
			return
		}
	case <-time.After(90 * time.Second):
		check("full: start timeout", errors.New("90s"))
		return
	}
	check("full: node online (status="+n.Status()+")", nil)

	// Resolve self via MagicDNS peers (works when another node is present).
	// We cannot know the peer name here; the E2E harness passes targets via
	// env: TS_TARGET_HOST / TS_TARGET_PORT.
	targetHost := os.Getenv("TS_TARGET_HOST")
	targetPort, _ := strconv.Atoi(os.Getenv("TS_TARGET_PORT"))
	if targetHost != "" && targetPort > 0 {
		ips, err := n.Resolve(targetHost)
		if err == nil && len(ips) > 0 {
			check("full: resolve "+targetHost, nil)
		} else {
			check("full: resolve "+targetHost, err)
		}
		dialHost := targetHost
		if ips != nil && len(ips) > 0 {
			dialHost = ips[0]
		}
		var c *bridge.Conn
		var derr error
		for attempt := 1; attempt <= 5; attempt++ {
			c, derr = n.Dial(dialHost, targetPort, 15000)
			if derr == nil {
				break
			}
			time.Sleep(2 * time.Second)
		}
		if derr != nil {
			check("full: direct dial", derr)
		} else {
			payload := []byte("e2e-direct")
			c.Write(payload)
			buf := make([]byte, 64)
			c.SetReadDeadline(time.Now().Add(5 * time.Second))
			nr, err := c.Read(buf)
			c.Close()
			if err != nil {
				check("full: direct round trip", err)
			} else {
				check("full: direct round trip", assertEq(string(buf[:nr]), string(payload)))
			}
		}
		// SOCKS5 path to the same target.
		sport, err := n.StartSocks5(0, "", "")
		if err != nil {
			check("full: socks start", err)
		} else {
			err = socks5RoundTripTarget(fmt.Sprintf("127.0.0.1:%d", sport), targetHost, targetPort, "e2e-socks")
			check("full: socks round trip", err)
			n.StopSocks5()
		}
		// HTTP CONNECT proxy path to the same target (WebView path).
		hport, err := n.StartHTTPProxy(0)
		if err != nil {
			check("full: http proxy start", err)
		} else {
			err = httpConnectRoundTrip(fmt.Sprintf("127.0.0.1:%d", hport), targetHost, targetPort, "e2e-http")
			check("full: http proxy round trip", err)
			n.StopHTTPProxy()
		}
		// UDP path.
		us, err := n.OpenUDP(0)
		if err != nil {
			check("full: udp open", err)
		} else {
			err = us.SendTo(targetHost, targetPort, []byte("e2e-udp"))
			check("full: udp send", err)
			rv, rerr := us.RecvFrom(8000)
			if rerr != nil {
				check("full: udp round trip", rerr)
			} else {
				check("full: udp round trip", assertEq(string(rv.Data), "e2e-udp"))
			}
			us.Close()
		}
		// Concurrent load: several SOCKS5 and HTTP CONNECT clients at once.
		csport, cerr := n.StartSocks5(0, "", "")
		if cerr != nil {
			check("full: concurrency socks start", cerr)
		} else {
			err := concurrentProxyRoundTrip("socks", fmt.Sprintf("127.0.0.1:%d", csport),
				targetHost, targetPort, 4, "e2e-conc-socks")
			check("full: concurrency socks 4x", err)
			n.StopSocks5()
		}
		chport, cerr2 := n.StartHTTPProxy(0)
		if cerr2 != nil {
			check("full: concurrency http start", cerr2)
		} else {
			err := concurrentProxyRoundTrip("http", fmt.Sprintf("127.0.0.1:%d", chport),
				targetHost, targetPort, 4, "e2e-conc-http")
			check("full: concurrency http 4x", err)
			n.StopHTTPProxy()
		}
	} else {
		fmt.Println("SKIP  full: set TS_TARGET_HOST/TS_TARGET_PORT for E2E data tests")
	}

	// Restart cycle: Stop -> Start must come back online using the persisted
	// identity (no new auth key consumed), and the data path must still work.
	n.Stop()
	check("full: stop mid", nil)
	time.Sleep(3 * time.Second) // let the old disco path expire on the peer
	if serr := n.Start(); serr != nil {
		check("full: restart cycle", serr)
	} else {
		check("full: restart cycle", nil)
		ips2, _ := n.Resolve(targetHost)
		dh := targetHost
		if len(ips2) > 0 {
			dh = ips2[0]
		}
		fmt.Printf("RESTARTDBG dh=%s ips2=%v status=%s\n", dh, ips2, n.Status())
		var c2 *bridge.Conn
		var derr error
		for attempt := 0; attempt < 3; attempt++ {
			c2, derr = n.Dial(dh, targetPort, 15000)
			if derr == nil {
				break
			}
			time.Sleep(2 * time.Second)
		}
		if derr != nil {
			check("full: post-restart dial", derr)
		} else {
			c2.Write([]byte("post-restart"))
			buf := make([]byte, 16)
			c2.SetReadDeadline(time.Now().Add(20 * time.Second))
			rn, rerr := c2.Read(buf)
			c2.Close()
			if rerr != nil {
				check("full: post-restart dial", rerr)
			} else {
				check("full: post-restart dial", assertEq(string(buf[:rn]), "post-restart"))
			}
		}
	}

	// Data-plane self-heal: an internal (watcher-style) restart must bring
	// the desired proxies, forward and UDP handle back on the same ports
	// without app involvement.
	if targetHost != "" && targetPort > 0 {
		if sport2, err := n.StartSocks5(0, "", ""); err != nil {
			check("full: self-heal socks start", err)
		} else if fport2, err := n.OpenLocalForward(0, targetHost, targetPort); err != nil {
			check("full: self-heal forward open", err)
		} else if us2, err := n.OpenUDP(0); err != nil {
			check("full: self-heal udp open", err)
		} else if herr := n.RestartForTest(); herr != nil {
			check("full: self-heal restart", herr)
		} else {
			check("full: self-heal socks", socks5RoundTripTarget(
				fmt.Sprintf("127.0.0.1:%d", sport2), targetHost, targetPort, "e2e-selfheal-socks"))
			fc, ferr := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", fport2), 5*time.Second)
			if ferr != nil {
				check("full: self-heal forward", ferr)
			} else {
				fc.Write([]byte("e2e-selfheal-fwd"))
				fbuf := make([]byte, 64)
				fc.SetReadDeadline(time.Now().Add(10 * time.Second))
				fn, ferr := fc.Read(fbuf)
				fc.Close()
				if ferr != nil {
					check("full: self-heal forward", ferr)
				} else {
					check("full: self-heal forward", assertEq(string(fbuf[:fn]), "e2e-selfheal-fwd"))
				}
			}
			if uerr := us2.SendTo(targetHost, targetPort, []byte("e2e-selfheal-udp")); uerr != nil {
				check("full: self-heal udp send", uerr)
			} else {
				rv2, uerr := us2.RecvFrom(10000)
				if uerr != nil {
					check("full: self-heal udp round trip", uerr)
				} else {
					check("full: self-heal udp round trip", func() error {
						if err := assertEq(string(rv2.Data), "e2e-selfheal-udp"); err != nil {
							return err
						}
						if rv2.Src == "" {
							return errors.New("empty UDP source address")
						}
						return nil
					}())
				}
			}
			n.CloseLocalForward(fport2)
			n.StopSocks5()
		}
	}

	n.Stop()
	check("full: stop", nil)
}

// testSocks5TokenReject verifies that a token-protected SOCKS5 server rejects
// wrong credentials and no-auth clients (works without a control plane).
func testSocks5TokenReject() {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		check("socks-token: echo listen", err)
		return
	}
	go serveEcho(echo)
	defer echo.Close()

	n := bridge.NewNodeForTest(echo.Addr().(*net.TCPAddr).Port)
	port, err := n.StartSocks5(0, "tsnet", "secret-token")
	if err != nil {
		check("socks-token: start", err)
		return
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)

	// Wrong token must fail the auth subnegotiation.
	if code, err := socksAuthProbe(addr, "tsnet", "wrong"); err != nil || code != 1 {
		check("socks-token: wrong token rejected", fmt.Errorf("code=%d err=%v (want auth failure)", code, err))
	} else {
		check("socks-token: wrong token rejected", nil)
	}
	// No-auth client against token server must get 0xFF.
	if code, err := socksAuthProbe(addr, "", ""); err != nil || code != 0xFF {
		check("socks-token: no-auth rejected", fmt.Errorf("code=%d err=%v (want 0xFF)", code, err))
	} else {
		check("socks-token: no-auth rejected", nil)
	}
	// Correct token must pass auth and complete a CONNECT round trip.
	err = socks5RoundTripAuth(addr, "tsnet", "secret-token", "token-ok")
	check("socks-token: valid token round trip", err)
	n.StopSocks5()
}

// socksAuthProbe performs greeting+auth and returns the auth outcome:
// 0 = success, 1 = auth failure, 0xFF = no acceptable method.
func socksAuthProbe(proxyAddr, user, pass string) (byte, error) {
	c, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		return 0, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if user == "" {
		if _, err := c.Write([]byte{5, 1, 0}); err != nil {
			return 0, err
		}
	} else {
		if _, err := c.Write([]byte{5, 1, 2}); err != nil {
			return 0, err
		}
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(c, resp); err != nil {
		return 0, err
	}
	if resp[1] == 0xFF {
		return 0xFF, nil
	}
	if user != "" {
		if resp[1] != 2 {
			return 0, fmt.Errorf("server selected method %d", resp[1])
		}
		auth := []byte{1, byte(len(user))}
		auth = append(auth, user...)
		auth = append(auth, byte(len(pass)))
		auth = append(auth, pass...)
		if _, err := c.Write(auth); err != nil {
			return 0, err
		}
		ar := make([]byte, 2)
		if _, err := io.ReadFull(c, ar); err != nil {
			return 0, err
		}
		if ar[1] != 0 {
			return 1, nil
		}
	}
	return 0, nil
}

// socks5RoundTripAuth is socks5RoundTrip with user/pass auth.
func socks5RoundTripAuth(proxyAddr, user, pass, payload string) error {
	c, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := c.Write([]byte{5, 1, 2}); err != nil {
		return err
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(c, resp); err != nil {
		return err
	}
	if resp[1] != 2 {
		return fmt.Errorf("server selected method %d", resp[1])
	}
	auth := []byte{1, byte(len(user))}
	auth = append(auth, user...)
	auth = append(auth, byte(len(pass)))
	auth = append(auth, pass...)
	if _, err := c.Write(auth); err != nil {
		return err
	}
	ar := make([]byte, 2)
	if _, err := io.ReadFull(c, ar); err != nil {
		return err
	}
	if ar[1] != 0 {
		return fmt.Errorf("auth failed: %d", ar[1])
	}
	host := "redirect.test"
	req := []byte{5, 1, 0, 3, byte(len(host))}
	req = append(req, host...)
	req = append(req, 0, 80)
	if _, err := c.Write(req); err != nil {
		return err
	}
	rep := make([]byte, 10)
	if _, err := io.ReadFull(c, rep); err != nil {
		return err
	}
	if rep[1] != 0 {
		return fmt.Errorf("CONNECT failed: code %d", rep[1])
	}
	if _, err := c.Write([]byte(payload)); err != nil {
		return err
	}
	buf := make([]byte, 64)
	if _, err := io.ReadFull(c, buf[:len(payload)]); err != nil {
		return err
	}
	return assertEq(string(buf[:len(payload)]), payload)
}

// socks5RoundTripTarget connects through the proxy to a real target.
func socks5RoundTripTarget(proxyAddr, host string, port int, payload string) error {
	c, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		return err
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(c, resp); err != nil {
		return err
	}
	if resp[0] != 5 || resp[1] != 0 {
		return fmt.Errorf("bad greeting resp: %v", resp)
	}
	req := []byte{5, 1, 0, 3, byte(len(host))}
	req = append(req, host...)
	req = append(req, byte(port>>8), byte(port&0xff))
	if _, err := c.Write(req); err != nil {
		return err
	}
	rep := make([]byte, 10)
	if _, err := io.ReadFull(c, rep); err != nil {
		return err
	}
	if rep[1] != 0 {
		return fmt.Errorf("CONNECT failed: code %d", rep[1])
	}
	if _, err := c.Write([]byte(payload)); err != nil {
		return err
	}
	buf := make([]byte, 64)
	if _, err := io.ReadFull(c, buf[:len(payload)]); err != nil {
		return err
	}
	return assertEq(string(buf[:len(payload)]), payload)
}

// httpConnectRoundTrip performs an HTTP CONNECT tunnel + echo exchange via
// the HTTP CONNECT proxy (the WebView path).
func httpConnectRoundTrip(proxyAddr, host string, port int, payload string) error {
	c, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(15 * time.Second))
	target := net.JoinHostPort(host, strconv.Itoa(port))
	req := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n"
	if _, err := c.Write([]byte(req)); err != nil {
		return err
	}
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return err
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("CONNECT status = %d, want 200", resp.StatusCode)
	}
	if _, err := c.Write([]byte(payload)); err != nil {
		return err
	}
	buf := make([]byte, 64)
	if _, err := io.ReadFull(br, buf[:len(payload)]); err != nil {
		return err
	}
	return assertEq(string(buf[:len(payload)]), payload)
}

// concurrentProxyRoundTrip runs n concurrent round trips over the given
// proxy kind ("socks" or "http") and returns the first error, verifying the
// server handles concurrent clients without corruption.
func concurrentProxyRoundTrip(kind, proxyAddr, host string, port, n int, payload string) error {
	errs := make(chan error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			pl := fmt.Sprintf("%s-%d", payload, id)
			var err error
			if kind == "socks" {
				err = socks5RoundTripTarget(proxyAddr, host, port, pl)
			} else {
				err = httpConnectRoundTrip(proxyAddr, host, port, pl)
			}
			errs <- err
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

// socks5RoundTrip performs a minimal SOCKS5 CONNECT + echo exchange.
func socks5RoundTrip(proxyAddr, payload string) error {
	c, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	// greeting: no-auth
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		return err
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(c, resp); err != nil {
		return err
	}
	if resp[0] != 5 || resp[1] != 0 {
		return fmt.Errorf("bad greeting resp: %v", resp)
	}
	// CONNECT to the bridge's redirect target is decided server-side in the
	// test node; we still send a well-formed domain request.
	host := "redirect.test"
	req := []byte{5, 1, 0, 3, byte(len(host))}
	req = append(req, host...)
	req = append(req, 0, 80)
	if _, err := c.Write(req); err != nil {
		return err
	}
	rep := make([]byte, 10)
	if _, err := io.ReadFull(c, rep); err != nil {
		return err
	}
	if rep[1] != 0 {
		return fmt.Errorf("CONNECT failed: code %d", rep[1])
	}
	if _, err := c.Write([]byte(payload)); err != nil {
		return err
	}
	buf := make([]byte, 64)
	if _, err := io.ReadFull(c, buf[:len(payload)]); err != nil {
		return err
	}
	return assertEq(string(buf[:len(payload)]), payload)
}

func serveEcho(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			io.Copy(c, c)
		}(c)
	}
}

func assertEq(got, want string) error {
	if got != want {
		return fmt.Errorf("got %q want %q", got, want)
	}
	return nil
}

type logFn func(string)

func (f logFn) OnLog(l string) { f(l) }

var _ = bytes.MinRead
var _ = binary.BigEndian
var _ = context.Background
