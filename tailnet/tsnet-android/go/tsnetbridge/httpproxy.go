package tsnetbridge

import (
	"bufio"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const proxyOriginTokenHeader = "X-Median-Tailnet-Internal"

// httpProxyServer is a minimal HTTP proxy bound to a caller-selected loopback
// address. WebView's androidx.webkit ProxyConfig only supports HTTP proxies
// (host:port, no SOCKS scheme), so the WebView path uses this proxy. CONNECT is
// used for https://; absolute-form plain HTTP requests are forwarded as
// one-shot upstream requests. Every target is dialed through the tsnet node.
//
// Security: Android loopback is shared by ordinary apps, so a loopback listener
// is not an authentication boundary. The Android controller picks a random
// 127/8 address and an ephemeral port to make accidental discovery unlikely,
// but a malicious app that finds the listener can still use it. Without an
// exit node, dials are additionally filtered to tailnet-reachable targets
// (see Node.checkProxyTarget) so the listener cannot be used for public
// egress. Keep this defense-in-depth property and treat stronger proof
// (UID/VpnService) as future work; do not describe the listener as app-isolated.

// httpHandshakeTimeout caps the request-read phase so a stuck client cannot
// pin a goroutine forever.
const httpHandshakeTimeout = 30 * time.Second

// maxHTTPProxyConns bounds accepted-but-unfinished proxy connections so a
// local port scanner cannot exhaust file descriptors or goroutines.
const maxHTTPProxyConns = 256

type httpProxyServer struct {
	ln     net.Listener
	node   *Node
	wg     sync.WaitGroup
	mu     sync.Mutex
	closed bool
	conns  map[net.Conn]struct{}
}

// StartHTTPProxy starts a local HTTP CONNECT proxy on 127.0.0.1.
// Returns the actual bound port (0 picks an ephemeral port).
func (n *Node) StartHTTPProxy(listenPort int) (int, error) {
	return n.StartHTTPProxyOn("127.0.0.1", listenPort)
}

// StartHTTPProxyOn starts a local HTTP CONNECT proxy on an IPv4 loopback
// address. listenHost must be a 127/8 IP literal; an empty value defaults to
// 127.0.0.1. Returns the actual bound port (0 picks an ephemeral port).
func (n *Node) StartHTTPProxyOn(listenHost string, listenPort int) (int, error) {
	port, err := n.startHTTPProxyInner(listenHost, listenPort)
	if err != nil {
		return 0, err
	}
	n.resetDataPlaneErrors()
	return port, nil
}

func normalizeLoopbackHost(raw string) (string, error) {
	host := strings.TrimSpace(raw)
	if host == "" {
		host = "127.0.0.1"
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.To4() == nil || !ip.IsLoopback() {
		return "", bridgeErr(CodeListenFail, "http proxy host must be IPv4 loopback", nil)
	}
	return ip.String(), nil
}

func (n *Node) startHTTPProxyInner(listenHost string, listenPort int) (int, error) {
	host, err := normalizeLoopbackHost(listenHost)
	if err != nil {
		return 0, err
	}
	listenHost = host
	if n.dialOverride == nil && n.runningServer() == nil {
		return 0, ErrNotRunning
	}
	// Same lock discipline as startSocks5Inner: liveness check, listener
	// creation, install and desired-state recording under one n.mu hold.
	n.mu.Lock()
	if n.state != StateRunning && n.dialOverride == nil {
		n.mu.Unlock()
		return 0, ErrNotRunning
	}
	if n.httpProxy != nil {
		n.mu.Unlock()
		return 0, bridgeErr(CodeAlreadyRun, "http proxy already running", nil)
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(listenHost, strconv.Itoa(listenPort)))
	if err != nil {
		n.mu.Unlock()
		return 0, bridgeErr(CodeListenFail, "http proxy listen", err)
	}
	s := &httpProxyServer{ln: ln, node: n, conns: make(map[net.Conn]struct{})}
	n.httpProxy = s
	n.wantHttp = true
	n.wantHttpHost = listenHost
	n.wantHttpPort = ln.Addr().(*net.TCPAddr).Port
	n.mu.Unlock()
	s.wg.Add(1)
	go s.serve()
	return ln.Addr().(*net.TCPAddr).Port, nil
}

// StopHTTPProxy stops the local HTTP proxy if running.
func (n *Node) StopHTTPProxy() {
	n.mu.Lock()
	s := n.httpProxy
	n.httpProxy = nil
	n.wantHttp = false
	n.wantHttpHost = ""
	n.wantHttpPort = 0
	n.mu.Unlock()
	if s != nil {
		s.Close()
	}
}

func (s *httpProxyServer) Close() {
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

func (s *httpProxyServer) track(c net.Conn) bool {
	s.mu.Lock()
	if s.closed || len(s.conns) >= maxHTTPProxyConns {
		s.mu.Unlock()
		_ = c.Close()
		return false
	}
	s.conns[c] = struct{}{}
	s.mu.Unlock()
	return true
}

func (s *httpProxyServer) untrack(c net.Conn) {
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
}

func (s *httpProxyServer) serve() {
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
			// Transient accept failures must not kill the proxy: the WebView
			// would keep hitting a port nothing serves.
			if !logged && s.node != nil {
				s.node.logf("http proxy: transient accept error: %v", err)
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
					s.node.logf("http proxy: handle panic: %v", r)
				}
			}()
			s.handle(c)
		}()
	}
}

func (s *httpProxyServer) handle(c net.Conn) {
	if !s.track(c) {
		return
	}
	defer s.untrack(c)
	defer c.Close()
	// Wrap once at the entry point so every phase (request read, CONNECT
	// tunnel, upgrade tunnel, one-shot forwarding) gets per-operation
	// deadlines; the idle window starts at the handshake cap and is widened
	// to the forwarding idle timeout once the tunnel is established.
	cd := newDeadlineConn(c, proxyWriteTimeout, httpHandshakeTimeout)
	br := bufio.NewReader(cd)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	defer req.Body.Close()
	if req.Method == http.MethodConnect {
		s.handleConnect(cd, req, br)
		return
	}
	s.handleHTTP(cd, req, br)
}

func (s *httpProxyServer) handleConnect(c *deadlineConn, req *http.Request, br *bufio.Reader) {
	host, port, err := splitTarget(req.Host, "443")
	if err != nil {
		writeProxyStatus(c, http.StatusBadRequest)
		return
	}
	// Widen the idle window from the handshake cap to the forwarding idle
	// timeout before dialing; the wrapper applies it on every tunnel read.
	c.idle = proxyIdleTimeout
	target, err := s.dialTarget(host, port)
	if err != nil {
		s.logDialError("CONNECT", host, port, err)
		writeProxyStatus(c, http.StatusBadGateway)
		return
	}
	defer target.Close()
	if _, err := io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	pipeBoth(&bufferedConn{Conn: c, r: br}, newDeadlineConn(target.raw(), proxyWriteTimeout, proxyIdleTimeout))
}

// proxyOriginHost extracts the host from an Origin or Referer value without
// trusting path or userinfo. A bare host:port is accepted as well.
func proxyOriginHost(raw string) string {
	value := strings.TrimSpace(raw)
	if value == "" || value == "null" {
		return ""
	}
	if strings.Contains(value, "://") {
		u, err := url.Parse(value)
		if err != nil {
			return ""
		}
		return strings.Trim(u.Hostname(), "[]")
	}
	if host, _, err := net.SplitHostPort(value); err == nil {
		return strings.Trim(host, "[]")
	}
	return strings.Trim(value, "[]")
}

// authorizeProxyHTTP gates absolute-form requests by their page origin so a
// public page cannot borrow the proxy to reach tailnet-only services. The
// app's per-session token covers app-originated requests with no page origin;
// browser-controlled fetch metadata covers address-bar navigation and
// same-origin subresources (a page that hides its Referer still carries
// Sec-Fetch-Site: same-origin). "same-site" is NOT trusted on its own: a
// split-DNS internal name can share a registrable site with a public sibling
// subdomain. CONNECT is handled separately and has no page-origin information.
func (n *Node) authorizeProxyHTTP(req *http.Request) bool {
	if n == nil {
		return false
	}
	n.mu.Lock()
	token := n.proxyOriginToken
	n.mu.Unlock()
	if token != "" && subtle.ConstantTimeCompare(
		[]byte(req.Header.Get(proxyOriginTokenHeader)), []byte(token)) == 1 {
		return true
	}
	acceptHTML := strings.Contains(strings.ToLower(req.Header.Get("Accept")), "text/html")
	ua := req.Header.Get("User-Agent")
	browserUA := strings.Contains(ua, "Mozilla/5.0") && strings.Contains(ua, "AppleWebKit/")
	// Top-level navigation: the browser tags the destination document. Some
	// WebView builds only send Sec-Fetch-Dest (not Mode), so the dest alone
	// is the navigation proof; a subresource fetch never claims document.
	if strings.EqualFold(req.Header.Get("Sec-Fetch-Dest"), "document") {
		return true
	}
	// Same-origin subresources from a page already inside the tailnet:
	// covers Referrer-Policy: no-referrer pages whose Referer is empty.
	// Cross-site and cross-origin subresources still fall through to the
	// origin check.
	if strings.EqualFold(strings.TrimSpace(req.Header.Get("Sec-Fetch-Site")), "same-origin") {
		return true
	}
	// Embedder-initiated navigation: Android WebView's loadUrl (address bar,
	// retry, history/reload) does not attach Fetch Metadata at all. A request
	// with no Origin/Referer/Sec-Fetch-* and a document Accept carrying the
	// browser UA is the app's own top-level navigation, not a page fetch:
	// modern WebView (Chromium 76+) renderer requests always carry at least
	// Sec-Fetch-Site (which page JS cannot forge or drop), and the browser UA
	// excludes the app's own java.net stack (Dalvik UA). Older engines rely on
	// the UA + Accept heuristic alone.
	if req.Method == http.MethodGet && req.Header.Get("Origin") == "" &&
		req.Header.Get("Referer") == "" && req.Header.Get("Sec-Fetch-Dest") == "" &&
		req.Header.Get("Sec-Fetch-Site") == "" && req.Header.Get("Sec-Fetch-Mode") == "" &&
		acceptHTML && browserUA {
		return true
	}
	for _, key := range []string{"Origin", "Referer"} {
		host := proxyOriginHost(req.Header.Get(key))
		if host != "" && n.isInternalProxyOrigin(host) {
			return true
		}
	}
	target := req.Host
	if target == "" && req.URL != nil {
		target = req.URL.Host
	}
	n.logf("http proxy: 403 %s %q: origin gate rejected (dest=%q site=%q mode=%q hasOrigin=%t hasReferer=%t acceptHtml=%t browserUa=%t)",
		req.Method, target, req.Header.Get("Sec-Fetch-Dest"), req.Header.Get("Sec-Fetch-Site"),
		req.Header.Get("Sec-Fetch-Mode"), req.Header.Get("Origin") != "", req.Header.Get("Referer") != "",
		acceptHTML, browserUA)
	return false
}

// isInternalProxyOrigin classifies an origin host independently of the
// exit-node setting, using only tailnet address families and shared routes.
func (n *Node) isInternalProxyOrigin(rawHost string) bool {
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rawHost)), ".")
	if host == "" || host == "ts.net" || strings.HasSuffix(host, ".ts.net") {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		return n.isTailnetTargetIP(ip)
	}
	if n.originNegativelyCached(host) {
		return false
	}
	resolved, err := n.resolveForProxy(host)
	if err != nil {
		// Memoize only definitive DNS negatives; transient failures
		// (restart windows, local-client I/O) must not 403 a genuinely
		// internal origin for the whole TTL.
		if errorCode(err) == CodeDNSNoMatch {
			n.originNegCachePut(host)
		}
		return false
	}
	ip := net.ParseIP(resolved)
	internal := ip != nil && n.isTailnetTargetIP(ip)
	if !internal && n.dialOverride == nil {
		// Public verdict on the real resolver path: memoize so repeated
		// subresources from the same page skip the node-DNS round trip.
		n.originNegCachePut(host)
	}
	return internal
}

// originNegCacheTTL bounds how long a memoized "public host is not a tailnet
// origin" verdict stays valid. It is a variable so tests can force expiry.
var originNegCacheTTL = 30 * time.Second

// originNegCacheMax caps the memo; a full sweep drops stale entries first.
const originNegCacheMax = 512

func (n *Node) originNegativelyCached(host string) bool {
	n.originNegMu.Lock()
	defer n.originNegMu.Unlock()
	seen, ok := n.originNegCache[host]
	return ok && time.Since(seen) < originNegCacheTTL
}

func (n *Node) originNegCachePut(host string) {
	n.originNegMu.Lock()
	defer n.originNegMu.Unlock()
	if n.originNegCache == nil {
		n.originNegCache = make(map[string]time.Time)
	}
	if len(n.originNegCache) >= originNegCacheMax {
		for k, seen := range n.originNegCache {
			if time.Since(seen) >= originNegCacheTTL {
				delete(n.originNegCache, k)
			}
		}
		if len(n.originNegCache) >= originNegCacheMax {
			for k := range n.originNegCache {
				delete(n.originNegCache, k)
				break
			}
		}
	}
	n.originNegCache[host] = time.Now()
}

// handleHTTP forwards absolute-form plain HTTP requests (WebView uses these
// for http:// URLs) through the node. CONNECT is handled separately for
// https://. The upstream request is forced to Connection: close so a
// keep-alive origin cannot leave the one-shot proxy handler blocked after the
// response body has been delivered; WebSocket upgrades keep the tunnel open.
func (s *httpProxyServer) handleHTTP(c *deadlineConn, req *http.Request, br *bufio.Reader) {
	if !s.node.authorizeProxyHTTP(req) {
		writeProxyStatus(c, http.StatusForbidden)
		return
	}
	host, port, err := httpTarget(req)
	if err != nil {
		writeProxyStatus(c, http.StatusBadRequest)
		return
	}
	target, err := s.dialTarget(host, port)
	if err != nil {
		s.logDialError(req.Method, host, port, err)
		writeProxyStatus(c, http.StatusBadGateway)
		return
	}
	defer target.Close()
	// The response header read keeps the handshake-phase cap; the body and
	// upgrade phases widen the idle window to the forwarding timeout.
	td := newDeadlineConn(target.raw(), proxyWriteTimeout, httpHandshakeTimeout)

	upgrade := strings.TrimSpace(req.Header.Get("Upgrade")) != ""
	out := req.Clone(req.Context())
	out.RequestURI = ""
	out.URL.Scheme = ""
	out.URL.Host = ""
	if out.Host == "" {
		out.Host = host
		if port != "80" {
			out.Host = net.JoinHostPort(host, port)
		}
	}
	if upgrade {
		out.Close = false
	} else {
		out.Close = true
	}
	stripHopByHop(out.Header, upgrade)
	// The origin token is a local authorization marker: it must never reach
	// the upstream target (a third party would learn it and could replay it
	// against our own proxy until the session rotates).
	out.Header.Del(proxyOriginTokenHeader)
	if err := out.Write(td); err != nil {
		if s.node != nil {
			s.node.logf("http proxy: write %s:%s failed: %v", host, port, err)
		}
		// Nothing has been written to the client yet: a bare EOF would leave
		// it unable to tell a proxy failure from an origin failure.
		writeProxyStatus(c, http.StatusBadGateway)
		return
	}
	tr := bufio.NewReader(td)
	// readFinalResponse discards 1xx interim responses (e.g. "100 Continue"
	// from an origin honoring Expect) so they are never forwarded to the
	// client as if they were final; 101 is a legitimate final response for
	// the upgrade path and is returned as-is.
	readFinalResponse := func() (*http.Response, error) {
		for {
			resp, rerr := http.ReadResponse(tr, out)
			if rerr != nil {
				return nil, rerr
			}
			if resp.StatusCode >= 100 && resp.StatusCode < 200 &&
				resp.StatusCode != http.StatusSwitchingProtocols {
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				continue
			}
			return resp, nil
		}
	}
	if upgrade {
		resp, rerr := readFinalResponse()
		if rerr != nil {
			if s.node != nil {
				s.node.logf("http proxy: upgrade response %s:%s failed: %v", host, port, rerr)
			}
			// The 101 has not been sent yet: report the upstream failure.
			writeProxyStatus(c, http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusSwitchingProtocols {
			_ = resp.Write(c)
			return
		}
		if err := resp.Write(c); err != nil {
			return
		}
		td.idle = proxyIdleTimeout
		c.idle = proxyIdleTimeout
		pipeBoth(&bufferedConn{Conn: c, r: br}, &bufferedConn{Conn: td, r: tr})
		return
	}
	resp, rerr := readFinalResponse()
	if rerr != nil {
		if s.node != nil {
			s.node.logf("http proxy: response %s:%s failed: %v", host, port, rerr)
		}
		writeProxyStatus(c, http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	td.idle = proxyIdleTimeout
	if err := resp.Write(c); err != nil {
		return
	}
	_, _ = io.Copy(c, resp.Body)
}

// dialTarget resolves MagicDNS peers and split-DNS names through the node
// before dialing. It never consults the Android system resolver.
func (s *httpProxyServer) dialTarget(host, port string) (*Conn, error) {
	portNum, err := strconv.Atoi(port)
	if err != nil || portNum <= 0 || portNum > 65535 {
		return nil, fmt.Errorf("invalid port %q", port)
	}
	resolved, rerr := s.node.resolveForProxy(host)
	if rerr != nil {
		return nil, rerr
	}
	if perr := s.node.checkProxyTarget(resolved); perr != nil {
		return nil, perr
	}
	return s.node.Dial(resolved, portNum, 15000)
}

// stripHopByHop removes headers a proxy must not forward: every token named
// in the Connection header, the Connection header itself, and the other
// standard hop-by-hop fields. An upgrade request keeps Connection/Upgrade so
// the 101 handshake stays intact.
func stripHopByHop(h http.Header, upgrade bool) {
	for _, list := range h.Values("Connection") {
		for _, token := range strings.Split(list, ",") {
			token = strings.TrimSpace(token)
			if token == "" {
				continue
			}
			if upgrade && strings.EqualFold(token, "upgrade") {
				continue
			}
			h.Del(token)
		}
	}
	h.Del("Proxy-Connection")
	h.Del("Proxy-Authorization")
	h.Del("TE")
	h.Del("Trailer")
	if !upgrade {
		h.Del("Connection")
	}
}

func (s *httpProxyServer) logDialError(method, host, port string, err error) {
	if s.node != nil {
		s.node.logf("http proxy: %s dial %s:%s failed: %v", method, host, port, err)
	}
}

// httpTarget extracts the origin host/port from an absolute-form HTTP
// request. https:// must use CONNECT; an absolute https request is rejected
// rather than sent in cleartext.
func httpTarget(req *http.Request) (host, port string, err error) {
	if req.URL == nil {
		return "", "", errors.New("missing URL")
	}
	scheme := strings.ToLower(req.URL.Scheme)
	if scheme == "" {
		scheme = "http"
	}
	if scheme != "http" {
		return "", "", fmt.Errorf("unsupported scheme %q", scheme)
	}
	target := req.URL.Host
	if target == "" {
		target = req.Host
	}
	return splitTarget(target, "80")
}

func splitTarget(target, defaultPort string) (host, port string, err error) {
	if target == "" {
		return "", "", errors.New("empty target")
	}
	host, port, err = net.SplitHostPort(target)
	if err != nil {
		// No port: strip the brackets from an IPv6 literal so Dial does not
		// see a doubly-bracketed address.
		host, port = target, defaultPort
		if len(host) > 2 && host[0] == '[' && host[len(host)-1] == ']' {
			host = host[1 : len(host)-1]
		}
	}
	if host == "" {
		return "", "", errors.New("empty host")
	}
	if port == "" {
		port = defaultPort
	}
	if n, perr := strconv.Atoi(port); perr != nil || n <= 0 || n > 65535 {
		return "", "", fmt.Errorf("invalid port %q", port)
	}
	return host, port, nil
}

func writeProxyStatus(c net.Conn, code int) {
	text := http.StatusText(code)
	if text == "" {
		text = "Error"
	}
	_, _ = fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", code, text)
}
