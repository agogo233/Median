// Package tsnetbridge embeds a single tsnet node for Android via gomobile.
//
// Data plane capabilities:
//   - Direct handle connections: Dial -> Conn (Read/Write/Close)
//   - Local SOCKS5 server on 127.0.0.1 (token auth, optional open mode for WebView)
//   - Local TCP port forwarding to a tailnet target
//   - UDP datagram handles (Bind/SendTo/RecvFrom)
//   - MagicDNS resolution via Resolve; split DNS via QueryDNS
//   - Shared subnet routes (RouteAll) and exit-node selection via LocalAPI
//
// The node never creates a TUN device and never requests VpnService.
package tsnetbridge

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/types/dnstype"
)

// Version is the bridge version reported to the app.
const Version = "0.2.0"

// enrolledMarker is written into the tsnet state directory after a
// successful first bring-up, so later keyless starts know a persisted
// identity exists and can use the short ready window.
const enrolledMarker = ".tsnetbridge-enrolled"

// readyTimeouts: a keyless first enrollment waits for a human to open the
// approval URL, so the window is much longer than a routine start.
var (
	defaultReadyTimeout = 60 * time.Second
	enrollmentTimeout   = 15 * time.Minute
)

// loginURLPattern matches approval URLs in tsnet log lines loosely: the URL
// format differs between control servers (login.tailscale.com/a/… vs a
// self-hosted Headscale).
var loginURLPattern = regexp.MustCompile(`https?://[^\s"'<>]+`)

// State values reported through StatusCallback.OnStatus.
const (
	StateIdle       = "idle"
	StateStarting   = "starting"
	StateRunning    = "running"
	StateError      = "error"
	StateClosed     = "closed"
	StateRecovering = "recovering" // background auto-recovery in flight
)

// StatusCallback receives node state transitions. Implemented on the
// Android/Kotlin side by gomobile.
type StatusCallback interface {
	OnStatus(state string)
}

// LogCallback receives sanitized log lines from the bridge.
type LogCallback interface {
	OnLog(line string)
}

var (
	ErrNotRunning   = bridgeErr(CodeNotRunning, "node not running", nil)
	ErrAlreadyStart = bridgeErr(CodeAlreadyRun, "node already starting or running", nil)
)

// Node manages exactly one embedded tsnet server.
type Node struct {
	mu           sync.Mutex
	srv          *tsnet.Server
	state        string
	dataDir      string
	hostname     string
	authKey      string
	control      string
	cb           StatusCallback
	logcb        LogCallback
	cancel       context.CancelFunc
	ctx          context.Context
	dialOverride func(host string, port, timeoutMs int) (*Conn, error)
	// resolveForTest overrides DNS resolution for the origin-policy unit
	// tests; nil in production. Not part of the Android API surface.
	resolveForTest func(host string) (string, error)
	// originNegCache memoizes "not an internal tailnet origin" verdicts for
	// public hosts so a burst of subresources does not each pay the node-DNS
	// resolution (up to ~10s). Loopback fixtures (dialOverride) and
	// positive verdicts never write entries.
	originNegMu    sync.Mutex
	originNegCache map[string]time.Time
	socks          *socksServer
	httpProxy      *httpProxyServer
	fwd            *forwardTable
	udp            *udpTable
	watcher        *reconnectWatcher
	redactKey      string // auth key copy used only for log redaction

	// Desired data-plane configuration. It survives watcher restarts so the
	// data plane is rebuilt without app involvement; a user Stop() clears it.
	wantSocks     bool
	wantSocksPort int
	wantSocksUser string
	wantSocksPass string
	wantHttp      bool
	wantHttpHost  string
	wantHttpPort  int
	wantFwd       []fwdSpec
	wantUdp       map[int]*UDPSocket

	dataPlaneFails   int
	dataPlaneFatal   bool
	lastDataPlaneErr string

	// stopGen counts user Stops so an in-flight watcher restart can notice
	// that the user took over and abort instead of reviving the node.
	stopGen uint64

	// restartMu serializes restart sequences against duplicated watchers.
	restartMu sync.Mutex

	// keyless enrollment support
	ephemeral bool
	loginURL  string

	// tailnet prefs desired by the app. acceptRoutes defaults to true so
	// approved subnet routers work without an extra UI action; exitNodeSet
	// distinguishes "leave the persisted pref alone" from "clear it".
	acceptRoutes bool
	exitNodeID   string
	exitNodeSet  bool

	// Advertised subnet CIDRs cached from the last ListRoutes call; used by
	// the proxy-target filter so shared-subnet destinations are accepted
	// without a fresh Status() call on every dial.
	subnetRoutes []*net.IPNet

	// proxyOriginToken authenticates app-originated plain HTTP proxy requests
	// that carry no Origin/Referer; WebView pages cannot learn this per-session
	// value. Set by the Android controller before the proxy starts.
	proxyOriginToken string

	// watcherInterval is the liveness-poll cadence of the reconnect watcher;
	// adjustable by the app for background battery relief.
	watcherInterval time.Duration
}

var defaultNode = &Node{state: StateIdle, acceptRoutes: true}

// Default returns the process-wide singleton node.
func Default() *Node { return defaultNode }

// SetProxyOriginToken publishes the per-session token attached by the app to
// its own proxied requests. An empty token disables that path.
func (n *Node) SetProxyOriginToken(token string) {
	n.mu.Lock()
	n.proxyOriginToken = token
	n.mu.Unlock()
}

func (n *Node) setState(s string) {
	n.mu.Lock()
	n.state = s
	cb := n.cb
	n.mu.Unlock()
	if cb != nil {
		cb.OnStatus(s)
	}
}

// SetCallbacks registers status/log callbacks. Safe before Start.
func (n *Node) SetCallbacks(cb StatusCallback, logcb LogCallback) {
	n.mu.Lock()
	n.cb, n.logcb = cb, logcb
	n.mu.Unlock()
}

func (n *Node) logf(format string, args ...any) {
	n.mu.Lock()
	lc := n.logcb
	key := n.redactKey
	n.mu.Unlock()
	if lc != nil {
		lc.OnLog(redact(fmt.Sprintf(format, args...), key))
	}
	n.captureLoginURL(fmt.Sprintf(format, args...))
}

// captureLoginURL remembers the approval URL that tsnet prints while a
// keyless first-time enrollment is pending, so the app can surface it. The
// URL is not a secret (it is meant to be opened in a browser) and never
// contains the auth key.
func (n *Node) captureLoginURL(msg string) {
	lower := strings.ToLower(msg)
	if !strings.Contains(lower, "/a/") &&
		!strings.Contains(lower, "authentic") &&
		!strings.Contains(lower, "register") {
		return
	}
	url := loginURLPattern.FindString(msg)
	if url == "" {
		return
	}
	url = strings.TrimRight(url, ".,;:)")
	n.mu.Lock()
	// Only remember it while a keyless start is in flight; afterwards the
	// URL is stale.
	if n.state == StateStarting && n.authKey == "" {
		n.loginURL = url
	}
	n.mu.Unlock()
}

// GetLoginURL returns the pending keyless-approval URL, or "" when none.
func (n *Node) GetLoginURL() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.loginURL
}

// SetEphemeral toggles ephemeral node behavior (the node is deregistered
// from the tailnet when it goes offline). Ephemeral + keyless is a trap:
// the identity vanishes, so every start needs a fresh approval.
func (n *Node) SetEphemeral(enabled bool) {
	n.mu.Lock()
	n.ephemeral = enabled
	n.mu.Unlock()
}

// Configure stores connection parameters before Start.
// dataDir must point to an app-private directory (e.g. context.getFilesDir()).
func (n *Node) Configure(dataDir, hostname, authKey, controlURL string) error {
	if dataDir == "" {
		return bridgeErr(CodeBadParam, "dataDir is required", nil)
	}
	if hostname == "" {
		return bridgeErr(CodeBadParam, "hostname is required", nil)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.state == StateStarting || n.state == StateRunning {
		return ErrAlreadyStart
	}
	n.dataDir, n.hostname, n.authKey, n.control = dataDir, hostname, authKey, controlURL
	n.redactKey = authKey
	return nil
}

// Start brings the node online. It blocks until the node is running or the
// ready deadline expires (60s routine; 15min for a keyless first
// enrollment). Existing persisted identity in dataDir is reused, so
// authKey is only consumed on first registration. A Start while running
// is a no-op success.
func (n *Node) Start() error {
	return n.startWithGen(nil)
}

func (n *Node) startWithGen(expectedGen *uint64) (err error) {
	defer func() {
		if r := recover(); r != nil {
			n.logf("start: panic recovered: %v", r)
			err = bridgeErr(CodeIO, "start panicked", fmt.Errorf("%v", r))
		}
	}()
	n.mu.Lock()
	if expectedGen != nil && n.stopGen != *expectedGen {
		n.mu.Unlock()
		return startCancelled()
	}
	if n.state == StateRunning && n.srv != nil {
		n.mu.Unlock()
		return nil // idempotent: the node is already up
	}
	if n.state == StateStarting {
		n.mu.Unlock()
		return ErrAlreadyStart
	}
	dataDir, hostname, authKey, control := n.dataDir, n.hostname, n.authKey, n.control
	ephemeral := n.ephemeral
	gen := n.stopGen
	if dataDir == "" || hostname == "" {
		n.mu.Unlock()
		return bridgeErr(CodeBadParam, "call Configure before Start", nil)
	}
	ctx, cancel := context.WithCancel(context.Background())
	srv := &tsnet.Server{
		Dir:       filepath.Join(dataDir, "tailscale"),
		Hostname:  hostname,
		AuthKey:   authKey,
		Ephemeral: ephemeral,
		Logf:      func(f string, a ...any) { n.logf("tsnet: "+f, a...) },
		UserLogf:  func(f string, a ...any) { n.logf("user: "+f, a...) },
	}
	if control != "" {
		srv.ControlURL = control
	}
	n.srv, n.ctx, n.cancel = srv, ctx, cancel
	n.fwd = newForwardTableForNode(srv, n)
	n.udp = newUDPTable()
	n.loginURL = ""
	n.state = StateStarting
	startCb := n.cb
	n.mu.Unlock()
	if startCb != nil {
		startCb.OnStatus(StateStarting)
	}

	// Android lacks the Unix cache/temp locations Tailscale's log policy
	// discovers, and some ROMs expect HOME/TMPDIR to be writable.
	for key, val := range map[string]string{
		"TS_LOGS_DIR": filepath.Join(dataDir, "tailscale"),
		"TMPDIR":      dataDir,
		"HOME":        dataDir,
	} {
		if e := os.Setenv(key, val); e != nil {
			n.logf("env: set %s failed: %v", key, e)
		}
	}

	if err := srv.Start(); err != nil {
		cancel()
		_ = srv.Close()
		if n.startAborted(gen, srv) {
			n.markStartAborted(gen)
			return startCancelled()
		}
		n.mu.Lock()
		n.srv, n.cancel = nil, nil
		n.state = StateError
		n.mu.Unlock()
		n.setState(StateError)
		code := CodeIO
		if strings.Contains(strings.ToLower(err.Error()), "auth") {
			code = CodeAuthFailed
		}
		return bridgeErr(code, "start failed", err)
	}
	timeout := defaultReadyTimeout
	if authKey == "" && (ephemeral || !n.hasEnrolledIdentity(dataDir)) {
		timeout = enrollmentTimeout
	}
	if err := n.waitReady(ctx, srv, timeout); err != nil {
		cancel()
		_ = srv.Close()
		if n.startAborted(gen, srv) {
			n.markStartAborted(gen)
			return startCancelled()
		}
		n.mu.Lock()
		n.srv, n.cancel = nil, nil
		n.state = StateError
		n.mu.Unlock()
		n.setState(StateError)
		return err
	}
	if n.startAborted(gen, srv) {
		cancel()
		_ = srv.Close()
		n.markStartAborted(gen)
		return startCancelled()
	}
	// Apply the app's desired route/exit prefs after the netmap is ready.
	// A pref failure must not tear down a usable node: routes are optional,
	// and the caller can retry from the Tailnet settings UI.
	prefsCtx, prefsCancel := context.WithTimeout(ctx, 15*time.Second)
	if err := n.applyPrefs(prefsCtx, srv); err != nil {
		n.logf("tailnet prefs: apply failed: %v", err)
	}
	prefsCancel()
	if n.startAborted(gen, srv) {
		cancel()
		_ = srv.Close()
		n.markStartAborted(gen)
		return startCancelled()
	}

	// Remember that this directory now holds a live identity, so future
	// keyless starts use the short window.
	_ = os.WriteFile(n.enrolledPath(dataDir), nil, 0o600)
	n.mu.Lock()
	if n.stopGen != gen || n.srv != srv {
		n.mu.Unlock()
		cancel()
		_ = srv.Close()
		n.markStartAborted(gen)
		return startCancelled()
	}
	n.loginURL = ""
	n.state = StateRunning
	cb := n.cb
	n.mu.Unlock()
	if cb != nil {
		cb.OnStatus(StateRunning)
	}
	// Watch liveness and auto-reconnect on sustained offline (network switch).
	n.startWatcher()
	return nil
}

// hasEnrolledIdentity reports whether the tsnet state directory holds a
// previously enrolled identity marker.
func (n *Node) hasEnrolledIdentity(dataDir string) bool {
	info, err := os.Stat(n.enrolledPath(dataDir))
	return err == nil && !info.IsDir()
}

func (n *Node) enrolledPath(dataDir string) string {
	return filepath.Join(filepath.Clean(dataDir), "tailscale", enrolledMarker)
}

// waitReady polls the local status until the node is online. tsnet's Start
// returning does not guarantee the peer map is synced yet; dialing before
// that races and fails on first use (known Android/tsnet pitfall). Self.Online
// is the readiness signal; a single-node or MagicDNS-disabled tailnet can
// legitimately have no peers or suffix.
func (n *Node) waitReady(ctx context.Context, srv *tsnet.Server, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	lc, err := srv.LocalClient()
	if err != nil {
		return fmt.Errorf("tsnetbridge: local client: %w", err)
	}
	var lastErr error
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		st, err := lc.Status(ctx)
		if err == nil && st != nil && st.Self != nil && st.Self.Online {
			// Online is enough: a single-node or MagicDNS-disabled tailnet can
			// legitimately have an empty peer map and no suffix. Peers that
			// arrive later are visible through Status/Resolve.
			return nil
		} else if err != nil {
			lastErr = err
		}
		time.Sleep(500 * time.Millisecond)
	}
	if lastErr != nil {
		return bridgeErr(CodeTimeout, "timeout waiting for node ready", lastErr)
	}
	return bridgeErr(CodeTimeout, "timeout waiting for node online", nil)
}

// Stop shuts the node down and releases every listener/socket. A user stop
// also discards the desired data plane: nothing will be rebuilt after the
// next Start.
func (n *Node) Stop() {
	// Mark the node closed and bump the stop generation before tearing down so
	// a concurrent watcher rebuild cannot install a new listener/Start after
	// the user already stopped.
	n.mu.Lock()
	n.state = StateClosed
	n.stopGen++
	n.mu.Unlock()
	n.stopLocked()
	n.mu.Lock()
	n.wantSocks, n.wantHttp = false, false
	n.wantSocksPort, n.wantHttpPort = 0, 0
	n.wantHttpHost = ""
	n.wantSocksUser, n.wantSocksPass = "", ""
	n.wantFwd = nil
	n.wantUdp = nil
	n.dataPlaneFails = 0
	n.dataPlaneFatal = false
	n.lastDataPlaneErr = ""
	closed := n.srv == nil
	cb := n.cb
	n.mu.Unlock()
	if cb != nil && closed {
		cb.OnStatus(StateClosed)
	}
}

// stopLocked performs the actual teardown while preserving the desired data
// plane, so a watcher restart can restore it afterwards.
func (n *Node) stopLocked() {
	n.stopWatcher()
	n.mu.Lock()
	srv, cancel, socks, hp, fwd, udp := n.srv, n.cancel, n.socks, n.httpProxy, n.fwd, n.udp
	n.srv, n.cancel, n.socks, n.httpProxy = nil, nil, nil, nil
	n.mu.Unlock()
	if socks != nil {
		socks.Close()
	}
	if hp != nil {
		hp.Close()
	}
	if fwd != nil {
		fwd.CloseAll()
	}
	if udp != nil {
		udp.CloseAll()
	}
	if cancel != nil {
		cancel()
	}
	if srv != nil {
		_ = srv.Close()
	}
}

// Data plane restoration ----------------------------------------------------

// dataPlaneWants snapshots the desired data-plane configuration.
type dataPlaneWants struct {
	socks     bool
	socksPort int
	socksUser string
	socksPass string
	http      bool
	httpHost  string
	httpPort  int
	fwd       []fwdSpec
	udp       []*UDPSocket
	any       bool
}

func (n *Node) dataPlaneWants() dataPlaneWants {
	n.mu.Lock()
	defer n.mu.Unlock()
	w := dataPlaneWants{
		socks:     n.wantSocks,
		socksPort: n.wantSocksPort,
		socksUser: n.wantSocksUser,
		socksPass: n.wantSocksPass,
		http:      n.wantHttp,
		httpHost:  n.wantHttpHost,
		httpPort:  n.wantHttpPort,
		fwd:       append([]fwdSpec(nil), n.wantFwd...),
	}
	if n.wantSocks {
		w.any = true
	}
	if n.wantHttp {
		w.any = true
	}
	if len(n.wantFwd) > 0 {
		w.any = true
	}
	for _, s := range n.wantUdp {
		w.udp = append(w.udp, s)
		w.any = true
	}
	return w
}

// rebuildDataPlane restores the desired data-plane components after a node
// restart. Failed pieces are retried on subsequent watcher ticks; after 3
// consecutive failed rebuilds the data plane is declared failed and left for
// manual reconstruction (reported via DataPlaneLastError).
func (n *Node) rebuildDataPlane() {
	defer func() {
		if r := recover(); r != nil {
			n.logf("data plane rebuild panic: %v", r)
		}
	}()
	w := n.dataPlaneWants()
	if !w.any {
		return
	}
	n.mu.Lock()
	if n.state != StateRunning || n.dataPlaneFatal {
		n.mu.Unlock()
		return
	}
	n.mu.Unlock()

	var errs []string
	if w.socks && !n.socksRunning() {
		if _, err := n.startSocks5Inner(w.socksPort, w.socksUser, w.socksPass); err != nil {
			errs = append(errs, "socks5: "+err.Error())
		}
	}
	if w.http && !n.httpRunning() {
		if _, err := n.startHTTPProxyInner(w.httpHost, w.httpPort); err != nil {
			errs = append(errs, "http-proxy: "+err.Error())
		}
	}
	for _, f := range w.fwd {
		if n.forwardRunning(f.port) {
			continue
		}
		if _, err := n.openForwardInner(f); err != nil {
			errs = append(errs, "forward: "+err.Error())
		}
	}
	for _, s := range w.udp {
		if err := n.reattachUdp(s); err != nil {
			errs = append(errs, "udp: "+err.Error())
		}
	}
	if len(errs) == 0 {
		n.mu.Lock()
		n.dataPlaneFails = 0
		n.lastDataPlaneErr = ""
		n.mu.Unlock()
		n.logf("data plane restored after node restart")
		return
	}
	n.mu.Lock()
	n.dataPlaneFails++
	fatal := n.dataPlaneFails >= 3
	n.dataPlaneFatal = fatal
	joined := strings.Join(errs, "; ")
	n.lastDataPlaneErr = joined
	fails := n.dataPlaneFails
	n.mu.Unlock()
	n.logf("data plane rebuild failed (%d/3): %s", fails, joined)
	if fatal {
		n.logf("data plane rebuild giving up after 3 failures; restart the proxies manually")
	}
}

// dataPlaneIncomplete reports whether a wanted data-plane component is
// missing, so the watcher can rebuild it on its next tick. This also covers a
// successful retry Start that never ran through restartNode's rebuild step.
func (n *Node) dataPlaneIncomplete() bool {
	w := n.dataPlaneWants()
	n.mu.Lock()
	fatal, lastErr := n.dataPlaneFatal, n.lastDataPlaneErr
	n.mu.Unlock()
	if fatal {
		return false
	}
	if !w.any {
		return false
	}
	if lastErr != "" {
		return true
	}
	if w.socks && !n.socksRunning() {
		return true
	}
	if w.http && !n.httpRunning() {
		return true
	}
	for _, f := range w.fwd {
		if !n.forwardRunning(f.port) {
			return true
		}
	}
	for _, s := range w.udp {
		if !s.isRunning() {
			return true
		}
	}
	return false
}

// DataPlaneLastError returns the last data-plane rebuild error ("" when the
// data plane is fully restored or nothing was desired).
func (n *Node) DataPlaneLastError() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.lastDataPlaneErr
}

// resetDataPlaneErrors clears the failure bookkeeping after a successful
// (re)start of any data-plane piece.
func (n *Node) resetDataPlaneErrors() {
	n.mu.Lock()
	n.dataPlaneFails = 0
	n.dataPlaneFatal = false
	if n.lastDataPlaneErr != "" {
		n.lastDataPlaneErr = ""
	}
	n.mu.Unlock()
}

// socksRunning reports whether the SOCKS5 listener is currently up.
func (n *Node) socksRunning() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.socks != nil
}

// httpRunning reports whether the HTTP proxy listener is currently up.
func (n *Node) httpRunning() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.httpProxy != nil
}

// forwardRunning reports whether a local forward on port is currently up.
func (n *Node) forwardRunning(port int) bool {
	n.mu.Lock()
	ft := n.fwd
	n.mu.Unlock()
	if ft == nil {
		return false
	}
	return ft.Has(port)
}

// Status returns the current state string.
func (n *Node) Status() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.state
}

// SetAcceptRoutes controls whether subnet routes advertised by other nodes
// are accepted (ipn.Prefs.RouteAll). It is persisted across watcher restarts
// and applied on the next Start. Calling it while running updates the live
// netmap preference immediately.
func (n *Node) SetAcceptRoutes(enabled bool) error {
	n.mu.Lock()
	n.acceptRoutes = enabled
	n.mu.Unlock()
	mp := &ipn.MaskedPrefs{
		Prefs:       ipn.Prefs{RouteAll: enabled},
		RouteAllSet: true,
	}
	return n.editLivePrefs(mp)
}

// AcceptRoutes reports the desired subnet-route preference.
func (n *Node) AcceptRoutes() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.acceptRoutes
}

// SetExitNode selects an exit node by its stable node ID. An empty ID clears
// the selection. The value is persisted for the next Start; when running it
// is applied immediately through LocalAPI. The proxy-target gate flag flips
// only after the live prefs commit succeeds, so a failed switch cannot leave
// the filter out of sync with the actual routing.
func (n *Node) SetExitNode(stableID string) error {
	id := strings.TrimSpace(stableID)
	mp := &ipn.MaskedPrefs{
		Prefs:         ipn.Prefs{ExitNodeID: tailcfg.StableNodeID(id)},
		ExitNodeIDSet: true,
	}
	if err := n.editLivePrefs(mp); err != nil {
		return err
	}
	n.mu.Lock()
	n.exitNodeID = id
	// An empty ID clears the selection; exitNodeSet must follow so the
	// proxy-target filter stops exempting dials after the exit node is off.
	n.exitNodeSet = id != ""
	n.mu.Unlock()
	return nil
}

// SetWatcherInterval adjusts the liveness-poll cadence of the reconnect
// watcher so the app can slow it down while backgrounded. Values below
// 500ms are clamped; the default cadence is 5s.
func (n *Node) SetWatcherInterval(ms int) {
	if ms < 500 {
		ms = 500
	}
	n.mu.Lock()
	n.watcherInterval = time.Duration(ms) * time.Millisecond
	n.mu.Unlock()
}

// watcherPollInterval returns the current watcher poll cadence, falling back
// to the 5s default when unset.
func (n *Node) watcherPollInterval() time.Duration {
	n.mu.Lock()
	d := n.watcherInterval
	n.mu.Unlock()
	if d <= 0 {
		return 5 * time.Second
	}
	return d
}

// applyPrefs applies the desired tailnet prefs to a starting server. It is
// called after waitReady so the preference update sees a synced netmap.
func (n *Node) applyPrefs(ctx context.Context, srv *tsnet.Server) error {
	if srv == nil {
		return ErrNotRunning
	}
	n.mu.Lock()
	acceptRoutes, exitNodeID, exitNodeSet := n.acceptRoutes, n.exitNodeID, n.exitNodeSet
	n.mu.Unlock()
	mp := &ipn.MaskedPrefs{
		Prefs:       ipn.Prefs{RouteAll: acceptRoutes},
		RouteAllSet: true,
	}
	if exitNodeSet {
		mp.Prefs.ExitNodeID = tailcfg.StableNodeID(exitNodeID)
		mp.ExitNodeIDSet = true
	}
	return n.editPrefs(ctx, srv, mp)
}

func (n *Node) startAborted(gen uint64, srv *tsnet.Server) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.stopGen != gen || n.srv != srv
}

func startCancelled() error {
	return bridgeErr(CodeIO, "start cancelled by stop", nil)
}

// markStartAborted repairs the state if a user Stop or a concurrent teardown
// won the race. A newer Start may already own n.srv, so never overwrite it.
func (n *Node) markStartAborted(gen uint64) {
	n.mu.Lock()
	if n.srv == nil && (n.state == StateStarting || n.state == StateRecovering) {
		n.state = StateClosed
	}
	n.mu.Unlock()
}

// editLivePrefs applies mp only when the node is running; before Start the
// desired values are already stored and will be applied at startup.
func (n *Node) editLivePrefs(mp *ipn.MaskedPrefs) error {
	n.mu.Lock()
	srv, nodeCtx, running := n.srv, n.ctx, n.state == StateRunning
	n.mu.Unlock()
	if !running || srv == nil {
		return nil
	}
	if nodeCtx == nil {
		nodeCtx = context.Background()
	}
	ctx, cancel := context.WithTimeout(nodeCtx, 15*time.Second)
	defer cancel()
	return n.editPrefs(ctx, srv, mp)
}

func (n *Node) editPrefs(ctx context.Context, srv *tsnet.Server, mp *ipn.MaskedPrefs) error {
	lc, err := srv.LocalClient()
	if err != nil {
		return bridgeErr(CodeIO, "tailnet prefs: local client", err)
	}
	if _, err := lc.EditPrefs(ctx, mp); err != nil {
		return bridgeErr(CodeIO, "tailnet prefs: edit", err)
	}
	return nil
}

// dnsConfigView is the stable JSON shape consumed by the Android controller.
// Tailscale's raw DNSConfig contains netip/dnstype values whose JSON field
// names are not part of our app contract.
type dnsConfigView struct {
	MagicDNSSuffix string              `json:"magicDnsSuffix"`
	SearchDomains  []string            `json:"searchDomains"`
	Routes         map[string][]string `json:"routes"`
	Resolvers      []string            `json:"resolvers"`
	Proxied        bool                `json:"proxied"`
	CertDomains    []string            `json:"certDomains"`
}

func resolverAddresses(rs []*dnstype.Resolver) []string {
	out := make([]string, 0, len(rs))
	for _, r := range rs {
		if r != nil && r.Addr != "" {
			out = append(out, r.Addr)
		}
	}
	return out
}

// GetDNSConfig returns the netmap DNS settings as JSON: the MagicDNS suffix,
// search domains, split-DNS routes (suffix -> resolver addresses), global
// resolvers, and whether MagicDNS is proxied.
func (n *Node) GetDNSConfig() (string, error) {
	srv := n.runningServer()
	if srv == nil {
		return "", ErrNotRunning
	}
	lc, err := srv.LocalClient()
	if err != nil {
		return "", bridgeErr(CodeIO, "dns config: local client", err)
	}
	ctx, cancel := context.WithTimeout(n.dialCtx(), 10*time.Second)
	defer cancel()
	cfg, err := lc.DNSConfig(ctx)
	if err != nil {
		return "", bridgeErr(CodeIO, "dns config", err)
	}
	if cfg == nil {
		return "", bridgeErr(CodeIO, "dns config: empty", nil)
	}
	magic := ""
	if st, serr := lc.Status(ctx); serr == nil && st != nil {
		if st.CurrentTailnet != nil {
			magic = st.CurrentTailnet.MagicDNSSuffix
		}
		if magic == "" {
			magic = st.MagicDNSSuffix
		}
	}
	view := dnsConfigView{
		MagicDNSSuffix: magic,
		SearchDomains:  append([]string(nil), cfg.Domains...),
		Routes:         map[string][]string{},
		Resolvers:      resolverAddresses(cfg.Resolvers),
		Proxied:        cfg.Proxied,
		CertDomains:    append([]string(nil), cfg.CertDomains...),
	}
	for suffix, rs := range cfg.Routes {
		view.Routes[suffix] = resolverAddresses(rs)
	}
	b, jerr := json.Marshal(view)
	if jerr != nil {
		return "", bridgeErr(CodeIO, "dns config: marshal", jerr)
	}
	return string(b), nil
}

// exitNodeView is the JSON shape consumed by the Android exit-node picker.
type exitNodeView struct {
	ID        string   `json:"id"`
	HostName  string   `json:"hostName"`
	DNSName   string   `json:"dnsName"`
	Online    bool     `json:"online"`
	Selected  bool     `json:"selected"`
	Addresses []string `json:"addresses"`
}

// ListExitNodes returns exit-node-capable peers as JSON, selected/online
// first. It never includes ordinary tailnet peers.
func (n *Node) ListExitNodes() (string, error) {
	srv := n.runningServer()
	if srv == nil {
		return "", ErrNotRunning
	}
	lc, err := srv.LocalClient()
	if err != nil {
		return "", bridgeErr(CodeIO, "exit nodes: local client", err)
	}
	ctx, cancel := context.WithTimeout(n.dialCtx(), 10*time.Second)
	defer cancel()
	st, err := lc.Status(ctx)
	if err != nil || st == nil {
		return "", bridgeErr(CodeIO, "exit nodes: status", err)
	}
	nodes := make([]exitNodeView, 0)
	for _, p := range st.Peer {
		if p == nil || (!p.ExitNodeOption && !p.ExitNode) {
			continue
		}
		addrs := make([]string, 0, len(p.TailscaleIPs))
		for _, ip := range p.TailscaleIPs {
			addrs = append(addrs, ip.String())
		}
		nodes = append(nodes, exitNodeView{
			ID:        string(p.ID),
			HostName:  p.HostName,
			DNSName:   p.DNSName,
			Online:    p.Online,
			Selected:  p.ExitNode,
			Addresses: addrs,
		})
	}
	sort.Slice(nodes, func(i, j int) bool {
		if nodes[i].Selected != nodes[j].Selected {
			return nodes[i].Selected
		}
		if nodes[i].Online != nodes[j].Online {
			return nodes[i].Online
		}
		return nodes[i].HostName < nodes[j].HostName
	})
	b, jerr := json.Marshal(nodes)
	if jerr != nil {
		return "", bridgeErr(CodeIO, "exit nodes: marshal", jerr)
	}
	return string(b), nil
}

// ListRoutes returns the shared subnet routes this node is the primary
// router for, as a JSON array of CIDR strings. WebView uses these prefixes
// as reverse-bypass rules so subnet destinations reach the local proxy.
func (n *Node) ListRoutes() (string, error) {
	srv := n.runningServer()
	if srv == nil {
		return "", ErrNotRunning
	}
	lc, err := srv.LocalClient()
	if err != nil {
		return "", bridgeErr(CodeIO, "routes: local client", err)
	}
	ctx, cancel := context.WithTimeout(n.dialCtx(), 10*time.Second)
	defer cancel()
	st, err := lc.Status(ctx)
	if err != nil || st == nil {
		return "", bridgeErr(CodeIO, "routes: status", err)
	}
	seen := map[string]struct{}{}
	for _, peer := range st.Peer {
		if peer == nil || peer.PrimaryRoutes == nil {
			continue
		}
		for _, route := range peer.PrimaryRoutes.AsSlice() {
			if route.IsValid() {
				seen[route.String()] = struct{}{}
			}
		}
	}
	routes := make([]string, 0, len(seen))
	for route := range seen {
		routes = append(routes, route)
	}
	sort.Strings(routes)
	// Cache the advertised CIDRs for the proxy-target filter; unparseable
	// entries are skipped rather than failing the whole list.
	nets := make([]*net.IPNet, 0, len(routes))
	for _, route := range routes {
		if _, ipNet, perr := net.ParseCIDR(route); perr == nil {
			nets = append(nets, ipNet)
		}
	}
	n.mu.Lock()
	n.subnetRoutes = nets
	n.mu.Unlock()
	b, jerr := json.Marshal(routes)
	if jerr != nil {
		return "", bridgeErr(CodeIO, "routes: marshal", jerr)
	}
	return string(b), nil
}

// refreshSubnetRoutes refreshes the cached shared-subnet CIDRs used by the
// proxy-target filter so a watcher restart does not keep serving the
// pre-restart route table until the app's next periodic refresh.
func (n *Node) refreshSubnetRoutes() {
	if _, err := n.ListRoutes(); err != nil {
		n.logf("watcher: subnet route refresh failed: %v", err)
	}
}

// proxyDiagnosticsView is the JSON shape consumed by the Android diagnostics
// panel. It is local-only and carries no secrets: peer host names, online
// state, the active relay (DERP) and the subnets each peer advertises.
type proxyDiagnosticsView struct {
	Routes []string               `json:"routes"`
	Peers  []proxyDiagnosticsPeer `json:"peers"`
}

type proxyDiagnosticsPeer struct {
	HostName      string   `json:"hostName"`
	DNSName       string   `json:"dnsName"`
	Online        bool     `json:"online"`
	Relay         string   `json:"relay"`
	PrimaryRoutes []string `json:"primaryRoutes"`
}

// GetProxyDiagnostics returns the shared subnet routes plus the peers that
// advertise them, for the diagnostics panel. It is the same status snapshot
// ListRoutes uses, so the route gate and the panel can never disagree about
// whether a target is on an advertised subnet.
func (n *Node) GetProxyDiagnostics() (string, error) {
	srv := n.runningServer()
	if srv == nil {
		return "", ErrNotRunning
	}
	lc, err := srv.LocalClient()
	if err != nil {
		return "", bridgeErr(CodeIO, "diagnostics: local client", err)
	}
	ctx, cancel := context.WithTimeout(n.dialCtx(), 10*time.Second)
	defer cancel()
	st, err := lc.Status(ctx)
	if err != nil || st == nil {
		return "", bridgeErr(CodeIO, "diagnostics: status", err)
	}
	seenRoutes := map[string]struct{}{}
	peers := make([]proxyDiagnosticsPeer, 0, len(st.Peer))
	for _, peer := range st.Peer {
		if peer == nil {
			continue
		}
		view := proxyDiagnosticsPeer{
			HostName: peer.HostName,
			DNSName:  peer.DNSName,
			Online:   peer.Online,
			Relay:    peer.Relay,
		}
		if peer.PrimaryRoutes != nil {
			for _, route := range peer.PrimaryRoutes.AsSlice() {
				if !route.IsValid() {
					continue
				}
				text := route.String()
				seenRoutes[text] = struct{}{}
				view.PrimaryRoutes = append(view.PrimaryRoutes, text)
			}
		}
		peers = append(peers, view)
	}
	routes := make([]string, 0, len(seenRoutes))
	for route := range seenRoutes {
		routes = append(routes, route)
	}
	sort.Strings(routes)
	sort.Slice(peers, func(i, j int) bool {
		if peers[i].Online != peers[j].Online {
			return peers[i].Online
		}
		if peers[i].HostName != peers[j].HostName {
			return peers[i].HostName < peers[j].HostName
		}
		return peers[i].DNSName < peers[j].DNSName
	})
	b, jerr := json.Marshal(proxyDiagnosticsView{Routes: routes, Peers: peers})
	if jerr != nil {
		return "", bridgeErr(CodeIO, "diagnostics: marshal", jerr)
	}
	return string(b), nil
}

// QueryDNS executes a DNS query through the node's resolver and returns JSON
// with base64-encoded response bytes plus the resolvers used. The Android
// split-DNS controller uses this for names that are not MagicDNS peers.
func (n *Node) QueryDNS(name, queryType string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", bridgeErr(CodeBadParam, "dns query: name is required", nil)
	}
	if queryType == "" {
		queryType = "A"
	}
	srv := n.runningServer()
	if srv == nil {
		return "", ErrNotRunning
	}
	lc, err := srv.LocalClient()
	if err != nil {
		return "", bridgeErr(CodeIO, "dns query: local client", err)
	}
	ctx, cancel := context.WithTimeout(n.dialCtx(), 10*time.Second)
	defer cancel()
	raw, resolvers, err := lc.QueryDNS(ctx, name, strings.ToUpper(queryType))
	if err != nil {
		return "", bridgeErr(transientCode(err), "dns query", err)
	}
	view := struct {
		Bytes     string   `json:"bytes"`
		Resolvers []string `json:"resolvers"`
	}{
		Bytes:     base64.StdEncoding.EncodeToString(raw),
		Resolvers: resolverAddresses(resolvers),
	}
	b, jerr := json.Marshal(view)
	if jerr != nil {
		return "", bridgeErr(CodeIO, "dns query: marshal", jerr)
	}
	return string(b), nil
}

// resolveForProxy resolves a data-plane target (WebView HTTP proxy, SOCKS5,
// port forward). Peer-table MagicDNS matches come first; everything else is
// queried through the node's resolver (split DNS/global DNS), never the
// Android system resolver.
func (n *Node) resolveForProxy(host string) (string, error) {
	if n.resolveForTest != nil {
		return n.resolveForTest(host)
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String(), nil
	}
	if n.dialOverride != nil {
		return host, nil
	}
	if ips, err := n.Resolve(host); err == nil && len(ips) > 0 {
		return ips[0], nil
	}
	srv := n.runningServer()
	if srv == nil {
		return "", ErrNotRunning
	}
	lc, err := srv.LocalClient()
	if err != nil {
		return "", bridgeErr(CodeIO, "proxy resolve: local client", err)
	}
	name := host
	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	ctx, cancel := context.WithTimeout(n.dialCtx(), 10*time.Second)
	defer cancel()
	// Query A and AAAA concurrently: a serial pair doubles the latency for
	// v6-only names. A is still preferred when both answer.
	type dnsProbe struct {
		ips []string
		err error
	}
	probes := make([]dnsProbe, 2)
	var wg sync.WaitGroup
	for i, qtype := range []string{"A", "AAAA"} {
		wg.Add(1)
		go func(i int, qtype string) {
			defer wg.Done()
			raw, _, qerr := lc.QueryDNS(ctx, name, qtype)
			if qerr != nil {
				probes[i].err = qerr
				return
			}
			ips, perr := parseDNSAddresses(raw)
			if perr != nil {
				probes[i].err = perr
				return
			}
			probes[i].ips = ips
		}(i, qtype)
	}
	wg.Wait()
	for _, probe := range probes {
		if len(probe.ips) > 0 {
			return probe.ips[0], nil
		}
	}
	var lastErr error
	for _, probe := range probes {
		if probe.err != nil {
			lastErr = probe.err
		}
	}
	return "", resolveFailureError(host, lastErr)
}

// resolveFailureError classifies a proxy resolution that produced no
// addresses. Only when every probe returned a well-formed response (lastErr
// is nil: the resolver answered, the name simply has no records) is the
// negative definitive. When at least one probe failed in transport the
// transient classification is preserved so the negative-origin memo does not
// turn a resolver hiccup into an NXDOMAIN verdict.
func resolveFailureError(host string, lastErr error) error {
	msg := fmt.Sprintf("proxy resolve %q", host)
	if lastErr == nil {
		return bridgeErr(CodeDNSNoMatch, msg, nil)
	}
	return bridgeErr(transientCode(lastErr), msg, lastErr)
}

// checkProxyTarget rejects HTTP proxy dials whose resolved target cannot be
// reached without an exit node. Without an exit node the tsnet node can only
// route tailnet-internal addresses (CGNAT/ULA ranges and private ranges
// served through subnet routers and split DNS); the filter keeps that
// invariant explicit instead of relying on magicsock dial failures. The
// dialOverride test harness is exempt.
func (n *Node) checkProxyTarget(resolved string) error {
	n.mu.Lock()
	exitSet := n.exitNodeSet
	override := n.dialOverride != nil
	n.mu.Unlock()
	if exitSet || override {
		return nil
	}
	ip := net.ParseIP(resolved)
	if ip == nil {
		return bridgeErr(CodeBadParam, "proxy target is not an IP address", nil)
	}
	if n.isTailnetTargetIP(ip) {
		return nil
	}
	return bridgeErr(CodeAccessDenied, "proxy target is not in the tailnet (exit node not enabled)", nil)
}

// isTailnetTargetIP classifies an address without the exit-node/override
// exemptions, so it can also decide whether a request origin is internal.
func (n *Node) isTailnetTargetIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	n.mu.Lock()
	routes := append([]*net.IPNet(nil), n.subnetRoutes...)
	n.mu.Unlock()
	return isTailnetTargetIP(ip, routes)
}

// tailnetTargetRanges are the address families always reachable through the
// tsnet node without an exit node: Tailscale CGNAT and ULA. Everything else
// (RFC1918, private ULA, link-local, and any advertised shared-subnet CIDR,
// public or private) is reachable only through the cached shared-subnet
// routes passed as `extra`. This keeps a subnet router's advertised networks
// reachable while removing the unconditional private/link-local allowlist.
var tailnetTargetRanges = []*net.IPNet{
	mustCIDR("100.64.0.0/10"),
	mustCIDR("fd7a:115c:a1e0::/48"),
}

func mustCIDR(raw string) *net.IPNet {
	_, ipNet, err := net.ParseCIDR(raw)
	if err != nil {
		panic("tsnetbridge: bad CIDR constant " + raw)
	}
	return ipNet
}

func isTailnetTargetIP(ip net.IP, extra []*net.IPNet) bool {
	for _, ipNet := range tailnetTargetRanges {
		if ipNet.Contains(ip) {
			return true
		}
	}
	for _, ipNet := range extra {
		if ipNet != nil && ipNet.Contains(ip) {
			return true
		}
	}
	return false
}

// parseDNSAddresses extracts A/AAAA answers from a DNS wire response.
func parseDNSAddresses(raw []byte) ([]string, error) {
	var p dnsmessage.Parser
	if _, err := p.Start(raw); err != nil {
		return nil, err
	}
	if err := p.SkipAllQuestions(); err != nil {
		return nil, err
	}
	out := make([]string, 0, 2)
	for {
		h, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			return out, nil
		}
		if err != nil {
			return out, err
		}
		switch h.Type {
		case dnsmessage.TypeA:
			a, err := p.AResource()
			if err != nil {
				return out, err
			}
			out = append(out, net.IP(a.A[:]).String())
		case dnsmessage.TypeAAAA:
			a, err := p.AAAAResource()
			if err != nil {
				return out, err
			}
			out = append(out, net.IP(a.AAAA[:]).String())
		default:
			if err := p.SkipAnswer(); err != nil {
				return out, err
			}
		}
	}
}

// Resolve resolves a MagicDNS name or tailnet IP to its IP strings using the
// node's peer table (populated by the control plane). System DNS on the
// device is never consulted. Matching accepts short names, FQDNs with the
// tailnet's MagicDNS suffix, and IP literals. Only online peers are
// preferred; an offline match is used as a last resort.
func (n *Node) Resolve(host string) (ips []string, err error) {
	defer func() {
		if r := recover(); r != nil {
			n.logf("resolve: panic recovered: %v", r)
			ips = nil
			err = bridgeErr(CodeIO, "resolve panicked", fmt.Errorf("%v", r))
		}
	}()
	srv := n.runningServer()
	if srv == nil {
		return nil, ErrNotRunning
	}
	if ip := net.ParseIP(host); ip != nil {
		return []string{ip.String()}, nil
	}
	lc, err := srv.LocalClient()
	if err != nil {
		return nil, bridgeErr(transientCode(err), fmt.Sprintf("resolve %q", host), err)
	}
	ctx, cancel := context.WithTimeout(n.dialCtx(), 10*time.Second)
	defer cancel()
	st, err := lc.Status(ctx)
	if err != nil || st == nil {
		return nil, bridgeErr(transientCode(err), fmt.Sprintf("resolve %q: status", host), err)
	}
	ip, ok := matchPeerIP(st, host)
	if !ok {
		return nil, bridgeErr(CodeDNSNoMatch, fmt.Sprintf("resolve %q: no peer matched (%d peers known)", host, len(st.Peer)), nil)
	}
	return []string{ip}, nil
}

// matchPeerIP matches host against the peers table and returns the best IP.
// Matching accepts short names, FQDNs with the MagicDNS suffix, and names
// with trailing -N numeric suffixes (duplicate registrations). Online peers
// beat offline ones; exact matches beat loose ones.
func matchPeerIP(st *ipnstate.Status, host string) (string, bool) {
	if st == nil {
		return "", false
	}
	name := strings.ToLower(strings.TrimSuffix(host, "."))
	trimNum := func(s string) string {
		i := len(s)
		for i > 0 && s[i-1] >= '0' && s[i-1] <= '9' {
			i--
		}
		if i > 0 && i < len(s) && s[i-1] == '-' {
			i--
		}
		return s[:i]
	}
	onlineIP, offlineIP := "", ""
	onlineExact, offlineExact := false, false
	for _, p := range st.Peer {
		if p == nil || len(p.TailscaleIPs) == 0 {
			continue
		}
		dnsName := strings.ToLower(p.DNSName)
		short := strings.SplitN(dnsName, ".", 2)[0]
		exact := dnsName == name || short == name || strings.HasPrefix(dnsName, name+".")
		loose := !exact && (trimNum(short) == name || strings.HasPrefix(dnsName, trimNum(name)+"."))
		if !exact && !loose {
			continue
		}
		ip := pickPeerIP(p)
		if ip == "" {
			continue
		}
		if p.Online {
			if onlineIP == "" || (exact && !onlineExact) {
				onlineIP = ip
				onlineExact = exact
			}
		} else {
			if offlineIP == "" || (exact && !offlineExact) {
				offlineIP = ip
				offlineExact = exact
			}
		}
	}
	if onlineIP != "" {
		return onlineIP, true
	}
	if offlineIP != "" {
		return offlineIP, true
	}
	return "", false
}

// pickPeerIP returns the best IP for a peer: the first IPv4 address when
// present, otherwise the first address (IPv6). Tailnet dialing prefers the
// stable v4 path; v6 is a fallback for v6-only tails.
func pickPeerIP(p *ipnstate.PeerStatus) string {
	if p == nil {
		return ""
	}
	for _, ip := range p.TailscaleIPs {
		if ip.Is4() {
			return ip.String()
		}
	}
	if len(p.TailscaleIPs) > 0 {
		return p.TailscaleIPs[0].String()
	}
	return ""
}

// Dial connects to host:port over the tailnet and returns a connection
// handle. host may be a MagicDNS name or a tailnet IP.
func (n *Node) Dial(host string, port int, timeoutMs int) (c *Conn, err error) {
	defer func() {
		if r := recover(); r != nil {
			n.logf("dial: panic recovered: %v", r)
			c = nil
			err = bridgeErr(CodeIO, "dial panicked", fmt.Errorf("%v", r))
		}
	}()
	if n.dialOverride != nil {
		return n.dialOverride(host, port, timeoutMs)
	}
	srv := n.runningServer()
	if srv == nil {
		return nil, ErrNotRunning
	}
	if port <= 0 || port > 65535 {
		return nil, fmt.Errorf("tsnetbridge: invalid port %d", port)
	}
	timeout := time.Duration(timeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	ctx, cancel := context.WithTimeout(n.dialCtx(), timeout)
	raw, err := srv.Dial(ctx, "tcp", addr)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("tsnetbridge: dial %s: %w", addr, err)
	}
	return &Conn{c: raw, cancel: cancel, logf: n.logf}, nil
}

func (n *Node) runningServer() *tsnet.Server {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.state != StateRunning {
		return nil
	}
	return n.srv
}

// dialCtx returns the current node context under lock, or a fresh
// background context if the node is not running.
func (n *Node) dialCtx() context.Context {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.ctx != nil {
		return n.ctx
	}
	return context.Background()
}

// Conn is a gomobile-friendly wrapper around net.Conn.
//
// Reads and writes serialize independently: a blocked Read never pins the
// lock that Write, the deadline setters, or Close need, so full-duplex use
// from different goroutines cannot deadlock. Close still unblocks in-flight
// reads/writes through the underlying conn. A read whose caller never set an
// explicit read deadline gets a rolling idle window so a silent peer cannot
// hang a reader forever.
type Conn struct {
	handleMu        sync.Mutex // guards c, cancel, readDeadlineSet
	readMu          sync.Mutex // serializes reads only
	writeMu         sync.Mutex // serializes writes only
	c               net.Conn
	cancel          context.CancelFunc
	logf            func(format string, args ...any)
	readDeadlineSet bool
}

func (c *Conn) guard(what string) func() {
	return func() {
		if r := recover(); r != nil {
			if c.logf != nil {
				c.logf("conn %s: panic recovered: %v", what, r)
			}
		}
	}
}

// Read reads up to len(buf) bytes. Returns number read; error on EOF/failure.
func (c *Conn) Read(buf []byte) (n int, err error) {
	defer c.guard("read")()
	c.readMu.Lock()
	defer c.readMu.Unlock()
	// Re-check the deadline flag under readMu: a concurrent explicit
	// SetReadDeadline between the first snapshot and here must not be
	// clobbered by the rolling idle window.
	c.handleMu.Lock()
	con, explicitDeadline := c.c, c.readDeadlineSet
	c.handleMu.Unlock()
	if con == nil {
		return 0, errors.New("tsnetbridge: conn closed")
	}
	if !explicitDeadline {
		_ = con.SetReadDeadline(time.Now().Add(defaultConnReadIdle))
	}
	return con.Read(buf)
}

// Write writes all of buf.
func (c *Conn) Write(buf []byte) (n int, err error) {
	defer c.guard("write")()
	c.handleMu.Lock()
	con := c.c
	c.handleMu.Unlock()
	if con == nil {
		return 0, errors.New("tsnetbridge: conn closed")
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return con.Write(buf)
}

// raw returns the underlying net.Conn for in-process piping (SOCKS5,
// port-forward). Not part of the gomobile API surface.
func (c *Conn) raw() net.Conn {
	c.handleMu.Lock()
	defer c.handleMu.Unlock()
	return c.c
}

// Close releases the connection.
func (c *Conn) Close() (err error) {
	defer c.guard("close")()
	c.handleMu.Lock()
	defer c.handleMu.Unlock()
	if c.c == nil {
		return nil
	}
	err = c.c.Close()
	c.c = nil
	if c.cancel != nil {
		c.cancel()
	}
	return err
}

// NewNodeForTest creates an isolated Node whose Dial redirects to the given
// local port (loopback testing of the SOCKS5/port-forward plumbing without a
// control plane). Not part of the Android API surface.
func NewNodeForTest(redirectPort int) *Node {
	n := &Node{state: StateIdle, acceptRoutes: true}
	n.dialOverride = func(host string, port int, timeoutMs int) (*Conn, error) {
		c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(redirectPort)), 5*time.Second)
		if err != nil {
			return nil, err
		}
		return &Conn{c: c}, nil
	}
	return n
}

// RestartForTest performs the watcher's restart sequence (stop while
// preserving the desired data plane, Start, rebuild) for the loopback
// self-heal test. Not part of the Android API surface.
func (n *Node) RestartForTest() error {
	return n.restartNode()
}

// SetReadDeadline sets the read deadline on the connection handle. An
// explicit deadline disables the rolling default read idle window; clearing
// it with the zero time re-enables the window.
func (c *Conn) SetReadDeadline(t time.Time) (err error) {
	defer c.guard("set-read-deadline")()
	c.handleMu.Lock()
	defer c.handleMu.Unlock()
	if c.c == nil {
		return errors.New("tsnetbridge: conn closed")
	}
	c.readDeadlineSet = !t.IsZero()
	return c.c.SetReadDeadline(t)
}

// SetWriteDeadline sets the write deadline on the handle.
func (c *Conn) SetWriteDeadline(t time.Time) (err error) {
	defer c.guard("set-write-deadline")()
	c.handleMu.Lock()
	defer c.handleMu.Unlock()
	if c.c == nil {
		return errors.New("tsnetbridge: conn closed")
	}
	return c.c.SetWriteDeadline(t)
}

// SetDeadline sets both read and write deadlines on the handle. An explicit
// read deadline disables the rolling default read idle window; the zero time
// re-enables it.
func (c *Conn) SetDeadline(t time.Time) (err error) {
	defer c.guard("set-deadline")()
	c.handleMu.Lock()
	defer c.handleMu.Unlock()
	if c.c == nil {
		return errors.New("tsnetbridge: conn closed")
	}
	c.readDeadlineSet = !t.IsZero()
	return c.c.SetDeadline(t)
}

// tailnetSelfIPs returns the node's own tailnet IPs (IPv4 first) from the
// last synced netmap. tsnet's ListenPacket requires a concrete IP, and a
// packet conn is single-family, so UDP handles bind one socket per family.
func tailnetSelfIPs(srv *tsnet.Server) ([]string, error) {
	lc, err := srv.LocalClient()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	st, err := lc.Status(ctx)
	if err != nil || st == nil || st.Self == nil {
		return nil, fmt.Errorf("tsnetbridge: no self status: %v", err)
	}
	var ips []string
	for _, ip := range st.Self.TailscaleIPs {
		if ip.Is4() {
			ips = append(ips, ip.String())
		}
	}
	for _, ip := range st.Self.TailscaleIPs {
		if !ip.Is4() {
			ips = append(ips, ip.String())
		}
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("tsnetbridge: node has no tailnet IP yet")
	}
	return ips, nil
}

// reattachUdp re-binds a surviving UDP handle onto a fresh packet conn after
// a node restart, keeping the handle (and its id) usable to the app.
func (n *Node) reattachUdp(s *UDPSocket) error {
	s.mu.Lock()
	alive := !s.closed && len(s.pcs) > 0
	s.mu.Unlock()
	if alive {
		return nil
	}
	srv := n.runningServer()
	if srv == nil {
		return ErrNotRunning
	}
	pcs, err := openUDPConns(srv)
	if err != nil {
		return err
	}
	// Re-check under the lock: the user may have closed the handle while the
	// (slow) ListenPacket was in flight; a closed handle must not revive.
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		for _, pc := range pcs {
			if pc != nil {
				_ = pc.Close()
			}
		}
		return nil
	}
	s.pcs = pcs
	s.last = nil
	s.closed = false
	s.mu.Unlock()
	n.udpTable().readd(s.id, s)
	return nil
}

// dropUDPWant forgets a user-closed UDP handle: it must not be rebuilt.
func (n *Node) dropUDPWant(id int) {
	n.mu.Lock()
	delete(n.wantUdp, id)
	n.mu.Unlock()
	if t := n.udpTable(); t != nil {
		t.drop(id)
	}
}

// warmupDial performs a best-effort TCP probe through the tailnet so the
// WireGuard/disco session to peers is established before UDP traffic. It
// tries a plain dial to each online peer's disco address via the node's own
// echo-free path; failures are ignored (paths may already exist).
func (n *Node) warmupDial(srv *tsnet.Server) {
	lc, err := srv.LocalClient()
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(n.dialCtx(), 8*time.Second)
	defer cancel()
	st, err := lc.Status(ctx)
	if err != nil || st == nil {
		return
	}
	// Dialing any peer warms the DERP/disco path for UDP. Use the peer API
	// port which every node serves.
	for _, p := range st.Peer {
		if p == nil || !p.Online || len(p.TailscaleIPs) == 0 {
			continue
		}
		for _, ip := range p.TailscaleIPs {
			if !ip.Is4() {
				continue
			}
			c, err := srv.Dial(ctx, "tcp", net.JoinHostPort(ip.String(), "8443"))
			if err == nil {
				c.Close()
			}
			return
		}
	}
}
