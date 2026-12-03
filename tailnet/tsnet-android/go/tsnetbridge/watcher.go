package tsnetbridge

import (
	"context"
	"sync"
	"time"
)

// reconnectWatcher monitors node liveness after Start and restarts the
// embedded tsnet server when the tailnet connection drops (e.g. Wi-Fi to
// cellular handover). The restart reuses persisted identity in dataDir, so
// no new auth key is consumed, and restores the desired data plane without
// app involvement.
type reconnectWatcher struct {
	n          *Node
	interval   time.Duration
	offlineFor time.Duration
	maxRetry   time.Duration
	retryDelay time.Duration
	stopCh     chan struct{}
	stopOnce   sync.Once
}

// startWatcher launches the auto-reconnect loop. Only one watcher runs per
// node; calling it again is a no-op. The loop exits when Stop is called.
func (n *Node) startWatcher() {
	n.mu.Lock()
	if n.watcher != nil {
		n.mu.Unlock()
		return
	}
	w := &reconnectWatcher{
		n:          n,
		interval:   5 * time.Second,
		offlineFor: 20 * time.Second,
		maxRetry:   10 * time.Minute,
		stopCh:     make(chan struct{}),
	}
	n.watcher = w
	n.mu.Unlock()
	go w.loop()
}

func (n *Node) stopWatcher() {
	n.mu.Lock()
	w := n.watcher
	n.watcher = nil
	n.mu.Unlock()
	if w != nil {
		w.stop()
	}
}

// stop terminates the loop; safe to call concurrently and repeatedly.
func (w *reconnectWatcher) stop() {
	w.stopOnce.Do(func() { close(w.stopCh) })
}

// loop polls node liveness and triggers restarts after the node has been
// observed offline (or errored) for offlineFor continuously.
func (w *reconnectWatcher) loop() {
	defer func() {
		if r := recover(); r != nil {
			w.n.logf("watcher: loop panic, self-heal disabled: %v", r)
		}
	}()
	var offlineSince time.Time
	for {
		n := w.n
		// After consecutive failed restarts the retry spacing grows so a
		// control plane that stays unreachable cannot spin a restart loop.
		// The base cadence comes from the node so the app can slow the
		// watcher down while backgrounded.
		delay := n.watcherPollInterval()
		if w.retryDelay > 0 {
			delay = w.retryDelay
		}
		select {
		case <-w.stopCh:
			return
		case <-time.After(delay):
		}
		srv := n.runningServer()
		if srv == nil {
			n.mu.Lock()
			state := n.state
			gen := n.stopGen
			n.mu.Unlock()
			if state == StateError {
				w.n.logf("watcher: previous restart failed, retrying start")
				genCopy := gen
				if err := n.startWithGen(&genCopy); err != nil {
					w.n.logf("watcher: retry failed: %v", err)
					w.backoffRetry()
				} else {
					w.resetRetry()
				}
			}
			// A user Stop() leaves StateClosed and the stop channel exits us;
			// StateStarting means another Start is already in flight.
			continue
		}
		lc, err := srv.LocalClient()
		if err != nil {
			w.markOffline(&offlineSince)
			continue
		}
		ctx, cancel := context.WithTimeout(n.dialCtx(), 4*time.Second)
		st, err := lc.Status(ctx)
		cancel()
		healthy := err == nil && st != nil && st.Self != nil && st.Self.Online
		if healthy {
			offlineSince = time.Time{}
			w.resetRetry()
			// A previous restart may have left the data plane degraded;
			// retry rebuilding the missing pieces.
			if n.dataPlaneIncomplete() {
				n.logf("watcher: data plane incomplete, retrying rebuild")
				n.rebuildDataPlane()
			}
			continue
		}
		if offlineSince.IsZero() {
			offlineSince = time.Now()
			n.logf("watcher: node offline, will restart if it stays down %s", w.offlineFor)
			continue
		}
		if time.Since(offlineSince) >= w.offlineFor {
			offlineSince = time.Time{}
			n.logf("watcher: restarting node after sustained offline period")
			if err := n.restartNode(); err != nil {
				n.logf("watcher: restart failed: %v", err)
				w.backoffRetry()
			} else {
				w.resetRetry()
			}
		}
	}
}

// backoffRetry doubles the retry spacing after consecutive failed restarts,
// capped at maxRetry, so a control plane that stays unreachable cannot spin a
// restart loop indefinitely. Only the loop goroutine mutates retryDelay.
func (w *reconnectWatcher) backoffRetry() {
	if w.retryDelay == 0 {
		w.retryDelay = w.interval
	}
	w.retryDelay *= 2
	if w.retryDelay > w.maxRetry {
		w.retryDelay = w.maxRetry
	}
}

// resetRetry clears the backoff once a restart attempt has succeeded.
func (w *reconnectWatcher) resetRetry() {
	w.retryDelay = 0
}

func (w *reconnectWatcher) markOffline(offlineSince *time.Time) {
	if offlineSince.IsZero() {
		*offlineSince = time.Now()
	}
}

// restartNode stops and starts the node, keeping the configured
// parameters and the persisted state directory so the node retains its
// identity, then restores the desired data plane. Callbacks observe:
// running -> recovering -> starting -> running (or error).
//
// Guarded by n.restartMu so a duplicated watcher (brief two-loop window
// after a restart) cannot run two restarts in parallel: the second caller
// sees the node already healthy and skips.
func (n *Node) restartNode() error {
	n.restartMu.Lock()
	defer n.restartMu.Unlock()
	// stopLocked() stops the watcher that called us. Re-arm it unless the user
	// explicitly closed the node; otherwise one failed restart would disable
	// auto-recovery for the rest of the process.
	defer func() {
		n.mu.Lock()
		state := n.state
		n.mu.Unlock()
		if state != StateClosed {
			n.startWatcher()
		}
	}()

	// Capture the user-stop generation before the health probe. A Stop that
	// lands during the probe must win instead of being revived afterwards.
	n.mu.Lock()
	gen := n.stopGen
	state := n.state
	n.mu.Unlock()
	if state == StateClosed {
		return nil
	}

	// A concurrent restart may already have healed the node.
	if n.nodeHealthy() {
		return nil
	}
	n.mu.Lock()
	aborted := n.stopGen != gen || n.state == StateClosed
	n.mu.Unlock()
	if aborted {
		n.markStartAborted(gen)
		return nil
	}

	n.setState(StateRecovering)
	n.stopLocked()
	// Small settle delay so ports/sockets released by Stop are fully closed.
	time.Sleep(500 * time.Millisecond)
	// A user Stop() may have landed in the settle window: it cleared the
	// wants and must not be overridden by our Start.
	n.mu.Lock()
	aborted = n.stopGen != gen
	n.mu.Unlock()
	if aborted {
		n.markStartAborted(gen)
		return nil
	}
	genCopy := gen
	if err := n.startWithGen(&genCopy); err != nil {
		return err
	}
	n.mu.Lock()
	aborted = n.stopGen != gen
	state = n.state
	n.mu.Unlock()
	if aborted {
		// A user Stop() won mid-Start: it tore the new server down (Start
		// then reported the failure path) and may have left a stray
		// watcher behind.
		n.stopWatcher()
		return nil
	}
	if state != StateRunning {
		return nil
	}
	n.rebuildDataPlane()
	n.refreshSubnetRoutes()
	return nil
}

// nodeHealthy probes the current server with the same status check the
// watcher uses (bounded, best effort).
func (n *Node) nodeHealthy() bool {
	srv := n.runningServer()
	if srv == nil {
		return false
	}
	lc, err := srv.LocalClient()
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(n.dialCtx(), 4*time.Second)
	defer cancel()
	st, err := lc.Status(ctx)
	return err == nil && st != nil && st.Self != nil && st.Self.Online
}
