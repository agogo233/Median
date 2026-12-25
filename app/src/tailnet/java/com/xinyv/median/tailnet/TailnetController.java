// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Median Browser contributors

package com.xinyv.median.tailnet;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.os.Handler;
import android.os.Looper;
import android.webkit.WebView;

import com.xinyv.median.NetworkSecurity;

import androidx.webkit.ProxyConfig;
import androidx.webkit.ProxyController;
import androidx.webkit.WebViewFeature;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayDeque;
import java.util.Iterator;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadFactory;
import java.util.UUID;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.atomic.AtomicInteger;

import tsnetbridge.LogCallback;
import tsnetbridge.StatusCallback;
import tsnetbridge.Tsnetbridge;

/**
 * Owns the optional tsnet node and maps its local HTTP proxy into WebView.
 *
 * Public (WebView-facing) traffic stays direct unless an exit node is selected.
 * Internal DNS suffixes and Tailscale address ranges are reverse-bypass rules:
 * only those destinations are sent to the local tsnet proxy, where DNS is
 * resolved through the node, never through Android's system resolver.
 */
final class TailnetController implements TailnetGateway {
    private static final long NETWORK_REFRESH_MS = 30_000L;
    private static final long BACKGROUND_REFRESH_MS = 60_000L;
    private static final long PROXY_HEALTH_MS = 5_000L;
    private static final long RECOVERY_GRACE_MS = 90_000L;
    private static final long RECOVERY_RETRY_MS = 1_000L;
    /** Route retry cadence after connect while the route list is still empty. */
    private static final long[] ROUTE_BURST_DELAYS_MS = {1_000L, 2_000L, 5_000L, 10_000L};
    /** Bounded ring of sanitized bridge log lines surfaced in diagnostics. */
    private static final int PROXY_LOG_LIMIT = 200;
    /** How many recent lines the diagnostics dialog shows from the ring. */
    private static final int PROXY_LOG_DISPLAY = 10;
    private final Context context;
    private final TailnetNetworkBridge networkBridge;
    private final Handler main = new Handler(Looper.getMainLooper());
    private final Executor mainExecutor = new Executor() {
        @Override public void execute(Runnable command) { main.post(command); }
    };
    private final ExecutorService worker = Executors.newSingleThreadExecutor(new ThreadFactory() {
        private final AtomicInteger count = new AtomicInteger();
        @Override public Thread newThread(Runnable task) {
            Thread thread = new Thread(task, "median-tailnet-" + count.incrementAndGet());
            thread.setDaemon(true);
            return thread;
        }
    });
    private final Object lock = new Object();

    private volatile TailnetSettings settings;
    private volatile String stateText = "未连接";
    private volatile String lastError = "";
    private volatile boolean connected;
    private volatile boolean starting;
    private volatile boolean stopRequested;
    private volatile String proxyHost = "";
    private volatile int proxyPort;
    private volatile String dnsJson = "";
    private volatile String routesJson = "[]";
    private volatile boolean dnsReady;
    private volatile boolean routesReady;
    private volatile boolean proxyApplied;
    /** Identity of the proxy override Chromium is currently running with. */
    private volatile String lastProxyFingerprint = "";
    /** Invalidates a late setProxyOverride callback after a clear/new apply. */
    private volatile long proxyApplyGen;
    private volatile boolean recovering;
    private volatile long recoveryDeadline;
    private volatile boolean background;
    /** Last watcher cadence requested of the bridge; observed by tests. */
    private volatile long lastWatcherIntervalMs;
    private volatile String lastStatus = "";
    /** Guarded by lock: set when start() arrives during teardown. */
    private boolean pendingStart;
    /** Ring buffer of recent bridge log lines (guarded by itself). */
    private final ArrayDeque<String> proxyLog = new ArrayDeque<String>();
    /** Index into ROUTE_BURST_DELAYS_MS while the post-connect burst is armed. */
    private volatile int routeBurstIndex = -1;

    private final StatusCallback statusCallback = new StatusCallback() {
        @Override public void onStatus(String state) {
            lastStatus = state;
            // The Go watcher tears the data plane down before rebuilding it. A
            // cached local port must not be reused for private-window traffic.
            if ("recovering".equals(state)) {
                if (connected) {
                    beginRecovery();
                    // Pending marks the main process as recovering: a healthy
                    // private window keeps its live proxy and waits for the
                    // rebuild (bounded by the marker's freshness) instead of
                    // closing on the next guard tick.
                    TailnetProxyState.publishPending(context);
                    main.postDelayed(new Runnable() {
                        @Override public void run() { applyProxy(); }
                    }, PROXY_HEALTH_MS);
                } else {
                    TailnetProxyState.clear(context);
                }
            } else if ("starting".equals(state)) {
                if (connected) {
                    beginRecovery();
                    // Same recover marker as the "recovering"/"error" paths:
                    // the restart tears the proxy down before rebuilding it.
                    TailnetProxyState.publishPending(context);
                }
            } else if ("running".equals(state)) {
                // Start() reports running before the watcher rebuilds the HTTP
                // listener. Keep recovery active until applyProxy confirms the
                // local proxy is actually accepting connections.
                main.post(new Runnable() {
                    @Override public void run() { applyProxy(); }
                });
            } else if ("closed".equals(state)) {
                synchronized (lock) {
                    recovering = false;
                    recoveryDeadline = 0L;
                }
                main.removeCallbacks(proxyRetry);
                TailnetProxyState.clear(context);
            } else if ("error".equals(state)) {
                if (connected) {
                    // The watcher retries Start after a failed restart. Keep
                    // failing closed only after the recovery grace expires.
                    beginRecovery();
                    // As with "recovering": a healthy private window waits
                    // for the retried proxy (freshness-bound) instead of
                    // closing on the next guard tick.
                    TailnetProxyState.publishPending(context);
                    main.postDelayed(new Runnable() {
                        @Override public void run() { applyProxy(); }
                    }, PROXY_HEALTH_MS);
                } else {
                    synchronized (lock) {
                        recovering = false;
                        recoveryDeadline = 0L;
                    }
                    main.removeCallbacks(proxyRetry);
                    TailnetProxyState.clear(context);
                }
            }
        }
    };
    private final LogCallback logCallback = new LogCallback() {
        @Override public void onLog(String line) {
            // Auth keys are redacted by the Go bridge; keep a bounded ring for
            // the settings-sheet diagnostics instead of surfacing raw logs.
            if (line == null) return;
            String trimmed = line.trim();
            if (trimmed.length() == 0) return;
            synchronized (proxyLog) {
                if (proxyLog.size() >= PROXY_LOG_LIMIT) proxyLog.removeFirst();
                proxyLog.addLast(trimmed);
            }
        }
    };
    /**
     * Post-connect route burst: the first ListRoutes can race RouteAll
     * application, and an empty reverse-bypass set sends tailnet targets
     * direct. Retry at 1/2/5/10s until the list is non-empty or the budget
     * is spent; the 30s foreground chain takes over afterwards.
     */
    private final Runnable routeBurst = new Runnable() {
        @Override public void run() {
            int index;
            synchronized (lock) {
                index = routeBurstIndex;
                if (!connected || index < 0 || index >= ROUTE_BURST_DELAYS_MS.length) {
                    routeBurstIndex = -1;
                    return;
                }
                routeBurstIndex = index + 1;
            }
            String snapshot = routesJson;
            if (snapshot != null && !TailnetProxyRules.routesEmpty(snapshot)) {
                synchronized (lock) { routeBurstIndex = -1; }
                return;
            }
            worker.execute(new Runnable() {
                @Override public void run() { refreshNetworkConfig(); }
            });
            int next = index + 1;
            if (next < ROUTE_BURST_DELAYS_MS.length) {
                long delay = ROUTE_BURST_DELAYS_MS[next] - ROUTE_BURST_DELAYS_MS[index];
                if (delay <= 0L) delay = 1_000L;
                synchronized (lock) {
                    // stop()/failStart() reset the index from other threads; only
                    // re-arm if this burst is still the current one.
                    if (connected && !stopRequested && routeBurstIndex == next) {
                        main.postDelayed(this, delay);
                    } else {
                        routeBurstIndex = -1;
                    }
                }
            } else {
                synchronized (lock) { routeBurstIndex = -1; }
            }
        }
    };

    private final Runnable networkRefresh = new Runnable() {
        @Override public void run() {
            if (!connected) return;
            worker.execute(new Runnable() {
                @Override public void run() { refreshNetworkConfig(); }
            });
            synchronized (lock) {
                // A run already dequeued when the app went background must not
                // restart the 30s cycle; the 60s background chain owns the
                // schedule until onForeground re-arms this one.
                if (background) return;
            }
            main.postDelayed(this, NETWORK_REFRESH_MS);
        }
    };
    /**
     * Background refresh chain: keeps renewing the private-window proxy
     * snapshot at a slower cadence. Pausing entirely would let the snapshot
     * TTL expire and kill a healthy private window that is open while the
     * main activity is backgrounded.
     */
    private final Runnable backgroundRefresh = new Runnable() {
        @Override public void run() {
            boolean proceed;
            synchronized (lock) {
                proceed = connected && background;
            }
            if (!proceed) return;
            worker.execute(new Runnable() {
                @Override public void run() { refreshNetworkConfig(); }
            });
            synchronized (lock) {
                // Foreground took over while this run was in flight: the 30s
                // chain owns the schedule again.
                if (!connected || !background) return;
                main.postDelayed(this, BACKGROUND_REFRESH_MS);
            }
        }
    };
    private final Runnable proxyHealth = new Runnable() {
        @Override public void run() {
            if (!connected) return;
            try {
                worker.execute(new Runnable() {
                    @Override public void run() {
                        boolean alive;
                        try {
                            alive = Tsnetbridge.isHTTPProxyRunning();
                        } catch (RuntimeException | LinkageError error) {
                            alive = false;
                        }
                        boolean inRecovery;
                        synchronized (lock) {
                            inRecovery = recovering;
                        }
                        if (!alive && !inRecovery) {
                            main.post(new Runnable() {
                                @Override public void run() {
                                    failProxy("Tailnet HTTP 代理已停止");
                                }
                            });
                        }
                    }
                });
            } catch (RejectedExecutionException rejected) {
                main.post(new Runnable() {
                    @Override public void run() { failProxy("Tailnet 代理检查任务不可用"); }
                });
                return;
            }
            main.postDelayed(this, PROXY_HEALTH_MS);
        }
    };
    private final Runnable proxyRetry = new Runnable() {
        @Override public void run() { applyProxy(); }
    };

    TailnetController(Context context) {
        this.context = context.getApplicationContext();
        this.networkBridge = new TailnetNetworkBridge(this.context);
        // A fresh controller means this process has no live WebView proxy yet.
        // Remove any snapshot left by a killed main process so a stale local port
        // can never be reused by another app.
        TailnetProxyState.clear(this.context);
        this.settings = TailnetSettings.load(this.context);
    }

    @Override public void initialize(Context ignored) {
        // The factory creates one process-wide controller with an application context.
        autoStartIfConfigured();
    }

    /**
     * Reconnects silently on process start when a pre-auth key is already
     * stored; keyless mode needs a user-driven approval flow and never
     * auto-starts. start() is idempotent, so a repeated initialize is safe.
     */
    private void autoStartIfConfigured() {
        TailnetSettings current = settings;
        if (current == null || current.authKey.length() == 0) return;
        start();
    }

    @Override public boolean isAvailable() {
        return true;
    }

    @Override public boolean isConnected() {
        return connected;
    }

    @Override public boolean isStarting() {
        return starting;
    }

    @Override public String statusText() {
        String error = lastError;
        return error.length() == 0 ? stateText : stateText + " · " + error;
    }

    /**
     * One-line proxy mode for the settings-sheet diagnostics row, mirroring
     * the allTraffic decision in applyProxy so it can never disagree with
     * the override Chromium is actually running.
     */
    @Override public String proxyModeSummary() {
        if (!connected) return "未连接";
        synchronized (lock) {
            TailnetSettings current = settings;
            if (current.exitNode.length() > 0) return "全量代理 · Exit node";
            if (!dnsReady || !routesReady) return "全量代理 · DNS/路由快照不可用";
            String routes = routesJson == null ? "[]" : routesJson;
            if (TailnetProxyRules.routesEmpty(routes)) return "全量代理 · 共享路由为空";
            if (TailnetProxyRules.routesContainDefault(routes)) return "全量代理 · 默认路由";
            // Mirror applyProxy's parse gate: a malformed snapshot falls back to
            // all-traffic there, so the summary must not claim reverse bypass.
            ProxyConfig.Builder probe = new ProxyConfig.Builder();
            if (!TailnetProxyRules.addTailnetBypassRules(probe, dnsJson)) {
                return "全量代理 · DNS 快照不可解析";
            }
            if (!TailnetProxyRules.addSubnetRoutes(probe, routes)) {
                return "全量代理 · 路由快照不可解析";
            }
            if (!WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE_REVERSE_BYPASS)) {
                return "全量代理 · WebView 不支持反向 bypass";
            }
            return "仅代理内网目标 · " + TailnetProxyRules.routeCount(routes) + " 条路由";
        }
    }

    /** The most recent bridge log lines (oldest first), for diagnostics. */
    @Override public String recentProxyLogs() {
        return tailProxyLogTail(PROXY_LOG_DISPLAY);
    }

    /** The entire bounded bridge log ring (oldest first, up to the ring cap), for clipboard export. */
    @Override public String recentProxyLogsFull() {
        return tailProxyLogTail(PROXY_LOG_LIMIT);
    }

    private String tailProxyLogTail(int maxLines) {
        StringBuilder out = new StringBuilder();
        synchronized (proxyLog) {
            int skip = Math.max(0, proxyLog.size() - maxLines);
            int index = 0;
            for (String line : proxyLog) {
                if (index++ < skip) continue;
                if (out.length() > 0) out.append('\n');
                out.append(line);
            }
        }
        return out.toString();
    }

    /** Accepted subnet routes + advertising peers (online/relay), for the diagnostics panel. */
    @Override public String networkDiagnostics() {
        if (!connected) return "";
        try {
            return Tsnetbridge.getProxyDiagnostics();
        } catch (RuntimeException | LinkageError error) {
            return "";
        }
    }

    @Override public String loginUrl() {
        if (!starting && !connected) return "";
        try {
            return Tsnetbridge.getLoginURL();
        } catch (RuntimeException | LinkageError ignored) {
            return "";
        }
    }

    @Override public void setConnection(String hostname, String authKey, String controlUrl) {
        TailnetSettings next = settings.withConnection(hostname, authKey, controlUrl);
        final boolean changed = !next.hostname.equals(settings.hostname)
                || !next.authKey.equals(settings.authKey)
                || !next.controlUrl.equals(settings.controlUrl);
        settings = next;
        if (!TailnetSettings.save(context, next)) {
            setRuntimeError("配置保存失败，重启后可能未生效");
            return;
        }
        final boolean active;
        synchronized (lock) {
            active = connected || starting;
            // A live connection keeps its status text: an unchanged save is
            // invisible to the user, and a changed one flips to "正在断开…"
            // through stop() anyway.
            if (!connected) {
                stateText = starting ? "配置已保存" : "未连接";
            }
            lastError = "";
        }
        if (changed && active) {
            // The running node keeps its old settings until restarted. stop()
            // followed by start() funnels through the existing pendingStart
            // machinery, so a concurrent teardown or user stop is honored and
            // the reconnect still lands with the fresh settings.
            stop();
            start();
        }
    }

    @Override public void start() {
        final TailnetSettings snapshot;
        synchronized (lock) {
            if (connected) return;
            if (starting) {
                // Teardown in flight: honor the reconnect request once the
                // state machine is released instead of silently dropping it
                // (the UI already told the user "connecting").
                if (stopRequested) pendingStart = true;
                return;
            }
            proxyHost = "";
            proxyPort = 0;
            starting = true;
            stopRequested = false;
            recovering = false;
            recoveryDeadline = 0L;
            main.removeCallbacks(proxyRetry);
            main.removeCallbacks(routeBurst);
            routeBurstIndex = -1;
            lastError = "";
            stateText = "连接中…";
            snapshot = settings;
        }
        TailnetProxyState.publishPending(context);
        networkBridge.start();
        networkBridge.inject();
        try {
            worker.execute(new Runnable() {
                @Override public void run() { startBlocking(snapshot); }
            });
        } catch (RejectedExecutionException rejected) {
            TailnetProxyState.clear(context);
            networkBridge.stop();
            synchronized (lock) {
                starting = false;
                stateText = "连接失败";
                lastError = "任务队列不可用";
            }
        }
    }

    private void startBlocking(TailnetSettings snapshot) {
        if (stopRequested) {
            return;
        }
        try {
            Tsnetbridge.setCallbacks(statusCallback, logCallback);
            Tsnetbridge.configure(context.getFilesDir().getAbsolutePath(),
                    snapshot.hostname, snapshot.authKey, snapshot.controlUrl);
            Tsnetbridge.setEphemeral(false);
            Tsnetbridge.setAcceptRoutes(snapshot.acceptRoutes);
            Tsnetbridge.setExitNode(snapshot.exitNode);
            String originToken = UUID.randomUUID().toString().replace("-", "");
            Tsnetbridge.setProxyOriginToken(originToken);
            NetworkSecurity.setTailnetProxyToken(originToken);
            if (stopRequested) {
                return;
            }
            networkBridge.inject();
            Tsnetbridge.start();

            if (stopRequested) {
                return;
            }

            String host = randomLoopbackHost();
            long boundPort = Tsnetbridge.startHTTPProxyOn(host, 0);
            if (boundPort <= 0 || boundPort > 65535) {
                throw new IllegalStateException("HTTP proxy port out of range: " + boundPort);
            }
            int port = (int) boundPort;
            String dns = "";
            String routes = "[]";
            boolean dnsOk = false;
            boolean routesOk = false;
            try {
                dns = Tsnetbridge.getDNSConfig();
                dnsOk = dns != null && dns.length() > 0;
            } catch (Exception error) {
                setRuntimeError("DNS 配置不可用，已回退全量代理: " + messageOf(error));
            }
            try {
                routes = Tsnetbridge.listRoutes();
                routesOk = routes != null;
            } catch (Exception error) {
                setRuntimeError("共享路由列表不可用: " + messageOf(error));
            }
            synchronized (lock) {
                if (stopRequested) {
                    // Stop raced the local proxy start; fall through to cleanup.
                } else {
                    proxyHost = host;
                    proxyPort = port;
                    dnsJson = dns == null ? "" : dns;
                    routesJson = routes == null ? "[]" : routes;
                    dnsReady = dnsOk;
                    routesReady = routesOk;
                    connected = true;
                    starting = false;
                    recovering = false;
                    recoveryDeadline = 0L;
                    stateText = "已连接 · 代理端口 " + port;
                }
            }
            if (stopRequested) {
                return;
            }
            main.post(new Runnable() {
                @Override public void run() {
                    applyProxy();
                    main.removeCallbacks(networkRefresh);
                    main.removeCallbacks(backgroundRefresh);
                    main.removeCallbacks(proxyHealth);
                    if (connected) {
                        // A connection that completes while the app is
                        // already backgrounded must arm the background chain,
                        // not the full-rate foreground one.
                        if (background) {
                            main.postDelayed(backgroundRefresh, BACKGROUND_REFRESH_MS);
                        } else {
                            main.postDelayed(networkRefresh, NETWORK_REFRESH_MS);
                        }
                        main.postDelayed(proxyHealth, PROXY_HEALTH_MS);
                    }
                    main.removeCallbacks(routeBurst);
                    synchronized (lock) {
                        // stop() may run concurrently; never arm the burst on a
                        // session that is already tearing down.
                        if (connected && !stopRequested) {
                            routeBurstIndex = 0;
                            main.postDelayed(routeBurst, ROUTE_BURST_DELAYS_MS[0]);
                        } else {
                            routeBurstIndex = -1;
                        }
                    }
                }
            });
        } catch (Exception error) {
            failStart(error);
        } catch (LinkageError error) {
            failStart(error);
        }
    }

    private void failStart(Throwable error) {
        networkBridge.stop();
        cleanupBridge();
        synchronized (lock) {
            if (stopRequested) {
                // The stop thread owns the final state transition; do not let a new
                // start race the native Stop call.
                return;
            }
            TailnetProxyState.clear(context);
            connected = false;
            starting = false;
            recovering = false;
            recoveryDeadline = 0L;
            main.removeCallbacks(proxyRetry);
            main.removeCallbacks(routeBurst);
            routeBurstIndex = -1;
            proxyHost = "";
            proxyPort = 0;
            dnsJson = "";
            routesJson = "[]";
            dnsReady = false;
            routesReady = false;
            stateText = "连接失败";
            lastError = messageOf(error);
        }
        main.post(new Runnable() {
            @Override public void run() { clearProxy(); }
        });
    }

    private void cleanupBridge() {
        Tsnetbridge.setProxyOriginToken("");
        NetworkSecurity.setTailnetProxyToken("");
        try {
            Tsnetbridge.stopHTTPProxy();
        } catch (RuntimeException | LinkageError ignored) {}
        try {
            Tsnetbridge.stop();
        } catch (RuntimeException | LinkageError ignored) {}
    }

    @Override public void stop() {
        synchronized (lock) {
            if (starting && stopRequested) {
                // A stop landing during teardown also cancels a queued
                // reconnect intent: the user's latest action wins.
                pendingStart = false;
                return;
            }
            stopRequested = true;
            connected = false;
            starting = true;
            recovering = false;
            recoveryDeadline = 0L;
            stateText = "正在断开…";
        }
        networkBridge.stop();
        main.removeCallbacks(networkRefresh);
        main.removeCallbacks(backgroundRefresh);
        main.removeCallbacks(proxyHealth);
        main.removeCallbacks(proxyRetry);
        main.removeCallbacks(routeBurst);
        synchronized (lock) {
            routeBurstIndex = -1;
        }
        main.post(new Runnable() {
            @Override public void run() { clearProxy(); }
        });
        // Start() may be blocked waiting for key approval. Stop from another thread so the
        // singleton can cancel it immediately instead of waiting for the worker queue.
        // The HTTP proxy shutdown rides along here too: it takes the same Go
        // lock and must never block the caller (usually the main thread).
        Thread stopper = new Thread(new Runnable() {
            @Override public void run() {
                try {
                    Tsnetbridge.stopHTTPProxy();
                } catch (RuntimeException | LinkageError ignored) {}
                try {
                    Tsnetbridge.stop();
                } catch (RuntimeException | LinkageError ignored) {
                } finally {
                    enqueueFinishStopped();
                }
            }
        }, "median-tailnet-stop");
        stopper.setDaemon(true);
        stopper.start();
    }

    private void enqueueFinishStopped() {
        try {
            worker.execute(new Runnable() {
                @Override public void run() { finishStopped(); }
            });
        } catch (RejectedExecutionException ignored) {
            finishStopped();
        }
    }

    private void finishStopped() {
        // Retire the session token first: a pending start() below must start
        // from a clean slate even though the native stop already finished.
        try {
            Tsnetbridge.setProxyOriginToken("");
        } catch (RuntimeException | LinkageError ignored) {}
        NetworkSecurity.setTailnetProxyToken("");
        // Clear the snapshot before releasing `starting`; otherwise a new
        // start can publish a pending snapshot that this teardown then deletes.
        networkBridge.stop();
        main.removeCallbacks(proxyHealth);
        main.removeCallbacks(proxyRetry);
        main.removeCallbacks(backgroundRefresh);
        TailnetProxyState.clear(context);
        final boolean startPending;
        synchronized (lock) {
            connected = false;
            starting = false;
            recovering = false;
            recoveryDeadline = 0L;
            proxyHost = "";
            proxyPort = 0;
            dnsJson = "";
            routesJson = "[]";
            dnsReady = false;
            routesReady = false;
            proxyApplied = false;
            stateText = "已断开";
            startPending = pendingStart;
            pendingStart = false;
        }
        if (startPending) {
            // A start() arrived during teardown; run it now through the main
            // looper so the call-site threading matches user-driven starts.
            main.post(new Runnable() {
                @Override public void run() { start(); }
            });
        }
    }

    @Override public void setAcceptSharedRoutes(boolean accept) {
        TailnetSettings next = settings.withAcceptRoutes(accept);
        settings = next;
        if (!TailnetSettings.save(context, next)) {
            setRuntimeError("配置保存失败，重启后可能未生效");
        }
        if (!connected) return;
        worker.execute(new Runnable() {
            @Override public void run() {
                try {
                    Tsnetbridge.setAcceptRoutes(next.acceptRoutes);
                    refreshRoutes();
                } catch (Exception error) {
                    setRuntimeError("共享子网设置失败: " + messageOf(error));
                }
            }
        });
    }

    @Override public void setExitNode(String stableId) {
        TailnetSettings next = settings.withExitNode(stableId);
        settings = next;
        if (!TailnetSettings.save(context, next)) {
            setRuntimeError("配置保存失败，重启后可能未生效");
        }
        if (!connected) return;
        worker.execute(new Runnable() {
            @Override public void run() {
                try {
                    Tsnetbridge.setExitNode(next.exitNode);
                    main.post(new Runnable() {
                        @Override public void run() { applyProxy(); }
                    });
                } catch (Exception error) {
                    setRuntimeError("Exit node 设置失败: " + messageOf(error));
                }
            }
        });
    }

    @Override public String exitNodesJson() {
        if (!connected) return "[]";
        try {
            return Tsnetbridge.listExitNodes();
        } catch (Exception | LinkageError error) {
            setRuntimeError("Exit node 列表失败: " + messageOf(error));
            return "[]";
        }
    }

    /** App-lifecycle hook: slow periodic work and the watcher for battery relief. */
    @Override public void onBackground() {
        boolean active;
        synchronized (lock) {
            // The flag tracks the app state unconditionally: a disconnect
            // while backgrounded must not leave it stale for the next
            // session (it would disable background throttling for good).
            background = true;
            active = connected;
        }
        main.removeCallbacks(networkRefresh);
        main.removeCallbacks(backgroundRefresh);
        if (active) {
            // Keep renewing the proxy snapshot at a slower cadence instead of
            // pausing: a private window opened over the backgrounded main
            // activity relies on a fresh snapshot to stay alive.
            main.postDelayed(backgroundRefresh, BACKGROUND_REFRESH_MS);
        }
        // Unconditional: a backgrounded disconnect must not leave the 5s
        // poller running, and a connection that completes after the app is
        // already backgrounded must inherit the slow cadence.
        setWatcherInterval(60_000L);
    }

    /** App-lifecycle hook: resume periodic refresh and the watcher cadence. */
    @Override public void onForeground() {
        boolean active;
        synchronized (lock) {
            background = false;
            active = connected;
        }
        main.removeCallbacks(networkRefresh);
        main.removeCallbacks(backgroundRefresh);
        if (active) {
            main.postDelayed(networkRefresh, NETWORK_REFRESH_MS);
        }
        setWatcherInterval(5_000L);
    }

    private void setWatcherInterval(long ms) {
        lastWatcherIntervalMs = ms;
        try {
            Tsnetbridge.setWatcherInterval(ms);
        } catch (RuntimeException | LinkageError ignored) {
        }
    }

    @Override public int proxyPort() {
        return connected ? proxyPort : 0;
    }

    @Override public String proxyHost() {
        return connected ? proxyHost : "";
    }

    /**
     * Matches app-originated requests (downloads, media, script fetches) against
     * the same reverse-bypass set used by WebView. The caller must fail closed
     * when this returns true but {@link #isConnected()} is false.
     */
    @Override public boolean shouldProxyHost(String rawHost) {
        String host = TailnetProxyRules.normalizeHost(rawHost);
        if (host.length() == 0 || TailnetProxyRules.isLoopback(host)) return false;
        TailnetSettings current = settings;
        if (current.exitNode.length() > 0) return true;
        // A full or split default route proxies every address family: an
        // IPv4-only default route must not leave IPv6 targets direct on the
        // Java side while the WebView is in all-traffic mode.
        if (connected && TailnetProxyRules.routesContainDefault(routesJson)) return true;
        if (connected && (!dnsReady || !routesReady)) return true;
        Boolean internal = matchesTailnetRules(host);
        if (internal == null) return connected;
        if (internal.booleanValue()) return true;
        return host.equals("ts.net") || host.endsWith(".ts.net");
    }

    /**
     * Internal page classification. Public Funnel names under *.ts.net and
     * full or split default routes (0.0.0.0/0, ::/0, /1 pairs) are intentionally
     * excluded because they can describe public destinations; treating them as
     * internal would let a public page reach Tailnet-only targets.
     */
    @Override public boolean isTailnetInternalHost(String rawHost) {
        String host = TailnetProxyRules.normalizeHost(rawHost);
        if (host.length() == 0 || TailnetProxyRules.isLoopback(host)) return false;
        if (host.equals("ts.net") || host.endsWith(".ts.net")) return false;
        Boolean internal = matchesTailnetRules(host, true);
        return internal != null && internal.booleanValue();
    }

    /** null means the cached DNS/routes JSON is unusable (caller must fail closed). */
    private Boolean matchesTailnetRules(String host) {
        return matchesTailnetRules(host, false);
    }

    private Boolean matchesTailnetRules(String host, boolean skipDefaultRoutes) {
        if (connected && host.indexOf('.') < 0 && host.indexOf(':') < 0) return true;
        if (TailnetProxyRules.cidrContains("100.64.0.0/10", host)) return true;
        if (TailnetProxyRules.cidrContains("fd7a:115c:a1e0::/48", host)) return true;

        if (dnsJson.length() > 0) {
            try {
                JSONObject config = new JSONObject(dnsJson);
                if (TailnetProxyRules.domainMatches(host, config.optString("magicDnsSuffix", ""))) return true;
                JSONArray search = config.optJSONArray("searchDomains");
                if (search != null) {
                    for (int i = 0; i < search.length(); i++) {
                        if (TailnetProxyRules.domainMatches(host, search.optString(i, ""))) return true;
                    }
                }
                JSONObject dnsRoutes = config.optJSONObject("routes");
                if (dnsRoutes != null) {
                    Iterator<String> keys = dnsRoutes.keys();
                    while (keys.hasNext()) {
                        if (TailnetProxyRules.domainMatches(host, keys.next())) return true;
                    }
                }
            } catch (Exception ignored) {
                return null;
            }
        }

        if (routesJson.length() > 0) {
            try {
                JSONArray routes = new JSONArray(routesJson);
                for (int i = 0; i < routes.length(); i++) {
                    String route = routes.optString(i, "");
                    if (!(skipDefaultRoutes && TailnetProxyRules.isDefaultRoute(route))
                            && !(skipDefaultRoutes && TailnetProxyRules.isDefaultRouteHalf(route))
                            && TailnetProxyRules.cidrContains(route, host)) return true;
                }
            } catch (Exception ignored) {
                return null;
            }
        }
        return Boolean.FALSE;
    }

    @Override public void attachWebView(WebView webView) {
        if (!connected || proxyPort <= 0 || proxyHost.length() == 0) return;
        main.post(new Runnable() {
            @Override public void run() { applyProxy(); }
        });
    }

    private void refreshRoutes() {
        refreshNetworkConfig();
    }

    private void refreshNetworkConfig() {
        if (!connected) return;
        try {
            String dns = Tsnetbridge.getDNSConfig();
            String routes = Tsnetbridge.listRoutes();
            synchronized (lock) {
                dnsJson = dns == null ? "" : dns;
                routesJson = routes == null ? "[]" : routes;
                dnsReady = dns != null && dns.length() > 0;
                routesReady = routes != null;
            }
            // Always re-post: applyProxy also refreshes the private-window
            // snapshot (90s TTL), while its fingerprint check suppresses the
            // costly setProxyOverride when nothing changed.
            main.post(new Runnable() {
                @Override public void run() { applyProxy(); }
            });
        } catch (Exception error) {
            synchronized (lock) {
                dnsReady = false;
                routesReady = false;
            }
            setRuntimeError("网络配置刷新失败: " + messageOf(error));
            main.post(new Runnable() {
                @Override public void run() { applyProxy(); }
            });
        }
    }

    private void setRuntimeError(String message) {
        synchronized (lock) {
            lastError = message;
        }
    }

    private void beginRecovery() {
        synchronized (lock) {
            recovering = true;
            if (recoveryDeadline == 0L) {
                // While backgrounded the watcher polls at 60s, so the
                // recovery window widens accordingly; otherwise a healthy
                // background connection would be torn down mid-restart.
                long grace = background ? RECOVERY_GRACE_MS * 3 : RECOVERY_GRACE_MS;
                recoveryDeadline = System.currentTimeMillis() + grace;
            }
            stateText = "连接中断，恢复中…";
        }
    }

    private void applyProxy() {
        if (Looper.myLooper() != Looper.getMainLooper()) {
            main.post(new Runnable() {
                @Override public void run() { applyProxy(); }
            });
            return;
        }
        final String host;
        final int port;
        final String exitNode;
        final String dns;
        final String routes;
        final boolean dnsOk;
        final boolean routesOk;
        synchronized (lock) {
            if (!connected || proxyPort <= 0 || proxyHost.length() == 0) return;
            host = proxyHost;
            port = proxyPort;
            exitNode = settings.exitNode;
            dns = dnsJson;
            routes = routesJson;
            dnsOk = dnsReady;
            routesOk = routesReady;
        }
        boolean httpProxyRunning;
        try {
            httpProxyRunning = Tsnetbridge.isHTTPProxyRunning();
        } catch (RuntimeException | LinkageError error) {
            failProxy("Tailnet 代理状态不可用: " + messageOf(error));
            return;
        }
        if (!httpProxyRunning) {
            boolean recoveryActive;
            long deadline;
            synchronized (lock) {
                recoveryActive = recovering;
                deadline = recoveryDeadline;
                if (recoveryActive && deadline == 0L) {
                    deadline = System.currentTimeMillis() + RECOVERY_GRACE_MS;
                    recoveryDeadline = deadline;
                }
            }
            if (!recoveryActive) {
                failProxy("Tailnet HTTP 代理已停止");
                return;
            }
            if (System.currentTimeMillis() >= deadline) {
                failProxy("Tailnet 代理恢复超时");
                return;
            }
            main.removeCallbacks(proxyRetry);
            main.postDelayed(proxyRetry, RECOVERY_RETRY_MS);
            // Re-publish the pending marker on every recovery tick so a
            // waiting private window sees a fresh timestamp instead of
            // aging out at the last recover/error event.
            TailnetProxyState.publishPending(context);
            return;
        }
        if (!WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE)) {
            failProxy("当前 WebView 不支持代理覆盖（" + webViewProviderLabel() + "）");
            return;
        }
        boolean allTraffic = exitNode.length() > 0 || !dnsOk || !routesOk
                || TailnetProxyRules.routesContainDefault(routes)
                // An empty-but-valid snapshot must not silently narrow the
                // reverse-bypass include set: subnet-router targets would go
                // direct while the app reports "connected".
                || TailnetProxyRules.routesEmpty(routes);
        if (!allTraffic && !WebViewFeature.isFeatureSupported(
                WebViewFeature.PROXY_OVERRIDE_REVERSE_BYPASS)) {
            allTraffic = true;
            setRuntimeError("当前 WebView 不支持反向 bypass，已回退全量代理");
        }
        ProxyConfig.Builder builder = new ProxyConfig.Builder();
        builder.addProxyRule("http://" + host + ":" + port, ProxyConfig.MATCH_ALL_SCHEMES);
        if (!allTraffic) {
            builder.setReverseBypassEnabled(true);
            boolean parsedDns = TailnetProxyRules.addTailnetBypassRules(builder, dns);
            boolean parsedRoutes = TailnetProxyRules.addSubnetRoutes(builder, routes);
            if (!parsedDns || !parsedRoutes) {
                // A malformed/partial snapshot must not leave custom internal names direct.
                allTraffic = true;
                setRuntimeError("DNS/路由快照不完整，已回退全量代理");
                builder = new ProxyConfig.Builder();
                builder.addProxyRule("http://" + host + ":" + port,
                        ProxyConfig.MATCH_ALL_SCHEMES);
            } else {
                builder.addBypassRule("100.64.0.0/10");
                builder.addBypassRule("fd7a:115c:a1e0::/48");
                builder.addBypassRule("*.ts.net");
            }
        }
        if (allTraffic) {
            // Mirror shouldProxyHost: the whole loopback block stays direct,
            // not just 127.0.0.1, so the WebView and the Java network stack
            // agree on every 127/8 and ::1 target.
            builder.addBypassRule("localhost");
            builder.addBypassRule("127.0.0.0/8");
            builder.addBypassRule("::1/128");
        }
        ProxyConfig config = builder.build();
        String fingerprint = TailnetProxyRules.proxyFingerprint(host, port, config);
        boolean unchanged = proxyApplied && fingerprint.equals(lastProxyFingerprint);
        final long generation;
        synchronized (lock) { generation = ++proxyApplyGen; }
        try {
            if (!unchanged) {
                ProxyController.getInstance().setProxyOverride(config, mainExecutor, new Runnable() {
                    @Override public void run() {
                        if (generation != proxyApplyGen) return;
                        proxyApplied = true;
                        lastProxyFingerprint = fingerprint;
                        synchronized (lock) {
                            if (lastError.startsWith("WebView 代理")) lastError = "";
                        }
                    }
                });
            }
            // Refresh the snapshot even when the override is unchanged: its TTL
            // is 90s and private windows fail closed once it expires.
            TailnetProxyState.publish(context, host, port, config.isReverseBypassEnabled(),
                    config.getBypassRules());
            String status = lastStatus;
            if ("running".equals(status)) {
                // Do not clear recovery while the watcher is still tearing the
                // old listener down (recovering) or before Start completes
                // (starting); otherwise a health tick can race the restart.
                // Once the live proxy is applied, recovery is over: restore the
                // connected status text the recovery phase had overridden.
                synchronized (lock) {
                    recovering = false;
                    recoveryDeadline = 0L;
                    stateText = "已连接 · 代理端口 " + port;
                }
                main.removeCallbacks(proxyRetry);
            }
        } catch (RuntimeException | LinkageError error) {
            failProxy("WebView 代理设置失败: " + messageOf(error));
        }
    }

    private void failProxy(String message) {
        setRuntimeError(message);
        stop();
    }

    /** Describes the active System WebView provider for error reporting. */
    private static String webViewProviderLabel() {
        try {
            PackageInfo info = WebView.getCurrentWebViewPackage();
            return info == null ? "provider 未知" : info.packageName + " " + info.versionName;
        } catch (RuntimeException ignored) {
            return "provider 未知";
        }
    }

    private void clearProxy() {
        // All proxy paths run on the main looper; the volatile counter plus this
        // increment is enough to invalidate a late set callback after clear.
        proxyApplyGen++;
        proxyApplied = false;
        lastProxyFingerprint = "";
        if (!WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE)) {
            TailnetProxyState.clear(context);
            return;
        }
        try {
            ProxyController.getInstance().clearProxyOverride(mainExecutor, new Runnable() {
                @Override public void run() { proxyApplied = false; }
            });
            TailnetProxyState.clear(context);
        } catch (RuntimeException | LinkageError ignored) {
            // WebView may not have initialized its provider in this process.
            TailnetProxyState.clear(context);
        }
    }

    private static String randomLoopbackHost() {
        ThreadLocalRandom random = ThreadLocalRandom.current();
        return "127." + random.nextInt(1, 255) + "." + random.nextInt(1, 255)
                + "." + random.nextInt(1, 255);
    }

    private static String messageOf(Throwable error) {
        if (error == null) return "未知错误";
        String message = error.getMessage();
        if (message == null || message.length() == 0) return error.getClass().getSimpleName();
        return message;
    }
}
