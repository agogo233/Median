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

import java.net.InetAddress;
import java.util.Iterator;
import java.util.Locale;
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
    private volatile boolean recovering;
    private volatile long recoveryDeadline;
    private volatile boolean background;
    private volatile String lastStatus = "";
    /** Guarded by lock: set when start() arrives during teardown. */
    private boolean pendingStart;

    private final StatusCallback statusCallback = new StatusCallback() {
        @Override public void onStatus(String state) {
            lastStatus = state;
            // The Go watcher tears the data plane down before rebuilding it. A
            // cached local port must not be reused for private-window traffic.
            if ("recovering".equals(state)) {
                if (connected) {
                    beginRecovery();
                    TailnetProxyState.clear(context);
                    main.postDelayed(new Runnable() {
                        @Override public void run() { applyProxy(); }
                    }, PROXY_HEALTH_MS);
                } else {
                    TailnetProxyState.clear(context);
                }
            } else if ("starting".equals(state)) {
                if (connected) beginRecovery();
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
                    TailnetProxyState.clear(context);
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
            // Auth keys are redacted by the Go bridge, but never surface bridge logs in UI.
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
        synchronized (lock) {
            // The flag tracks the app state unconditionally: a disconnect
            // while backgrounded must not leave it stale for the next
            // session (it would disable background throttling for good).
            background = true;
            if (!connected) return;
        }
        main.removeCallbacks(networkRefresh);
        main.removeCallbacks(backgroundRefresh);
        // Keep renewing the proxy snapshot at a slower cadence instead of
        // pausing: a private window opened over the backgrounded main
        // activity relies on a fresh snapshot to stay alive.
        main.postDelayed(backgroundRefresh, BACKGROUND_REFRESH_MS);
        setWatcherInterval(60_000L);
    }

    /** App-lifecycle hook: resume periodic refresh and the watcher cadence. */
    @Override public void onForeground() {
        synchronized (lock) {
            background = false;
            if (!connected) return;
        }
        main.removeCallbacks(networkRefresh);
        main.removeCallbacks(backgroundRefresh);
        setWatcherInterval(5_000L);
        main.postDelayed(networkRefresh, NETWORK_REFRESH_MS);
    }

    private void setWatcherInterval(long ms) {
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
        String host = normalizeHost(rawHost);
        if (host.length() == 0 || isLoopback(host)) return false;
        TailnetSettings current = settings;
        if (current.exitNode.length() > 0) return true;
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
        String host = normalizeHost(rawHost);
        if (host.length() == 0 || isLoopback(host)) return false;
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
        if (cidrContains("100.64.0.0/10", host)) return true;
        if (cidrContains("fd7a:115c:a1e0::/48", host)) return true;

        if (dnsJson.length() > 0) {
            try {
                JSONObject config = new JSONObject(dnsJson);
                if (domainMatches(host, config.optString("magicDnsSuffix", ""))) return true;
                JSONArray search = config.optJSONArray("searchDomains");
                if (search != null) {
                    for (int i = 0; i < search.length(); i++) {
                        if (domainMatches(host, search.optString(i, ""))) return true;
                    }
                }
                JSONObject dnsRoutes = config.optJSONObject("routes");
                if (dnsRoutes != null) {
                    Iterator<String> keys = dnsRoutes.keys();
                    while (keys.hasNext()) {
                        if (domainMatches(host, keys.next())) return true;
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
                    if (!(skipDefaultRoutes && isDefaultRoute(route))
                            && !(skipDefaultRoutes && isDefaultRouteHalf(route))
                            && cidrContains(route, host)) return true;
                }
            } catch (Exception ignored) {
                return null;
            }
        }
        return Boolean.FALSE;
    }

    private static String normalizeHost(String rawHost) {
        String host = rawHost == null ? "" : rawHost.trim().toLowerCase(Locale.ROOT);
        if (host.startsWith("[") && host.endsWith("]")) {
            host = host.substring(1, host.length() - 1);
        }
        while (host.endsWith(".")) host = host.substring(0, host.length() - 1);
        return host;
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
            return;
        }
        if (!WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE)) {
            failProxy("当前 WebView 不支持代理覆盖（" + webViewProviderLabel() + "）");
            return;
        }
        boolean allTraffic = exitNode.length() > 0 || !dnsOk || !routesOk || routesContainDefault(routes);
        if (!allTraffic && !WebViewFeature.isFeatureSupported(
                WebViewFeature.PROXY_OVERRIDE_REVERSE_BYPASS)) {
            allTraffic = true;
            setRuntimeError("当前 WebView 不支持反向 bypass，已回退全量代理");
        }
        ProxyConfig.Builder builder = new ProxyConfig.Builder();
        builder.addProxyRule("http://" + host + ":" + port, ProxyConfig.MATCH_ALL_SCHEMES);
        if (!allTraffic) {
            builder.setReverseBypassEnabled(true);
            boolean parsedDns = addTailnetBypassRules(builder, dns);
            boolean parsedRoutes = addSubnetRoutes(builder, routes);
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
            builder.addBypassRule("localhost");
            builder.addBypassRule("127.0.0.1");
            builder.addBypassRule("[::1]");
        }
        ProxyConfig config = builder.build();
        try {
            ProxyController.getInstance().setProxyOverride(config, mainExecutor, new Runnable() {
                @Override public void run() {
                    proxyApplied = true;
                    synchronized (lock) {
                        if (lastError.startsWith("WebView 代理")) lastError = "";
                    }
                }
            });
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
        proxyApplied = false;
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

    private static boolean addTailnetBypassRules(ProxyConfig.Builder builder, String json) {
        if (json == null || json.length() == 0) return false;
        try {
            JSONObject config = new JSONObject(json);
            // Single-label MagicDNS names are resolved by the tsnet peer table;
            // Chromium otherwise sends them through the system resolver. Under
            // reverse bypass, <local> must precede <-loopback> so localhost
            // stays direct: later rules override earlier ones.
            builder.addBypassRule("<local>");
            builder.addBypassRule("<-loopback>");
            addDomain(builder, config.optString("magicDnsSuffix", ""));
            JSONArray search = config.optJSONArray("searchDomains");
            if (search != null) {
                for (int i = 0; i < search.length(); i++) addDomain(builder, search.optString(i, ""));
            }
            JSONObject routes = config.optJSONObject("routes");
            if (routes != null) {
                Iterator<String> keys = routes.keys();
                while (keys.hasNext()) addDomain(builder, keys.next());
            }
            return true;
        } catch (Exception ignored) {
            return false;
        }
    }

    private static boolean addSubnetRoutes(ProxyConfig.Builder builder, String json) {
        if (json == null || json.length() == 0) return false;
        try {
            JSONArray routes = new JSONArray(json);
            for (int i = 0; i < routes.length(); i++) {
                String route = routes.optString(i, "").trim();
                if (route.length() > 0 && route.indexOf('/') > 0 && !isDefaultRoute(route))
                    builder.addBypassRule(route);
            }
            return true;
        } catch (Exception ignored) {
            return false;
        }
    }

    private static boolean domainMatches(String host, String raw) {
        String domain = raw == null ? "" : raw.trim().toLowerCase(Locale.ROOT);
        while (domain.startsWith(".")) domain = domain.substring(1);
        while (domain.endsWith(".")) domain = domain.substring(0, domain.length() - 1);
        if (domain.startsWith("*.")) domain = domain.substring(2);
        if (domain.length() == 0 || domain.startsWith("~") || domain.indexOf('/') >= 0
                || domain.indexOf(' ') >= 0) return false;
        return host.equals(domain) || host.endsWith("." + domain);
    }

    private static boolean routesContainDefault(String json) {
        if (json == null || json.length() == 0) return false;
        try {
            JSONArray routes = new JSONArray(json);
            boolean lowerV4 = false;
            boolean upperV4 = false;
            boolean lowerV6 = false;
            boolean upperV6 = false;
            for (int i = 0; i < routes.length(); i++) {
                String route = routes.optString(i, "").trim().toLowerCase(Locale.ROOT);
                if (isDefaultRoute(route)) return true;
                if (isDefaultRouteHalf(route)) {
                    if (route.equals("0.0.0.0/1")) lowerV4 = true;
                    else if (route.equals("128.0.0.0/1")) upperV4 = true;
                    else if (route.equals("::/1")) lowerV6 = true;
                    else if (route.equals("8000::/1")) upperV6 = true;
                }
            }
            return (lowerV4 && upperV4) || (lowerV6 && upperV6);
        } catch (Exception ignored) {
            return false;
        }
    }

    private static boolean isDefaultRoute(String cidr) {
        if (cidr == null) return false;
        int slash = cidr.indexOf('/');
        if (slash <= 0) return false;
        try { return Integer.parseInt(cidr.substring(slash + 1).trim()) == 0; }
        catch (NumberFormatException ignored) { return false; }
    }

    private static boolean isDefaultRouteHalf(String cidr) {
        if (cidr == null) return false;
        String route = cidr.trim().toLowerCase(Locale.ROOT);
        return route.equals("0.0.0.0/1") || route.equals("128.0.0.0/1")
                || route.equals("::/1") || route.equals("8000::/1");
    }

    private static boolean cidrContains(String cidr, String host) {
        if (cidr == null || host == null) return false;
        String network = cidr.trim();
        int slash = network.indexOf('/');
        if (slash <= 0) return false;
        String baseText = network.substring(0, slash).trim();
        int prefix;
        try {
            prefix = Integer.parseInt(network.substring(slash + 1).trim());
        } catch (NumberFormatException ignored) {
            return false;
        }
        boolean ipv6Route = baseText.indexOf(':') >= 0;
        boolean ipv6Host = host.indexOf(':') >= 0;
        if (ipv6Route != ipv6Host) return false;
        if (ipv6Route) {
            return ipv6CidrContains(baseText, prefix, host);
        }
        long base = ipv4(baseText);
        long target = ipv4(host);
        if (base < 0 || target < 0 || prefix < 0 || prefix > 32) return false;
        long mask = prefix == 0 ? 0L : (0xffffffffL << (32 - prefix)) & 0xffffffffL;
        return (base & mask) == (target & mask);
    }

    private static boolean ipv6CidrContains(String baseText, int prefix, String host) {
        if (prefix < 0 || prefix > 128) return false;
        try {
            byte[] base = InetAddress.getByName(baseText).getAddress();
            byte[] target = InetAddress.getByName(host).getAddress();
            if (base.length != 16 || target.length != 16) return false;
            int full = prefix / 8;
            int bits = prefix % 8;
            for (int i = 0; i < full; i++) {
                if (base[i] != target[i]) return false;
            }
            if (bits == 0) return true;
            int mask = (0xff << (8 - bits)) & 0xff;
            return (base[full] & mask) == (target[full] & mask);
        } catch (Exception ignored) {
            return false;
        }
    }

    private static boolean isLoopback(String host) {
        if (host.equals("localhost") || host.endsWith(".localhost")) return true;
        if (host.equals("::1")) return true;
        long ip = ipv4(host);
        return ip >= 0 && (ip >>> 24) == 127L;
    }

    private static long ipv4(String raw) {
        String[] parts = raw == null ? new String[0] : raw.split("\\.", -1);
        if (parts.length != 4) return -1L;
        long value = 0L;
        for (String part : parts) {
            int octet;
            try {
                octet = Integer.parseInt(part);
            } catch (NumberFormatException ignored) {
                return -1L;
            }
            if (octet < 0 || octet > 255) return -1L;
            value = (value << 8) | octet;
        }
        return value;
    }

    private static void addDomain(ProxyConfig.Builder builder, String raw) {
        String domain = raw == null ? "" : raw.trim().toLowerCase(Locale.ROOT);
        while (domain.startsWith(".")) domain = domain.substring(1);
        while (domain.endsWith(".")) domain = domain.substring(0, domain.length() - 1);
        if (domain.length() == 0 || domain.indexOf('/') >= 0 || domain.indexOf(' ') >= 0) return;
        if (domain.startsWith("~")) return;
        if (!domain.startsWith("*.")) builder.addBypassRule(domain);
        builder.addBypassRule(domain.startsWith("*.") ? domain : "*." + domain);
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
