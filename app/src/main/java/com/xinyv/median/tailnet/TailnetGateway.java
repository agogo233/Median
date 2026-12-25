package com.xinyv.median.tailnet;

import android.content.Context;
import android.webkit.WebView;

public interface TailnetGateway {
    void initialize(Context context);

    void attachWebView(WebView webView);

    void setConnection(String hostname, String authKey, String controlUrl);

    boolean isAvailable();

    boolean isConnected();

    boolean isStarting();

    String statusText();

    String loginUrl();

    void start();

    void stop();

    void setAcceptSharedRoutes(boolean accept);

    void setExitNode(String stableId);

    String exitNodesJson();

    /** Local tsnet HTTP proxy port, or 0 when the proxy is not ready. */
    int proxyPort();

    /** Local tsnet HTTP proxy loopback address, or empty when not ready. */
    String proxyHost();

    /** True when an app-originated request for this host must use the tsnet proxy. */
    boolean shouldProxyHost(String host);

    /**
     * True only for hosts that match Tailnet internal rules (MagicDNS/CIDR/routes),
     * excluding the ambiguous public *.ts.net Funnel namespace, full-tunnel
     * default routes and exit-node all-traffic mode. The result is independent of
     * connection state; callers must treat true as restricted, not as proof that
     * the proxy is available.
     */
    boolean isTailnetInternalHost(String host);

    /** App-lifecycle hook: slow down background maintenance for battery relief. */
    void onBackground();

    /** App-lifecycle hook: restore normal background maintenance cadence. */
    void onForeground();

    /**
     * One-line proxy mode summary for diagnostics ("全量代理 · …" /
     * "仅代理内网目标 · N 条路由" / "未连接"). Mirrors the override Chromium runs.
     */
    String proxyModeSummary();

    /** The most recent sanitized bridge log lines (up to 10, oldest first), or empty. */
    String recentProxyLogs();

    /** The entire sanitized bridge log ring (up to 200 lines, oldest first), or empty. */
    String recentProxyLogsFull();

    /**
     * JSON network snapshot for diagnostics: accepted subnet routes plus the
     * peers advertising them (hostName/online/relay/primaryRoutes), or empty
     * when not connected.
     */
    String networkDiagnostics();
}
