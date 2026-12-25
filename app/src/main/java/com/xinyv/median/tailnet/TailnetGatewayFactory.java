package com.xinyv.median.tailnet;

import android.content.Context;
import android.webkit.WebView;

import com.xinyv.median.BuildConfig;

public final class TailnetGatewayFactory {
    private static final TailnetGateway DISABLED = new TailnetGateway() {
        @Override public void initialize(Context context) {}
        @Override public void attachWebView(WebView webView) {}
        @Override public void setConnection(String hostname, String authKey, String controlUrl) {}
        @Override public boolean isAvailable() { return false; }
        @Override public boolean isConnected() { return false; }
        @Override public boolean isStarting() { return false; }
        @Override public String statusText() { return "Tailnet 未启用"; }
        @Override public String loginUrl() { return ""; }
        @Override public void start() {}
        @Override public void stop() {}
        @Override public void setAcceptSharedRoutes(boolean accept) {}
        @Override public void setExitNode(String stableId) {}
        @Override public String exitNodesJson() { return "[]"; }
        @Override public int proxyPort() { return 0; }
        @Override public String proxyHost() { return ""; }
        @Override public boolean shouldProxyHost(String host) { return false; }
        @Override public boolean isTailnetInternalHost(String host) { return false; }
        @Override public void onBackground() {}
        @Override public void onForeground() {}
        @Override public String proxyModeSummary() { return "未启用"; }
        @Override public String recentProxyLogs() { return ""; }
        @Override public String recentProxyLogsFull() { return ""; }
        @Override public String networkDiagnostics() { return ""; }
    };

    private TailnetGatewayFactory() {}

    /**
     * The only factory entry point. A null context means "no gateway" on
     * purpose (the :private process has no tailnet wiring); callers spell that
     * out explicitly instead of a no-arg overload that looked like the real
     * constructor.
     */
    public static TailnetGateway create(Context context) {
        if (!BuildConfig.TAILNET_ENABLED || context == null) return DISABLED;
        try {
            Class<?> impl = Class.forName("com.xinyv.median.tailnet.TailnetGatewayImplFactory");
            return (TailnetGateway) impl.getMethod("create", Context.class).invoke(null, context);
        } catch (ReflectiveOperationException | LinkageError ignored) {
            return DISABLED;
        }
    }
}
