package com.xinyv.median.tailnet;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import android.content.Context;

import androidx.test.core.app.ApplicationProvider;
import androidx.test.ext.junit.runners.AndroidJUnit4;

import org.json.JSONObject;
import org.junit.Test;
import org.junit.runner.RunWith;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.Arrays;

@RunWith(AndroidJUnit4.class)
public final class TailnetControllerStateTest {
    @Test public void autoStartSkippedWithoutStoredAuthKey() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        TailnetController controller = new TailnetController(context);
        set(controller, "settings", new TailnetSettings("node", "", "https://control.example", true, ""));
        controller.initialize(context);
        assertFalse("keyless setup must never auto-start", controller.isStarting());
    }

    @Test public void recoveryStatusTextOverridesConnected() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        TailnetController controller = new TailnetController(context);
        set(controller, "connected", true);
        set(controller, "stateText", "已连接 · 代理端口 42");
        Method begin = TailnetController.class.getDeclaredMethod("beginRecovery");
        begin.setAccessible(true);
        begin.invoke(controller);
        String text = controller.statusText();
        assertTrue("recovery must surface an interrupted state, got: " + text,
                text.startsWith("连接中断，恢复中"));
    }

    @Test public void backgroundHooksToggleMaintenanceState() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        TailnetController controller = new TailnetController(context);
        set(controller, "connected", true);
        controller.onBackground();
        assertTrue(get(controller, "background"));
        controller.onForeground();
        assertFalse(get(controller, "background"));
        // The flag tracks the app state even when the connection drops while
        // backgrounded: a stale flag must not disable throttling for the next
        // session (regression: it only toggled while connected).
        controller.onBackground();
        assertTrue(get(controller, "background"));
        set(controller, "connected", false);
        controller.onForeground();
        assertFalse(get(controller, "background"));
        set(controller, "connected", true);
        controller.onBackground();
        assertTrue(get(controller, "background"));
        controller.onForeground();
        assertFalse(get(controller, "background"));
    }

    @Test public void watcherCadenceTracksLifecycleEvenWhenDisconnected() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        TailnetController controller = new TailnetController(context);
        // Regression: the cadence switch used to sit behind an early return
        // on `!connected`, so a backgrounded disconnect left the 5s poller
        // running and a foreground connect inherited the slow 60s cadence.
        controller.onBackground();
        assertEquals(60_000L, ((Number) getObject(controller, "lastWatcherIntervalMs")).longValue());
        controller.onForeground();
        assertEquals(5_000L, ((Number) getObject(controller, "lastWatcherIntervalMs")).longValue());
        set(controller, "connected", true);
        controller.onBackground();
        assertEquals(60_000L, ((Number) getObject(controller, "lastWatcherIntervalMs")).longValue());
        set(controller, "connected", false);
        controller.onForeground();
        assertEquals(5_000L, ((Number) getObject(controller, "lastWatcherIntervalMs")).longValue());
    }

    @Test public void startDuringTeardownIsHonored() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        TailnetController controller = new TailnetController(context);
        // Teardown in flight (stop requested, state machine not yet released):
        // a reconnect request must be recorded, never silently dropped — the
        // UI has already told the user "connecting".
        set(controller, "starting", true);
        set(controller, "stopRequested", true);
        controller.start();
        assertTrue(get(controller, "pendingStart"));
        controller.start();
        assertTrue(get(controller, "pendingStart"));
    }

    @Test public void unchangedConnectionSettingsDoNotReconnect() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        TailnetController controller = new TailnetController(context);
        set(controller, "connected", true);
        set(controller, "settings",
                new TailnetSettings("node", "tskey-abc", "https://control.example", true, ""));
        // Re-saving the very same connection must not tear the live node
        // down: the bridge keeps running and no stop is requested.
        controller.setConnection("node", "tskey-abc", "https://control.example");
        assertTrue("an unchanged save must keep the connection up",
                get(controller, "connected"));
        assertFalse("an unchanged save must not request a stop",
                get(controller, "stopRequested"));
        assertFalse("an unchanged save must not queue a reconnect",
                get(controller, "pendingStart"));
    }

    @Test public void changedConnectionSettingsScheduleReconnect() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        TailnetController controller = new TailnetController(context);
        set(controller, "connected", true);
        set(controller, "settings",
                new TailnetSettings("node", "tskey-old", "https://control.example", true, ""));
        // A changed auth key must bounce the node so the fresh credential
        // takes effect. Whether the async teardown has finished by the time
        // we assert or not, the synchronous stop() inside setConnection has
        // already handed the node over: it is no longer connected and a stop
        // is in flight; the reconnect itself lands either through
        // pendingStart (teardown still running) or through the queued
        // start() (teardown already finished), both with the fresh settings.
        controller.setConnection("node", "tskey-new", "https://control.example");
        assertFalse("a changed save must hand the live connection over",
                get(controller, "connected"));
        assertTrue("a changed save must start the teardown",
                get(controller, "stopRequested"));
        // Drain and discard the queued teardown/reconnect work so no
        // fake-credential node start (and its ~60s network attempt) lingers
        // into the other cases in this class.
        ((java.util.concurrent.ExecutorService) getObject(controller, "worker"))
                .shutdownNow();
    }

    @Test public void pendingSnapshotWaitsWhileFresh() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        TailnetProxyState.publishPending(context);
        assertTrue(TailnetProxyState.isPending(context));
        assertTrue("a just-published pending marker keeps a healthy window waiting",
                TailnetProxyState.isPendingFresh(context));
        // Age the marker past the 60s wait window but still inside the 90s
        // snapshot TTL: it is still a valid pending marker, just too stale
        // for a healthy window to keep waiting on it.
        File file = new File(context.getFilesDir(), "tailnet-webview-proxy.json");
        JSONObject json = new JSONObject(readFully(file));
        json.put("updatedAt", System.currentTimeMillis() - 70_000L);
        FileOutputStream output = new FileOutputStream(file);
        try {
            output.write(json.toString().getBytes("UTF-8"));
        } finally {
            output.close();
        }
        assertTrue("a 70s marker is still pending (TTL 90s)",
                TailnetProxyState.isPending(context));
        assertFalse("a 70s marker is too stale to keep a window waiting",
                TailnetProxyState.isPendingFresh(context));
        TailnetProxyState.clear(context);
        assertFalse(TailnetProxyState.isPending(context));
    }

    @Test public void proxySnapshotExpiresPastTtl() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        TailnetProxyState.publish(context, "127.42.0.9", 43210, true,
                Arrays.asList("100.64.0.0/10"));
        assertTrue(TailnetProxyState.isUsable(context));
        // Age the snapshot beyond its TTL: a stale port must fail closed so a
        // private window cannot point at a dead main-process proxy.
        File file = new File(context.getFilesDir(), "tailnet-webview-proxy.json");
        JSONObject json = new JSONObject(readFully(file));
        json.put("updatedAt", System.currentTimeMillis() - 120_000L);
        FileOutputStream output = new FileOutputStream(file);
        try {
            output.write(json.toString().getBytes("UTF-8"));
        } finally {
            output.close();
        }
        assertFalse(TailnetProxyState.isUsable(context));
        assertFalse(TailnetProxyState.isPending(context));
        assertTrue(TailnetProxyState.isActive(context));
        TailnetProxyState.clear(context);
        assertFalse(TailnetProxyState.isActive(context));
    }

    @Test public void exitNodeEnablesAllTrafficProxy() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        TailnetController controller = new TailnetController(context);
        set(controller, "connected", true);
        set(controller, "settings",
                new TailnetSettings("node", "", "https://control.example", true, "exit-1"));
        assertTrue("exit node mode must proxy every host",
                controller.shouldProxyHost("example.com"));
    }

    @Test public void loopbackBlockIsNeverProxied() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        TailnetController controller = new TailnetController(context);
        set(controller, "connected", true);
        set(controller, "dnsReady", true);
        set(controller, "routesReady", true);
        set(controller, "routesJson", "[]");
        set(controller, "settings",
                new TailnetSettings("node", "", "https://control.example", true, ""));
        // The whole loopback block stays direct on the Java side, mirroring
        // the all-traffic WebView bypass (127.0.0.0/8 + ::1/128): a 127.x
        // that is not 127.0.0.1 must not drift into the tailnet proxy.
        assertFalse(controller.shouldProxyHost("127.0.0.1"));
        assertFalse(controller.shouldProxyHost("127.5.6.7"));
        assertFalse(controller.shouldProxyHost("::1"));
        assertFalse(controller.shouldProxyHost("localhost"));
    }

    @Test public void defaultRouteProxiesEveryAddressFamily() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        TailnetController controller = new TailnetController(context);
        set(controller, "connected", true);
        set(controller, "dnsReady", true);
        set(controller, "routesReady", true);
        set(controller, "settings",
                new TailnetSettings("node", "", "https://control.example", true, ""));
        // A v4-only default route puts the WebView in all-traffic mode; the
        // Java stack must proxy IPv6 public literals too, not go direct.
        set(controller, "routesJson", "[\"0.0.0.0/0\"]");
        assertTrue(controller.shouldProxyHost("1.2.3.4"));
        assertTrue(controller.shouldProxyHost("2001:db8::1"));
        // Without a default route, an IPv6 public literal matches no rule.
        set(controller, "routesJson", "[\"100.64.0.0/10\"]");
        assertFalse(controller.shouldProxyHost("2001:db8::1"));
    }

    @Test public void recoveringKeepsPrivateWindowWaiting() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        TailnetController controller = new TailnetController(context);
        set(controller, "connected", true);
        // The bridge callback type lives in the generated tsnetbridge package,
        // which this test classpath does not expose; drive it reflectively.
        Object callback = getObject(controller, "statusCallback");
        Method onStatus = callback.getClass().getMethod("onStatus", String.class);
        onStatus.setAccessible(true);
        onStatus.invoke(callback, "recovering");
        assertTrue("recovery must keep the private window waiting, not close it",
                TailnetProxyState.isPending(context));
        // The rebuilt proxy republishes a live snapshot, lifting the pending mark.
        TailnetProxyState.publish(context, "127.42.9.9", 43210, false,
                Arrays.asList(new String[0]));
        assertTrue(TailnetProxyState.isUsable(context));
        assertFalse(TailnetProxyState.isPending(context));
        TailnetProxyState.clear(context);
        assertFalse(TailnetProxyState.isActive(context));
    }

    @Test public void emptyRouteSnapshotIsRecognizedButMalformedIsNot() {
        assertTrue("an empty snapshot must trigger the all-traffic fallback",
                TailnetProxyRules.routesEmpty("[]"));
        assertFalse("a shared subnet is a non-empty snapshot",
                TailnetProxyRules.routesEmpty("[\"192.168.1.0/24\"]"));
        assertTrue("default routes add no shareable subnet (allTraffic is handled separately)",
                TailnetProxyRules.routesEmpty("[\"0.0.0.0/0\"]"));
        assertFalse("unparseable snapshots keep the existing !routesReady fallback",
                TailnetProxyRules.routesEmpty("not-json"));
    }

    @Test public void proxyFingerprintTracksTheWholeOverride() {
        androidx.webkit.ProxyConfig.Builder first = new androidx.webkit.ProxyConfig.Builder();
        first.addProxyRule("http://127.42.0.9:43210", androidx.webkit.ProxyConfig.MATCH_ALL_SCHEMES);
        first.addBypassRule("100.64.0.0/10");
        first.addBypassRule("localhost");
        androidx.webkit.ProxyConfig.Builder reordered = new androidx.webkit.ProxyConfig.Builder();
        reordered.addProxyRule("http://127.42.0.9:43210", androidx.webkit.ProxyConfig.MATCH_ALL_SCHEMES);
        reordered.addBypassRule("localhost");
        reordered.addBypassRule("100.64.0.0/10");
        androidx.webkit.ProxyConfig.Builder changed = new androidx.webkit.ProxyConfig.Builder();
        changed.addProxyRule("http://127.42.0.9:43211", androidx.webkit.ProxyConfig.MATCH_ALL_SCHEMES);
        changed.addBypassRule("100.64.0.0/10");
        changed.addBypassRule("localhost");
        String base = TailnetProxyRules.proxyFingerprint("127.42.0.9", 43210, first.build());
        assertEquals(base, TailnetProxyRules.proxyFingerprint("127.42.0.9", 43210, first.build()));
        assertFalse("bypass rule order can change match semantics",
                base.equals(TailnetProxyRules.proxyFingerprint("127.42.0.9", 43210, reordered.build())));
        assertFalse("a new local port must re-apply the override",
                base.equals(TailnetProxyRules.proxyFingerprint("127.42.0.9", 43211, changed.build())));
    }

    @Test public void cidrMatchingFollowsPrefixBoundaries() {
        assertTrue(TailnetProxyRules.cidrContains("100.64.0.0/10", "100.64.0.1"));
        assertTrue(TailnetProxyRules.cidrContains("100.64.0.0/10", "100.127.255.254"));
        assertFalse(TailnetProxyRules.cidrContains("100.64.0.0/10", "100.128.0.1"));
        assertTrue(TailnetProxyRules.cidrContains("10.0.0.0/8", "10.2.3.4"));
        assertTrue(TailnetProxyRules.cidrContains("192.168.0.0/16", "192.168.1.1"));
        assertFalse(TailnetProxyRules.cidrContains("10.0.0.0/8", "192.168.1.1"));
        assertFalse(TailnetProxyRules.cidrContains("100.64.0.0/10", "::1"));
        assertTrue(TailnetProxyRules.cidrContains("fd7a:115c:a1e0::/48", "fd7a:115c:a1e0::1"));
        assertFalse(TailnetProxyRules.cidrContains("fd7a:115c:a1e0::/48", "fd7a:115c:a1e1::1"));
    }

    @Test public void domainMatchingRejectsLookalikes() {
        assertTrue(TailnetProxyRules.domainMatches("nas.tailnet.example", "tailnet.example"));
        assertTrue(TailnetProxyRules.domainMatches("tailnet.example", "*.tailnet.example"));
        assertFalse(TailnetProxyRules.domainMatches("eviltailnet.example", "tailnet.example"));
        assertFalse(TailnetProxyRules.domainMatches("nas.tailnet.example", "~tailnet.example"));
        assertFalse(TailnetProxyRules.domainMatches("nas.tailnet.example", "tailnet.example/x"));
    }

    private static void set(Object target, String name, Object value) throws Exception {
        Field field = target.getClass().getDeclaredField(name);
        field.setAccessible(true);
        field.set(target, value);
    }

    private static String readFully(File file) throws Exception {
        FileInputStream input = new FileInputStream(file);
        try {
            StringBuilder text = new StringBuilder();
            byte[] buffer = new byte[4096];
            int read;
            while ((read = input.read(buffer)) != -1) {
                text.append(new String(buffer, 0, read, "UTF-8"));
            }
            return text.toString();
        } finally {
            input.close();
        }
    }

    private static boolean get(Object target, String name) throws Exception {
        Field field = target.getClass().getDeclaredField(name);
        field.setAccessible(true);
        return field.getBoolean(target);
    }

    private static Object getObject(Object target, String name) throws Exception {
        Field field = target.getClass().getDeclaredField(name);
        field.setAccessible(true);
        return field.get(target);
    }
}
