package com.xinyv.median.tailnet;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import android.content.Context;

import androidx.test.core.app.ApplicationProvider;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.webkit.ProxyConfig;

import org.junit.Test;
import org.junit.runner.RunWith;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.List;

@RunWith(AndroidJUnit4.class)
public final class TailnetProxyPolicyTest {
    @Test public void internalHostClassificationExcludesFunnelAndDefaultRoutes() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        TailnetController controller = new TailnetController(context);
        set(controller, "connected", true);
        set(controller, "dnsReady", true);
        set(controller, "routesReady", true);
        set(controller, "dnsJson", "{\"magicDnsSuffix\":\"tailnet.example\"}");
        set(controller, "routesJson", "[\"100.64.0.0/10\",\"0.0.0.0/0\",\"0.0.0.0/1\",\"128.0.0.0/1\",\"::/1\",\"8000::/1\"]");

        assertTrue("MagicDNS suffix must be internal", controller.isTailnetInternalHost("nas.tailnet.example"));
        assertTrue("Tailnet CIDR must be internal", controller.isTailnetInternalHost("100.64.0.5"));
        assertFalse("Default route must not classify public IPs as internal",
                controller.isTailnetInternalHost("8.8.8.8"));
        assertFalse("Split default routes must not classify public IPs as internal",
                controller.isTailnetInternalHost("2001:4860:4860::8888"));
        assertFalse("Public Funnel namespace must not be internal",
                controller.isTailnetInternalHost("node.ts.net"));
    }

    @Test public void dnsBypassRulesKeepLoopbackDirectAndMirrorMagicDns() {
        ProxyConfig.Builder builder = new ProxyConfig.Builder();
        Boolean parsed = TailnetProxyRules.addTailnetBypassRules(builder,
                "{\"magicDnsSuffix\":\"tailnet.example\",\"routes\":{\"nas.tailnet.example\":[\"100.64.0.5\"]}}");
        assertTrue(parsed);

        List<String> rules = builder.build().getBypassRules();
        assertTrue(rules.contains("<-loopback>"));
        assertTrue(rules.contains("<local>"));
        assertEquals("'<local>' must be the first bypass rule", 0, rules.indexOf("<local>"));
        assertEquals("'<-loopback>' must immediately follow '<local>'", 1, rules.indexOf("<-loopback>"));
        assertTrue(rules.contains("tailnet.example"));
        assertTrue(rules.contains("*.tailnet.example"));
        assertTrue(rules.contains("nas.tailnet.example"));
    }

    @Test public void subnetBypassRulesSkipDefaultRoutes() {
        ProxyConfig.Builder builder = new ProxyConfig.Builder();
        Boolean parsed = TailnetProxyRules.addSubnetRoutes(builder,
                "[\"100.64.0.0/10\",\"0.0.0.0/0\",\"0.0.0.0/1\",\"fd7a:115c:a1e0::/48\"]");
        assertTrue(parsed);

        List<String> rules = builder.build().getBypassRules();
        assertTrue(rules.contains("100.64.0.0/10"));
        assertTrue(rules.contains("0.0.0.0/1"));
        assertTrue(rules.contains("fd7a:115c:a1e0::/48"));
        assertFalse("A default route would bypass the Tailnet proxy entirely",
                rules.contains("0.0.0.0/0"));
    }

    @Test public void defaultRouteSwitchesWebViewToAllTraffic() {
        assertTrue(TailnetProxyRules.routesContainDefault("[\"100.64.0.0/10\",\"0.0.0.0/0\"]"));
        assertTrue(TailnetProxyRules.routesContainDefault("[\"0.0.0.0/1\",\"128.0.0.0/1\"]"));
        assertTrue(TailnetProxyRules.routesContainDefault("[\"::/1\",\"8000::/1\"]"));
        assertFalse(TailnetProxyRules.routesContainDefault("[\"100.64.0.0/10\"]"));
        assertFalse(TailnetProxyRules.routesContainDefault("[\"0.0.0.0/1\"]"));
    }

    @Test public void routeCountIgnoresDefaultAndMalformedEntries() {
        assertEquals("usable subnet routes are counted",
                2, TailnetProxyRules.routeCount("[\"192.168.50.0/24\",\"10.0.0.0/8\",\"0.0.0.0/0\"]"));
        assertEquals("empty snapshot counts zero", 0, TailnetProxyRules.routeCount("[]"));
        assertEquals("null counts zero", 0, TailnetProxyRules.routeCount(null));
        assertEquals("malformed JSON counts zero", 0, TailnetProxyRules.routeCount("[\"not-json"));
    }

    @Test public void proxyModeSummaryMirrorsApplyProxyDecision() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        TailnetController controller = new TailnetController(context);
        assertEquals("not connected reports so", "未连接", controller.proxyModeSummary());

        set(controller, "connected", true);
        set(controller, "dnsReady", true);
        set(controller, "routesReady", true);
        set(controller, "dnsJson", "{\"magicDnsSuffix\":\"tailnet.example\"}");
        set(controller, "routesJson", "[\"192.168.50.0/24\"]");
        String reverse = controller.proxyModeSummary();
        if (androidx.webkit.WebViewFeature.isFeatureSupported(
                androidx.webkit.WebViewFeature.PROXY_OVERRIDE_REVERSE_BYPASS)) {
            assertTrue("healthy snapshot reports reverse-bypass mode with route count: " + reverse,
                    reverse.startsWith("仅代理内网目标 · 1 条路由"));
        } else {
            assertEquals("without reverse bypass the proxy is all-traffic",
                    "全量代理 · WebView 不支持反向 bypass", reverse);
        }

        set(controller, "routesJson", "[]");
        assertTrue("empty snapshot reports all-traffic fallback: " + controller.proxyModeSummary(),
                controller.proxyModeSummary().startsWith("全量代理 · 共享路由为空"));

        set(controller, "dnsReady", false);
        assertTrue("missing dns snapshot reports all-traffic fallback: " + controller.proxyModeSummary(),
                controller.proxyModeSummary().startsWith("全量代理 · DNS/路由快照不可用"));

        set(controller, "dnsReady", true);
        set(controller, "routesJson", "[\"192.168.50.0/24\"]");
        set(controller, "dnsJson", "{bad");
        assertTrue("malformed dns snapshot reports all-traffic fallback: " + controller.proxyModeSummary(),
                controller.proxyModeSummary().startsWith("全量代理 · DNS 快照不可解析"));

        set(controller, "dnsJson", "{\"magicDnsSuffix\":\"tailnet.example\"}");
        set(controller, "routesJson", "[bad");
        assertTrue("malformed routes snapshot reports all-traffic fallback: " + controller.proxyModeSummary(),
                controller.proxyModeSummary().startsWith("全量代理 · 路由快照不可解析"));
    }

    @Test public void recentProxyLogsKeepBoundedTail() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        TailnetController controller = new TailnetController(context);
        Field callbackField = TailnetController.class.getDeclaredField("logCallback");
        callbackField.setAccessible(true);
        // The bridge callback type lives in the generated tsnetbridge package,
        // which this test classpath does not expose; drive it reflectively.
        Object callback = callbackField.get(controller);
        Method onLog = callback.getClass().getMethod("onLog", String.class);
        onLog.setAccessible(true);
        onLog.invoke(callback, "first");
        onLog.invoke(callback, "");
        onLog.invoke(callback, new Object[] {null});
        onLog.invoke(callback, "second");
        onLog.invoke(callback, "third");
        assertEquals("empty and null lines are dropped, order preserved",
                "first\nsecond\nthird", controller.recentProxyLogs());
        for (int i = 1; i <= 205; i++) onLog.invoke(callback, "line-" + i);
        String logs = controller.recentProxyLogs();
        String[] lines = logs.split("\n");
        assertEquals("only the latest display window survives", 10, lines.length);
        assertEquals("line-196", lines[0]);
        assertEquals("line-205", lines[9]);
    }

    @Test public void recentProxyLogsFullKeepsRingCap() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        TailnetController controller = new TailnetController(context);
        Field callbackField = TailnetController.class.getDeclaredField("logCallback");
        callbackField.setAccessible(true);
        Object callback = callbackField.get(controller);
        Method onLog = callback.getClass().getMethod("onLog", String.class);
        onLog.setAccessible(true);
        for (int i = 1; i <= 205; i++) onLog.invoke(callback, "full-" + i);
        String logs = controller.recentProxyLogsFull();
        String[] lines = logs.split("\n");
        assertEquals("the export window is the ring cap", 200, lines.length);
        assertEquals("full-6", lines[0]);
        assertEquals("full-205", lines[199]);
    }

    private static void set(Object target, String name, Object value) throws Exception {
        Field field = target.getClass().getDeclaredField(name);
        field.setAccessible(true);
        field.set(target, value);
    }
}
