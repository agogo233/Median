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

    @Test public void dnsBypassRulesKeepLoopbackDirectAndMirrorMagicDns() throws Exception {
        ProxyConfig.Builder builder = new ProxyConfig.Builder();
        Method addRules = TailnetController.class.getDeclaredMethod(
                "addTailnetBypassRules", ProxyConfig.Builder.class, String.class);
        addRules.setAccessible(true);
        Boolean parsed = (Boolean) addRules.invoke(null, builder,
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

    @Test public void subnetBypassRulesSkipDefaultRoutes() throws Exception {
        ProxyConfig.Builder builder = new ProxyConfig.Builder();
        Method addRoutes = TailnetController.class.getDeclaredMethod(
                "addSubnetRoutes", ProxyConfig.Builder.class, String.class);
        addRoutes.setAccessible(true);
        Boolean parsed = (Boolean) addRoutes.invoke(null, builder,
                "[\"100.64.0.0/10\",\"0.0.0.0/0\",\"0.0.0.0/1\",\"fd7a:115c:a1e0::/48\"]");
        assertTrue(parsed);

        List<String> rules = builder.build().getBypassRules();
        assertTrue(rules.contains("100.64.0.0/10"));
        assertTrue(rules.contains("0.0.0.0/1"));
        assertTrue(rules.contains("fd7a:115c:a1e0::/48"));
        assertFalse("A default route would bypass the Tailnet proxy entirely",
                rules.contains("0.0.0.0/0"));
    }

    @Test public void defaultRouteSwitchesWebViewToAllTraffic() throws Exception {
        Method detect = TailnetController.class.getDeclaredMethod("routesContainDefault", String.class);
        detect.setAccessible(true);
        assertTrue((Boolean) detect.invoke(null, "[\"100.64.0.0/10\",\"0.0.0.0/0\"]"));
        assertTrue((Boolean) detect.invoke(null, "[\"0.0.0.0/1\",\"128.0.0.0/1\"]"));
        assertTrue((Boolean) detect.invoke(null, "[\"::/1\",\"8000::/1\"]"));
        assertFalse((Boolean) detect.invoke(null, "[\"100.64.0.0/10\"]"));
        assertFalse((Boolean) detect.invoke(null, "[\"0.0.0.0/1\"]"));
    }

    private static void set(Object target, String name, Object value) throws Exception {
        Field field = target.getClass().getDeclaredField(name);
        field.setAccessible(true);
        field.set(target, value);
    }
}
