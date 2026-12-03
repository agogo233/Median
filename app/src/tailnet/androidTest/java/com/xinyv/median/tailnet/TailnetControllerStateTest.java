package com.xinyv.median.tailnet;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import android.content.Context;

import androidx.test.core.app.ApplicationProvider;
import androidx.test.ext.junit.runners.AndroidJUnit4;

import org.junit.Test;
import org.junit.runner.RunWith;

import java.lang.reflect.Field;
import java.lang.reflect.Method;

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

    @Test public void cidrMatchingFollowsPrefixBoundaries() throws Exception {
        Method cidr = TailnetController.class.getDeclaredMethod(
                "cidrContains", String.class, String.class);
        cidr.setAccessible(true);
        assertTrue((Boolean) cidr.invoke(null, "100.64.0.0/10", "100.64.0.1"));
        assertTrue((Boolean) cidr.invoke(null, "100.64.0.0/10", "100.127.255.254"));
        assertFalse((Boolean) cidr.invoke(null, "100.64.0.0/10", "100.128.0.1"));
        assertTrue((Boolean) cidr.invoke(null, "10.0.0.0/8", "10.2.3.4"));
        assertTrue((Boolean) cidr.invoke(null, "192.168.0.0/16", "192.168.1.1"));
        assertFalse((Boolean) cidr.invoke(null, "10.0.0.0/8", "192.168.1.1"));
        assertFalse((Boolean) cidr.invoke(null, "100.64.0.0/10", "::1"));
        assertTrue((Boolean) cidr.invoke(null, "fd7a:115c:a1e0::/48", "fd7a:115c:a1e0::1"));
        assertFalse((Boolean) cidr.invoke(null, "fd7a:115c:a1e0::/48", "fd7a:115c:a1e1::1"));
    }

    @Test public void domainMatchingRejectsLookalikes() throws Exception {
        Method match = TailnetController.class.getDeclaredMethod(
                "domainMatches", String.class, String.class);
        match.setAccessible(true);
        assertTrue((Boolean) match.invoke(null, "nas.tailnet.example", "tailnet.example"));
        assertTrue((Boolean) match.invoke(null, "tailnet.example", "*.tailnet.example"));
        assertFalse((Boolean) match.invoke(null, "eviltailnet.example", "tailnet.example"));
        assertFalse((Boolean) match.invoke(null, "nas.tailnet.example", "~tailnet.example"));
        assertFalse((Boolean) match.invoke(null, "nas.tailnet.example", "tailnet.example/x"));
    }

    private static void set(Object target, String name, Object value) throws Exception {
        Field field = target.getClass().getDeclaredField(name);
        field.setAccessible(true);
        field.set(target, value);
    }

    private static boolean get(Object target, String name) throws Exception {
        Field field = target.getClass().getDeclaredField(name);
        field.setAccessible(true);
        return field.getBoolean(target);
    }
}
