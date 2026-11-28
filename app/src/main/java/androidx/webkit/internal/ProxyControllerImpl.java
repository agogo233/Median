/*
 * Copyright 2018 The Android Open Source Project
 * Licensed under the Apache License, Version 2.0.
 */
package androidx.webkit.internal;

import androidx.webkit.ProxyConfig;
import androidx.webkit.ProxyController;

import org.chromium.support_lib_boundary.ProxyControllerBoundaryInterface;
import org.chromium.support_lib_boundary.util.BoundaryInterfaceReflectionUtil;

import java.util.List;
import java.util.concurrent.Executor;

/** Minimal implementation backed by Chromium's support-library boundary. */
public final class ProxyControllerImpl extends ProxyController {
    @Override
    public void setProxyOverride(ProxyConfig proxyConfig, Executor executor, Runnable listener) {
        String[][] rules = new String[proxyConfig.getProxyRules().size()][2];
        for (int i = 0; i < rules.length; i++) {
            ProxyConfig.ProxyRule rule = proxyConfig.getProxyRules().get(i);
            rules[i][0] = rule.getSchemeFilter();
            rules[i][1] = rule.getUrl();
        }
        String[] bypass = proxyConfig.getBypassRules().toArray(new String[0]);
        ProxyControllerBoundaryInterface boundary = boundary();
        if (proxyConfig.isReverseBypassEnabled()) {
            boundary.setProxyOverride(rules, bypass, listener, executor, true);
        } else {
            boundary.setProxyOverride(rules, bypass, listener, executor);
        }
    }

    @Override
    public void clearProxyOverride(Executor executor, Runnable listener) {
        boundary().clearProxyOverride(listener, executor);
    }

    private static ProxyControllerBoundaryInterface boundary() {
        ProxyControllerBoundaryInterface value = BoundaryInterfaceReflectionUtil.castToSuppLibClass(
                ProxyControllerBoundaryInterface.class,
                WebViewGlueCommunicator.getFactory().getProxyController());
        if (value == null) throw new UnsupportedOperationException("proxy controller unavailable");
        return value;
    }
}
