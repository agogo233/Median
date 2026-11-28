/*
 * Copyright 2018 The Android Open Source Project
 * Licensed under the Apache License, Version 2.0.
 */
package androidx.webkit;

import androidx.webkit.internal.ProxyControllerImpl;

import java.util.concurrent.Executor;

/** Minimal AndroidX-compatible WebView proxy override facade. */
public abstract class ProxyController {
    public ProxyController() {}

    public static ProxyController getInstance() {
        if (!WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE)) {
            throw new UnsupportedOperationException("Proxy override not supported");
        }
        return Holder.INSTANCE;
    }

    public abstract void setProxyOverride(ProxyConfig proxyConfig, Executor executor, Runnable listener);

    public abstract void clearProxyOverride(Executor executor, Runnable listener);

    private static final class Holder {
        static final ProxyController INSTANCE = new ProxyControllerImpl();
    }
}
