/*
 * Copyright 2018 The Android Open Source Project
 * Licensed under the Apache License, Version 2.0.
 */
package androidx.webkit;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** Minimal AndroidX-compatible proxy configuration used by Median's Tailnet variant. */
public final class ProxyConfig {
    public static final String MATCH_HTTP = "http";
    public static final String MATCH_HTTPS = "https";
    public static final String MATCH_ALL_SCHEMES = "*";

    private static final String DIRECT = "direct://";

    private final List<ProxyRule> proxyRules;
    private final List<String> bypassRules;
    private final boolean reverseBypass;

    public ProxyConfig(List<ProxyRule> proxyRules, List<String> bypassRules, boolean reverseBypass) {
        this.proxyRules = proxyRules;
        this.bypassRules = bypassRules;
        this.reverseBypass = reverseBypass;
    }

    public List<ProxyRule> getProxyRules() {
        return Collections.unmodifiableList(proxyRules);
    }

    public List<String> getBypassRules() {
        return Collections.unmodifiableList(bypassRules);
    }

    public boolean isReverseBypassEnabled() {
        return reverseBypass;
    }

    public static final class ProxyRule {
        private final String schemeFilter;
        private final String url;

        public ProxyRule(String schemeFilter, String url) {
            this.schemeFilter = schemeFilter;
            this.url = url;
        }

        public ProxyRule(String url) {
            this(MATCH_ALL_SCHEMES, url);
        }

        public String getSchemeFilter() {
            return schemeFilter;
        }

        public String getUrl() {
            return url;
        }
    }

    public static final class Builder {
        private final List<ProxyRule> proxyRules = new ArrayList<ProxyRule>();
        private final List<String> bypassRules = new ArrayList<String>();
        private boolean reverseBypass;

        public Builder() {}

        public Builder(ProxyConfig proxyConfig) {
            proxyRules.addAll(proxyConfig.getProxyRules());
            bypassRules.addAll(proxyConfig.getBypassRules());
            reverseBypass = proxyConfig.isReverseBypassEnabled();
        }

        public ProxyConfig build() {
            return new ProxyConfig(proxyRules, bypassRules, reverseBypass);
        }

        public Builder addProxyRule(String proxyUrl) {
            proxyRules.add(new ProxyRule(proxyUrl));
            return this;
        }

        public Builder addProxyRule(String proxyUrl, String schemeFilter) {
            proxyRules.add(new ProxyRule(schemeFilter, proxyUrl));
            return this;
        }

        public Builder addBypassRule(String bypassRule) {
            bypassRules.add(bypassRule);
            return this;
        }

        public Builder addDirect(String schemeFilter) {
            proxyRules.add(new ProxyRule(schemeFilter, DIRECT));
            return this;
        }

        public Builder addDirect() {
            return addDirect(MATCH_ALL_SCHEMES);
        }

        public Builder setReverseBypassEnabled(boolean reverseBypass) {
            this.reverseBypass = reverseBypass;
            return this;
        }
    }
}
