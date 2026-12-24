// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Median Browser contributors

package com.xinyv.median.tailnet;

import androidx.webkit.ProxyConfig;

import org.json.JSONArray;
import org.json.JSONObject;

import java.net.InetAddress;
import java.util.Iterator;
import java.util.Locale;

/**
 * Pure policy and WebView proxy-rule builders for the optional Tailnet build.
 *
 * Every method here is stateless: it takes the DNS/routes JSON snapshots (or a
 * ProxyConfig.Builder to fill) and returns a verdict, never touching the
 * controller's live state. Keeping these next to each other makes the
 * reverse-bypass and CIDR/classification logic unit-testable and reviewable
 * without standing up a node.
 */
final class TailnetProxyRules {
    private TailnetProxyRules() {
    }

    /** Fills {@code builder} with MagicDNS bypass rules for internal names. */
    static boolean addTailnetBypassRules(ProxyConfig.Builder builder, String json) {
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

    /** Adds non-default subnet CIDRs as bypass rules; false when unparseable. */
    static boolean addSubnetRoutes(ProxyConfig.Builder builder, String json) {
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

    /**
     * True when the routes JSON parsed cleanly but contains no shareable
     * subnet CIDR. An empty snapshot is legitimate during startup (before
     * the control plane pushes the peer routes), but must not be mistaken for
     * "no internal destinations": in reverse-bypass mode that would leave
     * every subnet-router target direct. Parsing failures are NOT reported
     * here — the caller's existing !routesReady fallback handles them.
     */
    static boolean routesEmpty(String json) {
        if (json == null || json.length() == 0) return false;
        try {
            JSONArray routes = new JSONArray(json);
            for (int i = 0; i < routes.length(); i++) {
                String route = routes.optString(i, "").trim();
                if (route.length() > 0 && route.indexOf('/') > 0 && !isDefaultRoute(route))
                    return false;
            }
            return true;
        } catch (Exception ignored) {
            return false;
        }
    }

    /**
     * Number of usable shared subnet CIDRs in the routes JSON (non-default,
     * actually parseable). Purely informational for the diagnostics row;
     * unparseable input reports 0.
     */
    static int routeCount(String json) {
        if (json == null || json.length() == 0) return 0;
        try {
            JSONArray routes = new JSONArray(json);
            int count = 0;
            for (int i = 0; i < routes.length(); i++) {
                String route = routes.optString(i, "").trim();
                if (route.length() > 0 && route.indexOf('/') > 0 && !isDefaultRoute(route)) count++;
            }
            return count;
        } catch (Exception ignored) {
            return 0;
        }
    }

    /**
     * Stable identity of a WebView proxy override. Chromium rebuilds its
     * network stack on every setProxyOverride, aborting in-flight requests,
     * so an identical config must never be sent twice. Rule order matters
     * (later bypass rules override earlier ones), hence the ordered join.
     */
    static String proxyFingerprint(String host, int port, ProxyConfig config) {
        return config.isReverseBypassEnabled() + "|" + host + ":" + port
                + "|" + String.join("\n", config.getBypassRules());
    }

    /** True when the routes JSON carries a full or split default route. */
    static boolean routesContainDefault(String json) {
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

    static boolean isDefaultRoute(String cidr) {
        if (cidr == null) return false;
        int slash = cidr.indexOf('/');
        if (slash <= 0) return false;
        try { return Integer.parseInt(cidr.substring(slash + 1).trim()) == 0; }
        catch (NumberFormatException ignored) { return false; }
    }

    static boolean isDefaultRouteHalf(String cidr) {
        if (cidr == null) return false;
        String route = cidr.trim().toLowerCase(Locale.ROOT);
        return route.equals("0.0.0.0/1") || route.equals("128.0.0.0/1")
                || route.equals("::/1") || route.equals("8000::/1");
    }

    /** True when host falls under the domain (handling wildcard/tilde forms). */
    static boolean domainMatches(String host, String raw) {
        String domain = raw == null ? "" : raw.trim().toLowerCase(Locale.ROOT);
        while (domain.startsWith(".")) domain = domain.substring(1);
        while (domain.endsWith(".")) domain = domain.substring(0, domain.length() - 1);
        if (domain.startsWith("*.")) domain = domain.substring(2);
        if (domain.length() == 0 || domain.startsWith("~") || domain.indexOf('/') >= 0
                || domain.indexOf(' ') >= 0) return false;
        return host.equals(domain) || host.endsWith("." + domain);
    }

    /** Normalizes a raw host for rule matching (case, brackets, trailing dots). */
    static String normalizeHost(String rawHost) {
        String host = rawHost == null ? "" : rawHost.trim().toLowerCase(Locale.ROOT);
        if (host.startsWith("[") && host.endsWith("]")) {
            host = host.substring(1, host.length() - 1);
        }
        while (host.endsWith(".")) host = host.substring(0, host.length() - 1);
        return host;
    }

    /** True when host is a loopback address or name. */
    static boolean isLoopback(String host) {
        if (host.equals("localhost") || host.endsWith(".localhost")) return true;
        if (host.equals("::1")) return true;
        long ip = ipv4(host);
        return ip >= 0 && (ip >>> 24) == 127L;
    }

    /** True when the host address lies within the CIDR network. */
    static boolean cidrContains(String cidr, String host) {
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
}
