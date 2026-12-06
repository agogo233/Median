// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Median Browser contributors

package com.xinyv.median.tailnet;

import android.content.Context;
import android.content.SharedPreferences;
import android.net.Uri;

import java.util.Locale;
import java.util.UUID;

/** Persisted connection preferences for the optional Tailnet build. */
public final class TailnetSettings {
    private static final String PREFS = "median_tailnet_v1";
    public static final String DEFAULT_EXIT_NODE = "";

    public final String hostname;
    public final String authKey;
    public final String controlUrl;
    public final boolean acceptRoutes;
    public final String exitNode;

    public TailnetSettings(String hostname, String authKey, String controlUrl,
            boolean acceptRoutes, String exitNode) {
        this.hostname = sanitizeHostname(hostname);
        this.authKey = authKey == null ? "" : authKey.trim();
        this.controlUrl = controlUrl == null ? "" : controlUrl.trim();
        this.acceptRoutes = acceptRoutes;
        this.exitNode = exitNode == null ? "" : exitNode.trim();
    }

    public static TailnetSettings load(Context context) {
        SharedPreferences prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        String hostname = prefs.getString("hostname", "");
        if (hostname.length() == 0) {
            hostname = sanitizeHostname("");
            prefs.edit().putString("hostname", hostname).apply();
        }
        return new TailnetSettings(
                hostname,
                TailnetKeyStore.loadAuthKey(prefs),
                prefs.getString("control_url", ""),
                prefs.getBoolean("accept_routes", true),
                prefs.getString("exit_node", DEFAULT_EXIT_NODE));
    }

    /**
     * Persists the settings. Prefs apply is fire-and-forget; the returned
     * flag reports whether the encrypted auth-key write succeeded, which is
     * the one persistence step that can silently lose a freshly pasted key.
     */
    public static boolean save(Context context, TailnetSettings settings) {
        SharedPreferences prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        prefs.edit()
                .putString("hostname", settings.hostname)
                .putString("control_url", settings.controlUrl)
                .putBoolean("accept_routes", settings.acceptRoutes)
                .putString("exit_node", settings.exitNode)
                .apply();
        return TailnetKeyStore.saveAuthKey(prefs, settings.authKey);
    }

    public TailnetSettings withConnection(String hostname, String authKey, String controlUrl) {
        return new TailnetSettings(hostname, authKey, controlUrl, acceptRoutes, exitNode);
    }

    public TailnetSettings withAcceptRoutes(boolean accept) {
        return new TailnetSettings(hostname, authKey, controlUrl, accept, exitNode);
    }

    public TailnetSettings withExitNode(String stableId) {
        return new TailnetSettings(hostname, authKey, controlUrl, acceptRoutes, stableId);
    }

    /** True for a public plaintext control URL; loopback/RFC1918/private names are allowed. */
    public static boolean isInsecureControlUrl(String raw) {
        Uri uri = Uri.parse(raw == null ? "" : raw.trim());
        if (!"http".equalsIgnoreCase(uri.getScheme())) return false;
        String host = uri.getHost();
        if (host == null || host.length() == 0) return false;
        host = host.toLowerCase(Locale.ROOT);
        if (host.startsWith("[") && host.endsWith("]")) {
            host = host.substring(1, host.length() - 1);
        }
        if (host.equals("localhost") || host.endsWith(".local") || host.endsWith(".internal")
                || host.endsWith(".lan") || host.endsWith(".home.arpa")
                || host.endsWith(".ts.net")) return false;
        if (host.equals("::1") || host.startsWith("fd") || host.startsWith("fe80:")) return false;
        String[] parts = host.split("\\.");
        if (parts.length == 4) {
            try {
                int a = Integer.parseInt(parts[0]);
                int b = Integer.parseInt(parts[1]);
                if (a == 10 || a == 127 || (a == 169 && b == 254)
                        || (a == 172 && b >= 16 && b <= 31)
                        || (a == 192 && b == 168)
                        || (a == 100 && b >= 64 && b <= 127)) return false;
            } catch (NumberFormatException ignored) {
                // Not an IPv4 literal; treat it as a public name.
            }
        }
        return true;
    }

    public static String sanitizeHostname(String raw) {
        String value = raw == null ? "" : raw.trim().toLowerCase(Locale.ROOT);
        StringBuilder clean = new StringBuilder(value.length());
        for (int i = 0; i < value.length() && clean.length() < 63; i++) {
            char c = value.charAt(i);
            if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') clean.append(c);
            else if (clean.length() > 0 && clean.charAt(clean.length() - 1) != '-') clean.append('-');
        }
        while (clean.length() > 0 && clean.charAt(clean.length() - 1) == '-') {
            clean.setLength(clean.length() - 1);
        }
        if (clean.length() == 0) {
            clean.append("median-");
            clean.append(UUID.randomUUID().toString().replace("-", "").substring(0, 8));
        }
        return clean.toString();
    }
}
