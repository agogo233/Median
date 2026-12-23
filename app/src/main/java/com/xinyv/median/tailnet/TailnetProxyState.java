// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Median Browser contributors

package com.xinyv.median.tailnet;

import android.content.Context;
import android.os.Handler;
import android.os.Looper;
import android.util.AtomicFile;

import androidx.webkit.ProxyConfig;
import androidx.webkit.ProxyController;
import androidx.webkit.WebViewFeature;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Executor;

/**
 * Cross-process snapshot of the main process's WebView proxy. The private
 * browser runs in its own process, so it cannot share the main process's
 * ProxyController; it reads this file and applies the same local proxy.
 *
 * The snapshot never contains credentials. A pending snapshot means the node
 * is starting; the private browser must not open until a real address is ready.
 * A stale address fails closed because the private process keeps pointing at
 * the dead local proxy instead of falling back to direct networking.
 *
 * The listener address is a random 127/8 address plus an ephemeral port. Loopback
 * is shared by ordinary Android apps, so this is discovery hardening, not
 * authentication; a caller that finds the port can still use the proxy.
 */
public final class TailnetProxyState {
    private static final String FILE_NAME = "tailnet-webview-proxy.json";
    private static final int MAX_BYTES = 64 * 1024;
    private static final long SNAPSHOT_TTL_MS = 90_000L;
    /** A pending marker refreshed within this window keeps a healthy private
     *  window waiting for the rebuilt proxy; older than this it fails closed. */
    private static final long PENDING_WAIT_MS = 60_000L;
    /** Identity of the override this process last handed to Chromium; empty when cleared. */
    private static volatile String lastAppliedFingerprint = "";
    private static final Executor MAIN = new Executor() {
        private final Handler handler = new Handler(Looper.getMainLooper());
        @Override public void execute(Runnable command) { handler.post(command); }
    };

    private TailnetProxyState() {}

    public static void publish(Context context, String host, int port,
                               boolean reverseBypass, List<String> bypass) {
        if (!isLoopbackHost(host) || port <= 0) {
            clear(context);
            return;
        }
        write(context, host, port, false, reverseBypass, bypass);
    }

    /** Marks the main process as connecting; no private proxy is usable yet. */
    public static void publishPending(Context context) {
        write(context, "", 0, true, false, null);
    }

    public static boolean isActive(Context context) {
        if (load(context) != null) return true;
        // A corrupt or partially written file is still an active snapshot from
        // the caller's perspective; apply() will fail and the window closes.
        return context != null && file(context).exists();
    }

    public static boolean isPending(Context context) {
        State state = load(context);
        return state != null && state.pending && !state.expired;
    }

    /** True when the pending marker was refreshed within the wait window. */
    public static boolean isPendingFresh(Context context) {
        State state = load(context);
        return state != null && state.pending && !state.expired
                && System.currentTimeMillis() - state.updatedAt <= PENDING_WAIT_MS;
    }

    /** True only for a fresh, non-pending snapshot with a usable loopback address. */
    public static boolean isUsable(Context context) {
        State state = load(context);
        return state != null && !state.pending && !state.expired && state.port > 0
                && isLoopbackHost(state.host);
    }

    /**
     * Applies the snapshot in this process. Returns false when the snapshot
     * cannot be used; an already-applied identical config also returns true.
     * Must be called from the main thread.
     */
    public static boolean apply(Context context) {
        State state = load(context);
        if (state == null || state.pending || state.expired || state.port <= 0
                || !isLoopbackHost(state.host)) return false;
        if (!WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE)) return false;
        // Chromium rebuilds its network stack on every override and aborts
        // in-flight loads; the guard tick re-reads the same snapshot every 10s,
        // so an identical config must never be re-sent.
        String fingerprint = state.reverse + "|" + state.host + ":" + state.port
                + "|" + String.join("\n", state.bypass);
        if (fingerprint.equals(lastAppliedFingerprint)) return true;
        try {
            ProxyConfig.Builder builder = new ProxyConfig.Builder();
            builder.addProxyRule("http://" + state.host + ":" + state.port,
                    ProxyConfig.MATCH_ALL_SCHEMES);
            builder.setReverseBypassEnabled(state.reverse);
            for (String rule : state.bypass) builder.addBypassRule(rule);
            ProxyController.getInstance().setProxyOverride(builder.build(), MAIN, new Runnable() {
                @Override public void run() {}
            });
            lastAppliedFingerprint = fingerprint;
            return true;
        } catch (RuntimeException | LinkageError error) {
            return false;
        }
    }

    public static void clearOverride() {
        lastAppliedFingerprint = "";
        if (!WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE)) return;
        try {
            ProxyController.getInstance().clearProxyOverride(MAIN, new Runnable() {
                @Override public void run() {}
            });
        } catch (RuntimeException | LinkageError ignored) {
            // The private process may be shutting down.
        }
    }

    public static void clear(Context context) {
        if (context == null) return;
        try {
            File file = file(context);
            if (file.exists()) new AtomicFile(file).delete();
        } catch (RuntimeException ignored) {
            // Ignore cleanup failures; a stale snapshot fails closed instead.
        }
    }

    private static void write(Context context, String host, int port, boolean pending,
                              boolean reverse, List<String> bypass) {
        if (context == null) return;
        try {
            JSONObject state = new JSONObject();
            state.put("host", host == null ? "" : host);
            state.put("port", port);
            state.put("pending", pending);
            state.put("reverse", reverse);
            state.put("updatedAt", System.currentTimeMillis());
            JSONArray rules = new JSONArray();
            if (bypass != null) {
                for (String rule : bypass) {
                    if (rule != null && rule.length() > 0) rules.put(rule);
                }
            }
            state.put("bypass", rules);
            byte[] bytes = state.toString().getBytes("UTF-8");
            if (bytes.length > MAX_BYTES) {
                clear(context);
                return;
            }
            AtomicFile atomic = new AtomicFile(file(context));
            FileOutputStream output = null;
            try {
                output = atomic.startWrite();
                output.write(bytes);
                atomic.finishWrite(output);
                output = null;
            } catch (Exception error) {
                if (output != null) atomic.failWrite(output);
                clear(context);
            }
        } catch (Exception ignored) {
            // Never leave an old snapshot behind when the new one cannot be written.
            clear(context);
        }
    }

    private static State load(Context context) {
        if (context == null) return null;
        FileInputStream input = null;
        try {
            AtomicFile atomic = new AtomicFile(file(context));
            input = atomic.openRead();
            ByteArrayOutputStream output = new ByteArrayOutputStream();
            byte[] buffer = new byte[4096];
            int read;
            while ((read = input.read(buffer)) != -1) {
                if (output.size() + read > MAX_BYTES) return null;
                output.write(buffer, 0, read);
            }
            JSONObject json = new JSONObject(new String(output.toByteArray(), "UTF-8"));
            boolean pending = json.optBoolean("pending", false);
            String host = json.optString("host", "");
            int port = json.optInt("port", 0);
            if (!pending && (port <= 0 || !isLoopbackHost(host))) return null;
            long updatedAt = json.optLong("updatedAt", 0L);
            long now = System.currentTimeMillis();
            boolean expired = updatedAt <= 0L || now < updatedAt ||
                    now - updatedAt > SNAPSHOT_TTL_MS;
            boolean reverse = json.optBoolean("reverse", false);
            JSONArray rules = json.optJSONArray("bypass");
            ArrayList<String> bypass = new ArrayList<String>();
            if (rules != null) {
                for (int i = 0; i < rules.length(); i++) {
                    String rule = rules.optString(i, "");
                    if (rule.length() > 0) bypass.add(rule);
                }
            }
            return new State(host, port, pending, expired, reverse, bypass, updatedAt);
        } catch (Exception ignored) {
            return null;
        } finally {
            if (input != null) try { input.close(); } catch (Exception ignored) {}
        }
    }

    private static File file(Context context) {
        return new File(context.getFilesDir(), FILE_NAME);
    }

    private static boolean isLoopbackHost(String host) {
        String[] parts = host == null ? new String[0] : host.split("\\.", -1);
        if (parts.length != 4 || !"127".equals(parts[0])) return false;
        for (int i = 1; i < parts.length; i++) {
            if (parts[i].length() == 0 || parts[i].length() > 3) return false;
            int octet = 0;
            for (int j = 0; j < parts[i].length(); j++) {
                char c = parts[i].charAt(j);
                if (c < '0' || c > '9') return false;
                octet = octet * 10 + (c - '0');
            }
            if (octet > 255) return false;
        }
        return true;
    }

    private static final class State {
        final String host;
        final int port;
        final boolean pending;
        final boolean expired;
        final boolean reverse;
        final List<String> bypass;
        final long updatedAt;

        State(String host, int port, boolean pending, boolean expired, boolean reverse,
                List<String> bypass, long updatedAt) {
            this.host = host;
            this.port = port;
            this.pending = pending;
            this.expired = expired;
            this.reverse = reverse;
            this.bypass = bypass;
            this.updatedAt = updatedAt;
        }
    }
}
