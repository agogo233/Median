package com.xinyv.median.tailnet;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.Build;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.net.InetAddress;
import java.util.concurrent.atomic.AtomicBoolean;

import tsnetbridge.Tsnetbridge;

final class TailnetNetworkBridge {
    private final ConnectivityManager cm;
    private final AtomicBoolean registered = new AtomicBoolean(false);
    private final ConnectivityManager.NetworkCallback callback =
            new ConnectivityManager.NetworkCallback() {
                @Override public void onAvailable(Network network) { inject(); }
                @Override public void onCapabilitiesChanged(Network network, NetworkCapabilities caps) { inject(); }
                @Override public void onLinkPropertiesChanged(Network network, LinkProperties props) { inject(); }
            };

    TailnetNetworkBridge(Context context) {
        Context app = context.getApplicationContext();
        this.cm = (ConnectivityManager) app.getSystemService(Context.CONNECTIVITY_SERVICE);
    }

    void start() {
        if (cm == null || !registered.compareAndSet(false, true)) return;
        try {
            cm.registerDefaultNetworkCallback(callback);
        } catch (RuntimeException | LinkageError error) {
            registered.set(false);
        }
    }

    void stop() {
        if (cm == null || !registered.compareAndSet(true, false)) return;
        try {
            cm.unregisterNetworkCallback(callback);
        } catch (RuntimeException | LinkageError ignored) {
        }
    }

    void inject() {
        if (cm == null || !registered.get()) return;
        try {
            JSONArray payload = new JSONArray();
            String defaultIfName = "";
            Network active = cm.getActiveNetwork();
            if (active != null) {
                LinkProperties activeProps = cm.getLinkProperties(active);
                if (activeProps != null && activeProps.getInterfaceName() != null) {
                    defaultIfName = activeProps.getInterfaceName();
                }
            }
            for (Network net : cm.getAllNetworks()) {
                LinkProperties props = cm.getLinkProperties(net);
                if (props == null || props.getInterfaceName() == null) continue;
                NetworkCapabilities caps = cm.getNetworkCapabilities(net);
                JSONObject iface = new JSONObject();
                iface.put("name", props.getInterfaceName());
                iface.put("index", 0);
                iface.put("mtu", Build.VERSION.SDK_INT >= Build.VERSION_CODES.P ? props.getMtu() : 1500);
                iface.put("up", caps != null);
                iface.put("broadcast", true);
                iface.put("loopback", false);
                iface.put("pointToPoint", false);
                iface.put("multicast", true);
                JSONArray addrs = new JSONArray();
                for (LinkAddress link : props.getLinkAddresses()) {
                    InetAddress addr = link.getAddress();
                    String ip = addr == null ? null : addr.getHostAddress();
                    if (ip == null) continue;
                    JSONObject address = new JSONObject();
                    address.put("ip", ip);
                    address.put("prefixLen", link.getPrefixLength());
                    addrs.put(address);
                }
                iface.put("addrs", addrs);
                payload.put(iface);
            }
            if (payload.length() == 0) return;
            Tsnetbridge.setAndroidNetworkInterfaces(payload.toString(), defaultIfName);
        } catch (SecurityException ignored) {
            return;
        } catch (JSONException | RuntimeException | LinkageError ignored) {
        }
    }
}
