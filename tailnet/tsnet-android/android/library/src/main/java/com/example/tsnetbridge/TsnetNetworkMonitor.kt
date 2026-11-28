package com.example.tsnetbridge

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.os.Build
import org.json.JSONArray
import org.json.JSONObject
import tsnetbridge.Tsnetbridge
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Feeds ConnectivityManager interface snapshots into the Go bridge. On a
 * Wi-Fi <-> cellular handover the snapshot is re-fed so tsnet re-binds to
 * the new egress interface in seconds, without restarting the node.
 *
 * Requires ACCESS_NETWORK_STATE (declared by this library's manifest).
 * Safe to call start/stop from any thread; start is idempotent.
 */
class TsnetNetworkMonitor private constructor() {
    companion object {
        val INSTANCE = TsnetNetworkMonitor()
    }

    private val registered = AtomicBoolean(false)
    @Volatile private var cm: ConnectivityManager? = null

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
            injectQuietly()
        }

        override fun onCapabilitiesChanged(network: Network, caps: android.net.NetworkCapabilities) {
            // Wi-Fi <-> cellular handover changes capabilities (and thus the
            // default network) even when link properties stay identical;
            // without this the egress snapshot stays stale until the Go
            // watcher's 20s offline fallback.
            injectQuietly()
        }

        override fun onAvailable(network: Network) {
            // A new default-capable network appeared; refresh the snapshot.
            injectQuietly()
        }
    }

    /** Best effort; the next callback retries. */
    private fun injectQuietly() {
        try {
            inject()
        } catch (_: Exception) {
        }
    }

    fun start(context: Context) {
        val c = context.applicationContext
        if (!registered.compareAndSet(false, true)) return
        val conn = c.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        cm = conn
        conn.registerDefaultNetworkCallback(callback)
    }

    fun stop() {
        if (!registered.compareAndSet(true, false)) return
        try {
            cm?.unregisterNetworkCallback(callback)
        } catch (_: Exception) {
            // callback may already be gone with the process
        }
    }

    /** Serializes the current network snapshot and feeds it to the bridge. */
    fun inject() {
        val conn = cm ?: return
        val payload = JSONArray()
        var defaultIfName = ""
        try {
            conn.activeNetwork?.let { net ->
                conn.getLinkProperties(net)?.interfaceName?.let { defaultIfName = it }
            }
            for (net in conn.allNetworks) {
                val props = conn.getLinkProperties(net) ?: continue
                val name = props.interfaceName ?: continue
                val caps = conn.getNetworkCapabilities(net)
                val iface = JSONObject()
                iface.put("name", name)
                iface.put("index", 0)
                iface.put("mtu", if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) props.mtu else 1500)
                iface.put("up", caps != null)
                iface.put("broadcast", true)
                iface.put("loopback", false)
                iface.put("pointToPoint", false)
                iface.put("multicast", true)
                val addrs = JSONArray()
                for (la in props.linkAddresses) {
                    val ip = la.address.hostAddress ?: continue
                    val a = JSONObject()
                    a.put("ip", ip)
                    a.put("prefixLen", la.prefixLength)
                    addrs.put(a)
                }
                iface.put("addrs", addrs)
                payload.put(iface)
            }
        } catch (_: SecurityException) {
            return
        }
        // An empty snapshot must not replace the working interface getter.
        if (payload.length() == 0) return
        try {
            Tsnetbridge.setAndroidNetworkInterfaces(payload.toString(), defaultIfName)
        } catch (_: Exception) {
            // Bridge rejected the payload (parse error); next callback retries.
        }
    }
}
