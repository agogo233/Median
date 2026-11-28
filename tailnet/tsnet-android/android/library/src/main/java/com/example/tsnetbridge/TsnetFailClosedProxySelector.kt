package com.example.tsnetbridge

import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URI

/**
 * ProxySelector that routes http(s) traffic through the local tsnet SOCKS5
 * port, fail-closed.
 *
 * When the proxy port is not (yet) running, selectors that return an empty
 * list make OkHttp fall back to NO_PROXY - i.e. the request would leave the
 * device in the clear with its credentials. So instead we route to a port
 * that is guaranteed dead (127.0.0.1:1): the request fails fast and zero
 * bytes leave the device.
 *
 * Wire it into OkHttp (or any java.net user) with a live port provider:
 *   OkHttpClient.Builder().proxySelector(uri -> TsnetFailClosedProxySelector
 *       .select(uri, { TsnetProxy.proxyPort }))
 * or set it via [ProxySelector.setDefault] (remember to restore).
 */
object TsnetFailClosedProxySelector {

    private val DEAD: InetSocketAddress = InetSocketAddress("127.0.0.1", 1)

    /**
     * @param portProvider current tsnet SOCKS5 port, 0 when the proxy is down.
     */
    fun select(uri: URI, portProvider: () -> Int): List<Proxy> {
        val scheme = uri.scheme?.lowercase()
        if (scheme != "http" && scheme != "https") return emptyList()
        val port = try {
            portProvider()
        } catch (_: Exception) {
            0
        }
        if (port <= 0) return listOf(Proxy(Proxy.Type.SOCKS, DEAD))
        return listOf(Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", port)))
    }

    /** The dead-port target, exposed for tests. */
    internal fun deadAddress(): InetSocketAddress = DEAD
}
