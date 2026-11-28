package com.example.tsnetbridge

import java.util.UUID
import java.util.concurrent.Executor

/** Typed error carrying the stable bridge error code (E_*). */
class TsnetException(val code: String, message: String) : Exception("[$code] $message") {
    companion object {
        fun from(throwable: Throwable): TsnetException {
            val msg = throwable.message ?: ""
            val m = Regex("""tsnetbridge\[(E_[A-Z_]+)\]""").find(msg)
            val code = m?.groupValues?.get(1) ?: "E_IO"
            return TsnetException(code, msg)
        }
    }
}

/**
 * TsnetProxy runs a local proxy (127.0.0.1) backed by the tsnet node and
 * wires it into WebView via androidx.webkit.ProxyController.
 *
 * Two modes:
 *  - [startTokened]: SOCKS5 with a random in-process token (user/pass auth).
 *    Use for app-owned SOCKS5 clients; only callers holding the token can
 *    authenticate.
 *  - [startForWebView]: HTTP CONNECT proxy. WebView's androidx.webkit
 *    ProxyConfig only supports HTTP proxies (host:port, no SOCKS scheme), so
 *    the WebView path must tunnel via CONNECT.
 *
 * Loopback is shared by ordinary Android apps; a loopback listener is not an
 * authentication boundary. Callers should bind a random 127/8 address and
 * ephemeral port to reduce accidental discovery, and must not treat the port
 * as proof of app identity.
 */
object TsnetProxy {
    private val listenerExecutor = Executor { command -> command.run() }
    @Volatile private var token: String? = null
    @Volatile private var port: Int = -1

    /** Start (or restart) the local SOCKS5 proxy in token mode. Returns bound port. */
    fun startTokened(): Int {
        stop()
        val t = UUID.randomUUID().toString().replace("-", "")
        val p = TsnetNode.get().startSocks5(0, "tsnet-proxy", t)
        token = t
        port = p
        return p
    }

    /** Start (or restart) the local HTTP CONNECT proxy for WebView. Returns bound port. */
    fun startForWebView(): Int {
        stop()
        val p = TsnetNode.get().startHttpProxy(0)
        token = null
        port = p
        return p
    }

    val proxyPort: Int get() = port
    val proxyToken: String? get() = token

    /**
     * Route all WebView traffic through the local tsnet proxy.
     * Must be called on the UI thread, before webView.loadUrl.
     */
    fun applyToWebView(webView: android.webkit.WebView) {
        val p = port
        if (p <= 0) throw IllegalStateException("TsnetProxy.startForWebView() first")
        val config = androidx.webkit.ProxyConfig.Builder()
            .addProxyRule("127.0.0.1:$p")
            .build()
        androidx.webkit.ProxyController.getInstance()
            .setProxyOverride(config, listenerExecutor, Runnable {
                // Proxy override applied; subsequent WebView loads go through
                // the loopback HTTP CONNECT proxy into the tailnet.
            })
    }

    /** Remove the WebView proxy override (UI thread). */
    fun clearWebViewProxy() {
        androidx.webkit.ProxyController.getInstance()
            .clearProxyOverride(listenerExecutor, Runnable { })
    }

    fun stop() {
        val hadProxy = port > 0
        if (hadProxy) {
            try { TsnetNode.get().stopSocks5() } catch (_: Exception) {}
            try { TsnetNode.get().stopHttpProxy() } catch (_: Exception) {}
        }
        token = null
        port = -1
    }
}
