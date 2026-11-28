package com.example.tsnetbridge

import android.content.Context
import go.Seq
import org.json.JSONArray
import tsnetbridge.Tsnetbridge
import java.net.InetAddress
import java.net.Socket
import javax.net.SocketFactory

/**
 * TsnetNode wraps the process-wide tsnet bridge node.
 *
 * Threading: start() blocks until the node is ready (up to ~60s for a
 * keyed node; up to ~15min during a keyless first enrollment awaiting
 * web approval). Call from a background dispatcher.
 */
class TsnetNode private constructor() {
    companion object {
        @Volatile private var instance: TsnetNode? = null
        fun get(): TsnetNode = instance ?: synchronized(this) {
            instance ?: TsnetNode().also { instance = it }
        }

        init { Seq.init() }
    }

    @Volatile var onStatus: ((String) -> Unit)? = null
    @Volatile var onLog: ((String) -> Unit)? = null

    private val statusCb = object : tsnetbridge.StatusCallback {
        override fun onStatus(state: String?) { this@TsnetNode.onStatus?.invoke(state ?: "") }
    }
    private val logCb = object : tsnetbridge.LogCallback {
        override fun onLog(line: String?) { this@TsnetNode.onLog?.invoke(line ?: "") }
    }

    fun configure(context: Context, hostname: String, authKey: String, controlUrl: String) {
        Tsnetbridge.setCallbacks(statusCb, logCb)
        Tsnetbridge.configure(context.filesDir.absolutePath, hostname, authKey, controlUrl)
    }

    fun start() = Tsnetbridge.start()
    fun stop() = Tsnetbridge.stop()
    fun status(): String = Tsnetbridge.status()
    fun resolve(host: String): List<String> {
        val json = try {
            Tsnetbridge.resolve(host)
        } catch (e: Exception) {
            return emptyList()
        }
        return try {
            val arr = JSONArray(json)
            val out = ArrayList<String>(arr.length())
            for (i in 0 until arr.length()) {
                out.add(arr.getString(i))
            }
            out
        } catch (e: Exception) {
            emptyList()
        }
    }
    fun dial(host: String, port: Int, timeoutMs: Int): TsnetConn =
        TsnetConn(Tsnetbridge.dial(host, port, timeoutMs))

    fun startSocks5(port: Int, user: String?, password: String?): Int =
        Tsnetbridge.startSocks5(port, user ?: "", password ?: "")
    fun stopSocks5() = Tsnetbridge.stopSocks5()
    fun startHttpProxy(port: Int): Int = Tsnetbridge.startHTTPProxy(port)
    fun stopHttpProxy() = Tsnetbridge.stopHTTPProxy()
    fun openLocalForward(port: Int, host: String, targetPort: Int): Int =
        Tsnetbridge.openLocalForward(port, host, targetPort)
    fun closeLocalForward(port: Int) = Tsnetbridge.closeLocalForward(port)
    fun openUdp(): TsnetUdpSocket = TsnetUdpSocket(Tsnetbridge.openUDP(0))

    /**
     * Pending keyless-approval URL ("" when none). Non-empty while a
     * keyless first enrollment waits for the user to open it in a browser.
     */
    fun loginUrl(): String = Tsnetbridge.getLoginURL()

    /** Ephemeral nodes deregister from the tailnet when offline. */
    fun setEphemeral(enabled: Boolean) = Tsnetbridge.setEphemeral(enabled)

    /** Accept subnet routes advertised by other nodes (default true). */
    fun setAcceptRoutes(enabled: Boolean) = Tsnetbridge.setAcceptRoutes(enabled)
    fun acceptRoutes(): Boolean = Tsnetbridge.acceptRoutes()

    /** Select an exit node by stable node ID; empty clears it. */
    fun setExitNode(stableId: String) = Tsnetbridge.setExitNode(stableId)

    /** JSON: magicDnsSuffix/searchDomains/routes/resolvers/proxied/certDomains. */
    fun dnsConfigJson(): String = Tsnetbridge.getDNSConfig()

    /** JSON array of exit-node-capable peers. */
    fun exitNodesJson(): String = Tsnetbridge.listExitNodes()

    /** JSON: base64 DNS response bytes + resolvers used. */
    fun queryDnsJson(name: String, type: String = "A"): String =
        Tsnetbridge.queryDNS(name, type)

    /** JSON array of shared subnet CIDR routes this node can reach. */
    fun routesJson(): String = Tsnetbridge.listRoutes()

    /** Last data-plane rebuild error ("" = fully restored or nothing desired). */
    fun dataPlaneLastError(): String = Tsnetbridge.dataPlaneLastError()
}

/** Handle-based TCP connection over the tailnet. */
class TsnetConn internal constructor(private val conn: tsnetbridge.Conn) {
    /**
     * Reads up to buf.length bytes; returns count, or -1 at end of stream
     * (peer closed / conn closed). gomobile surfaces the Go error as an
     * unchecked exception, so EOF/close are mapped to -1 to honor the
     * java.io.InputStream contract; other failures raise IOException.
     */
    fun read(buf: ByteArray): Int {
        if (buf.isEmpty()) return 0
        return try {
            val n = conn.read(buf)
            if (n <= 0) -1 else n
        } catch (e: Exception) {
            val m = (e.message ?: "").lowercase()
            if (m.contains("eof") || m.contains("closed")) -1
            else throw java.io.IOException("tsnet read: ${e.message}", e)
        }
    }

    fun write(buf: ByteArray): Int = conn.write(buf)
    fun close() { conn.close() }
}

/** Handle-based UDP socket over the tailnet. */
class TsnetUdpSocket internal constructor(private val s: tsnetbridge.UDPSocket) {
    fun sendTo(host: String, port: Int, payload: ByteArray) { s.sendTo(host, port, payload) }

    /** Returns the received payload and the source "ip:port" (Pair). Blocks up to timeoutMs. */
    fun recvFrom(timeoutMs: Int): Pair<ByteArray, String> {
        val r = s.recvFrom(timeoutMs)
        // x/mobile exposes struct fields as native accessors getData()/getSrc().
        return Pair(r.getData(), r.getSrc())
    }
    fun close() { s.close() }
}

/**
 * SocketFactory that establishes TCP connections through the tsnet node
 * (direct path, no local proxy hop). Use with OkHttp:
 *   OkHttpClient.Builder().socketFactory(TsnetSocketFactory.get()).dns(TsnetDns.get())
 */
class TsnetSocketFactory private constructor() : SocketFactory() {
    companion object {
        val INSTANCE = TsnetSocketFactory()
    }

    override fun createSocket(host: String?, port: Int): Socket {
        if (host.isNullOrBlank()) throw java.io.IOException("tsnet: empty host")
        val node = TsnetNode.get()
        // Resolve first so the Socket's InetAddress is meaningful to callers.
        var addr: InetAddress? = null
        try { addr = InetAddress.getByName(host) } catch (_: Exception) {}
        val conn = node.dial(host, port, 15000)
        return TsnetSocket(conn, addr, port)
    }

    override fun createSocket(host: String?, port: Int, localHost: InetAddress?, localPort: Int): Socket = createSocket(host, port)
    override fun createSocket(host: InetAddress?, port: Int): Socket = createSocket(host?.hostAddress ?: host?.toString() ?: "", port)
    override fun createSocket(address: SocketAddress?, context: android.net.ssl.SslSession?): Socket =
        throw java.io.IOException("unsupported")
    override fun createSocket(): Socket = throw java.io.IOException("tsnet: unconnected sockets not supported")
}

/** java.net.Socket backed by a tsnet handle connection. */
class TsnetSocket(private val conn: TsnetConn, host: InetAddress?, port: Int) : Socket() {
    private val inet: InetAddress? = host
    private val remotePort: Int = port
    @Volatile private var closed = false
    private val input = object : java.io.InputStream() {
        override fun read(): Int {
            val b = ByteArray(1)
            val n = conn.read(b)
            return if (n <= 0) -1 else b[0].toInt() and 0xff
        }
        override fun read(b: ByteArray, off: Int, len: Int): Int {
            val tmp = ByteArray(len)
            val n = conn.read(tmp)
            if (n > 0) System.arraycopy(tmp, 0, b, off, n)
            return n
        }
    }
    private val output = object : java.io.OutputStream() {
        override fun write(b: Int) { conn.write(byteArrayOf(b.toByte())) }
        override fun write(b: ByteArray, off: Int, len: Int) {
            conn.write(b.copyOfRange(off, off + len))
        }
    }

    override fun getInputStream(): java.io.InputStream = input
    override fun getOutputStream(): java.io.OutputStream = output
    override fun close() {
        if (!closed) {
            closed = true
            conn.close()
        }
        super.close()
    }
    // The tsnet handle is a bidirectional pipe; single-direction shutdown is
    // not supported. Keep the connection usable until close().
    override fun shutdownInput() {}
    override fun shutdownOutput() {}
    override fun isConnected(): Boolean = !closed
    override fun isClosed(): Boolean = closed
    override fun isInputShutdown(): Boolean = closed
    override fun isOutputShutdown(): Boolean = closed
    override fun getInetAddress(): InetAddress? = if (closed) null else inet
    override fun getPort(): Int = remotePort
    override fun getLocalAddress(): InetAddress? = null
    override fun getLocalPort(): Int = 0
}

/** okhttp3 Dns that resolves tailnet names via the node (MagicDNS). */
class TsnetDns private constructor() : okhttp3.Dns {
    companion object { val INSTANCE = TsnetDns() }

    override fun lookup(hostname: String): List<InetAddress> {
        val ips = TsnetNode.get().resolve(hostname)
        if (ips.isNotEmpty()) {
            val out = ArrayList<InetAddress>(ips.size)
            for (ip in ips) {
                try { out.add(InetAddress.getByName(ip)) } catch (_: Exception) {}
            }
            if (out.isNotEmpty()) return out
        }
        // Fall back to system DNS for public names.
        return okhttp3.Dns.SYSTEM.lookup(hostname)
    }
}
