package com.example.tsnetdemo

import android.annotation.SuppressLint
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.view.View
import android.view.ViewGroup
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import com.example.tsnetbridge.TsnetDns
import com.example.tsnetbridge.TsnetException
import com.example.tsnetbridge.TsnetNetworkMonitor
import com.example.tsnetbridge.TsnetNode
import com.example.tsnetbridge.TsnetProxy
import com.example.tsnetbridge.TsnetSecurity
import com.example.tsnetbridge.TsnetSocketFactory
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import okhttp3.OkHttpClient
import okhttp3.Request
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ProxySelector
import java.time.Duration

/**
 * 双路径验证台 demo：
 *  1) 启动节点（Headscale + AuthKey，可 keyless 网页批准；网络切换自动自愈，
 *     自愈期间状态 recovering 驱动转圈）
 *  2) 直连 HTTP：OkHttp + SocketFactory + TsnetDns
 *  3) SOCKS5 转发 HTTP（临时挂全局 ProxySelector，测试完恢复）
 *  4) UDP 往返
 *  5) WebView 代理：TsnetProxy → androidx.webkit.ProxyController → 本地 SOCKS5 → tsnet
 */
class MainActivity : AppCompatActivity() {
    private val scope = CoroutineScope(Dispatchers.Default)
    private lateinit var logView: TextView
    private lateinit var statusView: TextView
    private lateinit var spinner: ProgressBar
    private lateinit var loginView: TextView
    private lateinit var copyBtn: Button
    private var webView: WebView? = null
    private var recovering = false

    private val node by lazy { TsnetNode.get() }
    private val monitor by lazy { TsnetNetworkMonitor.INSTANCE }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        buildUi()
        node.onLog = { line -> runOnUiThread { appendLog(line); updateLoginUi() } }
        node.onStatus = { s -> runOnUiThread { onNodeStatus(s) } }
        // Feed the first interface snapshot immediately, then on every
        // Wi-Fi <-> cellular / link change, so tsnet re-binds the egress
        // interface in seconds without a node restart.
        monitor.start(this)
        monitor.inject()
    }

    /** Spinner tracks starting/recovering; a brief "closed" during recovery
     *  keeps it spinning so the user sees the auto-recovery in flight. */
    private fun onNodeStatus(s: String) {
        statusView.text = "status: $s"
        when (s) {
            "recovering" -> {
                recovering = true
                spinner.visibility = View.VISIBLE
            }
            "starting" -> spinner.visibility = View.VISIBLE
            "closed" -> spinner.visibility = if (recovering) View.VISIBLE else View.GONE
            else -> {
                spinner.visibility = View.GONE
                recovering = false
            }
        }
        val dpErr = node.dataPlaneLastError()
        if (dpErr.isNotEmpty()) {
            appendLog("data-plane: $dpErr")
        }
        updateLoginUi()
    }

    /** Surfaces the pending keyless-approval link. Refreshed on log lines too:
     *  during a keyless first enrollment the status stays "starting" (no
     *  transition) while the URL is captured, so without this the dedicated
     *  UI would stay hidden for the whole approval window. */
    private fun updateLoginUi() {
        val url = node.loginUrl()
        val showLogin = url.isNotEmpty()
        loginView.visibility = if (showLogin) View.VISIBLE else View.GONE
        if (showLogin) {
            loginView.text = "批准链接（点击打开）: $url"
        }
        copyBtn.visibility = if (showLogin) View.VISIBLE else View.GONE
    }

    @SuppressLint("SetJavaScriptEnabled")
    private fun buildUi() {
        val ctx = this
        val root = ScrollView(ctx)
        val col = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(32, 32, 32, 32)
        }
        root.addView(col)

        val title = TextView(ctx).apply { text = "tsnet 双路径验证台" }
        statusView = TextView(ctx).apply { text = "status: idle" }
        spinner = ProgressBar(ctx).apply {
            visibility = View.GONE
            isIndeterminate = true
        }
        loginView = TextView(ctx).apply {
            visibility = View.GONE
            textSize = 11f
        }
        logView = TextView(ctx).apply { textSize = 11f }
        col.addView(title)
        col.addView(statusView)
        col.addView(spinner)
        col.addView(loginView)

        val hostEdit = EditText(ctx).apply { hint = "对端 host（如 peer-echo.tailnet.local 或 100.x.x.x）" }
        val portEdit = EditText(ctx).apply { hint = "端口"; setText("8443") }
        val keyEdit = EditText(ctx).apply { hint = "AuthKey（留空 = keyless 网页批准）" }
        val controlEdit = EditText(ctx).apply { hint = "Headscale URL（如 http://192.168.x.x:8080）" }
        val urlEdit = EditText(ctx).apply { hint = "WebView 测试 URL（http://100.x.x.x:port/）" }
        val ephemeralChk = CheckBox(ctx).apply { text = "临时节点（离线即注销）" }
        col.addView(hostEdit); col.addView(portEdit); col.addView(keyEdit)
        col.addView(controlEdit); col.addView(urlEdit); col.addView(ephemeralChk)

        val startBtn = Button(ctx).apply { text = "1) 启动节点" }
        val directBtn = Button(ctx).apply { text = "2) 直连 HTTP 测试" }
        val socksBtn = Button(ctx).apply { text = "3) SOCKS5 转发测试" }
        val udpBtn = Button(ctx).apply { text = "4) UDP 往返测试" }
        val webBtn = Button(ctx).apply { text = "5) WebView 代理测试" }
        copyBtn = Button(ctx).apply {
            text = "复制批准链接"
            visibility = View.GONE
            setOnClickListener {
                val url = node.loginUrl()
                if (url.isEmpty()) return@setOnClickListener
                val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                cm.setPrimaryClip(ClipData.newPlainText("tsnet login", url))
                appendLog("批准链接已复制: $url")
            }
        }
        col.addView(startBtn); col.addView(directBtn); col.addView(socksBtn)
        col.addView(udpBtn); col.addView(webBtn); col.addView(copyBtn); col.addView(logView)
        loginView.setOnClickListener {
            val url = node.loginUrl()
            if (url.isNotEmpty()) {
                startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
            }
        }

        startBtn.setOnClickListener {
            node.setEphemeral(ephemeralChk.isChecked)
            val key = keyEdit.text.toString()
            val control = controlEdit.text.toString()
            val hostname = "phone-" + System.currentTimeMillis() % 1000
            // Cleartext control plane aimed at a public host needs explicit consent.
            if (TsnetSecurity.isInsecureControlUrl(control)) {
                AlertDialog.Builder(this)
                    .setTitle("明文控制面")
                    .setMessage("控制面地址使用 http 且指向公网主机，认证凭据将明文传输。仍要启动？")
                    .setPositiveButton("继续") { _, _ -> doStart(hostname, key, control) }
                    .setNegativeButton("取消", null)
                    .show()
            } else {
                doStart(hostname, key, control)
            }
        }

        directBtn.setOnClickListener {
            testHttpDirect(hostEdit.text.toString(), portEdit.text.toString().toIntOrNull() ?: 8443)
        }
        socksBtn.setOnClickListener {
            // The SOCKS test swaps the process-wide ProxySelector; always
            // restore the previous one when done (or on failure).
            val prev = ProxySelector.getDefault()
            scope.launch {
                try {
                    val p = node.startSocks5(0, null, null)
                    ProxySelector.setDefault(ProxySelector.of(InetSocketAddress("127.0.0.1", p)))
                    try {
                        runHttpClient(direct = false, hostEdit.text.toString(), portEdit.text.toString().toIntOrNull() ?: 8443, socksPort = p)
                    } finally {
                        ProxySelector.setDefault(prev)
                        node.stopSocks5()
                    }
                } catch (e: Exception) {
                    ProxySelector.setDefault(prev)
                    node.stopSocks5()
                    val te = TsnetException.from(e)
                    runOnUiThread { appendLog("SOCKS5 失败[${te.code}]: ${te.message}") }
                }
            }
        }

        udpBtn.setOnClickListener {
            scope.launch {
                try {
                    val host = hostEdit.text.toString()
                    val port = portEdit.text.toString().toIntOrNull() ?: 8443
                    val us = node.openUdp()
                    us.sendTo(host, port, "udp-demo-${System.currentTimeMillis()}".toByteArray())
                    val (data, src) = us.recvFrom(8000)
                    us.close()
                    runOnUiThread { appendLog("UDP 往返: ${data.size}B from $src data=${String(data)}") }
                } catch (e: Exception) {
                    val te = TsnetException.from(e)
                    runOnUiThread { appendLog("UDP 失败[${te.code}]: ${te.message}") }
                }
            }
        }

        webBtn.setOnClickListener {
            val target = urlEdit.text.toString().ifBlank { "http://${hostEdit.text}:${portEdit.text}/" }
            runOnUiThread {
                try {
                    // 1) 起本地 HTTP CONNECT 代理（仅 127.0.0.1；WebView 的
                    //    androidx.webkit ProxyConfig 只支持 HTTP 代理）
                    TsnetProxy.startForWebView()
                    // 2) WebView 全局代理指向它
                    if (webView == null) {
                        webView = WebView(ctx).apply {
                            settings.javaScriptEnabled = true
                            layoutParams = ViewGroup.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 600)
                            webViewClient = object : WebViewClient() {
                                override fun onPageFinished(view: WebView?, url: String?) {
                                    appendLog("WebView 加载完成: $url")
                                }
                            }
                        }
                        col.addView(webView) // appended at the end of the scroll view
                    }
                    TsnetProxy.applyToWebView(webView!!)
                    appendLog("WebView 代理已指向 127.0.0.1:${TsnetProxy.proxyPort}，加载 $target")
                    webView!!.loadUrl(target)
                } catch (e: Exception) {
                    appendLog("WebView 代理失败: ${e.message}")
                }
            }
        }
    }

    private fun doStart(hostname: String, key: String, control: String) {
        scope.launch {
            try {
                node.configure(this@MainActivity, hostname, key, control)
                node.start()
                runOnUiThread { Toast.makeText(this@MainActivity, "节点已上线", Toast.LENGTH_LONG).show() }
            } catch (e: Exception) {
                val te = TsnetException.from(e)
                runOnUiThread {
                    Toast.makeText(this@MainActivity, "启动失败[${te.code}]: ${te.message}", Toast.LENGTH_LONG).show()
                }
            }
        }
    }

    private fun testHttpDirect(host: String, port: Int) {
        scope.launch {
            try {
                runHttpClient(direct = true, host, port)
            } catch (e: Exception) {
                val te = TsnetException.from(e)
                runOnUiThread { appendLog("HTTP 失败[${te.code}]: ${te.message}") }
            }
        }
    }

    /** Runs one HTTP request. direct = OkHttp socket factory path; otherwise
     * traffic is routed through the SOCKS5 proxy at 127.0.0.1:socksPort.
     * (OkHttp never consults the global ProxySelector, so the proxy is set
     * on the client explicitly.) */
    private fun runHttpClient(direct: Boolean, host: String, port: Int, socksPort: Int = 0) {
        val b = OkHttpClient.Builder().callTimeout(Duration.ofSeconds(15))
        if (direct) {
            b.socketFactory(TsnetSocketFactory.INSTANCE).dns(TsnetDns.INSTANCE)
        } else if (socksPort > 0) {
            b.proxy(Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", socksPort)))
        }
        val client = b.build()
        val url = "http://$host:$port/"
        val resp = client.newCall(Request.Builder().url(url).build()).execute()
        val body = resp.body?.string().orEmpty().take(300)
        runOnUiThread {
            appendLog("HTTP(${if (direct) "direct" else "socks5"}) $url -> ${resp.code} ${resp.message}\n$body")
        }
    }

    private fun appendLog(line: String) {
        logView.text = "${logView.text}\n$line".takeLast(8000)
    }

    override fun onDestroy() {
        super.onDestroy()
        scope.cancel()
        webView?.destroy()
        webView = null
        monitor.stop()
        TsnetProxy.stop()
    }
}
