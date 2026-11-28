package com.example.tsnetbridge

import java.net.InetAddress
import java.net.URI

/**
 * Security gate for the control-plane URL.
 *
 * An http:// (cleartext) control URL is safe when it points at a
 * non-public place: loopback, dotless internal hostname, RFC1918 private
 * ranges, link-local, or the tailnet CGNAT range (100.64.0.0/10). Any
 * other host is "insecure" and the app should ask the user for an explicit
 * confirmation before starting the node, since auth keys / node keys
 * would cross the wire unencrypted.
 */
object TsnetSecurity {

    /** Returns true when [url] is a cleartext control URL aimed at a public host. */
    fun isInsecureControlUrl(url: String): Boolean {
        if (url.isBlank()) return false
        var scheme = ""
        var host = ""
        try {
            val u = URI(url)
            scheme = (u.scheme ?: "").lowercase()
            host = u.host ?: ""
        } catch (_: Exception) {
            return false
        }
        if (scheme == "https") return false
        if (scheme != "http") return false
        if (host.isBlank()) return false
        return !isInternalHost(host)
    }

    private fun isInternalHost(host: String): Boolean {
        // Dotless hostname: a local/intranet name, not a public registrable domain.
        if (!host.contains(".")) return true
        if (host == "localhost" || host == "localhost.") return true
        return try {
            val addr = InetAddress.getByName(host)
            when {
                addr.isLoopbackAddress -> true
                addr.isLinkLocalAddress -> true
                addr.isSiteLocalAddress -> true // RFC1918
                isTailnetCgnat(addr) -> true    // 100.64.0.0/10
                else -> false
            }
        } catch (_: Exception) {
            // Unresolvable now: do not claim it is public.
            true
        }
    }

    private fun isTailnetCgnat(addr: InetAddress): Boolean {
        val b = addr.address
        return b.size == 4 && b[0].toInt() == 0x64 &&
            (b[1].toInt() and 0xC0) == 0x40 // 100.64.0.0 - 100.127.255.255
    }
}
