package com.ali.icyng

import java.net.InetSocketAddress
import java.security.MessageDigest
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/**
 * allowInsecure that really works on current Xray, without
 * weakening the model: the core removed allowInsecure, so a
 * per-profile explicit user consent is turned into a pinned
 * certificate (TOFU). On the first consented connect the peer
 * DER certificate SHA-256 is captured over a direct TLS
 * handshake, stored per profile, and emitted as
 * pinnedPeerCertSha256 from then on; a later certificate change
 * fails verification in the core instead of silently passing.
 * No consent -> no capture, no pin, explicit failure as before.
 * Imported links/files can never trigger this: only the stored
 * per-profile consent key gates it (service/UI side).
 */
object CertPinCapture {

    /** Lowercase hex SHA-256 of DER bytes, or "" when empty. */
    fun derSha256Hex(der: ByteArray?): String {
        if (der == null || der.isEmpty()) return ""
        val digest = MessageDigest.getInstance("SHA-256").digest(der)
        val sb = StringBuilder()
        for (b in digest) {
            sb.append(String.format("%02x", b.toInt() and 0xff))
        }
        return sb.toString()
    }

    /** Endpoint identity a captured pin is bound to
     *  (table 33): protocol, address, port and SNI. A pin
     *  captured for one endpoint is never applied to another
     *  after an edit or subscription refresh. */
    fun endpointBinding(p: Profile?): String {
        if (p == null) return ""
        var raw = listOf((p.protocol ?: "").lowercase(),
            (p.address ?: "").trim().lowercase(),
            p.port.toString(), captureSni(p).lowercase())
            .joinToString("|")
        return derSha256Hex(raw.toByteArray(Charsets.UTF_8))
    }

    fun isHexPin(v: String?): Boolean =
        v != null && v.matches(Regex("[0-9a-fA-F]{64}"))

    /**
     * True when this profile's TLS endpoint can be pin-captured:
     * TLS security (not reality/none), a direct TCP transport
     * family, and a usable address:port. Hysteria2 is QUIC/UDP
     * and custom/aether have no single TLS endpoint here, so
     * they stay explicit-fail instead of a fake capture.
     */
    fun capturable(p: Profile?): Boolean {
        if (p == null) return false
        val proto = (p.protocol ?: "").lowercase()
        if (proto !in listOf("vless", "vmess", "trojan")) return false
        val sec = (p.param("security") ?: "").trim().lowercase()
        val tls = (p.param("tls") ?: "").trim().lowercase()
        if (sec == "reality") return false
        if (!(sec == "tls" || tls == "tls" || proto == "trojan")) {
            return false
        }
        if (p.address.isNullOrBlank() || p.port !in 1..65535) {
            return false
        }
        return true
    }

    /**
     * Whether the allowInsecure consent toggle can take effect
     * for [p]: TOFU-capturable TLS profiles (pin capture), plus
     * Hysteria v1, whose engine honors insecure under the same
     * recorded consent (no pin exists in v1). Table 8: the
     * toggle is disabled everywhere else.
     */
    fun allowInsecureEffective(p: Profile?): Boolean {
        if (capturable(p)) return true
        return p != null && "hysteria".equals(
            (p.protocol ?: "").lowercase()) &&
            !p.address.isNullOrBlank() && p.port in 1..65535
    }

    /** SNI for the capture handshake: explicit sni, else host. */
    fun captureSni(p: Profile): String {
        val sni = (p.paramAny("sni", "serverName", "peer") ?: "").trim()
        if (sni.isNotEmpty()) return sni
        val host = (p.paramAny("host", "authority") ?: "").trim()
            .substringBefore(",").substringBefore(":").trim()
        if (host.isNotEmpty() &&
            host.matches(Regex("[A-Za-z0-9._-]+")) &&
            !Routing.isIpLiteral(host)) {
            return host
        }
        val addr = (p.address ?: "").trim()
        return if (addr.matches(Regex("[A-Za-z0-9._-]+")) &&
            !Routing.isIpLiteral(addr)) addr else ""
    }

    /**
     * Direct TLS handshake capturing the peer certificate pin.
     * Trust-all is used ONLY to read the presented certificate
     * under recorded user consent; no application data is sent
     * and the socket is closed immediately. Returns lowercase
     * hex pin or "" on any failure (caller fails closed).
     * [protect] lets the VPN service protect the socket from
     * the TUN so capture never loops through the tunnel.
     */
    fun capture(
        p: Profile?,
        timeoutMs: Int = 10000,
        protect: ((java.net.Socket) -> Boolean)? = null
    ): String {
        if (!capturable(p)) return ""
        val profile = p!!
        return try {
            val tm = object : X509TrustManager {
                override fun checkClientTrusted(
                    chain: Array<out X509Certificate>?, auth: String?) {}
                override fun checkServerTrusted(
                    chain: Array<out X509Certificate>?, auth: String?) {}
                override fun getAcceptedIssuers():
                    Array<X509Certificate> = emptyArray()
            }
            val ctx = SSLContext.getInstance("TLS")
            ctx.init(null, arrayOf<TrustManager>(tm), null)
            val raw = java.net.Socket()
            if (protect != null && !protect(raw)) {
                try { raw.close() } catch (ignored: Throwable) {}
                return ""
            }
            raw.connect(
                InetSocketAddress(profile.address, profile.port),
                timeoutMs)
            val sni = captureSni(profile)
            val ssl = ctx.socketFactory.createSocket(
                raw, profile.address, profile.port, true) as SSLSocket
            ssl.soTimeout = timeoutMs
            if (sni.isNotEmpty()) {
                val params = ssl.sslParameters
                params.serverNames = listOf(
                    javax.net.ssl.SNIHostName(sni))
                ssl.sslParameters = params
            }
            ssl.startHandshake()
            val certs = ssl.session.peerCertificates
            val pin = if (certs.isNotEmpty()) {
                derSha256Hex(certs[0].encoded)
            } else {
                ""
            }
            try { ssl.close() } catch (ignored: Throwable) {}
            if (isHexPin(pin)) pin else ""
        } catch (t: Throwable) {
            ""
        }
    }
}
