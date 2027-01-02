package com.ali.icyng

import java.io.File

/**
 * Hev TUN (hev-socks5-tunnel 2.21.0, MIT, pinned AAR fetched by
 * fetch-cores.sh): original wiring only. When the user enables
 * Hev TUN, the Android TUN fd feeds hev, which dials the core's
 * authenticated loopback SOCKS inbound (TCP + UDP ASSOCIATE);
 * the core config then carries no tun-in inbound. Fail-closed:
 * a missing native library or a refused start is an explicit
 * error, never a silent fallback that claims Hev is running.
 * The JNI contract class ships inside the pinned AAR
 * (hev.htproxy.TProxyService); it is called reflectively so the
 * JVM test compile needs no AAR on the classpath.
 */
object HevTun {
    const val LIB_NAME: String = "libhev-socks5-tunnel.so"
    const val VERSION: String = "2.21.0"

    /** Log levels accepted by hev misc.log-level. */
    fun normalizeLogLevel(v: String?): String {
        val s = (v ?: "").trim().lowercase()
        return if (s in listOf("debug", "info", "warn", "error")) s else "warn"
    }

    /** Timeout seconds clamped to a sane bounded range. */
    fun clampTimeoutSec(v: Int, def: Int): Int =
        if (v < 5 || v > 3600) def else v

    private fun yamlQuote(s: String): String =
        "'" + s.replace("'", "''") + "'"

    /** Reaudit 43: a credential reaching the YAML config
     *  must be a plain SOCKS5 credential: non-empty, at most
     *  255 UTF-8 bytes (RFC 1929 field limit) and free of
     *  control characters. A newline/CR/tab/NUL/DEL/C1 in a
     *  single-quoted YAML scalar folds or corrupts the value
     *  (the helper then dials with a different password than
     *  the core expects, or the config breaks), so it is
     *  rejected fail-closed instead of quoted around. Pure;
     *  JVM-tested. */
    internal fun credentialValid(s: String?): Boolean {
        if (s.isNullOrEmpty()) return false
        if (s.toByteArray(Charsets.UTF_8).size > 255) {
            return false
        }
        return s.none {
            it.code < 0x20 || it.code == 0x7f ||
                it.code in 0x80..0x9f
        }
    }

    /**
     * Pure hev config (YAML) for TUN -> authenticated loopback
     * SOCKS. Credentials are required: hev must never dial an
     * unauthenticated loopback proxy other apps could ride.
     * UDP relay mode is udp (fullcone via SOCKS UDP ASSOCIATE);
     * pipeline handshake on (avoids the pre-2.21 stall class).
     */
    fun configYaml(
        mtu: Int,
        tunAddrV4: String?,
        socksPort: Int,
        user: String?,
        pass: String?,
        logLevel: String?,
        tcpTimeoutSec: Int,
        udpTimeoutSec: Int
    ): String = configYamlNamed(
        "icyng", mtu, tunAddrV4, socksPort, user, pass,
        logLevel, tcpTimeoutSec, udpTimeoutSec)

    private fun configYamlNamed(
        tunName: String,
        mtu: Int,
        tunAddrV4: String?,
        socksPort: Int,
        user: String?,
        pass: String?,
        logLevel: String?,
        tcpTimeoutSec: Int,
        udpTimeoutSec: Int
    ): String {
        require(socksPort in 1..65535) { "hev socks port invalid" }
        require(credentialValid(user)) {
            "hev socks username invalid"
        }
        require(credentialValid(pass)) {
            "hev socks password invalid"
        }
        val m = Profile.clampTunMtu(mtu, false)
        val addr = (tunAddrV4 ?: "").trim()
            .ifEmpty { "172.19.0.1" }
        // Finding 63: a malformed TUN address used to reach
        // hev as an opaque config failure. Fail here, named.
        require(addr.split(".").let { it.size == 4 && it.all { o -> o.toIntOrNull()?.let { v -> v in 0..255 && o == v.toString() } == true } }) {
            "hev tun ipv4 address invalid"
        }
        val tcpMs = clampTimeoutSec(tcpTimeoutSec, 300) * 1000
        val udpMs = clampTimeoutSec(udpTimeoutSec, 60) * 1000
        return buildString {
            append("tunnel:\n")
            append("  name: ").append(tunName).append('\n')
            append("  mtu: ").append(m).append('\n')
            append("  ipv4: ").append(yamlQuote(addr)).append('\n')
            append("  ipv6: 'fdfe:dcba:9876::1'\n")
            append("  icmp: 'off'\n")
            append("socks5:\n")
            append("  port: ").append(socksPort).append('\n')
            append("  address: 127.0.0.1\n")
            append("  udp: 'udp'\n")
            append("  pipeline: true\n")
            append("  username: ").append(yamlQuote(user!!)).append('\n')
            append("  password: ").append(yamlQuote(pass!!)).append('\n')
            append("misc:\n")
            append("  log-level: ")
                .append(normalizeLogLevel(logLevel)).append('\n')
            append("  connect-timeout: 10000\n")
            append("  tcp-read-write-timeout: ").append(tcpMs).append('\n')
            append("  udp-read-write-timeout: ").append(udpMs).append('\n')
        }
    }

    /** True only when the pinned native library is really present. */
    fun available(nativeDir: String?): Boolean {
        if (nativeDir.isNullOrEmpty()) return false
        val f = File(nativeDir, LIB_NAME)
        return f.isFile && f.length() > 0
    }

    private fun tproxy(): Class<*> =
        Class.forName("hev.htproxy.TProxyService")

    /** Start hev on the TUN fd. Returns true only on real start. */
    fun start(configPath: String, tunFd: Int): Boolean {
        if (tunFd <= 0) return false
        return try {
            val m = tproxy().getMethod(
                "TProxyStartService", String::class.java,
                Int::class.javaPrimitiveType)
            m.invoke(null, configPath, tunFd) as? Boolean ?: false
        } catch (t: Throwable) {
            false
        }
    }

    fun stop(): Boolean = try {
        tproxy().getMethod("TProxyStopService")
            .invoke(null) as? Boolean ?: false
    } catch (t: Throwable) {
        false
    }

    fun isRunning(): Boolean = try {
        tproxy().getMethod("TProxyIsRunning")
            .invoke(null) as? Boolean ?: false
    } catch (t: Throwable) {
        false
    }
}
