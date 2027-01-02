package com.ali.icyng

import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.Locale

/**
 * Hysteria v1 extra engine (apernet/hysteria v1.3.5, MIT).
 *
 * The bundled Xray core only speaks Hysteria2, so a hysteria://
 * (v1) profile runs in this child-process engine exactly like
 * Tor/Aether: libhysteria1.so from nativeLibraryDir, a generated
 * client config in private storage, and a SOCKS5 listener
 * (TCP+UDP) behind EngineSocksGateway; the Xray side hops
 * through it (XrayConfig.buildSocksHop / chain hop). The
 * listener requires per-session RFC 1929 credentials (v1
 * config socks5 user/password; only the gateway holds them)
 * and binds a Unix socket in private storage instead of
 * loopback, so its UDP-associate relay is not an
 * unauthenticated loopback datagram socket. The Unix
 * listener comes from the in-source patch
 * (tools/patches/hysteria1-unix-socks.patch) reading
 * ICY_UNIX_DIR itself — NOT from the bind shim: this is a
 * Go binary and Go bypasses LD_PRELOAD, so libicybindshim
 * never intercepts its binds. BindShim.prepare/applyEnv
 * are used here only to provision the private socket dir
 * and export ICY_UNIX_DIR (fail-closed when absent).
 * The app's own package is disallowed from the TUN, so the
 * engine's own QUIC sockets never loop.
 *
 * libhysteria1.so is built from pinned official v1.3.5 source
 * (tools/build-hysteria1.sh) and SHA-256 pinned in
 * fetch-cores.sh + NOTICES.md. available() is false without
 * the binary and the service
 * fails closed with NR:hysteria1-engine-missing; nothing here
 * claims a connection without the binary.
 *
 * Secrets: auth/obfs live only in the generated config file
 * (owner-only 0600, private dir, deleted on stop and on start
 * failure) and never in argv or logs. Engine log lines are
 * scrubbed for the profile's own secret values before the sink.
 */
class Hysteria1Engine {
    fun interface LogSink {
        fun log(line: String?)
    }

    // fix5: written by start/stop, read by isRunning/
    // waitReady/log paths on other threads.
    @Volatile private var process: Process? = null
    @Volatile private var logThread: Thread? = null
    @Volatile private var configFile: File? = null
    @Volatile private var secrets: List<String> = emptyList()
    @Volatile private var running: Boolean = false
    @Volatile var socksPort: Int = 0
        private set
    /** Unix socket path of the SOCKS listener (bind shim). */
    @Volatile var socksSocketPath: String = ""
        private set
    /** Private dir holding tcp-/udp-<port>.sock (bind shim). */
    @Volatile var unixDirPath: String = ""
        private set
    /** Per-session listener credentials; gateway is sole holder. */
    @Volatile var upstreamUser: String = ""
        private set
    @Volatile var upstreamPass: String = ""
        private set
    @Volatile private var unixDir: File? = null
    private val lastLines = java.util.ArrayDeque<String?>()

    fun isRunning(): Boolean {
        val proc = process ?: return false
        return running && try {
            proc.exitValue()
            false
        } catch (e: IllegalThreadStateException) {
            true
        }
    }

    fun lastLog(): String? = synchronized(lastLines) { lastLines.peekLast() ?: "" }

    /**
     * Start the v1 client for [p]. Returns the SOCKS5 port
     * naming its Unix socket (see [socksSocketPath]). Throws
     * on any failure; the caller fails closed and
     * no config file with credentials is left behind.
     */
    fun start(
        p: Profile?,
        nativeLibDir: String?,
        stateDir: File?,
        avoidPorts: Set<Int>,
        sink: LogSink?,
    ): Int {
        stop()
        // fix5: a previous process that refused to die is
        // still tracked (stop keeps its handle); never start
        // a second engine over it or overwrite its config.
        if (process != null) {
            throw IllegalStateException(
                "NR:hysteria1-stop-unconfirmed")
        }
        val verdict = validateProfile(p)
        if (!"ready".equals(verdict)) throw IllegalArgumentException(verdict)
        if (!available(nativeLibDir)) {
            throw IllegalStateException("NR:hysteria1-engine-missing")
        }
        val state = stateDir ?: throw IllegalArgumentException("no hysteria1 state dir")
        if (!state.isDirectory && !state.mkdirs()) {
            throw IllegalStateException("cannot create hysteria1 state dir")
        }
        restrictDir(state)
        try {
            // Socket dir first, fail-closed: without
            // ICY_UNIX_DIR the patched engine would bind an
            // unauthenticated-UDP loopback listener.
            // fix5: prepare/pickPort are inside the try and
            // unixDir is recorded immediately, so a failure
            // here still cleans up sockets/config/secrets
            // via stop() instead of leaking them.
            val uxDir = BindShim.prepare(state)
            unixDir = uxDir
            unixDirPath = uxDir.absolutePath
            val port = pickPort(avoidPorts)
            val cfg = File(state, "client.json")
            // Fresh per-session listener credentials: generated
            // here, written only into the 0600 config, held for
            // the gateway, scrubbed from logs, cleared on stop.
            val user = "icyhy1" + randomHex(6)
            val pass = randomHex(18)
            secrets = secretValues(p) + listOf(pass)
            configFile = cfg
            writeOwnerOnly(cfg, buildClientConfig(p, port, user, pass))
            val bin = File(nativeLibDir, BINARY).absolutePath
            // v1 CLI (cobra): hysteria client --config <config>
            val pb = ProcessBuilder(bin, "client", "--config", cfg.absolutePath)
            pb.directory(state)
            pb.redirectErrorStream(true)
            BindShim.applyEnv(pb.environment(), nativeLibDir, uxDir)
            pb.environment().remove("http_proxy")
            pb.environment().remove("https_proxy")
            pb.environment().remove("all_proxy")
            pb.environment().remove("HTTP_PROXY")
            pb.environment().remove("HTTPS_PROXY")
            pb.environment().remove("ALL_PROXY")
            // fix5: an exec failure here (wrong-ABI binary
            // on x86, missing loader) is the named missing-
            // engine verdict, never a raw IOException leak.
            val proc = try {
                pb.start()
            } catch (e: java.io.IOException) {
                throw IllegalStateException(
                    "NR:hysteria1-engine-missing")
            }
            process = proc
            running = true
            socksPort = port
            socksSocketPath = BindShim.tcpSocketPath(uxDir, port)
            upstreamUser = user
            upstreamPass = pass
            // fix5: the log thread scrubs with its own
            // snapshot, so stop() clearing the field can
            // never unscrub a line still in flight.
            val secretSnapshot = secrets.toList()
            val thread = Thread {
                try {
                    BufferedReader(InputStreamReader(proc.inputStream)).use { reader ->
                        while (true) {
                            val line = reader.readLine() ?: break
                            val clean = scrubLogLine(line, secretSnapshot)
                            synchronized(lastLines) {
                                lastLines.addLast(clean)
                                while (lastLines.size > 40) lastLines.pollFirst()
                            }
                            sink?.log(clean)
                        }
                    }
                } catch (ignored: Throwable) {
                }
            }
            thread.isDaemon = true
            thread.start()
            logThread = thread
            return port
        } catch (t: Throwable) {
            stop()
            throw t
        }
    }

    /**
     * Wait until the SOCKS5 listener accepts on its Unix
     * socket AND answers an authenticated greeting with the
     * per-session credentials. The v1 client only opens its
     * SOCKS5 listener after the QUIC handshake + auth
     * succeed, so a greeting answer is the readiness signal.
     * Fail-closed: false on timeout or process death. A
     * no-auth greeting must never succeed here.
     */
    fun waitReady(timeoutMs: Long): Boolean {
        // fix5: monotonic clock (wall-clock jumps must not
        // extend/shrink the budget) and no slice overshoots
        // the deadline: the greeting probe and the sleep
        // both get only the remaining budget.
        val deadlineNs = System.nanoTime() +
            Math.max(0L, timeoutMs) * 1000000L
        while (true) {
            if (!isRunning()) return false
            val remainingMs =
                (deadlineNs - System.nanoTime()) / 1000000L
            if (remainingMs <= 0L) return false
            if (socksGreetingOk(socksSocketPath, upstreamUser,
                    upstreamPass, remainingMs)) return true
            val leftMs =
                (deadlineNs - System.nanoTime()) / 1000000L
            if (leftMs <= 0L) return false
            try {
                Thread.sleep(Math.min(200L, leftMs))
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                return false
            }
        }
    }

    fun stop() {
        running = false
        // Stop advertising the listener first; the process
        // handle, socket dir, config and secrets are kept
        // until death is CONFIRMED (fix5): dropping them
        // while the engine may still run would orphan a
        // live listener + credential config with no owner.
        socksPort = 0
        socksSocketPath = ""
        upstreamUser = ""
        upstreamPass = ""
        val proc = process
        var confirmedDead = proc == null
        if (proc != null) {
            try {
                proc.destroy()
            } catch (ignored: Throwable) {
            }
            try {
                if (proc.waitFor(3, java.util.concurrent.TimeUnit.SECONDS)) {
                    confirmedDead = true
                } else {
                    proc.destroyForcibly()
                    confirmedDead = proc.waitFor(
                        2, java.util.concurrent.TimeUnit.SECONDS)
                }
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                try {
                    proc.destroyForcibly()
                    confirmedDead = proc.waitFor(
                        2, java.util.concurrent.TimeUnit.SECONDS)
                } catch (ignored: Throwable) {
                }
            } catch (ignored: Throwable) {
            }
        }
        if (!confirmedDead) {
            // Explicit, never silent: handle/socket/config/
            // secrets stay tracked; start() refuses to run
            // over it and a later stop() retries the kill.
            synchronized(lastLines) {
                lastLines.addLast(
                    "hysteria1-stop-unconfirmed: process " +
                        "still alive after destroyForcibly")
                while (lastLines.size > 40) lastLines.pollFirst()
            }
            return
        }
        process = null
        // fix5: join the log thread before clearing secrets
        // (it scrubs from its own snapshot regardless, so a
        // join timeout can never leak an unscrubbed line).
        val thread = logThread
        logThread = null
        if (thread != null && thread !== Thread.currentThread()) {
            try {
                thread.join(2000)
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
            } catch (ignored: Throwable) {
            }
        }
        BindShim.cleanSockets(unixDir)
        unixDir = null
        unixDirPath = ""
        // Credential config dies with every confirmed stop.
        val cfg = configFile
        configFile = null
        secrets = emptyList()
        if (cfg != null) {
            try {
                // Overwrite before unlink: the file held auth/obfs.
                if (cfg.isFile) {
                    val len = cfg.length()
                    if (len in 1..65536) {
                        java.io.RandomAccessFile(cfg, "rw").use { raf ->
                            raf.write(ByteArray(len.toInt()))
                            raf.fd.sync()
                        }
                    }
                }
            } catch (ignored: Throwable) {
            }
            try {
                cfg.delete()
            } catch (ignored: Throwable) {
            }
        }
    }

    companion object {
        /** jniLibs name of the pinned v1 client binary. */
        const val BINARY: String = "libhysteria1.so"

        /** Pinned upstream version (last v1 release). */
        const val UPSTREAM_VERSION: String = "v1.3.5"

        /** Serializes temp-engine ping probes (like Aether). */
        @JvmField val PING_LOCK: Any = Any()

        private val PROTOCOLS = setOf("udp", "faketcp", "wechat-video")

        @JvmStatic
        fun authOf(p: Profile?): String {
            if (p == null) return ""
            val cred = p.credential ?: ""
            if (cred.isNotEmpty()) return cred
            return p.paramAny("auth", "authStr", "auth_str") ?: ""
        }

        @JvmStatic
        fun obfsOf(p: Profile?): String {
            if (p == null) return ""
            // Editor exposes both: obfsPassword is the secret
            // when present (hy2-style pair), else obfs itself
            // carries the v1 obfs string. Never trimmed.
            val pw = p.paramAny("obfsPassword", "obfs-password") ?: ""
            if (pw.isNotEmpty()) return pw
            return p.param("obfs") ?: ""
        }

        /**
         * Connectability verdict, mirroring Profile.connectability():
         * "ready" or "unsupported:<reason>". Pure; JVM-tested.
         * insecure is honored ONLY as explicit user consent
         * (user_allow_insecure, set by the service from the
         * user's own toggle); an imported insecure=1 alone is
         * not consent and fails closed, like every other
         * protocol in this app.
         */
        @JvmStatic
        fun validateProfile(p: Profile?): String {
            if (p == null || !"hysteria".equals(p.protocol)) {
                return "unsupported:protocol"
            }
            if (!Profile.validHost(p.address) || p.port < 1 || p.port > 65535) {
                return "unsupported:endpoint"
            }
            if (!(p.param("detour_protocol") ?: "").trim().isEmpty()
                    || !(p.param("detour_broken") ?: "").isEmpty()) {
                return "unsupported:detour"
            }
            if (p.insecureFlag() && !p.userAllowInsecure()) {
                return "unsupported:insecure"
            }
            // Pin/CA/port-hopping/UTLS have no v1 engine
            // config field here: never report ready with
            // them silently unenforced. fix6 M1 covered
            // the known spellings; fix7 N6 closes the
            // spelling gaps by CANONICALIZING every param
            // key (trim, lowercase, strip '-' and '_') and
            // comparing against a canonical deny set, so
            // utls_fingerprint / utls-fingerprint,
            // pinned_peer_cert_sha256,
            // certificate-public-key-sha256, ca_file /
            // cafile, hop-interval, pin-sha256 and every
            // case/camel variant are rejected by name,
            // never silently ready. Canonical key ->
            // reported label (existing labels preserved).
            val denied = linkedMapOf(
                "pinsha256" to "pinsha256",
                "pcs" to "pcs",
                "pin" to "pin",
                "pinnedpeercertsha256" to
                    "pinnedpeercertsha256",
                "spkisha256" to "spkisha256",
                "certificatepublickeysha256" to
                    "certificate_public_key_sha256",
                "pinspki" to "pinspki",
                "fp" to "fp",
                "fingerprint" to "fingerprint",
                "utls" to "utls",
                "utlsfingerprint" to "utls_fingerprint",
                "ca" to "ca",
                "cafile" to "cafile",
                "mport" to "mport",
                "ports" to "ports",
                "hopinterval" to "hop_interval",
            )
            var fastOpenOptIn = false
            for ((pk, pv) in (p.params ?: LinkedHashMap())) {
                if (pk == null) continue
                val value = (pv ?: "").trim()
                if (value.isEmpty()) continue
                val canon = pk.trim().lowercase(Locale.ROOT)
                    .replace("-", "").replace("_", "")
                val label = denied[canon]
                if (label != null) {
                    return "unsupported:hysteria1-" + label
                }
                if (canon == "fastopen" &&
                        AetherEngine.truthy(value)) {
                    fastOpenOptIn = true
                }
            }
            // fix6 L4 + fix7 N6: fast_open has no verified
            // field in the pinned v1.3.5 client config
            // available in this tree, so it is never sent;
            // an explicit opt-in under ANY spelling
            // (FAST_OPEN, fast-open, FastOpen, ...) is
            // unsupported by name, never silently dropped.
            // An explicit off (0/false) stays ready: off
            // is the engine default, nothing is dropped.
            if (fastOpenOptIn) {
                return "unsupported:hysteria1-fast_open"
            }
            val proto = (p.paramAny("protocol", "hyProtocol") ?: "")
                .trim().lowercase(Locale.ROOT)
            if (proto.isNotEmpty() && !PROTOCOLS.contains(proto)) {
                return "unsupported:hysteria1-protocol"
            }
            // Numeric fields must parse in range; a typo must
            // fail here, never silently become a default speed.
            for (keys in listOf(arrayOf("up", "upmbps", "up_mbps"),
                    arrayOf("down", "downmbps", "down_mbps"))) {
                val raw = (p.paramAny(*keys) ?: "").trim()
                if (raw.isEmpty()) continue
                val rate = Profile.hy2RateMbps(raw)
                    ?: return "unsupported:hysteria1-number"
                if (rate < 0 || rate > 100000) {
                    return "unsupported:hysteria1-number"
                }
            }
            for ((keys, max) in listOf(
                    arrayOf("recv_window_conn", "recvWindowConn") to 1073741824L,
                    arrayOf("recv_window", "recvWindow") to 1073741824L)) {
                val raw = (p.paramAny(*keys) ?: "").trim()
                if (raw.isEmpty()) continue
                val v = raw.toLongOrNull()
                    ?: return "unsupported:hysteria1-number"
                if (v < 0 || v > max) return "unsupported:hysteria1-number"
            }
            // Values reaching the JSON config must not smuggle
            // control characters (JSON escaping covers quotes;
            // raw control bytes in secrets are never valid).
            for (v in listOf(authOf(p), obfsOf(p),
                    p.paramAny("alpn", "ALPN") ?: "",
                    p.paramAny("sni", "peer", "server_name") ?: "")) {
                if (v.any { it.code < 0x20 || it.code == 0x7f }) {
                    return "unsupported:hysteria1-param"
                }
            }
            val sni = (p.paramAny("sni", "peer", "server_name") ?: "").trim()
            if (sni.isNotEmpty() && !Profile.validHost(sni)) {
                return "unsupported:hysteria1-sni"
            }
            return "ready"
        }

        /**
         * Generated v1 client config JSON. Pure; JVM-tested.
         * Field names are the upstream v1 client config schema
         * (server/protocol/up_mbps/down_mbps/auth_str/obfs/alpn/
         * server_name/insecure/recv_window_conn/recv_window/
         * disable_mtu_discovery/socks5{listen,timeout,
         * disable_udp,user,password}). The socks5 user/password
         * are the per-session listener credentials and are
         * mandatory: an unauthenticated listener config is
         * never generated. Defaults match the v1 share-link
         * conventions: udp, 10/50 Mbps when the link carries
         * no speeds (the v1 client requires non-zero speeds
         * for its congestion controller).
         */
        @JvmStatic
        fun buildClientConfig(p: Profile?, socksPort: Int,
                              socksUser: String,
                              socksPass: String): String {
            require(socksUser.isNotEmpty() && socksPass.isNotEmpty()) {
                "hysteria1 socks credentials required"
            }
            val sb = StringBuilder()
            sb.append("{\n")
            val host = (p?.address ?: "").trim()
            val server = if (host.contains(":") && !host.startsWith("[")) {
                "[$host]:${p?.port ?: 0}"
            } else {
                "$host:${p?.port ?: 0}"
            }
            field(sb, "server", jsonStr(server), first = true)
            val proto = (p?.paramAny("protocol", "hyProtocol") ?: "")
                .trim().lowercase(Locale.ROOT)
            field(sb, "protocol", jsonStr(if (proto.isEmpty()) "udp" else proto))
            field(sb, "up_mbps", mbps(p, arrayOf("up", "upmbps", "up_mbps"), 10).toString())
            field(sb, "down_mbps", mbps(p, arrayOf("down", "downmbps", "down_mbps"), 50).toString())
            val auth = authOf(p)
            if (auth.isNotEmpty()) {
                // auth_str is the plain-string form; the bare
                // "auth" field is base64 bytes upstream, so a
                // user password must ride auth_str verbatim.
                field(sb, "auth_str", jsonStr(auth))
            }
            val obfs = obfsOf(p)
            if (obfs.isNotEmpty()) field(sb, "obfs", jsonStr(obfs))
            val alpn = (p?.paramAny("alpn", "ALPN") ?: "").trim()
            if (alpn.isNotEmpty()) field(sb, "alpn", jsonStr(alpn))
            val sni = (p?.paramAny("sni", "peer", "server_name") ?: "").trim()
            if (sni.isNotEmpty()) field(sb, "server_name", jsonStr(sni))
            // insecure ONLY on explicit user consent (validated).
            val insecure = p?.userAllowInsecure() == true && p.insecureFlag()
            field(sb, "insecure", insecure.toString())
            val rwc = longParam(p, arrayOf("recv_window_conn", "recvWindowConn"))
            if (rwc > 0) field(sb, "recv_window_conn", rwc.toString())
            val rw = longParam(p, arrayOf("recv_window", "recvWindow"))
            if (rw > 0) field(sb, "recv_window", rw.toString())
            val mtu = p?.paramAny("disable_mtu_discovery", "disableMtuDiscovery") ?: ""
            if (AetherEngine.truthy(mtu)) {
                field(sb, "disable_mtu_discovery", "true")
            }
            // fast_open is never emitted: the pinned upstream
            // source does not confirm the field. A stored
            // fast_open/fastOpen profile value is preserved
            // untouched and simply not sent.
            sb.append(",\n  \"socks5\": {\"listen\": \"127.0.0.1:")
                .append(socksPort)
                .append("\", \"timeout\": 300, \"disable_udp\": false")
                .append(", \"user\": ").append(jsonStr(socksUser))
                .append(", \"password\": ").append(jsonStr(socksPass))
                .append("}\n")
            sb.append("}\n")
            return sb.toString()
        }

        private fun field(sb: StringBuilder, name: String, rawValue: String,
                          first: Boolean = false) {
            if (!first) sb.append(",\n")
            sb.append("  \"").append(name).append("\": ").append(rawValue)
        }

        private fun mbps(p: Profile?, keys: Array<String>, def: Long): Long {
            if (p == null) return def
            val raw = (p.paramAny(*keys) ?: "").trim()
            if (raw.isEmpty()) return def
            val rate = Profile.hy2RateMbps(raw) ?: return def
            val rounded = Math.round(rate)
            return if (rounded > 0) rounded else def
        }

        private fun longParam(p: Profile?, keys: Array<String>): Long {
            if (p == null) return 0
            val raw = (p.paramAny(*keys) ?: "").trim()
            if (raw.isEmpty()) return 0
            return raw.toLongOrNull() ?: 0
        }

        internal fun jsonStr(s: String): String {
            val sb = StringBuilder()
            sb.append('"')
            for (c in s) {
                when (c) {
                    '"' -> sb.append("\\\"")
                    '\\' -> sb.append("\\\\")
                    '\n' -> sb.append("\\n")
                    '\r' -> sb.append("\\r")
                    '\t' -> sb.append("\\t")
                    else -> {
                        if (c.code < 0x20) {
                            sb.append(String.format("\\u%04x", c.code))
                        } else {
                            sb.append(c)
                        }
                    }
                }
            }
            sb.append('"')
            return sb.toString()
        }

        /**
         * True when the pinned v1 binary can exec on this
         * ABI. fix5: canExecute alone is not enough — a
         * wrong-ABI binary (e.g. x86_64 libhysteria1.so in
         * an x86/32-bit install, where no x86 build ships)
         * is executable-flagged yet exec-fails. The ELF
         * class + e_machine are checked against os.arch;
         * any mismatch/unreadable header fails closed and
         * the caller reports NR:hysteria1-engine-missing.
         * Unknown os.arch falls back to canExecute only.
         */
        @JvmStatic
        fun available(nativeLibDir: String?): Boolean {
            if (nativeLibDir.isNullOrEmpty()) return false
            val bin = File(nativeLibDir, BINARY)
            if (!bin.canExecute()) return false
            val expected = expectedElfForArch(
                System.getProperty("os.arch") ?: "")
                ?: return true
            val head = ByteArray(20)
            val read = try {
                java.io.FileInputStream(bin).use { input ->
                    var off = 0
                    while (off < head.size) {
                        val n = input.read(head, off, head.size - off)
                        if (n < 0) break
                        off += n
                    }
                    off
                }
            } catch (e: Throwable) {
                return false
            }
            if (read < head.size) return false
            // ELF magic + class (1=32-bit, 2=64-bit).
            if (head[0].toInt() != 0x7f ||
                head[1].toInt() != 'E'.code ||
                head[2].toInt() != 'L'.code ||
                head[3].toInt() != 'F'.code) return false
            if (head[4].toInt() != expected.first) return false
            // e_machine at offset 18, per EI_DATA endianness.
            val machine = if (head[5].toInt() == 2) {
                ((head[18].toInt() and 0xff) shl 8) or
                    (head[19].toInt() and 0xff)
            } else {
                (head[18].toInt() and 0xff) or
                    ((head[19].toInt() and 0xff) shl 8)
            }
            return machine == expected.second
        }

        /** (ELF class, e_machine) for an os.arch value, or
         *  null when unknown: aarch64=183, ARM=40,
         *  x86_64=62, i386=3. Pure; JVM-tested. */
        internal fun expectedElfForArch(arch: String): Pair<Int, Int>? {
            return when (arch.lowercase(Locale.ROOT)) {
                "aarch64", "arm64" -> Pair(2, 183)
                "arm", "armv7l", "armv7", "armhf" -> Pair(1, 40)
                "x86_64", "amd64" -> Pair(2, 62)
                "x86", "i386", "i486", "i586", "i686" -> Pair(1, 3)
                else -> null
            }
        }

        internal fun secretValues(p: Profile?): List<String> {
            // fix5: short secrets (<4 chars) are scrubbed
            // too. Dropping them leaked a short auth/obfs
            // verbatim whenever the engine logged it outside
            // an auth=/obfs= pattern; over-redacting log text
            // is the safe side. Longest first so a secret
            // that contains another is removed whole.
            val out = ArrayList<String>()
            for (v in listOf(authOf(p), obfsOf(p))) {
                if (v.isNotEmpty() && !out.contains(v)) out.add(v)
            }
            out.sortByDescending { it.length }
            return out
        }

        /** Remove this profile's secret values from a log
         *  line, including encoded forms (fix6 L3):
         *  base64 (standard + URL-safe, padded or not),
         *  percent-encoded, and JSON-escaped spellings of
         *  each secret are scrubbed too -- an engine that
         *  logs its config JSON or a share link would
         *  otherwise leak the secret in encoded form. */
        @JvmStatic
        fun scrubLogLine(line: String, secrets: List<String>): String {
            var out = line
            // Longest first, every non-empty secret (fix5:
            // including <4-char values).
            for (s in secrets.sortedByDescending { it.length }) {
                if (s.isEmpty()) continue
                for (form in encodedForms(s)) {
                    if (form.isNotEmpty()) {
                        out = out.replace(form, "<redacted>")
                    }
                }
                // fix7 residual: exact encodedForms only
                // carry all-upper / all-lower percent hex
                // and the plain JSON escape; a MIXED-case
                // percent spelling (%2b%2F) or a JSON
                // \uXXXX spelling (any hex case) slipped
                // through. Regex forms match every case
                // combination per byte/char. Bounded: a
                // pathological >512-char secret keeps the
                // exact forms only (documented residual).
                if (s.length <= 512) {
                    for (pattern in listOf(
                            percentEncodedPattern(s),
                            jsonUnicodePattern(s))) {
                        out = try {
                            Regex(pattern).replace(
                                out, "<redacted>")
                        } catch (ignored: Throwable) {
                            out
                        }
                    }
                }
            }
            out = out.replace(
                Regex("(?i)(auth_str|auth|obfs|password)\\s*[:=]\\s*\\S+"),
                "$1=<redacted>")
            return out
        }

        /** Raw + encoded spellings of one secret. Pure. */
        internal fun encodedForms(secret: String): List<String> {
            val forms = LinkedHashSet<String>()
            forms.add(secret)
            val bytes = secret.toByteArray(Charsets.UTF_8)
            val b64 = java.util.Base64.getEncoder()
                .encodeToString(bytes)
            forms.add(b64)
            forms.add(b64.trimEnd('='))
            val b64Url = java.util.Base64.getUrlEncoder()
                .encodeToString(bytes)
            forms.add(b64Url)
            forms.add(b64Url.trimEnd('='))
            // Percent-encoded (every non-unreserved byte,
            // upper and lower hex).
            for (upper in listOf(true, false)) {
                val sb = StringBuilder()
                for (b in bytes) {
                    val c = b.toInt() and 0xff
                    val unreserved = c in 'A'.code..'Z'.code ||
                        c in 'a'.code..'z'.code ||
                        c in '0'.code..'9'.code ||
                        c == '-'.code || c == '_'.code ||
                        c == '.'.code || c == '~'.code
                    if (unreserved) {
                        sb.append(c.toChar())
                    } else {
                        sb.append('%').append(
                            String.format(
                                if (upper) "%02X" else "%02x", c))
                    }
                }
                forms.add(sb.toString())
            }
            // JSON-escaped content (without the quotes),
            // as it appears inside a logged config object.
            val json = jsonStr(secret)
            if (json.length >= 2) {
                forms.add(json.substring(1, json.length - 1))
            }
            // Longest first so an encoded form containing
            // the raw secret is removed whole.
            return forms.sortedByDescending { it.length }
        }

        /** Regex hex-digit class matching either case. */
        private fun hexClass(digit: Char): String =
            if (digit in '0'..'9') digit.toString()
            else "[" + digit.lowercaseChar() +
                digit.uppercaseChar() + "]"

        /** fix7: regex matching [secret] percent-encoded
         *  with ANY hex case per byte (mixed %2b%2F),
         *  unreserved bytes literal or encoded, space
         *  also as '+' (form encoding). Pure. */
        internal fun percentEncodedPattern(
                secret: String): String {
            val sb = StringBuilder()
            for (b in secret.toByteArray(Charsets.UTF_8)) {
                val c = b.toInt() and 0xff
                val pct = "%" +
                    hexClass("0123456789ABCDEF"[c shr 4]) +
                    hexClass("0123456789ABCDEF"[c and 0xf])
                val unreserved = c in 'A'.code..'Z'.code ||
                    c in 'a'.code..'z'.code ||
                    c in '0'.code..'9'.code ||
                    c == '-'.code || c == '_'.code ||
                    c == '.'.code || c == '~'.code
                when {
                    c == ' '.code -> sb.append(
                        "(?:").append(pct)
                        .append("|\\+| )")
                    unreserved -> sb.append("(?:")
                        .append(Regex.escape(c.toChar()
                            .toString()))
                        .append("|").append(pct).append(")")
                    else -> sb.append(pct)
                }
            }
            return sb.toString()
        }

        /** fix7: regex matching [secret] as JSON string
         *  content where any char may be spelled
         *  \uXXXX (any hex case), a JSON escape, or
         *  literally -- mixed spellings included. Pure. */
        internal fun jsonUnicodePattern(
                secret: String): String {
            val sb = StringBuilder()
            for (ch in secret) {
                val code = ch.code
                val uni = "\\\\u" +
                    hexClass("0123456789ABCDEF"[
                        (code shr 12) and 0xf]) +
                    hexClass("0123456789ABCDEF"[
                        (code shr 8) and 0xf]) +
                    hexClass("0123456789ABCDEF"[
                        (code shr 4) and 0xf]) +
                    hexClass("0123456789ABCDEF"[code and 0xf])
                val esc = when (ch) {
                    '"' -> "\\\\\""
                    '\\' -> "\\\\\\\\"
                    '/' -> "\\\\/"
                    '\b' -> "\\\\b"
                    '\u000C' -> "\\\\f"
                    '\n' -> "\\\\n"
                    '\r' -> "\\\\r"
                    '\t' -> "\\\\t"
                    else -> null
                }
                sb.append("(?:").append(uni)
                if (esc != null) {
                    sb.append("|").append(esc)
                }
                sb.append("|")
                    .append(Regex.escape(ch.toString()))
                    .append(")")
            }
            return sb.toString()
        }

        internal fun pickPort(avoid: Set<Int>): Int {
            // fix5: probe binds loopback only (the old
            // unbound-address probe bound the wildcard).
            // Residual TOCTOU is
            // documented, not hidden: the probe socket is
            // released before the engine starts, so the port
            // number can be taken meanwhile — but the engine
            // listener itself is the private Unix socket
            // tcp-<port>.sock (ICY_UNIX_DIR patch), so a taken
            // TCP port cannot intercept or impersonate it; at
            // worst the name collides with a stale socket,
            // which prepare()/cleanSockets already removed.
            repeat(32) {
                val port = ServerSocket().use { probe ->
                    probe.reuseAddress = false
                    probe.bind(InetSocketAddress(
                        InetAddress.getByName("127.0.0.1"), 0))
                    probe.localPort
                }
                if (port > 1024 && !avoid.contains(port)) return port
            }
            throw IllegalStateException("no free loopback port for hysteria1")
        }

        /**
         * SOCKS5 authenticated greeting probe over the Unix
         * socket: offer only method 0x02, authenticate with
         * the per-session credentials, require success. A
         * listener answering no-auth here is not ours.
         */
        internal fun socksGreetingOk(path: String, user: String,
                                     pass: String,
                                     budgetMs: Long = 1200L): Boolean {
            if (path.isEmpty() || user.isEmpty() || pass.isEmpty()) {
                return false
            }
            // fix5: never probe past the caller's deadline.
            val timeoutMs = Math.min(1200L, budgetMs).toInt()
            if (timeoutMs <= 0) return false
            return try {
                UnixSocket.connect(path, timeoutMs).use { conn ->
                    conn.setSoTimeout(timeoutMs)
                    val out = conn.output
                    val inp = conn.input
                    out.write(byteArrayOf(5, 1, 0x02))
                    out.flush()
                    val greet = ByteArray(2)
                    if (!readFully(inp, greet) ||
                        greet[0].toInt() != 5 ||
                        greet[1].toInt() != 0x02) {
                        return false
                    }
                    val ub = user.toByteArray(Charsets.UTF_8)
                    val pb = pass.toByteArray(Charsets.UTF_8)
                    out.write(byteArrayOf(1, ub.size.toByte()))
                    out.write(ub)
                    out.write(byteArrayOf(pb.size.toByte()))
                    out.write(pb)
                    out.flush()
                    val resp = ByteArray(2)
                    readFully(inp, resp) &&
                        resp[0].toInt() == 1 && resp[1].toInt() == 0
                }
            } catch (e: Throwable) {
                false
            }
        }

        private fun readFully(inp: java.io.InputStream,
                              buf: ByteArray): Boolean {
            var off = 0
            while (off < buf.size) {
                val n = inp.read(buf, off, buf.size - off)
                if (n < 0) return false
                off += n
            }
            return true
        }

        internal fun randomHex(bytes: Int): String {
            val b = ByteArray(bytes)
            java.security.SecureRandom().nextBytes(b)
            return b.joinToString("") { "%02x".format(it) }
        }

        /** Owner-only dir (0700), checked: fix5 fail-closed
         *  instead of silently continuing world-readable. */
        private fun restrictDir(dir: File) {
            val ok = dir.setReadable(false, false) &&
                dir.setWritable(false, false) &&
                dir.setExecutable(false, false) &&
                dir.setReadable(true, true) &&
                dir.setWritable(true, true) &&
                dir.setExecutable(true, true)
            if (!ok) {
                throw IllegalStateException(
                    "cannot restrict hysteria1 state dir")
            }
        }

        private fun writeOwnerOnly(file: File, text: String) {
            // Create empty + 0600 BEFORE any secret bytes
            // land (fix5: 0600, not 0700 — the config is
            // never executed; every step checked and
            // fail-closed before the secret is written).
            if (file.exists() && !file.delete()) {
                throw IllegalStateException(
                    "cannot replace hysteria1 config")
            }
            if (!file.createNewFile()) {
                throw IllegalStateException(
                    "cannot create hysteria1 config")
            }
            val ok = file.setReadable(false, false) &&
                file.setWritable(false, false) &&
                file.setExecutable(false, false) &&
                file.setReadable(true, true) &&
                file.setWritable(true, true)
            if (!ok || file.canExecute()) {
                try { file.delete() } catch (ignored: Throwable) {
                }
                throw IllegalStateException(
                    "cannot restrict hysteria1 config to 0600")
            }
            file.writeText(text)
        }
    }
}
