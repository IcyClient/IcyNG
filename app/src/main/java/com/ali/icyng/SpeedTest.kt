package com.ali.icyng

import java.io.InputStream
import java.io.OutputStream
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.util.ArrayList
import java.util.Collections
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Real in-app speed test. With a positive SOCKS port every
 * stream goes through the session loopback SOCKS inbound (the
 * same path user traffic takes into the core). Port 0 is the
 * explicit item-18 direct mode, used only when no VPN session
 * is running. Ping = HTTPS round trips, download/upload
 * = real bytes over TLS to speed.cloudflare.com. Cancellable:
 * cancel() closes the in-flight socket.
 */
class SpeedTest {
    constructor() {
    }
    fun interface Progress {
        fun onPhase(phase: String?, bytes: Long, elapsedMs: Long)
    }
    class Result {
        @JvmField var pingMs: Long = (-(1)).toLong()
        @JvmField var downloadBps: Long = (-(1)).toLong()
        @JvmField var uploadBps: Long = (-(1)).toLong()
        @JvmField var cancelled: Boolean = false
        @JvmField var error: String? = ""
    }
    private val cancelled: AtomicBoolean? = AtomicBoolean(false)
    private val activeSockets: MutableSet<Socket?>? =
        java.util.Collections.synchronizedSet(java.util.HashSet<Socket?>())
    open fun cancel() {
        (cancelled)!!.`set`(true)
        var copy: MutableList<Socket?>? = ArrayList<Socket?>()
        synchronized((activeSockets)!!) { (copy)!!.addAll((activeSockets)!!) }
        for (s in (copy)!!) {
            try { (s)!!.close() } catch (ignored: Exception) { }
        }
    }
    internal fun activeSocketCount(): Int = (activeSockets)!!.size
    // SPEED-RACE: close every phase socket so worker threads exit
    // before any snapshot; never leave orphan traffic behind.
    // Clearing the registry alone left upload traffic running
    // after the result and unreachable by cancel (audit v3.02).
    private fun closeAllSockets() {
        var copy: MutableList<Socket?>? = ArrayList<Socket?>()
        synchronized((activeSockets)!!) { (copy)!!.addAll((activeSockets)!!) }
        for (sk in (copy)!!) { try { (sk)!!.close() } catch (ignored: Exception) { } }
    }
    private fun joinAll(threads: Array<Thread?>?, untilMs: Long) {
        for (th in (threads)!!) {
            var leftMs: Long = untilMs - (System.nanoTime() / 1000000L)
            if (leftMs > 0 && th != null) {
                try { (th)!!.join(leftMs) } catch (e: InterruptedException) {
                    // Interrupted join must not orphan workers
                    // behind a snapshot: flag cancelled so they
                    // exit, and keep the interrupt visible.
                    (cancelled)!!.set(true)
                    Thread.currentThread().interrupt()
                    return
                }
            }
        }
    }
    private val bufferedInputs: MutableMap<Socket?, java.io.BufferedInputStream?> =
        java.util.Collections.synchronizedMap(java.util.WeakHashMap())
    /** One buffered stream per socket (batch3-35): headers
     *  are not read byte-by-byte over syscalls, and body
     *  bytes buffered past the headers are never lost. */
    private fun input(s: SSLSocket?): InputStream? {
        synchronized(bufferedInputs) {
            var b = bufferedInputs[s]
            if (b == null) {
                b = java.io.BufferedInputStream((s)!!.getInputStream(), 65536)
                bufferedInputs[s] = b
            }
            return b
        }
    }
    private val lastProgressMs31 = java.util.concurrent.atomic.AtomicLong(0)
    private fun reportProgress(progress: SpeedTest.Progress?, phase: String?,
                               bytes: Long, elapsedMs: Long) {
        // Throttled progress (batch3-31): at most ~10/s,
        // never one UI message per 64KB chunk.
        var now: Long = System.currentTimeMillis()
        var last: Long = lastProgressMs31.get()
        if (now - last >= 100L
            && lastProgressMs31.compareAndSet(last, now)) {
            (progress)!!.onPhase(phase, bytes, elapsedMs)
        }
    }
    open fun isCancelled(): Boolean {
        return (cancelled)!!.`get`()
    }
    internal fun usesDirect(socksPort: Int): Boolean =
        socksPort <= 0
    private fun tls(socksPort: Int, user: String?, pass: String?): SSLSocket? {
        var raw: Socket? = if (usesDirect(socksPort)) {
            var direct = Socket()
            (activeSockets)!!.add(direct)
            direct.connect(
                java.net.InetSocketAddress(HOST, 443), 10000)
            direct
        } else {
            Health.socksConnect(
                socksPort, user, pass, HOST, 443, 10000)
        }
        (activeSockets)!!.add(raw)
        if ((cancelled)!!.`get`()) {
            try { (raw)!!.close() } catch (ignored: Exception) { }
            throw java.io.IOException("cancelled")
        }
        var f: SSLSocketFactory? = ((SSLSocketFactory.getDefault()) as SSLSocketFactory?)
        var tls: SSLSocket? = (((f)!!.createSocket(raw, HOST, 443, true)) as SSLSocket?)
        (activeSockets)!!.add(tls)
        (tls)!!.setSoTimeout(10000)
        var params: javax.net.ssl.SSLParameters? = (tls)!!.getSSLParameters()
        (params)!!.setEndpointIdentificationAlgorithm("HTTPS")
        (tls)!!.setSSLParameters(params)
        (tls)!!.startHandshake()
        if ((cancelled)!!.`get`()) {
            try {
                (tls)!!.close()
            } catch (ignored: Exception) {
            }
            throw java.io.IOException("cancelled")
        }
        return tls
    }
    /** HTTP status from response headers, -1 if absent (v2.88). */
    open fun run(socksPort: Int, user: String?, pass: String?, progress: SpeedTest.Progress?): SpeedTest.Result? {
        var r: SpeedTest.Result? = SpeedTest.Result()
        try {
            // Ping: 3 small HTTPS round trips on ONE TLS
            // connection (v2.90: three full handshakes through
            // Psiphon timed out and killed the whole test).
            // Ping failure is reported as -1, never fatal.
            var pings: MutableList<Long?>? = ArrayList<Long?>()
            try {
            val s: SSLSocket? = tls(socksPort, user, pass)
                var __ex1: Throwable? = null
                try {
                    var i____loop2: Int = 0
                    __loop2@ while (((i____loop2 < 3) && !((cancelled)!!.`get`()))) {
                        var t0: Long = System.nanoTime()
                        writeAscii((s)!!.getOutputStream(), (("GET /__down?bytes=0 HTTP/1.1\r\nHost: " + HOST) + "\r\nConnection: keep-alive\r\n\r\n"))
                        var h: String? = readHeaders(input(s))
                        if ((httpStatus(h) != 200)) {
                            throw java.io.IOException("speedtest http status")
                        }
                        if (!(drainBody(input(s), h))) {
                            throw java.io.IOException("speedtest ping body")
                        }
                        (pings)!!.add((((System.nanoTime() - t0)) / 1000000L))
                        if ((progress != null)) {
                            (progress)!!.onPhase("ping", ((i____loop2 + 1)).toLong(), ((pings)!!.`get`(i____loop2))!!)
                        }
                        i____loop2++
                    }
                } catch (__t: Throwable) { __ex1 = __t; throw __t } finally {
                    try { s?.close() } catch (__ce: Throwable) { if (__ex1 == null) throw __ce else __ex1!!.addSuppressed(__ce) }
                }
            } catch (pingError: Exception) {
                if ((cancelled)!!.`get`()) {
                    (r)!!.cancelled = true
                    return r
                }
            }
            if (((pings)!!.isEmpty() && !((cancelled)!!.`get`()))) {
                // Fallback (v2.91): TLS handshake round trip via
                // the same SOCKS path. v2.90 showed ping dash on
                // timeout while download worked; a reachable
                // endpoint must report a real measured ping.
                try {
                    val s: SSLSocket? = tls(socksPort, user, pass)
                    var t0: Long = System.nanoTime()
                    var __ex4: Throwable? = null
                    try {
                        writeAscii((s)!!.getOutputStream(), (("GET /__down?bytes=0 HTTP/1.1\r\nHost: " + HOST) + "\r\nConnection: close\r\n\r\n"))
                        if ((httpStatus(readHeaders(input(s))) == 200)) {
                            (pings)!!.add((((System.nanoTime() - t0)) / 1000000L))
                        }
                    } catch (__t: Throwable) { __ex4 = __t; throw __t } finally {
                        try { s?.close() } catch (__ce: Throwable) { if (__ex4 == null) throw __ce else __ex4!!.addSuppressed(__ce) }
                    }
                } catch (ignored: Exception) {
                }
            }
            (r)!!.pingMs = median(pings)
            if ((cancelled)!!.`get`()) {
                (r)!!.cancelled = true
                return r
            }
            // Download: 4 parallel real streams (v2.90: one
            // stream through Psiphon under-reported), aggregate
            // bytes over wall time, timed from first byte.
            val dlTotal: java.util.concurrent.atomic.AtomicLong? = java.util.concurrent.atomic.AtomicLong(0)
            val dlFirst: java.util.concurrent.atomic.AtomicLong? = java.util.concurrent.atomic.AtomicLong(0)
            val dlLast: java.util.concurrent.atomic.AtomicLong? = java.util.concurrent.atomic.AtomicLong(0)
            val dlAny: java.util.concurrent.atomic.AtomicBoolean? = java.util.concurrent.atomic.AtomicBoolean(false)
            val dlComplete: java.util.concurrent.atomic.AtomicInteger? = java.util.concurrent.atomic.AtomicInteger(0)
            var dlThreads: Array<Thread?>? = arrayOfNulls<Thread>(4)
            var k____loop5: Int = 0
            __loop5@ while ((k____loop5 < (dlThreads)!!.size)) {
                (dlThreads)!![k____loop5] = Thread({ run __lam6@{
                    val s: SSLSocket? = tls(socksPort, user, pass)
                    try {
                        var __ex7: Throwable? = null
                        try {
                            // Clock starts at request, so a
                            // late stream's bytes and its wait
                            // are both counted (batch3-33).
                            (dlFirst)!!.compareAndSet(0, System.nanoTime())
                            writeAscii((s)!!.getOutputStream(), (((("GET /__down?bytes=" + DOWNLOAD_BYTES) + " HTTP/1.1\r\nHost: ") + HOST) + "\r\nConnection: close\r\n\r\n"))
                            var `in`: InputStream? = input(s)
                            if ((httpStatus(readHeaders(`in`)) != 200)) {
                                return@__lam6
                            }
                            var buf: ByteArray? = ByteArray(65536)
                            var n: Int = 0
                            var myBytes: Long = 0
                            var myCapped: Boolean = false
                            __loop8@ while ((!((cancelled)!!.`get`()) && ((run { n = (`in`)!!.read(buf); n }) > 0))) {
                                // Cap (reaudit 72): never count
                                // or keep reading past the
                                // requested bytes, whatever the
                                // server sends.
                                var counted: Long = Math.min(
                                    (n).toLong(),
                                    Math.max(0L,
                                        (DOWNLOAD_BYTES).toLong() - myBytes))
                                myBytes += counted
                                (dlTotal)!!.addAndGet(counted)
                                if (myBytes >= (DOWNLOAD_BYTES).toLong()) {
                                    (dlLast)!!.`set`(System.nanoTime())
                                    (dlAny)!!.`set`(true)
                                    break@__loop8
                                }
                                (dlLast)!!.`set`(System.nanoTime())
                                (dlAny)!!.`set`(true)
                                var elapsed: Long = (((System.nanoTime() - (dlFirst)!!.`get`())) / 1000000L)
                                if ((progress != null)) {
                                    reportProgress(progress, "download", (dlTotal)!!.`get`(), elapsed)
                                }
                                if ((elapsed >= PHASE_CAP_MS)) {
                                    myCapped = true
                                    break@__loop8
                                }
                            }
                            // v2.92 audit: truncated stream is not a
                            // real speed (64KiB in 1ms != 524 Mbps).
                            if (downloadComplete(myBytes, (DOWNLOAD_BYTES).toLong(), myCapped, (cancelled)!!.`get`())) {
                                (dlComplete)!!.incrementAndGet()
                            }
                        } catch (__t: Throwable) { __ex7 = __t; throw __t } finally {
                            try { s?.close() } catch (__ce: Throwable) { if (__ex7 == null) throw __ce else __ex7!!.addSuppressed(__ce) }
                        }
                    } catch (ignored: Exception) {
                    }
                } }, "speedtest-dl")
                ((dlThreads)!![k____loop5])!!.setDaemon(true)
                ((dlThreads)!![k____loop5])!!.start()
                k____loop5++
            }
            joinAll(dlThreads, (System.nanoTime() / 1000000L) + PHASE_CAP_MS + 15000L)
            // Race fix: if any stream outlived the join window,
            // close its socket and join again BEFORE snapshot.
            if ((dlThreads)!!.any { it != null && (it)!!.isAlive }) {
                closeAllSockets()
                joinAll(dlThreads, (System.nanoTime() / 1000000L) + 5000L)
            }
            var dlAlive: Int = (dlThreads)!!.count { it != null && (it)!!.isAlive }
            var dlBytes: Long = (dlTotal)!!.`get`()
            // Window ends at the phase cap when a stall kept
            // threads busy past it, not at the last byte: a
            // burst then a stall is not a sustained rate.
            var dlMs: Long = phaseWindowMs((dlFirst)!!.`get`(), (dlLast)!!.`get`(),
                (dlFirst)!!.`get`() + PHASE_CAP_MS * 1000000L, System.nanoTime())
            if ((!((cancelled)!!.`get`()) && ((!((dlAny)!!.`get`()) || (dlBytes <= (0).toLong()))))) {
                // Partial result (v2.94): keep the real ping,
                // report download empty instead of discarding all.
                (r)!!.error = "speedtest download empty"
                (r)!!.cancelled = (cancelled)!!.`get`()
                return r
            }
            if (!((cancelled)!!.`get`()) && ((dlComplete)!!.`get`() <= 0)) {
                throw java.io.IOException("speedtest download truncated")
            }
            // A worker still alive after close+rejoin can
            // mutate the counters after this snapshot; report
            // no number instead of a racy one.
            (r)!!.downloadBps = if (snapshotComplete(dlAlive) && sampleUsable(dlBytes, dlMs)) bps(dlBytes, Math.max((1).toLong(), dlMs)) else -1L
            if ((cancelled)!!.`get`()) {
                (r)!!.cancelled = true
                return r
            }
            // Upload (v2.93): only server-ACKed bytes count, in
            // 128KB blocks: 1MB blocks on a slow tunnel never
            // got one ACK inside the window (upload empty).
            // v2.90 counted local socket-buffer writes and the
            // early response (fake 816 Mbps). Four streams POST
            // 1 MB blocks and count a block only after its 200
            // response, over a sustained window.
            val ulAcked: java.util.concurrent.atomic.AtomicLong? = java.util.concurrent.atomic.AtomicLong(0)
            val ulFirstWrite: java.util.concurrent.atomic.AtomicLong? = java.util.concurrent.atomic.AtomicLong(0)
            val ulFirstAck = java.util.concurrent.atomic.AtomicLong(0)
            val ulLastAck = java.util.concurrent.atomic.AtomicLong(0)
            val ulDeadline: Long = (System.nanoTime() + 12000000000L)
            val ulT0: Long = System.nanoTime()
            var ulThreads: Array<Thread?>? = arrayOfNulls<Thread>(4)
            var k____loop10: Int = 0
            __loop10@ while ((k____loop10 < (ulThreads)!!.size)) {
                (ulThreads)!![k____loop10] = Thread({ run __lam11@{
                    var block: ByteArray? = ByteArray(65536)
                    val s: SSLSocket? = tls(socksPort, user, pass)
                    try {
                        var __ex12: Throwable? = null
                        try {
                            var `out`: OutputStream? = (s)!!.getOutputStream()
                            var `in`: InputStream? = input(s)
                            __loop13@ while ((!((cancelled)!!.`get`()) && (System.nanoTime() < ulDeadline) && !uploadCapReached((ulAcked)!!.`get`()))) {
                                writeAscii(`out`, (((((((("POST /__up HTTP/1.1\r\n" + "Host: ") + HOST) + "\r\nContent-Length: ") + (block)!!.size) + "\r\nContent-Type: ") + "application/octet-stream") + "\r\nConnection: keep-alive") + "\r\n\r\n"))
                                (ulFirstWrite)!!.compareAndSet(0, System.nanoTime())
                                (`out`)!!.write((block)!!)
                                (`out`)!!.flush()
                                var h: String? = readHeaders(`in`)
                                if ((httpStatus(h) != 200)) {
                                    return@__lam11
                                }
                                if (!(drainBody(`in`, h))) {
                                    return@__lam11
                                }
                                ulFirstAck.compareAndSet(0, System.nanoTime())
                                ulLastAck.set(System.nanoTime())
                                var acked: Long = (ulAcked)!!.addAndGet(((block)!!.size).toLong())
                                if ((progress != null)) {
                                    reportProgress(progress, "upload", acked, (((System.nanoTime() - ulFirstAck.get().let { if (it == 0L) ulT0 else it })) / 1000000L))
                                }
                            }
                        } catch (__t: Throwable) { __ex12 = __t; throw __t } finally {
                            try { s?.close() } catch (__ce: Throwable) { if (__ex12 == null) throw __ce else __ex12!!.addSuppressed(__ce) }
                        }
                    } catch (ignored: Exception) {
                    }
                } }, "speedtest-ul")
                ((ulThreads)!![k____loop10])!!.setDaemon(true)
                ((ulThreads)!![k____loop10])!!.start()
                k____loop10++
            }
            joinAll(ulThreads, (System.nanoTime() / 1000000L) + 20000L)
            if ((ulThreads)!!.any { it != null && (it)!!.isAlive }) {
                closeAllSockets()
                joinAll(ulThreads, (System.nanoTime() / 1000000L) + 5000L)
            }
            var ulAlive: Int = (ulThreads)!!.count { it != null && (it)!!.isAlive }
            var ulBytes: Long = (ulAcked)!!.`get`()
            // Rate window: first write to the deadline when a
            // stall after the last ACK kept the phase busy
            // (vc31500 ended at last ACK, hiding the stall and
            // inflating the rate); early honest exit ends at
            // the snapshot. TLS setup stays excluded.
            var ulMs: Long = phaseWindowMs((ulFirstWrite)!!.`get`(), ulLastAck.get(),
                ulDeadline, System.nanoTime())
            if ((!((cancelled)!!.`get`()) && (ulBytes <= (0).toLong()))) {
                // Partial result (v2.94): ping/download already
                // measured stay visible; upload is honestly empty.
                (r)!!.error = "speedtest upload empty"
                (r)!!.cancelled = (cancelled)!!.`get`()
                return r
            }
            (r)!!.uploadBps = if (snapshotComplete(ulAlive) && sampleUsable(ulBytes, ulMs)) bps(ulBytes, ulMs) else -1L
            (r)!!.cancelled = (cancelled)!!.`get`()
            return r
        } catch (e: Exception) {
            (r)!!.cancelled = (cancelled)!!.`get`()
            if (!((r)!!.cancelled)) {
                (r)!!.error = Health.redact(java.lang.String.valueOf((if (((e)!!.message == null)) ((e)!!.javaClass)!!.getSimpleName() else (e)!!.message)))
            }
            return r
        } finally {
            closeAllSockets()
            synchronized((activeSockets)!!) { (activeSockets)!!.clear() }
        }
    }
    companion object {
        private const val HOST: String = "speed.cloudflare.com"
        private const val DOWNLOAD_BYTES: Int = 10000000
        /** Hard data caps (reaudit 72), shown to the user
         *  before Start: 4 streams x 10 MB download, and the
         *  upload phase stops once this many bytes are ACKed
         *  (plus at most one 64 KB block per stream in flight). */
        const val MAX_DOWNLOAD_BYTES: Long = 40000000L
        const val MAX_UPLOAD_BYTES: Long = 40000000L
        /** True once [acked] reaches the upload cap. */
        @JvmStatic fun uploadCapReached(acked: Long): Boolean =
            acked >= MAX_UPLOAD_BYTES
        private const val PHASE_CAP_MS: Long = (12000).toLong()
        /** A burst shorter than this is not extrapolated into
         *  a headline Mbps number (v2.94 fault hunt). */
        @JvmStatic fun sampleUsable(bytes: Long, elapsedMs: Long): Boolean {
            return bytes >= 262144L && elapsedMs >= 250L
        }
        @JvmStatic fun rateWindowMs(firstNs: Long, lastNs: Long): Long {
            if (firstNs <= 0 || lastNs <= firstNs) return 0L
            return Math.max(1L, (lastNs - firstNs) / 1000000L)
        }
        /** Sustained-rate window: last activity, extended to
         *  the phase cap/deadline if the phase was still busy
         *  then (stall), but not past an early snapshot. */
        @JvmStatic fun phaseWindowMs(firstNs: Long, lastNs: Long, capEndNs: Long, snapshotNs: Long): Long {
            if (firstNs <= 0 || lastNs <= firstNs) return 0L
            var endNs: Long = Math.max(lastNs, Math.min(capEndNs, snapshotNs))
            return rateWindowMs(firstNs, endNs)
        }
        @JvmStatic fun snapshotComplete(aliveWorkers: Int): Boolean {
            return aliveWorkers <= 0
        }
        @JvmStatic fun bps(bytes: Long, elapsedMs: Long): Long {
            if (((bytes <= (0).toLong()) || (elapsedMs <= (0).toLong()))) {
                return (-(1)).toLong()
            }
            return ((bytes * 8000L) / elapsedMs)
        }
        @JvmStatic fun median(values: MutableList<Long?>?): Long {
            if (((values == null) || (values)!!.isEmpty())) {
                return (-(1)).toLong()
            }
            var v: MutableList<Long?>? = ArrayList<Long?>(values)
            ((v) as java.util.List<*>?)!!.sort(null)
            return ((v)!!.`get`(((v)!!.size / 2)))!!
        }
        private @JvmStatic fun writeAscii(`out`: OutputStream?, s: String?) {
            (`out`)!!.write(((s)!!.toByteArray(StandardCharsets.US_ASCII))!!)
            (`out`)!!.flush()
        }
        private @JvmStatic fun readHeaders(`in`: InputStream?): String? {
            var sb: StringBuilder? = StringBuilder()
            var matched: Int = 0
            __loop16@ while (((sb)!!.length < 16384)) {
                var b: Int = (`in`)!!.read()
                if ((b < 0)) {
                    break@__loop16
                }
                (sb)!!.append((b).toChar())
                if ((b == ("\r\n\r\n"[matched]).toInt())) {
                    if ((++matched == 4)) {
                        break@__loop16
                    }
                } else {
                    matched = (if ((b == ('\r').toInt())) 1 else 0)
                }
            }
            return (sb)!!.toString()
        }
        /** Drain one HTTP response body exactly (v2.93):
             *  Content-Length or chunked transfer-encoding.
             *  Cloudflare answers chunked; leaving chunk framing
             *  in the stream poisoned the next keep-alive
             *  response (ping dash / upload empty on phone). */
        @JvmStatic fun drainBody(`in`: InputStream?, headers: String?): Boolean {
            if ((`in` == null)) {
                return false
            }
            // No-body statuses drain trivially (v3.04 audit).
            if (Health.httpStatusHasNoBody(httpStatus(headers))) {
                return true
            }
            // Conflicting Content-Length values: not drained,
            // connection must not be reused.
            var seenCl: Long = -1L
            if (headers != null) {
                for (line in (java.util.regex.Pattern.compile("\r\n").split((headers)!!))!!) {
                    var c: Int = (line)!!.indexOf(':')
                    if (((c > 0) && (((line)!!.substring(0, c))!!.trim { it <= ' ' })!!.equals("Content-Length", true))) {
                        var v: Long = try {
                            java.lang.Long.parseLong(((line)!!.substring((c + 1)))!!.trim { it <= ' ' })
                        } catch (e: NumberFormatException) { return false }
                        if (v < 0L) return false
                        if (seenCl >= 0L && seenCl != v) return false
                        seenCl = v
                    }
                }
            }
            var chunked: Boolean = false
            if ((headers != null)) {
                __loopD1@ for (line in (java.util.regex.Pattern.compile("\r\n").split((headers)!!))!!) {
                    var c: Int = (line)!!.indexOf(':')
                    if (((c > 0) && (((line)!!.substring(0, c))!!.trim { it <= ' ' })!!.equals("Transfer-Encoding", true))) {
                        if ((((line)!!.substring((c + 1)))!!.lowercase(java.util.Locale.ROOT))!!.contains("chunked")) {
                            chunked = true
                        }
                    }
                }
            }
            if (!(chunked)) {
                // Unknown length (no Content-Length, not chunked)
                // cannot be drained exactly: false, and the caller
                // must close the socket instead of reusing it
                // (v3.04 audit).
                if (seenCl < 0L) return false
                var left: Long = seenCl
                var buf: ByteArray? = ByteArray(8192)
                __loopD2@ while ((left > (0).toLong())) {
                    var n: Int = (`in`)!!.read(buf, 0, (Math.min((8192).toLong(), left)).toInt())
                    if ((n < 0)) {
                        return false
                    }
                    left = (left - (n).toLong())
                }
                return true
            }
            var buf: ByteArray? = ByteArray(8192)
            __loopD3@ while (true) {
                var sizeLine: String? = readLine(`in`)
                if ((sizeLine == null)) {
                    return false
                }
                var semi: Int = (sizeLine)!!.indexOf(';')
                var hex: String = ((if ((semi >= 0)) (sizeLine)!!.substring(0, semi) else sizeLine))!!.trim { it <= ' ' }
                var size: Long = 0L
                try {
                    size = java.lang.Long.parseLong(hex, 16)
                } catch (e: NumberFormatException) {
                    return false
                }
                if ((size < (0).toLong())) {
                    return false
                }
                if ((size == (0).toLong())) {
                    __loopD4@ while (true) {
                        var trailer: String? = readLine(`in`)
                        if ((trailer == null)) {
                            return false
                        }
                        if (((trailer)!!.length == 0)) {
                            return true
                        }
                    }
                }
                var left: Long = size
                __loopD5@ while ((left > (0).toLong())) {
                    var n: Int = (`in`)!!.read(buf, 0, (Math.min((8192).toLong(), left)).toInt())
                    if ((n < 0)) {
                        return false
                    }
                    left = (left - (n).toLong())
                }
                // chunk-terminating CRLF
                var cr: Int = (`in`)!!.read()
                var lf: Int = (`in`)!!.read()
                if (((cr != 13) || (lf != 10))) {
                    return false
                }
            }
        }
        private @JvmStatic fun readLine(`in`: InputStream?): String? {
            var sb: StringBuilder? = StringBuilder()
            __loopD6@ while (((sb)!!.length < 8192)) {
                var b: Int = (`in`)!!.read()
                if ((b < 0)) {
                    return null
                }
                if ((b == 10)) {
                    var len: Int = (sb)!!.length
                    if (((len > 0) && ((sb)!![(len - 1)] == '\r'))) {
                        (sb)!!.setLength((len - 1))
                    }
                    return (sb)!!.toString()
                }
                (sb)!!.append((b).toChar())
            }
            return null
        }
        @JvmStatic fun httpStatus(headers: String?): Int {
            if ((headers == null)) {
                return -(1)
            }
            var first: String = ((java.util.regex.Pattern.compile("\\r\\n").split((headers)!!, 2))!![0])!!.trim { it <= ' ' }
            var parts: Array<String?>? = java.util.regex.Pattern.compile("\\s+").split((first)!!)
            if ((((parts)!!.size < 2) || !(((parts)!![0])!!.startsWith("HTTP/")))) {
                return -(1)
            }
            try {
                return java.lang.Integer.parseInt((parts)!![1])
            } catch (e: NumberFormatException) {
                return -(1)
            }
        }
        @JvmStatic fun contentLength(headers: String?): Long {
            if ((headers == null)) {
                return (-(1)).toLong()
            }
            __loop17@ for (line in (java.util.regex.Pattern.compile("\\r\\n").split((headers)!!))!!) {
                var c: Int = (line)!!.indexOf(':')
                if (((c > 0) && (((line)!!.substring(0, c))!!.trim { it <= ' ' })!!.equals("Content-Length", true))) {
                    try {
                        var v: Long = java.lang.Long.parseLong(((line)!!.substring((c + 1)))!!.trim { it <= ' ' })
                        return (if ((v >= (0).toLong())) v else (-(1)).toLong())
                    } catch (e: NumberFormatException) {
                        return (-(1)).toLong()
                    }
                }
            }
            return (-(1)).toLong()
        }
        @JvmStatic fun downloadComplete(bytes: Long, expected: Long, capped: Boolean, cancelled: Boolean): Boolean {
            return ((cancelled || capped) || (bytes >= expected))
        }
    }
}
