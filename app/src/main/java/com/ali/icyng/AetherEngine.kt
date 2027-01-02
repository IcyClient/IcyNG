package com.ali.icyng

import android.content.Context
import java.io.BufferedReader
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.security.MessageDigest
import java.io.InputStreamReader
import java.net.InetSocketAddress
import java.net.Socket
import java.util.ArrayList
import java.util.Locale

/**
 * Aether child-process engine (Aether v2.5.0, AGPL-3.0, bundled as
 * libaether.so + libpsiphon.so (GPL-3.0) in jniLibs).
 * Runs from nativeLibraryDir, state in filesDir/aether, exposes SOCKS
 * on 127.0.0.1:1819; Xray TUN hops through it (XrayConfig.buildSocksHop).
 * Own package is disallowed from the TUN, so engine traffic never loops.
 * No x86 build exists upstream: available() is false there, honestly.
 */

/**
 * Materialize the shipped Psiphon server-entries asset
 * atomically: unique tmp in the target directory, owner-only
 * where POSIX allows, fsync, SHA-256 of the tmp checked
 * against the independently pinned digest BEFORE the move,
 * then an atomic replace. On any failure the tmp is deleted
 * and a previously healthy target is never replaced.
 */
internal fun materializeBundledAssetAtomically(
    context: Context,
    assetPath: String,
    target: File,
    expectedSha256: String
): File {
    if (expectedSha256.length != 64) {
        throw IllegalStateException(
            "psiphon-server-entries-missing")
    }
    val parent = target.absoluteFile.parentFile
        ?: throw IllegalStateException(
            "psiphon-server-entries-missing")
    if (!parent.isDirectory && !parent.mkdirs()) {
        throw IllegalStateException(
            "psiphon-server-entries-missing")
    }
    if (!parent.isDirectory) {
        throw IllegalStateException(
            "psiphon-server-entries-missing")
    }
    var tmp: File? = null
    try {
        tmp = File.createTempFile(
            target.name + ".", ".tmp", parent)
        tmp.setReadable(false, false)
        tmp.setWritable(false, false)
        tmp.setReadable(true, true)
        tmp.setWritable(true, true)
        context.assets.open(assetPath).use { input ->
            FileOutputStream(tmp).use { output ->
                input.copyTo(output)
                output.flush()
                output.fd.sync()
            }
        }
        if (!tmp.isFile || tmp.length() <= 0L) {
            throw IllegalStateException(
                "psiphon-server-entries-missing")
        }
        val actualSha256 =
            MessageDigest.getInstance("SHA-256")
                .digest(tmp.readBytes())
                .joinToString("") { "%02x".format(it) }
        if (actualSha256 != expectedSha256) {
            throw IllegalStateException(
                "psiphon-server-entries-hash-mismatch")
        }
        // Same-directory rename is atomic on POSIX/Android
        // and replaces the old file only after the hash
        // check above passed; a mismatch never reaches here.
        if (!tmp.renameTo(target)) {
            throw IllegalStateException(
                "psiphon-server-entries-missing")
        }
        tmp = null
        try {
            java.io.RandomAccessFile(parent, "r")
                .use { it.fd.sync() }
        } catch (_: Exception) {
        }
        return target
    } catch (e: IllegalStateException) {
        throw e
    } catch (e: IOException) {
        throw IllegalStateException(
            "psiphon-server-entries-missing", e)
    } finally {
        tmp?.let {
            runCatching { it.delete() }
        }
    }
}

class AetherEngine {
    /** Chain shapes serve on their own bind (engine help):
         *  --psiphon -> --psiphon-bind 1821. */
    /** Live session binds (audit v2.49): the engine SOCKS has no
         *  auth flag upstream, so a FIXED loopback port let any app
         *  ride the tunnel. Each engine start now binds fresh random
         *  high ports (--bind / --psiphon-bind); only this process
         *  knows them. 0 = no live session (defaults above). This is
         *  mitigation, not auth: a local port scan could still find
         *  the listener while connected. */
    /** Owner of the static session ports (audit v2.50): a late
         *  stop() from an old scan/connect must not clear a newer
         *  session's ports and drop lookups to the fixed defaults. */
    private var mySocksPort: Int = 0
    private var myPsiphonPort: Int = 0
    // R3-19: Psiphon ready-word state for this instance/session.
    @Volatile private var psiphonReadySeen: Boolean = false
    @Volatile private var currentProfile: Profile? = null
    private @Volatile var myUnixDir: File? = null
    private @Volatile var activeProbeConn: java.io.Closeable? = null
    /** Pure ownership check, JVM-tested. */
    /** User inbound ports the allocator must never take (set by
         *  the service before engine start). */
    /** User Aether listen port (Settings): 0 = fresh random secure
         *  port each session (default); 1024..65535 = fixed listen port
         *  (e.g. 10819). A fixed port is easier for other local apps to
         *  find, so it is opt-in only. */
    /** Resolve the session SOCKS port: fixed user port when set,
         *  free and not avoided; -1 when the fixed port is unusable
         *  (caller fails clearly, never silently falls back); otherwise
         *  a fresh random port. */
    /** Scan mode actually sent to the engine: stored mode when
         *  valid, otherwise turbo (scan log default, v2.78). There is
         *  no off mode. */
    /** Pick a free random ephemeral-range port (32768..60999,
         *  v2.67: wider than the old 40000..59999 window; never the
         *  fixed engine / default proxy ports). Still
         *  mitigation only: upstream SOCKS has no auth flag. */
    /** SOCKS port that actually exits through the chosen shape:
         *  the live random session bind when running, else default. */
    // Manual scan strips Psiphon shape (v2.79): probe the main
    // WARP bind, never the Psiphon bind, or chain scans spin.
    /** Psiphon bind only when shape needs it (v2.88): WARP-only
         *  must not open a second unauthenticated SOCKS listener. */
    /** Reverse carrier (Psiphon carries the tunnel) runs MASQUE
         *  over h2. Handshake-through-Psiphon is NOT reverse: it is the
         *  engine --handshake-via <CC> HTTP/3 path, independent of the
         *  Psiphon shape, and the engine refuses it with --h2/reverse. */
    /** "Any country" (هر کشور) = auto (v2.91): empty, auto, any
         *  and * all mean no forced country. Psiphon then chooses
         *  its fastest region itself; a specific CC stays exact.
         *  The engine has no auto value for --handshake-via (CC|url
         *  only), so Any there omits the helper instead of sending
         *  an invalid region the engine refuses. */
    // PattNG: handshake_via=<CC> only; auto/any = no helper.
    fun interface LogSink {
        fun log(line: String?)
    }
    private var process: Process? = null
    private var logThread: Thread? = null
    private @Volatile var running: Boolean = false
    private var tacticsFile: File? = null
    private @Volatile var generation: Long = (0).toLong()
    private val lastLines: java.util.ArrayDeque<String?>? = java.util.ArrayDeque<String?>()
    @Volatile private var engineStartedAtMs: Long = 0L
    /** Last redacted engine log line, for a clear error message. */
    /** Identity files in the engine state dir. The engine runs
         *  with AETHER_CONFIG=<state>/config, so the base identity is
         *  the extensionless "config" file and derivatives are
         *  "config-*.toml" — archiving/success-checking only "*.toml"
         *  missed the base identity, so a successful registration was
         *  reported failed and rollback was incomplete (audit v2.46:
         *  "WARP key cannot be obtained"). */
    /** Single transport normalization (audit v2.46): the editor's
         *  "transport" wins over imported httpVersion aliases, every
         *  spelling (h3/http3/http/3) is accepted, and stale h2/h3
         *  booleans only apply when no explicit transport is stored.
         *  Returns "h2", "h3" or "" (engine default). */
    // ------------------------------------------------ WARP editor keys
    // The editor's private/public key fields are wired to the engine
    // identity (audit v2.46/v2.47): on engine start, validated keys
    // replace the matching fields of the existing identity file(s)
    // in the state dir (wg_private_key / wg_peer_public_key for
    // WireGuard, key_pem for MASQUE — field names from the pinned
    // engine's PersistedIdentity). No identity is ever fabricated:
    // keys with no registered identity are a clear error, and key
    // material never appears in logs, previews or error text.
    /** "" when both keys are empty or well-formed, else an error
         *  code: warp-private-key / warp-public-key / warp-key-pair.
         *  Accepted: WireGuard X25519 base64 (32 bytes), MASQUE P-256
         *  PKCS#8/SPKI base64, or PEM (EC/PRIVATE/PUBLIC KEY). A WG pair
         *  must actually match (public derived from private). */
    // Mixed WG/MASQUE pair: one half would be silently
    // inert in the identity (audit v2.52).
    // P-256 PKCS#8 is 67-121 bytes; never a 32-byte WG key.
    // P-256 SubjectPublicKeyInfo is 91 bytes.
    /** PEM form of a MASQUE private key (input PEM kept, PKCS#8
         *  base64 wrapped). Caller validated the format first. */
    /**
         * Replace the key fields of one identity file's content.
         * Returns the new content, the unchanged content when this file
         * carries none of the fields for the given keys, or null when a
         * field is present in a format we cannot rewrite safely (never
         * a partial/guessed write). Only single-line quoted TOML values
         * (with \n escapes for PEM) are rewritten.
         */
    // A MASQUE public key has no identity field (the peer cert
    // is enrolled server-side); it is validated and stored in
    // the profile only, never faked into the identity.
    /** Replace `key = "..."` (single line). Unchanged when the key
         *  is absent; null when present but not single-line quoted. */
    // present, unrewritable format
    /** Real (non-comment) TOML field at line start (audit
         *  v2.73): a commented-out "# wg_private_key = ..." is not
         *  a field the key can land in, and must not fake success. */
    /**
         * Apply the profile's editor WARP keys to the identity files in
         * stateDir. Returns "" on success (or when no keys are set), or
         * an error code with no key material: a warpKeyError code,
         * "warp-identity-missing" (keys set but no registered identity
         * carries them — register first), or "warp-identity-format".
         * Writes are atomic (tmp+rename) and owner-only.
         */
    // Editor saves the private key as the credential too.
    // Two-phase apply (audit v2.52): compute every file's
    // new content first; a format error in a later file
    // must not leave earlier identity files already
    // rewritten with the new keys (partial apply).
    // WG pair must land both fields in one identity;
    // a single-field file is partial success (v2.52).
    // Roll back files already rewritten.
    // MASQUE public-only: nothing to write, but still require a
    // registered identity so the key is not silently inert
    // (audit v2.73: empty state dir returned success).
    /** Exit country may be routed through Psiphon egress only when
         *  Psiphon is the exit (chain/only, or off -> chain is added).
         *  In reverse, Psiphon only carries the WARP tunnel: the exit
         *  is the WARP side, so deriving the carrier region from the
         *  chosen exit country would fake the exit (audit v2.47). */
    open fun lastLog(): String? {
        synchronized((lastLines)!!) {
            return (if ((lastLines)!!.isEmpty()) "" else (lastLines)!!.peekLast())
        }
    }
    /** Last [n] engine log lines of THIS start, oldest first,
     *  or "" when the engine produced no output (fix2: the
     *  real error must be visible, not hidden behind a
     *  generic timeout). */
    open fun lastLogTail(n: Int): String {
        synchronized((lastLines)!!) {
            if ((lastLines)!!.isEmpty()) return ""
            val all = ArrayList<String?>((lastLines)!!)
            val from = Math.max(0, all.size - Math.max(1, n))
            return all.subList(from, all.size)
                .joinToString(" | ")
        }
    }
    /** Exit code when the engine process already died, else
     *  null (still running / never started). */
    open fun exitCodeOrNull(): Int? {
        val proc: Process? = process
        if (proc == null) return null
        return try { (proc)!!.exitValue() }
            catch (e: IllegalThreadStateException) { null }
    }
    /** Milliseconds since this start launched the engine. */
    open fun engineElapsedMs(): Long {
        val t0: Long = engineStartedAtMs
        return if (t0 <= 0L) 0L
            else Math.max(0L,
                (System.nanoTime() / 1000000L) - t0)
    }
    /** Delete ALL Psiphon data under the Aether state dir:
         *  the psiphon/ directory tree plus the tactics file and
         *  its temp. No confirmation here; the caller decides.
         *  Only local state is removed; the official Psiphon gate
         *  (binary/server/key/Sponsor) is untouched and nothing is
         *  copied from any other app.
         *  Returns true only when nothing Psiphon remains. Symlinks
         *  are unlinked, never followed outside the state dir. */
    open fun isRunning(): Boolean {
        if ((!(running) || (process == null))) {
            return false
        }
        try {
            (process)!!.exitValue()
            return false
        } catch (e: IllegalThreadStateException) {
            return true
        }
    }
    /** Pure aether:// params -> CLI args (unit-tested). */
    // IPv4/IPv6 choice, DNS and scan mode must also apply
    // in Psiphon-only (audit v2.28: silently dropped).
    // Psiphon-only has no WARP endpoint to scan.
    // Consent flags apply in Psiphon-only too; the early
    // return used to drop them (audit v2.32).
    // WARP-in-WARP (WG in WG)
    // Psiphon is a shape (--psiphon*), never a --protocol
    // value; sending it made the engine refuse to start.
    // R3-23: connect sends --quick-reconnect (never in
    // Psiphon-only, which returns early); manual scan sends
    // --no-quick-reconnect. The pinned endpoint from the
    // manual scan is preserved across network changes.
    // Manual scan only: core scans with the named mode and
    // the first ok candidate is selected (log 2026-12-29:
    // turbo dual-stack, first candidate ok), no app-side
    // lowest-RTT ranking.
    // Two-hop shapes scan with their own engine flags
    // (v2.78 main-account review): --wiw-scan finds both
    // hops, --mim-scan the outer hop; plain shapes use
    // --scan <mode>. Connect never sends any of them.
    // SNI / obfuscation / ECH pins really reach the engine
    // (v2.78: they were stored but never sent, so scan and
    // connect silently used engine defaults). Automatic
    // obfuscation omits --noize (engine default profile).
    // Manual scan is fresh (v2.78): the old pinned peer/hops
    // are never sent, so the scan cannot just re-pick them.
    // Endpoint: two-hop protocols take outer/inner hops, the rest
    // one peer (editor Address/Port or scanned endpoint). Empty =
    // the engine scans for endpoints itself.
    // Empty port = scan: a typed address with no port is
    // not a fixed peer, the engine scans for endpoints.
    // host:port already carries a port: never append a
    // second one or bracket it (audit v2.38).
    // NAT64 only exists on WireGuard-over-MASQUE (gool).
    // v2.88 urgent: Psiphon country must never ride the WARP
    // first hop as --exit-loc (MASQUE validated exit was
    // rejected expecting DE). Chain/reverse/only: country
    // only via --psiphon-region; final exit is measured.
    // Handshake through Psiphon: independent switch + country.
    // The manual handshake-via field (CC|url) is the fallback.
    // WireGuard / WARP-in-WARP have no MASQUE transport.
    // Psiphon carries TCP only: the engine runs MASQUE over
    // HTTP/2 there and refuses/conflicts with --h3.
    // Handshake through Psiphon is MASQUE over HTTP/3 only;
    // the engine refuses it with --h2. Force h3 even for an
    // imported profile that stored h2 (editor normalizes
    // too, but imports bypass the editor).
    // Fragment is HTTP/2-only; never combine it with the
    // handshake HTTP/3 path.
    // Psiphon chain shapes: chain (inside) | reverse | only.
    // Handshake-through-Psiphon is separate (--handshake-via
    // above) and never turns into reverse.
    // Psiphon detail flags only when Psiphon actually runs (a
    // shape, or the handshake helper): a stored region/mode must
    // not leak into a plain WARP run.
    /** Psiphon tactics JSON overlay file (written by start()).
         *  Tactics mode: automatic = engine tactics (no overlay unless a
         *  JSON is set), on = overlay file, off = explicit empty overlay
         *  so no stored tactics ride along. */
    /** Get-new-WARP-keys modes (PattNG selection) -> --register value. */
    /** Editor protocol a key mode belongs to ("" for all). */
    /** Official engine identity registration command (unit-tested). */
    /**
         * Endpoint the engine actually selected and data-plane validated
         * on the user's current network, parsed from its log. Returns
         * "host:port" or "" — never a guessed/TCP-only candidate.
         */
    // Only terminal, data-plane-validated marks: cached/assigned/
    // inner/last-known-good lines can be stale or the wrong hop.
    // Marks verified against the shipped engine binary
    // strings (v2.43): WireGuard rounds log "selected
    // WireGuard endpoint", which was missing here, so a WG
    // scan connected yet recorded no endpoint and reported
    // "none found". "best gateway"/"candidate ok" are the
    // engine's other data-plane-validated terminal marks.
    /** Inner/outer hop endpoint from engine log (v2.89):
         *  two-hop scan only recorded outer, inner stayed empty. */
    // v2.90 gool (WG over MASQUE) has no --gool-scan; engine
    // logs "gool remembers <outer> (outer) and <inner>
    // (inner)". Without this, WG/MASQUE scan never paired.
    // v2.91: engine also logs "<ep> (inner)" / "<ep> (outer)"
    // and "[+] gool ready: masque <ep> ...". Missing these,
    // WG-over-MASQUE scan ran minutes with inner unfound.
    /** Endpoint scan in progress (audit v2.18): scan and connect
         *  share engine ports 1819/1821, so they are mutually exclusive. */
    /** Owner token of the SCAN_ACTIVE claim (a ScanSession for a
         *  scan, a unique token for WARP registration). Only the owner
         *  may release it: a cancelled scan's late cleanup must never
         *  clear a NEW scan/connect claim (audit v2.47). */
    /** Atomically claim the scan/engine ports for owner. */
    /** Release the claim only if owner still holds it. Returns
         *  true when this call released it. */
    // Owner-checked (v2.78): only the claim holder registers;
    // a stale/second register can never overwrite the active
    // scan that cancel must reach.
    /** Cancel a running scan from outside its sheet (activity
         *  destroy / sheet close) so it never orphans. Only flag +
         *  engine stop here; the scan thread's finally releases
         *  the claim, so no new scan/connect races it. */
    // Claim stays with the scan thread; its finally
    // releases it (audit v2.62 race).
    /** WARP registration generation (audit v2.63): cancel/commit
         *  are generation-scoped so a stale cancel or late completion
         *  can never affect a newer registration. */
    class WarpReg {
        private constructor() {
        }
        companion object {
            private val SEQ: java.util.concurrent.atomic.AtomicInteger? = java.util.concurrent.atomic.AtomicInteger()
            private @Volatile var activeGen: Int = 0
            private @Volatile var cancelledGen: Int = 0
            private @Volatile var committedGen: Int = 0
            private @Volatile var proc: Process? = null
            @JvmStatic fun begin(): Int {
                // batch8-conc4: claim atomically under the same lock
                // as commit/cancel so a second begin cannot corrupt
                // an in-flight registration.
                synchronized(WarpReg::class.java) {
                    // Reject while a registration is active
                    // (finding 21): never overwrite its gen/proc.
                    if (activeGen != 0) return -1
                    var g: Int = (SEQ)!!.incrementAndGet()
                    activeGen = g
                    proc = null
                    return g
                }
            }
            @JvmStatic fun active(): Int {
                return activeGen
            }
            @JvmStatic fun isCurrent(g: Int): Boolean {
                return ((g > 0) && (g == activeGen))
            }
            @JvmStatic fun isCancelled(g: Int): Boolean {
                return ((g > 0) && (g == cancelledGen))
            }
            @JvmStatic fun setProc(g: Int, p: Process?) {
                if (isCurrent(g)) {
                    proc = p
                }
            }
            @JvmStatic fun tryCommit(g: Int): Boolean {
                synchronized(WarpReg::class.java) {
                    if ((!(isCurrent(g)) || isCancelled(g))) {
                        return false
                    }
                    committedGen = g
                    return true
                }
            }
            @JvmStatic fun cancel(g: Int): Boolean {
                synchronized(WarpReg::class.java) {
                    if ((!(isCurrent(g)) || (g == committedGen))) {
                        return false
                    }
                    cancelledGen = g
                    var p: Process? = proc
                    if ((p != null)) {
                        try {
                            (p)!!.destroy()
                        } catch (ignored: Throwable) {
                        }
                    }
                    return true
                }
            }
            @JvmStatic fun finish(g: Int) {
                synchronized(WarpReg::class.java) {
                    if (isCurrent(g)) {
                        activeGen = 0
                        proc = null
                    }
                }
            }
        }
    }
    /**
         * Round-by-round endpoint scan state (owner rule): the scan
         * keeps starting fresh engine rounds until an endpoint is
         * found or the user cancels — it never gives up after one
         * round. A round only counts when the engine itself selected
         * a data-plane-validated endpoint (parseEndpointLog) AND real
         * traffic through the engine SOCKS succeeded while that same
         * endpoint was active; the caller records that (endpoint,
         * measured ping) pair here. TCP-only candidates, endpoints
         * with no successful traffic, and failed probes (-1) are
         * rejected. The first healthy endpoint wins and the scan
         * stops there; no search for a lower ping (v2.77).
         * Pure state, JVM-tested; Android owns threads/processes.
         */
    class ScanSession {
        /** First healthy endpoint stops the scan (v2.77). */
        /** Legacy constant kept for callers; the manual scan is a
                 *  single engine session now, not app-side rounds. */
        /** Cap on that settle sampling, so finding an endpoint
                 *  stays short instead of scanning on and on. */
        /** Pause between probes inside a round (was 150ms; the
                 *  probe RTT itself is the real pacing). */
        /** Per-probe timeout: a candidate needing >1.2s for one
                 *  HTTPS request is not a low-ping endpoint; the next
                 *  probe/round retries, so a slow handshake is not lost,
                 *  it just cannot stall the whole scan (was 2.5s/5s). */
        /** Later rounds wait longer per probe: on a filtered/slow
                 *  network the engine may select a healthy endpoint whose
                 *  first HTTPS probe needs >1.2s; rejecting it forever
                 *  made the scan report "no healthy endpoint" (owner
                 *  screenshot). Escalation keeps early rounds fast for
                 *  low ping and later rounds able to prove a slow one. */
        private var deadlineMs: Long = 0L
        constructor() : this(TOTAL_BUDGET_MS) {
        }
        internal constructor(budgetMs: Long) {
            deadlineMs = ((System.nanoTime() / 1000000L) + Math.max((1).toLong(), budgetMs))
        }
        open fun deadlineMs(): Long {
            return deadlineMs
        }
        open fun remainingMs(): Long {
            return Math.max((0).toLong(), (deadlineMs - (System.nanoTime() / 1000000L)))
        }
        open fun deadlineReached(): Boolean {
            return (remainingMs() <= (0).toLong())
        }
        private @Volatile var cancelled: Boolean = false
        private var round: Int = 0
        private var firstCandidateRound: Int = -(1)
        private val samples: java.util.LinkedHashMap<String?, MutableList<Long?>?>? = java.util.LinkedHashMap<String?, MutableList<Long?>?>()
        open fun cancel() {
            cancelled = true
        }
        open fun isCancelled(): Boolean {
            return cancelled
        }
        open fun nextRound(): Int {
            synchronized(this) {
                return ++round
            }
        }
        open fun round(): Int {
            synchronized(this) {
                return round
            }
        }
        /** Record one really-connected endpoint + its measured
                 *  ping. Returns false (records nothing) for an empty
                 *  endpoint, a failed/absent ping, or after cancel. */
        open fun record(endpoint: String?, pingMs: Long): Boolean {
            synchronized(this) {
                if ((((cancelled || (endpoint == null)) || ((endpoint)!!.trim { it <= ' ' })!!.isEmpty()) || (pingMs <= (0).toLong()))) {
                    return false
                }
                var list: MutableList<Long?>? = (samples)!!.`get`((endpoint)!!.trim { it <= ' ' })
                if ((list == null)) {
                    list = ArrayList<Long?>()
                    (samples)!!.put((endpoint)!!.trim { it <= ' ' }, list)
                    if ((firstCandidateRound < 0)) {
                        firstCandidateRound = Math.max(1, round)
                    }
                }
                (list)!!.add(pingMs)
                // Cap samples per endpoint: an endless scan must not
                // accumulate unbounded samples (audit v2.45).
                __loop1@ while (((list)!!.size > 9)) {
                    (list)!!.removeAt(0)
                }
                return true
            }
        }
        open fun hasResult(): Boolean {
            synchronized(this) {
                return !((samples)!!.isEmpty())
            }
        }
        open fun candidateCount(): Int {
            synchronized(this) {
                return (samples)!!.size
            }
        }
        /** Enough at the first healthy endpoint (v2.77). */
        open fun enoughCandidates(roundNow: Int): Boolean {
            synchronized(this) {
                return (sampleCount() >= MAX_SAMPLES_PER_ROUND)
            }
        }
        open fun exhausted(): Boolean {
            synchronized(this) {
                return deadlineReached()
            }
        }
        open fun sampleCount(): Int {
            synchronized(this) {
                var n: Int = 0
                __loop2@ for (l in ((samples)!!.values)!!) {
                    n = (n + (l)!!.size)
                }
                return n
            }
        }
        /** First healthy endpoint recorded, or "" (v2.77: stop
                 *  there, never search for a lower ping). */
        open fun bestEndpoint(): String? {
            synchronized(this) {
                __loop3@ for (k in ((samples)!!.keys)!!) {
                    return k
                }
                return ""
            }
        }
        /** Measured ping of bestEndpoint(), or -1 when none. */
        open fun bestPingMs(): Long {
            synchronized(this) {
                var best: String? = bestEndpoint()
                if ((best)!!.isEmpty()) {
                    return Health.PING_FAILED
                }
                return Health.medianPingMs((samples)!!.`get`(best))
            }
        }
        companion object {
            const val MAX_SAMPLES_PER_ROUND: Int = 1
            const val MAX_ROUNDS: Int = 1
            const val TOTAL_BUDGET_MS: Long = 480000L
            const val SETTLE_MS: Long = (1000).toLong()
            const val PROBE_INTERVAL_MS: Long = (750).toLong()
            @JvmStatic fun probeTimeoutMs(psiphon: Boolean): Long {
                return probeTimeoutMs(psiphon, 1)
            }
            @JvmStatic fun probeTimeoutMs(psiphon: Boolean, round: Int): Long {
                var base: Long = ((if (psiphon) (2500).toLong() else (1200).toLong())).toLong()
                if ((round >= 5)) {
                    return (base * 4)
                }
                if ((round >= 3)) {
                    return (base * 2)
                }
                return base
            }
            /** One round's budget by engine scan mode; later rounds
                     *  get a little more time (slow/filtered networks), capped
                     *  so a dead round never hangs the scan forever. */
            @JvmStatic fun roundTimeoutMs(scanMode: String?, round: Int): Long {
                var base: Long = 0L
                // Per-round budget ONLY (audit v2.48): there is no
                // overall scan cap. A round that has not proven an
                // endpoint restarts fresh; rounds continue until a
                // healthy endpoint, user cancel, or definite engine
                // failure. Cancel is immediate and late results are
                // not recorded (scan-cancel token).
                when ((if ((scanMode == null)) "" else (scanMode)!!.lowercase(Locale.ROOT))) {
                    "turbo" -> {
                        base = (90000).toLong()
                    }
                    "thorough" -> {
                        base = (300000).toLong()
                    }
                    "verified" -> {
                        base = (420000).toLong()
                    }
                    "ironclad" -> {
                        base = (600000).toLong()
                    }
                    else -> {
                        base = (180000).toLong()
                    }
                }
                // balanced / unknown
                return base
            }
            /** Pause between failed rounds: grows, then caps, so an
                     *  endless scan on a dead network does not spin the radio
                     *  and battery at full rate. Cancel interrupts the pause. */
            @JvmStatic fun backoffMs(round: Int): Long {
                var r: Int = Math.max(1, round)
                return Math.min(200L, (50L shl Math.min((r - 1), 2)))
            }
        }
    }
    /** A saved/manual endpoint exists (peer, hop, or
         *  address+port). Preserved across network changes. */
    // Two-hop shapes: one hop set and the other empty made
    // the engine auto-scan for the missing hop on connect
    // (v2.57). Both hops must be fixed, else manual scan.
    /** PattNG scan gate (v2.77): no automatic scan on connect;
         *  without a pinned endpoint a manual scan is required. */
    open fun start(p: Profile?, nativeLibDir: String?, stateDir: File?, sink: AetherEngine.LogSink?) {
        start(null, p, nativeLibDir, stateDir, sink, true)
    }
    open fun start(context: Context?, p: Profile?, nativeLibDir: String?, stateDir: File?, sink: AetherEngine.LogSink?) {
        start(context, p, nativeLibDir, stateDir, sink, true)
    }
    /**
     * [claimSession] false is for short-lived measurement engines
     * (Aether ping): they must never take over the live session's
     * published ports/identity, never use the user's fixed listen
     * port, and their stop() must not disturb a live session.
     * Only the connect/scan engine claims the session.
     */
    open fun start(context: Context?, p: Profile?, nativeLibDir: String?, stateDir: File?, sink: AetherEngine.LogSink?, claimSession: Boolean) {
        synchronized(this) {
            if (!stop()) {
                throw IllegalStateException("previous Aether engine stop unconfirmed; refusing concurrent start")
            }
            if (claimSession && sessionOwner != null && sessionOwner != this) {
                throw IllegalStateException("another Aether session owns the engine; refusing concurrent start")
            }
            if (needsManualScan(p)) {
                throw IllegalStateException("No endpoint saved: run the manual endpoint scan first")
            }
            if (!(available(nativeLibDir))) {
                throw IllegalStateException("Aether engine unavailable on this CPU (no upstream x86 build)")
            }
            (stateDir)!!.mkdirs()
            var tactics: String? = (p)!!.paramAny("psiphon_tactics", "psiphonTactics", "psiphon_config")
            var tacticsMode: String = (((p)!!.paramAny("psiphon_tactics_mode", "tactics_mode"))!!.trim { it <= ' ' })!!.lowercase(java.util.Locale.ROOT)
            if (((((!((tacticsMode)!!.isEmpty()) && !((tacticsMode)!!.equals("automatic"))) && !((tacticsMode)!!.equals("auto"))) && !((tacticsMode)!!.equals("off"))) && !((tacticsMode)!!.equals("on")))) {
                throw IllegalArgumentException("bad psiphon tactics mode")
            }
            if ((tacticsMode)!!.equals("off")) {
                tactics = ""
            }
            if (((((tactics)!!.trim { it <= ' ' })!!.toByteArray(java.nio.charset.StandardCharsets.UTF_8))!!.size > (256 * 1024))) {
                throw IllegalArgumentException("psiphon tactics too large")
            }
            var tacticsFile: File? = File(stateDir, "psiphon-tactics.json")
            if (!(((tactics)!!.trim { it <= ' ' })!!.isEmpty())) {
                // Real tactics (v2.78): invalid JSON is an explicit
                // error here, never a silent engine-side failure.
                try {
                    var tj: Any? = MiniJson.parse((tactics)!!.trim { it <= ' ' })
                    if (!((tj is MutableMap<*, *>))) {
                        throw IllegalArgumentException("psiphon tactics must be a JSON object")
                    }
                } catch (iae: IllegalArgumentException) {
                    throw (iae)!!
                } catch (e: Exception) {
                    throw IllegalArgumentException("psiphon tactics is not valid JSON")
                }
                var tb: ByteArray? = ((tactics)!!.trim { it <= ' ' })!!.toByteArray(java.nio.charset.StandardCharsets.UTF_8)
                if (((tb)!!.size > (256 * 1024))) {
                    throw IllegalArgumentException("psiphon tactics too large")
                }
                var tmp: File? = File(stateDir, "psiphon-tactics.json.tmp")
                (tmp)!!.delete()
                val fos: java.io.FileOutputStream? = java.io.FileOutputStream(tmp)
                var __ex4: Throwable? = null
                try {
                    (tmp)!!.setReadable(false, false)
                    (tmp)!!.setReadable(true, true)
                    (tmp)!!.setWritable(false, false)
                    (tmp)!!.setWritable(true, true)
                    (fos)!!.write((tb)!!)
                    ((fos)!!.getFD())!!.sync()
                } catch (__t: Throwable) { __ex4 = __t; throw __t } finally {
                    try { fos?.close() } catch (__ce: Throwable) { if (__ex4 == null) throw __ce else __ex4!!.addSuppressed(__ce) }
                }
                if (!((tmp)!!.renameTo(tacticsFile))) {
                    (tmp)!!.delete()
                    throw IllegalStateException("tactics write failed")
                }
                this.tacticsFile = tacticsFile
            } else {
                (tacticsFile)!!.delete()
            }
            // Editor WARP keys really apply to the engine identity
            // before launch; an invalid key or a missing registered
            // identity is a clear error, never silently ignored and
            // never logged with key material (audit v2.47).
            var keyErr: String? = applyWarpKeys(stateDir, p)
            if (!((keyErr)!!.isEmpty())) {
                throw IllegalStateException(((("WARP key not applied: " + keyErr) + " (register WARP keys first, or clear the") + " editor key fields)"))
            }
            // Refuse to start over a squatter/orphan listener: its
            // SOCKS would otherwise pass waitSocks/probe and claim
            // Connected with the wrong exit (audit v2.33).
            var avoid: MutableSet<Int?>? = java.util.HashSet<Int?>(avoidPorts)
            // A parallel engine (ping beside a live session) must
            // never allocate the live session's binds.
            if (sessionSocksPort > 0) (avoid)!!.add(sessionSocksPort)
            if (sessionPsiphonPort > 0) (avoid)!!.add(sessionPsiphonPort)
            var newSocks: Int = resolveSessionPort(
                if (claimSession) preferredSocksPort else 0, avoid)
            if ((newSocks < 0)) {
                throw IllegalStateException((("Aether listen port " + preferredSocksPort) + " is not free; choose another port or 0"))
            }
            if ((newSocks > 0)) {
                (avoid)!!.add(newSocks)
            }
            var newPsiphon: Int = (if (needsPsiphonBind(p)) allocateSessionPort(avoid) else 0)
            if (newPsiphon > 0) (avoid)!!.add(newPsiphon)
            if (((newSocks <= 0) || (needsPsiphonBind(p) && (newPsiphon <= 0)))) {
                throw IllegalStateException("no free engine session port")
            }
            __loop5@ for (port in (intArrayOf(newSocks, newPsiphon).filter { it > 0 }.toIntArray())) {
                val probe: Socket? = Socket()
                try {
                    var __ex6: Throwable? = null
                    try {
                        (probe)!!.connect(InetSocketAddress("127.0.0.1", port), 300)
                        throw IllegalStateException((("engine port " + port) + " already in use"))
                    } catch (__t: Throwable) { __ex6 = __t; throw __t } finally {
                        try { probe?.close() } catch (__ce: Throwable) { if (__ex6 == null) throw __ce else __ex6!!.addSuppressed(__ce) }
                    }
                } catch (free: java.io.IOException) {
                }
            }
            /* expected */
            mySocksPort = newSocks
            myPsiphonPort = newPsiphon
            synchronized(SESSION_LOCK) {
                if (claimSession &&
                    (sessionOwner == null || sessionOwner == this)) {
                    sessionOwner = this
                    sessionSocksPort = newSocks
                    sessionPsiphonPort = newPsiphon
                    sessionProfileId = (p)!!.id ?: ""
                    sessionProfileKey = profileSessionKey(p)
                }
            }
            var args: MutableList<String?>? = null
            var pb: ProcessBuilder? = null
            try {
                args = buildArgs(context, p, nativeLibDir, (stateDir)!!.getAbsolutePath(), newSocks, newPsiphon)
                pb = ProcessBuilder(args)
            } catch (e: RuntimeException) {
                clearSessionPortsOwned()
                throw (e)!!
            }
            (pb)!!.directory(stateDir)
            (pb)!!.redirectErrorStream(true)
            ((pb)!!.environment())!!.clear()
            ((pb)!!.environment())!!.put("PATH", "/system/bin:/bin")
            ((pb)!!.environment())!!.put("HOME", (stateDir)!!.getAbsolutePath())
            ((pb)!!.environment())!!.put("AETHER_CONFIG", File(stateDir, "config").getAbsolutePath())
            ((pb)!!.environment())!!.put("SSL_CERT_DIR", "/system/etc/security/cacerts:/apex/com.android.conscrypt/cacerts")
            var upstreamEnv: String? = (p)!!.`param`("upstream")
            if (!((upstreamEnv ?: "").trim { it <= ' ' }).isEmpty()) {
                ((pb)!!.environment())!!.put("AETHER_UPSTREAM", (upstreamEnv)!!.trim { it <= ' ' })
            }
            // v3.04 wiring (Ali regression fix): no BindShim for
            // Aether; engine binds real loopback TCP itself.
            myUnixDir = null
            val gen: Long = ++generation
            // Fresh log tail per start (fix2): a stale tail
            // from a previous session must never be reported
            // as this attempt's engine error, and an empty
            // tail must mean this engine really said nothing.
            synchronized((lastLines)!!) { (lastLines)!!.clear() }
            // R3-19: ready word never carries across sessions.
            psiphonReadySeen = false
            currentProfile = p
            engineStartedAtMs = System.nanoTime() / 1000000L
            try {
                process = (pb)!!.start()
            } catch (e: Exception) {
                clearSessionPortsOwned()
                if ((e is RuntimeException)) {
                    throw (((e) as RuntimeException?))!!
                }
                throw IllegalStateException("engine start failed", e)
            }
            val proc: Process? = process
            running = true
            logThread = Thread({ run __lam7@{
                val r: BufferedReader? = BufferedReader(InputStreamReader((proc)!!.getInputStream()))
                try {
                    var __ex8: Throwable? = null
                    try {
                        var line: String? = null
                        __loop9@ while (((run { line = Health.readBoundedLine(r, 4096); line }) != null)) {
                            var clean: String? = Health.redact(line)
                            // R3-19: Psiphon ready word.
                            if ((clean ?: "").contains("psiphon is ready", true)) psiphonReadySeen = true
                            synchronized((lastLines)!!) {
                                (lastLines)!!.addLast(clean)
                                __loop10@ while (((lastLines)!!.size > 20)) {
                                    (lastLines)!!.pollFirst()
                                }
                            }
                            if (((gen == generation) && (sink != null))) {
                                // fix7 N2: a throwing sink must
                                // not kill the stdout drain
                                // (the engine would block on a
                                // full pipe); isolate per line,
                                // like Hysteria1Engine.
                                try {
                                    (sink)!!.log(clean)
                                } catch (ignored: Throwable) {
                                }
                            }
                        }
                    } catch (__t: Throwable) { __ex8 = __t; throw __t } finally {
                        try { r?.close() } catch (__ce: Throwable) { if (__ex8 == null) throw __ce else __ex8!!.addSuppressed(__ce) }
                    }
                } catch (ignored: Exception) {
                }
                if ((gen == generation)) {
                    running = false
                }
            } }, "aether-log")
            (logThread)!!.setDaemon(true)
            (logThread)!!.start()
        }
    }
    /** Wait until the engine SOCKS accepts TCP (scan/handshake may take a while).
         *  Generation-cancelled: stop()/start() bump generation, so a
         *  wait from a stopped session returns at once instead of
         *  succeeding against the NEXT session's listener (same port)
         *  and resurrecting the old session (start-after-stop). */
    open fun socketPathForPort(port: Int): String {
        var dir: File? = myUnixDir
        if (dir == null || port <= 0) return ""
        if (port != mySocksPort && port != myPsiphonPort) return ""
        return BindShim.tcpSocketPath(dir, port)
    }
    open fun unixDirPath(): String = myUnixDir?.absolutePath ?: ""
    open fun exitSocketPathFor(p: Profile?): String =
        socketPathForPort(exitPortFor(p))
    open fun waitSocks(timeoutMs: Long): Boolean {
        return ((mySocksPort > 0) && waitSocks(mySocksPort, timeoutMs))
    }
    /** This engine instance's own SOCKS bind (0 = not started). */
    open fun mySocksPortValue(): Int = mySocksPort
    /** Exit bind of THIS engine for [p]'s shape: tor_pt
     *  exits on the Tor bind, Psiphon shapes on the Psiphon
     *  bind, otherwise the main SOCKS bind. -1 not started.
     *  Manual scan measures the main bind only. */
    open fun exitPortFor(p: Profile?): Int {
        if (p != null && !(p)!!.manualScan && needsPsiphonBind(p)) {
            return if (myPsiphonPort > 0) myPsiphonPort else -1
        }
        return if (mySocksPort > 0) mySocksPort else -1
    }
    open fun waitSocks(port: Int, timeoutMs: Long): Boolean {
        val gen: Long = generation
        val proc: Process? = process
        // v3.04 wiring: dial the real loopback TCP listener.
        if (port <= 0) return false
        // R3-16: timeout==0 fails at once; only a negative
        // timeout means no cap. No overall connect budget.
        if (timeoutMs == (0).toLong()) return false
        var deadline: Long = (if ((timeoutMs < (0).toLong())) java.lang.Long.MAX_VALUE else ((System.nanoTime() / 1000000L) + timeoutMs))
        while (((System.nanoTime() / 1000000L) < deadline)) {
            if (((gen != generation) || !(isRunning(proc)))) {
                return false
            }
            try {
                var remainMs: Long = deadline -
                    (System.nanoTime() / 1000000L)
                if (remainMs <= 0L) return false
                var sockTimeout: Int =
                    Math.min(400L, remainMs).toInt().coerceAtLeast(1)
                Socket().use { conn ->
                    conn.connect(InetSocketAddress("127.0.0.1", port), sockTimeout)
                    conn.soTimeout = sockTimeout
                    conn.getOutputStream().write(byteArrayOf((5).toByte(), (1).toByte(), (0).toByte()))
                    conn.getOutputStream().flush()
                    var b0: Int = conn.getInputStream().read()
                    var b1: Int = conn.getInputStream().read()
                    if (!(isSocks5NoAuth(b0, b1))) {
                        Thread.sleep((25).toLong())
                        return@use
                    }
                    // Our own process (this generation's) must
                    // still be alive after, and no stop/start
                    // may have landed while connecting.
                    var ok: Boolean = ((gen == generation) && isRunning(proc))
                    // R3-19: when the dialled listener is the
                    // Psiphon bind (chain/only shapes), the
                    // greeting alone is not readiness; the
                    // engine ready word is required too.
                    // Reverse/manual-scan/no-Psiphon never wait.
                    if (ok && port == myPsiphonPort &&
                        readyNeedsWord(currentProfile) &&
                        !psiphonReadySeen) {
                        Thread.sleep((25).toLong())
                        return@use
                    }
                    if (ok) {
                        rememberTree(proc)
                    }
                    return ok
                }
            } catch (e: Exception) {
                if ((gen != generation)) {
                    return false
                }
                // Short poll: a 500ms poll added up to half a second
                // of dead time to every connect after SOCKS was up.
                try {
                    Thread.sleep((25).toLong())
                } catch (ie: InterruptedException) {
                    (Thread.currentThread())!!.interrupt()
                    return false
                }
            }
        }
        return false
    }
    private fun isRunning(proc: Process?): Boolean {
        if ((proc == null)) {
            return false
        }
        try {
            (proc)!!.exitValue()
            return false
        } catch (e: IllegalThreadStateException) {
            return true
        }
    }
    /** Real-traffic probe targets, rotated per attempt so one
         *  blocked host cannot fail an otherwise working tunnel. */
    /**
         * One real traffic probe through the engine SOCKS: a full
         * HTTPS request to the internet, timed alone (never including
         * earlier failed attempts), rounded up to whole ms so the
         * reported ping is never below the time that elapsed.
         * Returns measured ms (> 0) or exactly -1 on any failure.
         */
    /** In-flight probe connection, disconnected by stop() so a
         *  cancel lands immediately instead of after the probe
         *  timeout (owner: cancel must really cut probes now).
         *  Generation-tagged so a stale probe can neither clear nor
         *  be mistaken for the next session's probe. */
    private @Volatile var activeProbe: Health.SocketHolder? = null
    private @Volatile var activeProbeGen: Long = (-(1)).toLong()
    open fun probeSocksOnce(port: Int, timeoutMs: Int, attempt: Int): Long {
        val gen: Long = generation
        var ms: Long = probeUrlOnce(port, timeoutMs, (PROBE_URLS)!![(Math.abs(attempt) % (PROBE_URLS)!!.size)], this, gen)
        // A stop/start during the probe invalidates its result:
        // it may have ridden the next session's engine.
        if ((((gen == generation) && (ms > (0).toLong())) && (process != null))) {
            // Scan path uses probe-once: remember the child tree
            // here too or stop() cannot reap an orphan (v2.48).
            rememberTree(process)
        }
        return (if ((gen == generation)) ms else Health.PING_FAILED)
    }
    /** probeSocksOnce with an explicit target; production always
         *  uses the HTTPS PROBE_URLS above. */
    // Domain-form SOCKS (audit v2.49): java.net.Proxy
    // resolved the probe hostname locally, leaking DNS
    // outside the tunnel on every engine probe.
    /**
         * Real traffic probe through the engine SOCKS, retried until the
         * tunnel actually carries traffic. The SOCKS listener can accept
         * TCP long before registration/scan/handshake finish, so a TCP
         * accept alone must never count as connected. Returns ms or -1.
         * Generation-cancelled like waitSocks.
         */
    open fun probeSocks(port: Int, timeoutMs: Long): Long {
        val gen: Long = generation
        val proc: Process? = process
        // R3-16: zero fails at once (see waitSocks); only
        // negative means no cap.
        if (timeoutMs == (0).toLong()) return Health.PING_FAILED
        var deadline: Long = (if ((timeoutMs < (0).toLong())) java.lang.Long.MAX_VALUE else ((System.nanoTime() / 1000000L) + timeoutMs))
        __loop13@ while (((System.nanoTime() / 1000000L) < deadline)) {
            if (((gen != generation) || !(isRunning(proc)))) {
                return Health.PING_FAILED
            }
            var raceMs: Long = Math.min(4000L,
                deadline - (System.nanoTime() / 1000000L))
            if (raceMs <= 0L) return Health.PING_FAILED
            var ms: Long = probeSocksRace(port, raceMs.toInt(), gen)
            if ((gen != generation)) {
                return Health.PING_FAILED
            }
            if ((ms > (0).toLong())) {
                rememberTree(proc)
                return ms
            }
            try {
                // fix2 (th): do not hammer a handshaking
                // MASQUE tunnel with 4-target probe races
                // every 50ms.
                Thread.sleep((500).toLong())
            } catch (ie: InterruptedException) {
                (Thread.currentThread())!!.interrupt()
                return Health.PING_FAILED
            }
        }
        return Health.PING_FAILED
    }
    /** All probe targets at once; first real answer wins and the
         *  rest are abandoned (bounded by their own timeout). */
    internal open fun probeSocksRace(port: Int, timeoutMs: Int, gen: Long): Long {
        val winner: java.util.concurrent.atomic.AtomicLong? = java.util.concurrent.atomic.AtomicLong(-(1))
        val done: java.util.concurrent.CountDownLatch? = java.util.concurrent.CountDownLatch((PROBE_URLS)!!.size)
        __loop14@ for (url in (PROBE_URLS)!!) {
            var t: Thread? = Thread({ run __lam15@{
                try {
                    var ms: Long = probeUrlOnce(port, timeoutMs, url, this, gen)
                    if ((ms > (0).toLong())) {
                        (winner)!!.compareAndSet(-(1), ms)
                    }
                } finally {
                    (done)!!.countDown()
                }
            } }, "aether-probe-race")
            (t)!!.setDaemon(true)
            (t)!!.start()
        }
        var until: Long = ((System.nanoTime() / 1000000L) + timeoutMs)
        __loop16@ while (((((winner)!!.`get`() < (0).toLong()) && ((done)!!.getCount() > 0)) && ((System.nanoTime() / 1000000L) < until))) {
            if ((gen != generation)) {
                return Health.PING_FAILED
            }
            try {
                Thread.sleep((5).toLong())
            } catch (ie: InterruptedException) {
                (Thread.currentThread())!!.interrupt()
                return Health.PING_FAILED
            }
        }
        return (if ((gen == generation)) (winner)!!.`get`() else Health.PING_FAILED)
    }
    /** Process.waitFor(timeout) is API 26+; minSdk is 24. */
    // ------------------------------------------------ process-tree kill
    // The engine spawns libpsiphon.so as a CHILD process. Killing
    // only the engine orphaned Psiphon, which kept proxying on
    // 1821 after disconnect and squatted the port for the next
    // session. ProcessHandle/descendants() is API 26+ (and absent
    // on Android), so the tree is read from /proc (API24-safe):
    // snapshot descendants BEFORE killing the parent (afterwards
    // they reparent to init and are unfindable), SIGTERM the
    // tree, then SIGKILL survivors, then a background reaper
    // force-kills (not just SIGTERM) until the tree is gone.
    // Every pid is paired with its /proc starttime so a reused
    // pid is never killed by mistake.
    /** Last known {pid,starttime} descendants, refreshed while the
         *  engine is proven up, so stop() can still kill the tree if
         *  the parent died on its own just before. */
    private @Volatile var knownTree: MutableList<LongArray?>? = ArrayList<LongArray?>()
    /** Refresh the known child tree (health monitor calls this
         *  periodically so a late-spawned Psiphon child is never
         *  orphaned by an engine death between probes, v2.78). */
    private @Volatile var lastTreeMs8: Long = 0L
    open fun refreshTreeSnapshot() {
        // batch8-perf5: full /proc scan at most every 30s, not
        // every health tick (screen-off battery).
        var now8: Long = System.nanoTime() / 1000000L
        if ((now8 - lastTreeMs8) < 30000L) return
        lastTreeMs8 = now8
        rememberTree(process)
    }
    private fun rememberTree(proc: Process?) {
        try {
            var pid: Int = pidOf(proc)
            if ((pid > 0)) {
                var tree: MutableList<LongArray?>? = treeSnapshot(pid)
                if (!((tree)!!.isEmpty())) {
                    knownTree = tree
                }
            }
        } catch (ignored: Exception) {
        }
    }
    // Process.pid() is API 26+ on Android (reflection keeps
    // minSdk 24 compiling); the pid field is the API24/25
    // fallback. Field-only reflection is blocked on modular
    // JVMs, which silently emptied the tree snapshot.
    /** Parse one /proc/<pid>/stat line to {pid, ppid, starttime},
         *  or null. comm may contain spaces/parens: fields after the
         *  LAST ')' are state(3) ppid(4) ... starttime(22). */
    /** All descendants of root (BFS, deepest last) from a
         *  pid->ppid map. Pure, JVM-tested. */
    /** {pid,starttime} for root's descendants right now, via /proc. */
    /* raced exit / no perm */
    /** True only if pid still is the same process (starttime match)
         *  and not a zombie. */
    /** Signal one pid, API24-safe: Os.kill (API21+, reflection so
         *  the JVM build compiles), else the system kill applet. */
    // Deepest first (BFS order reversed): children die before
    // parents can respawn/reparent them.
    // destroyForcibly is API26+ via reflection so minSdk 24
    // still compiles; API24/25 fall back to Os.kill SIGKILL.
    /** Real check: no listener holds 127.0.0.1:port now. A bind
         *  probe (SO_REUSEADDR) distinguishes a live listener from
         *  TIME_WAIT remnants of the just-stopped engine, which a
         *  connect probe cannot and which must not block restart. */
    /** Bounded wait until every port is really free (polled with
         *  real bind checks, never a fixed sleep alone). Returns
         *  true when all ports are free before the deadline. */
    private fun clearSessionPortsOwned() {
        clearSessionClaimOwned()
        mySocksPort = 0
        myPsiphonPort = 0
    }
    /** Drop the published session only if THIS engine owns it;
     *  a measurement engine's stop() leaves a live session's
     *  ports and profile identity untouched. */
    private fun clearSessionClaimOwned() {
        synchronized(SESSION_LOCK) {
            if (ownsSession(sessionOwner, this)) {
                sessionSocksPort = 0
                sessionPsiphonPort = 0
                sessionOwner = null
                sessionProfileId = ""
                sessionProfileKey = ""
            }
        }
    }
    /** fix6 M4 + fix7 N9: cleanup that may run ONLY after
     *  death is confirmed (root exited AND child tree
     *  gone), or when no process/tree was ever tracked.
     *  Caller holds synchronized(this) (stop, or the
     *  reaper's final cleanup). BEFORE unlinking anything,
     *  each of this engine's tcp-<port>.sock listeners is
     *  probed (connect): a listener that still accepts is
     *  an unknown live child (e.g. double-forked out of
     *  the tracked tree) -- unlinking its socket would
     *  silently orphan it while waitPortsFree then passed
     *  on the missing file (the old check was neutralized
     *  by unlinking first). On a live probe NOTHING is
     *  unlinked or dropped: handle/claim/ports/dir/tactics
     *  stay retained, false is returned, and stop()/the
     *  reaper retry. Only after every probe is refused
     *  (stale file / confirmed free) are socket files
     *  unlinked, tactics deleted, ports verified free,
     *  and handle/claim/ports dropped; returns true. */
    @Synchronized
    private fun cleanupAfterConfirmedDeath(): Boolean {
        // Orphan child may still hold a port even with no
        // known tree: probe before unlink, never claim
        // clean blind.
        val ownDir: File? = myUnixDir
        val sessionPorts: IntArray? =
            intArrayOf(mySocksPort, myPsiphonPort)
        if (ownDir != null) {
            for (port in intArrayOf(
                    mySocksPort, myPsiphonPort)) {
                if (port <= 0) continue
                val tcpPath = BindShim.tcpSocketPath(
                    ownDir, port)
                if (!File(tcpPath).exists()) continue
                // Probe, brief wait, probe again: a
                // listener in the act of closing gets one
                // chance to refuse before we retain.
                var live = UnixSocket.accepts(tcpPath, 250)
                if (live) {
                    try {
                        Thread.sleep(200)
                    } catch (ie: InterruptedException) {
                        (Thread.currentThread())!!.interrupt()
                    }
                    live = UnixSocket.accepts(tcpPath, 250)
                }
                if (live) {
                    synchronized((lastLines)!!) {
                        (lastLines)!!.addLast(
                            "aether-stop-unconfirmed: unix " +
                                "listener still accepts on " +
                                "port " + port + " with no " +
                                "tracked process; socket/" +
                                "claim/ports retained")
                    }
                    return false
                }
            }
        }
        if (ownDir != null) {
            for (port in intArrayOf(
                    mySocksPort, myPsiphonPort)) {
                if (port > 0) {
                    try {
                        File(BindShim.tcpSocketPath(ownDir, port))
                            .delete()
                    } catch (ignored: Exception) {}
                    try {
                        File(BindShim.udpSocketPath(ownDir, port))
                            .delete()
                    } catch (ignored: Exception) {}
                }
            }
        }
        val tf: File? = tacticsFile
        tacticsFile = null
        if (tf != null) {
            try { tf.delete() } catch (ignored: Exception) {}
        }
        if (!(waitPortsFree(sessionPorts, (3000).toLong()))) {
            synchronized((lastLines)!!) {
                (lastLines)!!.addLast(
                    "engine port still busy after stop")
            }
        }
        process = null
        running = false
        knownTree = ArrayList<LongArray?>()
        clearSessionClaimOwned()
        mySocksPort = 0
        myPsiphonPort = 0
        myUnixDir = null
        return true
    }
    /** Stop the engine. fix7 N3 contract: true only on
     *  confirmed death (root+tree gone, no Unix listener
     *  still accepting); false retains handle/claim/ports. */
    open fun stop(): Boolean {
        synchronized(this) {
            generation++
            running = false
            var probe: Health.SocketHolder? = activeProbe
            if ((probe != null)) {
                (probe)!!.close()
                activeProbe = null
                activeProbeGen = (-(1)).toLong()
            }
            var probeConn: java.io.Closeable? = activeProbeConn
            if ((probeConn != null)) {
                try { (probeConn)!!.close() } catch (ignored: Exception) {}
                activeProbeConn = null
            }
            BindShim.cleanSockets(myUnixDir)
            val sessionPorts: IntArray? = enginePorts(mySocksPort, myPsiphonPort)
            if ((tacticsFile != null)) {
                (tacticsFile)!!.delete()
                tacticsFile = null
            }
            val proc: Process? = process
            process = null
            // Snapshot the Psiphon child tree BEFORE the parent dies
            // and the children reparent beyond finding; merge the
            // last remembered tree in case the parent already died.
            var tree: MutableList<LongArray?>? = ArrayList<LongArray?>()
            if ((proc != null)) {
                var pid: Int = pidOf(proc)
                if ((pid > 0)) {
                    (tree)!!.addAll((treeSnapshot(pid))!!)
                }
            }
            __loop17@ for (e in (knownTree)!!) {
                var dup: Boolean = false
                __loop18@ for (t in (tree)!!) {
                    if (((t)!![0] == (e)!![0])) {
                        dup = true
                        break@__loop18
                    }
                }
                if (!(dup)) {
                    (tree)!!.add(e)
                }
            }
            knownTree = ArrayList<LongArray?>()
            if (((proc == null) && (tree)!!.isEmpty())) {
                return cleanupAfterConfirmedDeath()
            }
            signalTree(tree, 15)
            // SIGTERM children first
            if ((proc != null)) {
                try {
                    (proc)!!.destroy()
                } catch (ignored: Exception) {
                }
            }
            var rootDead: Boolean = ((proc == null) || waitExit(proc, (600).toLong()))
            if (!(rootDead)) {
                forceKillProcess(proc)
                rootDead = waitExit(proc, (600).toLong())
            }
            // Children may ignore SIGTERM or outlive the parent:
            // SIGKILL whatever of the tree is still the same process.
            if (treeAlive(tree)) {
                signalTree(tree, 9)
                var deadline: Long = ((System.nanoTime() / 1000000L) + 600)
                __loop19@ while ((treeAlive(tree) && ((System.nanoTime() / 1000000L) < deadline))) {
                    try {
                        Thread.sleep((50).toLong())
                    } catch (ie: InterruptedException) {
                        (Thread.currentThread())!!.interrupt()
                        break@__loop19
                    }
                }
            }
            if ((!(rootDead) || treeAlive(tree))) {
                // Death unconfirmed: reap in background with FORCE
                // kill (the old reaper only repeated SIGTERM, so a
                // SIGTERM-deaf Psiphon proxied forever). Starttime
                // checks keep a reused pid safe; a fresh snapshot of
                // a still-living root catches children spawned late.
                val reapTree: MutableList<LongArray?>? = tree
                var reaper: Thread? = Thread({ run __lam20@{
                    var i____loop21: Int = 0
                    __loop21@ while ((i____loop21 < 60)) {
                        var rootAlive: Boolean = ((proc != null) && isRunning(proc))
                        if (rootAlive) {
                            var pid: Int = pidOf(proc)
                            if ((pid > 0)) {
                                __loop22@ for (e in (treeSnapshot(pid))!!) {
                                    var dup: Boolean = false
                                    __loop23@ for (t in (reapTree)!!) {
                                        if (((t)!![0] == (e)!![0])) {
                                            dup = true
                                            break@__loop23
                                        }
                                    }
                                    if (!(dup)) {
                                        (reapTree)!!.add(e)
                                    }
                                }
                            }
                            forceKillProcess(proc)
                        }
                        signalTree(reapTree, 9)
                        if ((!(rootAlive) && !(treeAlive(reapTree)))) {
                            val done =
                                    cleanupAfterConfirmedDeath()
                            if (done) return@__lam20
                        }
                        try {
                            Thread.sleep((1000).toLong())
                        } catch (ie: InterruptedException) {
                            return@__lam20
                        }
                        i____loop21++
                    }
                } }, "engine-reaper")
                (reaper)!!.setDaemon(true)
                (reaper)!!.start()
            }
            // Restart/connect reuses these loopback ports at once:
            // verify with real bind checks that the listener is
            // actually gone before returning (bounded; a foreign
            // squatter is not waited on forever) (audit v2.47).
            // Result honoured (audit v2.52): a still-busy port is
            // logged, never silently claimed clean.
            if (!rootDead || treeAlive(tree)) {
                return false
            }
            return cleanupAfterConfirmedDeath()
        }
        // Unreachable today (every path above returns);
        // fail-closed if a future path falls through.
        return false
    }
    companion object {
        const val SOCKS_PORT: Int = 1819
        const val PSIPHON_SOCKS_PORT: Int = 1821
        private @Volatile var sessionSocksPort: Int = 0
        private @Volatile var sessionPsiphonPort: Int = 0
        private @Volatile var sessionOwner: Any? = null
        // Identity of the profile the live session was started
        // for. Aether ping may probe the live session ONLY when
        // it provably belongs to the profile being measured:
        // same stored id AND same effective-config key. A
        // transformed engine profile (exit-country/Psiphon
        // rewrite re-parses the link, dropping the id) therefore
        // never matches, and ping falls back to its own
        // serialized measurement engine instead of recording
        // another profile's value.
        private @Volatile var sessionProfileId: String = ""
        private @Volatile var sessionProfileKey: String = ""
        private val SESSION_LOCK: Any = Any()
        /** Serializes every Aether ping measurement (live-session
         *  probe and temp-engine runs) across all workers, so
         *  parallel batch workers can never run temp engines
         *  against each other or race a live-session probe. */
        @JvmField val PING_LOCK: Any = Any()
        /** R3-19: shapes whose exit listener is Psiphon itself
         *  need the engine ready word, not just a greeting.
         *  Reverse (Psiphon is only the carrier) and manual
         *  scan do not. */
        internal @JvmStatic fun readyNeedsWord(p: Profile?): Boolean {
            if (p == null || (p)!!.manualScan) return false
            val psi = Profile.canonicalPsiphonShape((p)!!.paramAny("psiphon", "psiphon_shape"))
            return psi in listOf("chain", "inside", "true", "1", "only")
        }
        /** R3-41: app log level (set by the service from
         *  settings before start); an explicit profile
         *  logLevel param is a manual override only. */
        @Volatile @JvmField var appLogLevel: String = "warning"
        @JvmStatic fun engineLogLevel(p: Profile?): String {
            val explicit = ((p)!!.paramAny("logLevel", "log_level") ?: "").trim().lowercase()
            val mapped = when (explicit.ifEmpty { appLogLevel.lowercase() }) {
                "debug" -> "debug"; "info" -> "info"
                "warning", "warn" -> "warn"; "error", "none" -> "error"
                else -> "info"
            }
            // Scan and the Psiphon ready word need info lines.
            return if ((p)!!.manualScan || readyNeedsWord(p)) {
                if (mapped in listOf("info", "debug")) mapped else "info"
            } else mapped
        }
        /** SHA-256 of the effective engine config (protocol,
         *  address, port, sorted params). Hash only: param
         *  values can carry key material and are never retained
         *  or logged in clear. */
        @JvmStatic fun profileSessionKey(p: Profile?): String {
            if (p == null) return ""
            var sb = StringBuilder()
            sb.append((p)!!.protocol ?: "").append('|')
                .append((p)!!.address ?: "").append('|')
                .append((p)!!.port).append('|')
                .append(((p)!!.credential ?: "").length).append(':')
                .append((p)!!.credential ?: "")
            var keys = ArrayList<String?>(((p)!!.params)!!.keys)
            keys.sortWith(compareBy<String?> { it ?: "" })
            for (k in keys) {
                sb.append('|').append(k ?: "").append('=')
                    .append(((p)!!.params)!![k] ?: "")
            }
            var digest = java.security.MessageDigest.getInstance("SHA-256")
                .digest(sb.toString().toByteArray(java.nio.charset.StandardCharsets.UTF_8))
            var hex = StringBuilder()
            for (b in digest) hex.append(String.format(Locale.ROOT, "%02x", b.toInt() and 0xff))
            return hex.toString()
        }
        /** Pure match rule, JVM-tested: non-empty id equality and
         *  config-key equality; anything unproven is no match. */
        internal @JvmStatic fun sessionMatches(
            liveId: String?, liveKey: String?,
            profileId: String?, profileKey: String?): Boolean {
            return !(profileId.isNullOrEmpty()) &&
                profileId == liveId &&
                !(profileKey.isNullOrEmpty()) &&
                profileKey == liveKey
        }
        /** Live-session exit port ONLY when the session provably
         *  belongs to [p]; -1 otherwise (measure with a temp
         *  engine, never through another profile's session). */
        @JvmStatic fun liveSessionPortFor(p: Profile?): Int {
            if (p == null) return -1
            synchronized(SESSION_LOCK) {
                if (sessionSocksPort <= 0) return -1
                if (!sessionMatches(sessionProfileId, sessionProfileKey,
                        (p)!!.id, profileSessionKey(p))) return -1
                if (!(p)!!.manualScan && needsPsiphonBind(p)) {
                    return if (sessionPsiphonPort > 0) sessionPsiphonPort else -1
                }
                return sessionSocksPort
            }
        }
        /** Edge TCP port for Aether TCPing: every Cloudflare edge
         *  answers TCP on 443 whatever port the tunnel uses, so
         *  TCPing measures edge reachability of the pinned
         *  endpoint host, not the tunnel (reference behavior). */
        const val EDGE_TCP_PORT: Int = 443
        /** Host part of an endpoint value ("1.2.3.4:8443",
         *  "[2001:db8::1]:443", bare host/IP), or null when the
         *  value is not a dialable host. Pure, JVM-tested. */
        internal @JvmStatic fun endpointHost(value: String?): String? {
            var v = (value ?: "").trim()
            if (v.isEmpty() || v.startsWith("-")) return null
            var host: String
            if (v.startsWith("[")) {
                var close = v.indexOf(']')
                if (close < 2) return null
                host = v.substring(1, close)
                var rest = v.substring(close + 1)
                if (rest.isNotEmpty() &&
                    !rest.matches(Regex(":[0-9]{1,5}"))) return null
            } else {
                var colon = v.lastIndexOf(':')
                host = if (colon > 0 && v.indexOf(':') == colon &&
                    v.substring(colon + 1).matches(Regex("[0-9]{1,5}")))
                    v.substring(0, colon) else v
            }
            if (host.isEmpty() || host.length > 255) return null
            if (host.any { it <= ' ' || it.code == 0x7f ||
                    "@/?#\\^`{|}<>\"'".indexOf(it) >= 0 }) return null
            return host
        }
        /** Endpoint host Aether TCPing probes: the outer hop for
         *  two-hop shapes, else the pinned peer/endpoint, else
         *  the profile address. Null = scanner profile with
         *  nothing pinned to probe (TCPing N/A, never a fake -1
         *  from probing some other host). Pure, JVM-tested. */
        @JvmStatic fun tcpProbeHost(p: Profile?): String? {
            if (p == null || !"aether".equals((p)!!.protocol)) return null
            var proto = normalizeProtocol((p)!!.`param`("protocol"))
            if (AetherEditor.twoHops(proto) || AetherEditor.scanOuterOnly(proto)) {
                // Two-hop: only the outer hop may be probed. No
                // outer hop = N/A; never fall through to the inner
                // peer/address (direct probe of the inner endpoint).
                return endpointHost((p)!!.paramAny(
                    "outer_hop", "outerHop", "wiw_outer", "mim_outer", "gool_outer"))
            }
            var peer = endpointHost((p)!!.paramAny("peer", "endpoint"))
            if (peer != null) return peer
            var addr = endpointHost((p)!!.address)
            if (addr != null && (p)!!.port in 1..65535) return addr
            return null
        }
        /** ASCII substring scan over binary bytes. Pure. */
        internal @JvmStatic fun containsAscii(
            data: ByteArray, needle: String): Boolean {
            var n = needle.toByteArray(java.nio.charset.StandardCharsets.US_ASCII)
            if (n.isEmpty() || data.size < n.size) return false
            outer@ for (i in 0..data.size - n.size) {
                for (j in n.indices) {
                    if (data[i + j] != n[j]) continue@outer
                }
                return true
            }
            return false
        }
        internal @JvmStatic fun ownsSession(owner: Any?, self: Any?): Boolean {
            return ((owner != null) && (owner == self))
        }
        @JvmStatic fun sessionSocksPort(): Int {
            return sessionSocksPort
        }
        @Volatile @JvmField var avoidPorts: MutableSet<Int?>? = java.util.Collections.emptySet()
        @Volatile @JvmField var preferredSocksPort: Int = 0
        @JvmStatic fun resolveSessionPort(preferred: Int, avoid: MutableSet<Int?>?): Int {
            if ((preferred == 0)) {
                return allocateSessionPort(avoid)
            }
            if (((((preferred < 1024) || (preferred > 65535)) || ((avoid != null) && (avoid)!!.contains(preferred))) || !(portFree(preferred)))) {
                return -(1)
            }
            return preferred
        }
        @JvmStatic fun scanModeOf(p: Profile?): String? {
            var m: String = (if ((p == null)) "" else (((p)!!.paramAny("scan", "scanMode"))!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT))
            __loop24@ for (v in (AetherEditor.SCAN_MODES)!!) {
                if ((v)!!.equals(m)) {
                    return m
                }
            }
            return "turbo"
        }
        @JvmStatic fun sessionPsiphonPort(): Int {
            return sessionPsiphonPort
        }
        @JvmStatic fun allocateSessionPort(avoid: MutableSet<Int?>?): Int {
            var rnd: java.security.SecureRandom? = java.security.SecureRandom()
            var i____loop25: Int = 0
            __loop25@ while ((i____loop25 < 64)) {
                var port: Int = (32768 + (rnd)!!.nextInt(((60999 - 32768) + 1)))
                if (((((((port == SOCKS_PORT) || (port == PSIPHON_SOCKS_PORT)) || (port == 1820)) || (port == 10808)) || (port == 10809)) || (port == 10810))) {
                    i____loop25++
                    continue@__loop25
                }
                if (((avoid != null) && (avoid)!!.contains(port))) {
                    i____loop25++
                    continue@__loop25
                }
                if (portFree(port)) {
                    return port
                }
                i____loop25++
            }
            return 0
        }
        @JvmStatic fun socksPortFor(p: Profile?): Int {
            if ((p)!!.manualScan) {
                return (if ((sessionSocksPort > 0)) sessionSocksPort else -(1))
            }
            var psi: String? = Profile.canonicalPsiphonShape((p)!!.paramAny("psiphon", "psiphon_shape"))
            if (((((psi)!!.equals("chain") || (psi)!!.equals("inside")) || (psi)!!.equals("true")) || (psi)!!.equals("1"))) {
                return (if ((sessionPsiphonPort > 0)) sessionPsiphonPort else -(1))
            }
            return (if ((sessionSocksPort > 0)) sessionSocksPort else -(1))
        }
        @JvmStatic fun needsPsiphonBind(p: Profile?): Boolean {
            if (((p == null) || (p)!!.manualScan)) {
                return false
            }
            var psi: String? = Profile.canonicalPsiphonShape((p)!!.paramAny("psiphon", "psiphon_shape"))
            return ((((((psi)!!.equals("chain") || (psi)!!.equals("inside")) || (psi)!!.equals("reverse")) || (psi)!!.equals("only")) || (psi)!!.equals("true")) || (psi)!!.equals("1"))
        }
        @JvmStatic fun reverseCarrier(p: Profile?): Boolean {
            var psi: String? = Profile.canonicalPsiphonShape((p)!!.paramAny("psiphon", "psiphon_shape"))
            return (psi)!!.equals("reverse")
        }
        @JvmStatic fun normalizeRegion(v: String?): String? {
            if ((v == null)) {
                return ""
            }
            var t: String = ((v)!!.trim { it <= ' ' })!!.uppercase(Locale.ROOT)
            if (((((t)!!.isEmpty() || (t)!!.equals("AUTO")) || (t)!!.equals("ANY")) || (t)!!.equals("*"))) {
                return ""
            }
            if ((t)!!.equals("UK")) {
                return "GB"
            }
            // v2.92 audit: region=Sweden could never match measured SE.
            var byName: String? = ExitInfo.codeForName(v)
            if (!((byName)!!.isEmpty())) {
                return byName
            }
            return t
        }
        @JvmStatic fun isAutoRegion(v: String?): Boolean {
            return (((normalizeRegion(v))!!.isEmpty() && (v != null)) && !(((v)!!.trim { it <= ' ' })!!.isEmpty()))
        }
        @JvmStatic fun handshakePsiphon(p: Profile?): Boolean {
            var hv: String = ((p)!!.paramAny("handshake_via", "handshakeVia", "handshake-via"))!!.trim { it <= ' ' }
            // Row 24: pure auto/any/* = helper off (engine has no
            // auto value); it must not force h3/fragment/Psiphon
            // side effects. auto|url keeps only the url form.
            var bar: Int = (hv)!!.indexOf('|')
            var head: String = if (bar >= 0) (hv)!!.substring(0, bar) else hv
            if (!((hv)!!.isEmpty()) && !(isAutoRegion(head))) return true
            if ((bar >= 0) && !(((hv)!!.substring(bar + 1))!!.trim { it <= ' ' })!!.isEmpty()) return true
            if ((hv)!!.contains("://")) return true
            // handshake_region alone also enables it (batch5-5/6),
            // but a pure-auto region is helper-off like hv auto.
            var hr: String = ((p)!!.paramAny("handshake_region", "handshakeRegion", "handshake-region"))!!.trim { it <= ' ' }
            return !((hr)!!.isEmpty()) && !(isAutoRegion(hr))
        }
        /** PattNG link protocol names -> engine names (root diagnosis
         *  A2): wg-over-masque is gool, masque-in-masque is mim; an
         *  unnormalized name silently fell back to plain MASQUE. */
        @JvmStatic fun normalizeProtocol(proto: String?): String? {
            var p: String = (if ((proto == null)) "" else ((proto)!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT))
            return when (p) {
                "wg-over-masque", "wireguard-over-masque" -> "gool"
                "masque-in-masque" -> "mim"
                "warp", "wireguard" -> "wg"
                "warp-in-warp" -> "gool-classic"
                else -> p
            }
        }
        internal @JvmStatic fun overMasque(proto: String?): Boolean {
            var p: String? = normalizeProtocol(proto)
            return ((((p)!!.equals("masque") || (p)!!.equals("mim")) || (p)!!.equals("gool")))
        }
        const val VERSION: String = "2.5.0"
        @JvmStatic fun isIdentityFile(name: String?): Boolean {
            if ((name == null)) {
                return false
            }
            var n: String = ((name)!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
            return ((n)!!.equals("config") || (n)!!.startsWith("config-") && !(n)!!.contains("lastconn") && !(n)!!.contains("backup") && !(n)!!.endsWith(".tmp") || (n)!!.endsWith(".toml"))
        }
        @JvmStatic fun transportOf(p: Profile?): String? {
            if ((p == null)) {
                return ""
            }
            var t: String = (((p)!!.paramAny("transport", "httpVersion", "http_version"))!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
            if ((((t)!!.equals("h2") || (t)!!.equals("http2")) || (t)!!.equals("http/2"))) {
                return "h2"
            }
            if ((((t)!!.equals("h3") || (t)!!.equals("http3")) || (t)!!.equals("http/3"))) {
                return "h3"
            }
            if (!((t)!!.isEmpty())) {
                return ""
            }
            if (truthy((p)!!.`param`("h2"))) {
                return "h2"
            }
            if (truthy((p)!!.`param`("h3"))) {
                return "h3"
            }
            return ""
        }
        @JvmStatic fun warpKeyError(priv: String?, pub: String?): String? {
            var pr: String = (if ((priv == null)) "" else (priv)!!.trim { it <= ' ' })
            var pu: String = (if ((pub == null)) "" else (pub)!!.trim { it <= ' ' })
            var privWg: Boolean = Profile.validWgKey(pr)
            var pubWg: Boolean = Profile.validWgKey(pu)
            if (((!((pr)!!.isEmpty()) && !(privWg)) && !(isMasquePrivateKey(pr)))) {
                return "warp-private-key"
            }
            if (((!((pu)!!.isEmpty()) && !(pubWg)) && !(isMasquePublicKey(pu)))) {
                return "warp-public-key"
            }
            if ((((privWg && !((pu)!!.isEmpty())) && !(pubWg)) || ((pubWg && !((pr)!!.isEmpty())) && !(privWg)))) {
                return "warp-key-pair"
            }
            if ((privWg && pubWg)) {
                var derived: String? = (X25519.fromPrivate(B64.decodeCanonical(pr)))!!.publicKeyB64()!!
                if (!((derived)!!.equals(pu))) {
                    return "warp-key-pair"
                }
            }
            return ""
        }
        internal @JvmStatic fun isMasquePrivateKey(v: String?): Boolean {
            if (((v)!!.contains("-----BEGIN") && (v)!!.contains("PRIVATE KEY-----"))) {
                return (pemBodyBytes(v) >= 50)
            }
            var b: ByteArray? = B64.decodeCanonical(v)
            return (((b != null) && ((b)!!.size >= 60)) && ((b)!!.size <= 200)
                && (b)!![0] == 0x30.toByte())
        }
        internal @JvmStatic fun isMasquePublicKey(v: String?): Boolean {
            if (((v)!!.contains("-----BEGIN") && (v)!!.contains("PUBLIC KEY-----"))) {
                return (pemBodyBytes(v) >= 60)
            }
            var b: ByteArray? = B64.decodeCanonical(v)
            return (((b != null) && ((b)!!.size >= 60)) && ((b)!!.size <= 200))
        }
        private @JvmStatic fun pemBodyBytes(pem: String?): Int {
            var sb: StringBuilder? = StringBuilder()
            __loop26@ for (line in (java.util.regex.Pattern.compile("\\R").split((pem)!!))!!) {
                var t: String = (line)!!.trim { it <= ' ' }
                if ((t)!!.startsWith("-----")) {
                    continue@__loop26
                }
                (sb)!!.append(t)
            }
            var b: ByteArray? = B64.decodeCanonical((sb)!!.toString())
            return (if ((b == null)) -(1) else (b)!!.size)
        }
        internal @JvmStatic fun masquePrivatePem(priv: String?): String? {
            var v: String = (priv)!!.trim { it <= ' ' }
            if ((v)!!.contains("-----BEGIN")) {
                return v
            }
            var sb: StringBuilder? = StringBuilder("-----BEGIN PRIVATE KEY-----\n")
            var i____loop27: Int = 0
            __loop27@ while ((i____loop27 < (v)!!.length)) {
                ((sb)!!.append(v, i____loop27, Math.min((v)!!.length, (i____loop27 + 64))))!!.append('\n')
                i____loop27 = (i____loop27 + 64)
            }
            return ((sb)!!.append("-----END PRIVATE KEY-----"))!!.toString()
        }
        @JvmStatic fun applyWarpKeysToIdentity(content: String?, priv: String?, pub: String?): String? {
            if ((content == null)) {
                return null
            }
            var pr: String = (if ((priv == null)) "" else (priv)!!.trim { it <= ' ' })
            var pu: String = (if ((pub == null)) "" else (pub)!!.trim { it <= ' ' })
            var `out`: String? = content
            if (Profile.validWgKey(pr)) {
                `out` = replaceTomlString(`out`, "wg_private_key", pr)
                if ((`out` == null)) {
                    return null
                }
            } else if (!((pr)!!.isEmpty())) {
                `out` = replaceTomlString(`out`, "key_pem", (masquePrivatePem(pr))!!.replace("\n", "\\n"))
                if ((`out` == null)) {
                    return null
                }
            }
            // The editor public key is the USER's key
            // (derived from private), never the Cloudflare
            // peer key (batch5-1): only a distinct peer key
            // may replace wg_peer_public_key.
            var derived5: String? = if (Profile.validWgKey(pr))
                (X25519.fromPrivate(B64.decodeCanonical(pr)))!!.publicKeyB64()!!
                else ""
            if (Profile.validWgKey(pu) && !pu.equals(derived5)) {
                `out` = replaceTomlString(`out`, "wg_peer_public_key", pu)
                if ((`out` == null)) {
                    return null
                }
            }
            return `out`
        }
        private @JvmStatic fun replaceTomlString(content: String?, key: String?, `value`: String?): String? {
            var m: java.util.regex.Matcher? = (java.util.regex.Pattern.compile(((("(?m)^(\\s*" + key) + "\\s*=\\s*)(\"[^\"]*\"|'[^']*')") + "(\\s*(?:#.*)?)\$")))!!.matcher(content)
            if ((m)!!.find()) {
                return (m)!!.replaceFirst(java.util.regex.Matcher.quoteReplacement(((((java.lang.String.valueOf((m)!!.group(1)) + "\"") + `value`) + "\"") + (m)!!.group(3))))
            }
            if (((java.util.regex.Pattern.compile((("(?m)^\\s*" + key) + "\\s*=")))!!.matcher(content))!!.find()) {
                return null
            }
            return content
        }
        internal @JvmStatic fun identityFieldPresent(content: String?, key: String?): Boolean {
            return ((content != null) && ((java.util.regex.Pattern.compile((("(?m)^\\s*" + key) + "\\s*=")))!!.matcher(content))!!.find())
        }
        internal @JvmStatic fun identityHasKeyField(content: String?, priv: String?, pub: String?): Boolean {
            if ((content == null)) {
                return false
            }
            var pr: String = (if ((priv == null)) "" else (priv)!!.trim { it <= ' ' })
            var pu: String = (if ((pub == null)) "" else (pub)!!.trim { it <= ' ' })
            if ((Profile.validWgKey(pr) && identityFieldPresent(content, "wg_private_key"))) {
                return true
            }
            if (((!((pr)!!.isEmpty()) && !(Profile.validWgKey(pr))) && identityFieldPresent(content, "key_pem"))) {
                return true
            }
            return (Profile.validWgKey(pu) && identityFieldPresent(content, "wg_peer_public_key"))
        }
        /** Fresh identity WG keys for the editor fields
         *  (finding 22); empty pair when identity carries no
         *  extractable WG key (shared identity is then used
         *  and stale editor keys must be cleared). */
        @JvmStatic fun readIdentityKeys(stateDir: File?):
                Pair<String, String> {
            if (stateDir == null) return Pair("", "")
            val files: Array<File?> = (stateDir)!!.listFiles()
                ?: return Pair("", "")
            for (f in files.filterNotNull()
                    .sortedByDescending { it.lastModified() }) {
                if (f == null || !(f)!!.isFile() ||
                        !isIdentityFile((f)!!.getName())) continue
                if ((f)!!.length() > 262144) continue
                var content: String = try {
                    String((f)!!.readBytes(), Charsets.UTF_8)
                } catch (e: Exception) { continue }
                fun field(name: String): String {
                    var m = java.util.regex.Pattern.compile(
                        "(?m)^\\s*" + name +
                            "\\s*=\\s*\"?([^\"\\s]+)\"?")
                        .matcher(content)
                    return if (m.find()) m.group(1) ?: "" else ""
                }
                var pr: String = field("wg_private_key")
                if (Profile.validWgKey(pr)) {
                    var derived: String = (X25519.fromPrivate(B64.decodeCanonical(pr)))!!.publicKeyB64()!!
                    return Pair(pr, derived)
                }
            }
            return Pair("", "")
        }
        @JvmStatic fun applyWarpKeys(stateDir: File?, p: Profile?): String? {
            if ((p == null)) {
                return ""
            }
            var priv: String? = (p)!!.paramAny("privateKey", "private_key")
            if (((priv)!!.isEmpty() && ((p)!!.credential != null))) {
                var cred: String = ((p)!!.credential)!!.trim { it <= ' ' }
                if ((Profile.validWgKey(cred) || isMasquePrivateKey(cred))) {
                    priv = cred
                }
            }
            var pub: String? = (p)!!.paramAny("publicKey", "public_key")
            if ((((priv)!!.trim { it <= ' ' })!!.isEmpty() && ((pub)!!.trim { it <= ' ' })!!.isEmpty())) {
                return ""
            }
            var err: String? = warpKeyError(priv, pub)
            if (!((err)!!.isEmpty())) {
                return err
            }
            if ((stateDir == null)) {
                return "warp-identity-missing"
            }
            // fix7 N1: listFiles() is a platform type;
            // the old non-null Array<File?> declaration
            // made the null check dead and a missing/
            // unreadable state dir threw instead of
            // returning the named verdict.
            val files: Array<File?> = (stateDir)!!.listFiles()
                ?: return "warp-identity-missing"
            var planned: MutableList<Array<Any?>?>? = java.util.ArrayList<Array<Any?>?>()
            var applied: Boolean = false
            var sawIdentity: Boolean = false
            __loop28@ for (f in (files)!!) {
                if ((!((f)!!.isFile()) || !(isIdentityFile((f)!!.getName())))) {
                    continue@__loop28
                }
                sawIdentity = true
                if (((f)!!.length() > 262144)) {
                    return "warp-identity-format"
                }
                var content: String? = null
                try {
                    content = String(((f)!!.readBytes())!!, java.nio.charset.StandardCharsets.UTF_8)
                } catch (e: Exception) {
                    return "warp-identity-format"
                }
                if (!(identityHasKeyField(content, priv, pub))) {
                    continue@__loop28
                }
                if (((Profile.validWgKey((priv)!!.trim { it <= ' ' }) && Profile.validWgKey((pub)!!.trim { it <= ' ' })) && (!((identityFieldPresent(content, "wg_private_key") && identityFieldPresent(content, "wg_peer_public_key")))))) {
                    return "warp-identity-format"
                }
                var next: String? = applyWarpKeysToIdentity(content, priv, pub)
                if ((next == null)) {
                    return "warp-identity-format"
                }
                (planned)!!.add(arrayOf(f, content, next))
                applied = true
            }
            var written: MutableList<Array<Any?>?>? = java.util.ArrayList<Array<Any?>?>()
            __loop29@ for (plan in (planned)!!) {
                var f: File? = (((plan)!![0]) as File?)
                var content: String? = (((plan)!![1]) as String?)
                var next: String? = (((plan)!![2]) as String?)
                if ((next)!!.equals(content)) {
                    continue@__loop29
                }
                var tmp: File? = File(stateDir, (java.lang.String.valueOf((f)!!.getName()) + ".tmp"))
                try {
                    // fix7 N10: create empty and restrict to
                    // owner-only 0600 with CHECKED results
                    // BEFORE any key bytes are written (the
                    // old code opened the stream first and
                    // ignored every setReadable/Writable
                    // result, so a failed restriction still
                    // received the identity keys).
                    if ((tmp)!!.exists() && !(tmp)!!.delete()) {
                        throw java.io.IOException(
                            "warp identity tmp not replaceable")
                    }
                    if (!(tmp)!!.createNewFile()) {
                        throw java.io.IOException(
                            "warp identity tmp not creatable")
                    }
                    val restricted: Boolean =
                        (tmp)!!.setReadable(false, false) &&
                        (tmp)!!.setWritable(false, false) &&
                        (tmp)!!.setExecutable(false, false) &&
                        (tmp)!!.setReadable(true, true) &&
                        (tmp)!!.setWritable(true, true)
                    if (!restricted || (tmp)!!.canExecute() ||
                            !(tmp)!!.canRead() ||
                            !(tmp)!!.canWrite()) {
                        throw java.io.IOException(
                            "warp identity tmp not owner-only")
                    }
                    val fos: java.io.FileOutputStream? = java.io.FileOutputStream(tmp)
                    var __ex30: Throwable? = null
                    try {
                        (fos)!!.write(((next)!!.toByteArray(java.nio.charset.StandardCharsets.UTF_8))!!)
                        ((fos)!!.getFD())!!.sync()
                    } catch (__t: Throwable) { __ex30 = __t; throw __t } finally {
                        try { fos?.close() } catch (__ce: Throwable) { if (__ex30 == null) throw __ce else __ex30!!.addSuppressed(__ce) }
                    }
                    if (!((tmp)!!.renameTo(f))) {
                        throw java.io.IOException()
                    }
                    (written)!!.add(plan)
                } catch (e: Exception) {
                    (tmp)!!.delete()
                    __loop31@ for (w in (written)!!) {
                        try {
                            (((w)!![0]) as File?)!!.writeBytes((((w)!![1]) as String?)!!.toByteArray(java.nio.charset.StandardCharsets.UTF_8))
                        } catch (ignored: Exception) {
                        }
                    }
                    return "warp-identity-format"
                }
            }
            if (!(applied)) {
                var masquePublicOnly: Boolean = ((((priv)!!.trim { it <= ' ' })!!.isEmpty() && !(((pub)!!.trim { it <= ' ' })!!.isEmpty())) && !(Profile.validWgKey((pub)!!.trim { it <= ' ' })))
                if (!((masquePublicOnly && sawIdentity))) {
                    return "warp-identity-missing"
                }
            }
            return ""
        }
        @JvmStatic fun psiphonRegionFromExitLoc(shape: String?): Boolean {
            var s: String = (if ((shape == null)) "" else ((shape)!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT))
            return !((s)!!.equals("reverse"))
        }
        @JvmStatic fun available(nativeLibDir: String?): Boolean {
            return (((nativeLibDir != null) && File(nativeLibDir, "libaether.so").canExecute()) && File(nativeLibDir, "libpsiphon.so").canExecute())
        }
        /** Imported lowercase country codes are uppercased;
         *  URLs pass through untouched (v2.94). */
        @JvmStatic fun normalizeHandshakeVia(v: String?): String? {
            var t: String = if (v == null) "" else (v)!!.trim { it <= ' ' }
            if (((t)!!.length == 2) && (t)!!.matches(Regex("[A-Za-z]{2}"))) return (t)!!.uppercase(java.util.Locale.ROOT)
            return t
        }
        @JvmStatic fun isMasqueFamilyMode(mode: String?): Boolean {
            if (mode == null) return true
            var m: String? = (mode)!!.lowercase(java.util.Locale.ROOT)
            return (m)!!.contains("masque") || (m)!!.contains("h3") || (m)!!.equals("all")
        }
        @JvmStatic fun clearPsiphonData(stateDir: File?): Boolean {
            if ((stateDir == null)) {
                return false
            }
            var ok: Boolean = true
            ok = (ok and deleteTree(File(stateDir, "psiphon")))
            ok = (ok and deleteTree(File(stateDir, "psiphon-tactics.json")))
            ok = (ok and deleteTree(File(stateDir, "psiphon-tactics.json.tmp")))
            return (((ok && !(File(stateDir, "psiphon").exists())) && !(File(stateDir, "psiphon-tactics.json").exists())) && !(File(stateDir, "psiphon-tactics.json.tmp").exists()))
        }
        private @JvmStatic fun deleteTree(f: File?): Boolean {
            if (((f == null) || !((f)!!.exists()))) {
                return true
            }
            var ok: Boolean = true
            try {
                if (((f)!!.isDirectory() && !((f)!!.canonicalPath != (f)!!.absolutePath))) {
                    var kids: Array<File?>? = (f)!!.listFiles()
                    if ((kids != null)) {
                        __loop32@ for (k in (kids)!!) {
                            ok = (ok and deleteTree(k))
                        }
                    }
                }
            } catch (e: Exception) {
                ok = false
            }
            return ((f)!!.delete() && ok)
        }
        @JvmStatic fun buildArgs(p: Profile?, nativeLibDir: String?, stateDir: String?): MutableList<String?>? {
            return buildArgs(null, p, nativeLibDir, stateDir, SOCKS_PORT, PSIPHON_SOCKS_PORT)
        }
        @JvmStatic fun buildArgs(p: Profile?, nativeLibDir: String?, stateDir: String?, socksPort: Int, psiphonPort: Int): MutableList<String?>? {
            return buildArgs(null, p, nativeLibDir, stateDir, socksPort, psiphonPort)
        }
        @JvmStatic fun buildArgs(context: Context?, p: Profile?, nativeLibDir: String?, stateDir: String?, socksPort: Int, psiphonPort: Int): MutableList<String?>? {
            if (Profile.isTorRemovedProfile(p) &&
                    !((p)!!.manualScan)) {
                throw IllegalStateException(
                    "unsupported:tor-removed")
            }
            var args: MutableList<String?>? = ArrayList<String?>()
            (args)!!.add(File(nativeLibDir, "libaether.so").getAbsolutePath())
            (args)!!.add("--bind")
            (args)!!.add(("127.0.0.1:" + socksPort))
            // R3-41: exactly one mapped --log-level on every
            // path (only and main share this head).
            (args)!!.add("--log-level"); (args)!!.add(engineLogLevel(p))
            if ((psiphonPort > 0)) {
                (args)!!.add("--psiphon-bind")
                (args)!!.add(("127.0.0.1:" + psiphonPort))
            }
            (args)!!.add("--native-lib-dir")
            (args)!!.add(nativeLibDir)
            (args)!!.add("--psiphon-bin")
            (args)!!.add(File(nativeLibDir, "libpsiphon.so").getAbsolutePath())
            if (((stateDir != null) && !((stateDir)!!.isEmpty()))) {
                (args)!!.add("--psiphon-dir")
                (args)!!.add(File(stateDir, "psiphon").getAbsolutePath())
            }
            var psiShape: String? = Profile.canonicalPsiphonShape((p)!!.paramAny("psiphon", "psiphon_shape"))
            if ("unknown-psiphon-shape".equals(psiShape)) {
                throw IllegalArgumentException("unknown-psiphon-shape")
            }
            if ((psiShape)!!.equals("only")) {
                if ((p)!!.manualScan) {
                    throw IllegalStateException("Psiphon-only has no endpoint to scan")
                }
                (args)!!.add("--psiphon-only")
                addOpt(args, "--psiphon-region", normalizeRegion((p)!!.paramAny("psiphon_region", "psiphonRegion", "psiphon-region", "region", "exit_loc", "exitLoc", "exit-loc")))
                addOpt(args, "--psiphon-mode", (p)!!.paramAny("psiphon_mode", "psiphonMode", "psiphon-mode", "mode"))
                addOpt(args, "--psiphon-cdn-ips", (p)!!.paramAny("psiphon_cdn_ips", "cdnIps", "psiphon-cdn-ips"))
                addOpt(args, "--psiphon-cdn-sni", (p)!!.paramAny("psiphon_cdn_sni", "cdnSni", "psiphon-cdn-sni"))
                addOpt(args, "--psiphon-cdn-sets", (p)!!.paramAny("psiphon_cdn_sets", "cdnSets", "psiphon-cdn-sets"))
                addPsiphonConfig(args, p, stateDir)
                addPsiphonEntries(context, args, stateDir)
                addOpt(args, "--upstream", (p)!!.`param`("upstream"))
                addOpt(args, "--ip", (p)!!.paramAny("ip", "ipFamily", "ipVersion", "ip_version"))
                addOpt(args, "--dns", (p)!!.`param`("dns"))
                if ((truthy((p)!!.`param`("user_allow_insecure")) && !((p)!!.hasValidPin()))) {
                    (args)!!.add("--insecure")
                }
                if ((truthy((p)!!.`param`("tls_verify")) || truthy((p)!!.`param`("tlsVerify")))) {
                    (args)!!.add("--tls-verify")
                }
                return args
            }
            var proto: String? = normalizeProtocol((p)!!.`param`("protocol"))
            if (((proto)!!.equals("gool-classic") || (proto)!!.equals("wiw"))) {
                (args)!!.add("--gool-classic")
            } else if ((!((proto)!!.isEmpty()) && !((proto)!!.equals("aether")))) {
                (args)!!.add("--protocol")
                (args)!!.add((if ((proto)!!.equals("wireguard")) "wg" else proto))
            }
            addOpt(args, "--api-address", (p)!!.paramAny("api_address", "apiAddress", "api-address"))
            addOpt(args, "--api-sni", (p)!!.paramAny("api_sni", "apiSni", "api-sni"))
            addOpt(args, "--api-host", (p)!!.paramAny("api_host", "apiHost", "api-host"))
            if ((p)!!.manualScan) {
                // ref-fresh-3: scan mode sent for mim/wiw too.
                if (((proto)!!.equals("gool-classic") || (proto)!!.equals("wiw"))) {
                    (args)!!.add("--wiw-scan")
                } else if ((proto)!!.equals("mim")) {
                    (args)!!.add("--mim-scan")
                }
                // --scan <mode> exactly once for every shape
                // (table 28); mim/wiw previously sent it twice.
                (args)!!.add("--scan")
                (args)!!.add(scanModeOf(p))
                (args)!!.add("--no-quick-reconnect")
            } else {
                // PattNG reference: connect also carries scan mode and
                // quick-reconnect so the engine can find/recover an
                // endpoint itself instead of failing on a stale one.
                (args)!!.add("--scan")
                (args)!!.add(scanModeOf(p))
                (args)!!.add("--quick-reconnect")
            }
            var noize: String = (((p)!!.paramAny("obfuscation", "noize", "noise"))!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
            if (((!((noize)!!.isEmpty()) && !((noize)!!.equals("automatic"))) && !((noize)!!.equals("auto")))) {
                // Row 26: an imported invalid noize must fail with a
                // named error here, not as a raw engine failure or a
                // silently ignored flag.
                if (!((java.util.Arrays.asList(
                        "off", "light", "firewall", "balanced",
                        "gfw", "aggressive"))!!.contains(noize))) {
                    throw IllegalArgumentException("bad-noize:" + noize)
                }
                addOpt(args, "--noize", noize)
            }
            if (overMasque(proto)) {
                var sni295: String = ((p)!!.paramAny("masque_sni", "masqueSni", "masque-sni", "sni"))!!.trim { it <= ' ' }
                if (!((sni295)!!.equals("auto", true))) {
                    addOpt(args, "--masque-sni", sni295)
                }
                var ech: String? = validatedEch((p)!!.`param`("ech"))
                if (!((ech)!!.isEmpty())) {
                    (args)!!.add("--ech")
                    (args)!!.add(ech)
                    addOpt(args, "--ech-dns", (p)!!.paramAny("ech_dns", "echDns", "ech-dns"))
                    addOpt(args, "--ech-domain", (p)!!.paramAny("ech_domain", "echDomain", "ech-domain"))
                }
            }
            var om: Boolean = overMasque(proto)
            var freshScan: Boolean = (p)!!.manualScan
            var outer: String? = (p)!!.paramAny("outer_hop", "outerHop", "wiw_outer", "mim_outer", "gool_outer")
            var `inner`: String? = (p)!!.paramAny("inner_hop", "innerHop", "wiw_inner", "mim_inner", "gool_peer", "gool_inner")
            if (((proto)!!.equals("gool-classic") || (proto)!!.equals("wiw"))) {
                if (!(freshScan)) {
                    addOpt(args, "--wiw-outer", outer)
                    addOpt(args, "--wiw-inner", `inner`)
                }
            } else if ((proto)!!.equals("mim")) {
                if (!(freshScan)) {
                    addOpt(args, "--mim-outer", outer)
                    addOpt(args, "--mim-inner", `inner`)
                }
            } else {
                var peer: String? = (if (!((outer)!!.isEmpty())) outer else (p)!!.paramAny("peer", "endpoint"))
                if (((((peer)!!.isEmpty() && ((p)!!.port > 0)) && ((p)!!.address != null)) && !((((p)!!.address)!!.trim { it <= ' ' })!!.isEmpty()))) {
                    var a: String = ((p)!!.address)!!.trim { it <= ' ' }
                    var ipv4WithPort: Boolean = (a)!!.matches(Regex("\\d{1,3}(?:\\.\\d{1,3}){3}:\\d{1,5}"))
                    var hostWithPort: Boolean = (a)!!.matches(Regex("[A-Za-z0-9._-]+:\\d{1,5}"))
                    if ((ipv4WithPort || hostWithPort)) {
                        peer = a
                    } else {
                        if (((a)!!.contains(":") && !((a)!!.startsWith("[")))) {
                            a = (("[" + a) + "]")
                        }
                        peer = (a + ((if (((p)!!.port > 0)) (":" + (p)!!.port) else "")))
                    }
                }
                if (!(freshScan)) {
                    addOpt(args, "--peer", peer)
                }
                if ((proto)!!.equals("gool")) {
                    if (!(freshScan)) {
                        addOpt(args, "--gool-peer", `inner`)
                    }
                    addOpt(args, "--nat64", (p)!!.`param`("nat64"))
                }
            }
            var psiShape0: String? = Profile.canonicalPsiphonShape((p)!!.paramAny("psiphon", "psiphon_shape"))
            var psiShapeOn: Boolean = ((((((psiShape0)!!.equals("chain") || (psiShape0)!!.equals("inside")) || (psiShape0)!!.equals("true")) || (psiShape0)!!.equals("1")) || (psiShape0)!!.equals("reverse")) || (psiShape0)!!.equals("only"))
            if (!(psiShapeOn)) {
                addOpt(args, "--exit-loc", normalizeRegion((p)!!.paramAny("exit_loc", "exitLoc", "exit-loc")))
            }
            addOpt(args, "--team", (p)!!.`param`("team"))
            var handshakeVia: String? = (if (om) (p)!!.paramAny("handshake_via", "handshakeVia", "handshake-via") else "")
            // Row 24: auto|url must never reach the engine verbatim
            // (no auto value exists); keep only the url part.
            // handshake_region-only imports emit their CC here
            // (still over-MASQUE only, as the base gate requires).
            if ((om && ((handshakeVia)!!.trim { it <= ' ' })!!.isEmpty())) {
                handshakeVia = normalizeRegion((p)!!.paramAny("handshake_region", "handshakeRegion", "handshake-region"))
            }
            var hsBar: Int = (handshakeVia)!!.indexOf('|')
            if ((hsBar >= 0) && isAutoRegion((handshakeVia)!!.substring(0, hsBar))) {
                handshakeVia = ((handshakeVia)!!.substring(hsBar + 1))!!.trim { it <= ' ' }
            }
            if (isAutoRegion(handshakeVia)) {
                handshakeVia = ""
            }
            // Manual scan keeps handshake/exit-loc (v2.95): the
            // endpoint must be found on the final connect path.
            if (!(reverseCarrier(p))) {
                addOpt(args, "--handshake-via", normalizeHandshakeVia(handshakeVia))
            }
            if ((om && !(reverseCarrier(p)) && !((transportOf(p))!!.equals("h2")))) {
                // opener=off must reach the engine explicitly
                // (v2.95); omitting it ran auto STUN+QUICv2.
                addOpt(args, "--opener", (p)!!.`param`("opener"))
            }
            addOpt(args, "--dns", (p)!!.`param`("dns"))
            addOpt(args, "--upstream", (p)!!.`param`("upstream"))
            addOpt(args, "--keepalive", (p)!!.`param`("keepalive"))
            addOpt(args, "--tls-ciphers", (p)!!.paramAny("tls_ciphers", "cipherSuites"))
            addOpt(args, "--ip", (p)!!.paramAny("ip", "ipFamily", "ipVersion", "ip_version"))
            var http: String? = transportOf(p)
            if (!(om)) {
            } else if (reverseCarrier(p)) {
                (args)!!.add("--h2")
            } else if (handshakePsiphon(p)) {
                (args)!!.add("--h3")
            } else if ((http)!!.equals("h2")) {
                (args)!!.add("--h2")
            } else if ((http)!!.equals("h3")) {
                (args)!!.add("--h3")
            }
            var explicitH3: Boolean = (http)!!.equals("h3")
            if ((((om && (!((handshakePsiphon(p) && !(reverseCarrier(p)))))) && !(explicitH3)) && ((truthy((p)!!.`param`("fragment")) || truthy((p)!!.`param`("frag")))))) {
                (args)!!.add("--fragment")
                addOpt(args, "--fragment-size", (p)!!.paramAny("fragment_size", "fragmentSize"))
                addOpt(args, "--fragment-delay", (p)!!.paramAny("fragment_delay", "fragmentDelay"))
            }
            if ((truthy((p)!!.`param`("user_allow_insecure")) && !((p)!!.hasValidPin()))) {
                (args)!!.add("--insecure")
            }
            if ((truthy((p)!!.`param`("tls_verify")) || truthy((p)!!.`param`("tlsVerify")))) {
                (args)!!.add("--tls-verify")
            }
            if (truthy((p)!!.`param`("dual"))) {
                (args)!!.add("--dual")
            }
            // Manual scan sends the Psiphon shape/region too
            // (audit v3.04): stripping them scanned a different
            // profile than the user configured.
            var psi: String? = Profile.canonicalPsiphonShape((p)!!.paramAny("psiphon", "psiphon_shape"))
            var psiOn: Boolean = ((((((psi)!!.equals("chain") || (psi)!!.equals("inside")) || (psi)!!.equals("true")) || (psi)!!.equals("1")) || (psi)!!.equals("reverse")) || (psi)!!.equals("only"))
            if (((((psi)!!.equals("chain") || (psi)!!.equals("inside")) || (psi)!!.equals("true")) || (psi)!!.equals("1"))) {
                (args)!!.add("--psiphon")
            } else if ((psi)!!.equals("reverse")) {
                (args)!!.add("--psiphon-reverse")
            } else if ((psi)!!.equals("only")) {
                (args)!!.add("--psiphon-only")
            }
            if ((psiOn || handshakePsiphon(p))) {
                addOpt(args, "--psiphon-mode", (p)!!.paramAny("psiphon_mode", "psiphonMode", "psiphon-mode"))
                if (psiOn) {
                    addOpt(args, "--psiphon-region", normalizeRegion((p)!!.paramAny("psiphon_region", "psiphonRegion", "psiphon-region", "region")))
                }
                addOpt(args, "--psiphon-cdn-ips", (p)!!.paramAny("psiphon_cdn_ips", "cdnIps", "psiphon-cdn-ips", "cdn-ips"))
                addOpt(args, "--psiphon-cdn-sni", (p)!!.paramAny("psiphon_cdn_sni", "cdnSni", "psiphon-cdn-sni", "cdn-sni"))
                addOpt(args, "--psiphon-cdn-sets", (p)!!.paramAny("psiphon_cdn_sets", "cdnSets", "psiphon-cdn-sets", "cdn-sets"))
                addPsiphonConfig(args, p, stateDir)
                addPsiphonEntries(context, args, stateDir)
            }
            return args
        }
        /**
         * Shipped real Psiphon server entries. Stored
         * psiphon_bundled / psiphon_server_entries values
         * are preserved in the profile untouched, but no
         * legacy value (off/none/false/0/custom, including
         * the fake shipped-list) suppresses or replaces
         * the shipped real file. Preview (context == null)
         * shows the target path without materializing;
         * a real start materializes fail-closed.
         */
        private @JvmStatic fun addPsiphonEntries(
                context: Context?,
                args: MutableList<String?>?,
                stateDir: String?) {
            check(!stateDir.isNullOrBlank()) {
                "psiphon-state-dir-missing"
            }
            val target = File(
                stateDir, "psiphon/server-entries.txt")
            val entriesFile = if (context == null) {
                target
            } else {
                materializeBundledAssetAtomically(
                    context,
                    "psiphon/server-entries.txt",
                    target,
                    BuildConfig
                        .PINNED_PSIPHON_ENTRIES_SHA256)
            }
            addOpt(args, "--psiphon-server-entries",
                entriesFile.absolutePath)
        }
        private @JvmStatic fun addPsiphonConfig(args: MutableList<String?>?, p: Profile?, stateDir: String?) {
            var tactics: String? = (p)!!.paramAny("psiphon_tactics", "psiphonTactics", "psiphon_config")
            var mode: String = (((p)!!.paramAny("psiphon_tactics_mode", "tactics_mode"))!!.trim { it <= ' ' })!!.lowercase(java.util.Locale.ROOT)
            var use: Boolean = (!("off".equals(mode)) && !(((tactics)!!.trim { it <= ' ' })!!.isEmpty()))
            if (((use && (stateDir != null)) && !((stateDir)!!.isEmpty()))) {
                (args)!!.add("--psiphon-config")
                (args)!!.add(File(stateDir, "psiphon-tactics.json").getAbsolutePath())
            }
        }
        @JvmField val WARP_KEY_MODES: Array<String?>? = arrayOf("all", "wg", "masque", "gool-classic", "mim", "gool")
        @JvmStatic fun warpKeyRegisterValue(mode: String?): String? {
            __loop33@ for (m in (WARP_KEY_MODES)!!) {
                if ((m)!!.equals(mode)) {
                    return m
                }
            }
            return ""
        }
        @JvmStatic fun warpKeyProtocol(mode: String?): String? {
            when ((if ((mode == null)) "" else mode)) {
                "wg" -> {
                    return "wg"
                }
                "masque" -> {
                    return "masque"
                }
                "gool-classic" -> {
                    return "gool-classic"
                }
                "mim" -> {
                    return "mim"
                }
                "gool" -> {
                    return "gool"
                }
                else -> {
                    return ""
                }
            }
        }
        /** ECH stays default-off (v2.93 audit): only explicit
             *  auto or valid base64 reaches the engine; anything
             *  else (incl. a leading-dash value addOpt silently
             *  dropped) is a clear bad-ech error, same as Xray. */
        @JvmStatic fun validatedEch(raw: String?): String? {
            var v: String = (if ((raw == null)) "" else (raw)!!.trim { it <= ' ' })
            if (((v)!!.isEmpty() || (v)!!.equals("off", true))) {
                return ""
            }
            if ((((v)!!.equals("auto", true) || (v)!!.equals("1")) || (v)!!.equals("true", true)) || (v)!!.equals("yes", true) || (v)!!.equals("on", true)) {
                return "auto"
            }
            if (!(AntiDpi.validEchBase64(v))) {
                throw IllegalArgumentException("bad-ech: ECH config invalid or its key is missing; turn ECH off or paste a valid ECH config list")
            }
            return v
        }
        @JvmStatic fun registerArgs(mode: String?, nativeLibDir: String?, apiSource: Profile?): MutableList<String?>? {
            var args: MutableList<String?>? = ArrayList<String?>()
            (args)!!.add(File(nativeLibDir, "libaether.so").getAbsolutePath())
            (args)!!.add("--native-lib-dir")
            (args)!!.add(nativeLibDir)
            (args)!!.add("--register")
            (args)!!.add(warpKeyRegisterValue(mode))
            if ((apiSource != null)) {
                addOpt(args, "--api-address", (apiSource)!!.paramAny("api_address", "apiAddress"))
                addOpt(args, "--api-sni", (apiSource)!!.paramAny("api_sni", "apiSni"))
                addOpt(args, "--api-host", (apiSource)!!.paramAny("api_host", "apiHost"))
                if (((truthy((apiSource)!!.`param`("fragment")) && (mode != null)) && ((((mode)!!.lowercase(java.util.Locale.ROOT))!!.contains("masque") || ((mode)!!.lowercase(java.util.Locale.ROOT))!!.contains("h3"))))) {
                    (args)!!.add("--fragment")
                }
                addOpt(args, "--exit-loc", normalizeRegion((apiSource)!!.paramAny("exit_loc", "exitLoc", "exitCountry")))
                var echReg: String? = validatedEch((apiSource)!!.`param`("ech"))
                if (!((echReg)!!.isEmpty())) {
                    (args)!!.add("--ech")
                    (args)!!.add(echReg)
                }
            }
            return args
        }
        /** Scanned endpoint host must be a real IP literal. */
        private val ENDPOINT_PATTERN: java.util.regex.Pattern =
            java.util.regex.Pattern.compile("(?<![0-9A-Za-z.:])(\\[[0-9a-fA-F:]+(?:%[A-Za-z0-9._-]+)?\\]|\\d{1,3}(?:\\.\\d{1,3}){3}):(\\d{1,5})(?!\\d)")
        internal @JvmStatic fun validEndpointHost(host: String?): Boolean {
            if (host == null) return false
            // Private/reserved/zone endpoints from a log line
            // never become the next connection (batch3-13).
            if ((host)!!.contains("%")) return false
            if ((host)!!.startsWith("[")) {
                if (!((host)!!.endsWith("]"))) return false
                var insideFull: String? = (host)!!.substring(1, (host)!!.length - 1)
                // Zone-scoped endpoints are never dialable as a
                // public gateway (batch3): reject any zone.
                if ((insideFull)!!.contains("%")) return false
                var groups6: IntArray? = Routing.expandIpv6(insideFull)
                if (groups6 == null) return false
                // Private/link-local/loopback/unspecified v6
                // is not a public endpoint.
                var g0: Int = (groups6)!![0]
                if ((g0 and 0xfe00) == 0xfc00) return false
                if ((g0 and 0xffc0) == 0xfe80) return false
                if ((groups6)!!.all { it == 0 }) return false
                if ((groups6)!!.slice(0..6).all { it == 0 }
                        && (groups6)!![7] == 1) return false
                if (Routing.isPrivateIp(insideFull)) return false
                return true
            }
            var parts = (host)!!.split(".")
            if (parts.size != 4) return false
            for (oct in parts) {
                if (oct.isEmpty() || oct.length > 3) return false
                var v = oct.toIntOrNull() ?: return false
                if (v > 255) return false
            }
            return !Routing.isPrivateIp(host)
        }
        // v3.02 audit: endpoint log markers broke on line breaks
        // after the marker and on case differences.
        internal @JvmStatic fun collapseWs(s: String?): String? {
            if (s == null) return ""
            return s.replace(Regex("\\s+"), " ").trim()
        }
        internal @JvmStatic fun indexOfMarkerIgnoreCase(hay: String?, marker: String?): Int {
            if (hay == null || marker == null) return -1
            var m = marker.trim()
            var lc = hay.lowercase(Locale.ROOT)
            var mlc = m.lowercase(Locale.ROOT)
            var from = 0
            while (true) {
                var i = lc.indexOf(mlc, from)
                if (i < 0) return -1
                var after = i + mlc.length
                if (after >= lc.length || !lc[after].isLetterOrDigit()) return i
                from = i + 1
            }
        }
        @JvmStatic fun parseEndpointLog(line: String?): String? {
            if ((line == null)) {
                return ""
            }
            // Collapse whitespace: a line break right after
            // the marker must not hide the endpoint (qa3#22).
            var line: String? = collapseWs(line)
            var marks: Array<String?>? = arrayOf("selected MASQUE gateway ", "selected WireGuard endpoint ", "wg candidate ok ", "candidate ok ", "best gateway ", "ironclad verified ", "gool ready: masque ", "masque-in-masque ready: ", "establishing outer MASQUE tunnel to ")
            var lineLc: String? = (line)!!.lowercase(Locale.ROOT)
            __loop34@ for (m in (marks)!!) {
                // Case-insensitive marker (v3.03 audit): engine
                // log casing varies ("Selected masque gateway").
                // Marker boundary: "candidate okay" is not
                // "candidate ok" (qa3#22).
                var i: Int = indexOfMarkerIgnoreCase(line, (m)!!.trim())
                if ((i < 0)) {
                    continue@__loop34
                }
                var rest: String = ((line)!!.substring((i + ((m)!!.trim())!!.length)))!!.trim { it <= ' ' }
                // Failure anywhere after the marker (v3.03 audit:
                // "candidate ok 1.2.3.4:443 failed" yielded the
                // endpoint), not only as the first word.
                var restLc: String? = (rest)!!.lowercase(Locale.ROOT)
                if (((restLc)!!.contains("failed") || (restLc)!!.contains("error"))
                        || (restLc)!!.contains("unreachable") || (restLc)!!.contains("timeout")
                        || (restLc)!!.contains("timed out") || (restLc)!!.contains("retrying")
                        || (restLc)!!.contains("refused") || (restLc)!!.contains("denied")) {
                    continue@__loop34
                }
                var mm: java.util.regex.Matcher? = (ENDPOINT_PATTERN)!!.matcher(rest)
                __loop34b@ while ((mm)!!.find()) {
                    var port: Int = java.lang.Integer.parseInt((mm)!!.group(2))
                    var host: String? = (mm)!!.group(1)
                    if (((port >= 1) && (port <= 65535)) && validEndpointHost(host)) {
                        return ((host + ":") + port)
                    }
                }
            }
            return ""
        }
        /** Reference audit: engine SNI move during scan. */
        @JvmStatic fun parseMasqueSniMove(line: String?): String? {
            if ((line == null)) return ""
            var m: java.util.regex.Matcher? = (java.util.regex.Pattern.compile(
                "reached gateways only with the server name ([A-Za-z0-9._-]+); switching to it"))!!.matcher(line)
            return (if ((m)!!.find()) ((m)!!.group(1))!!.lowercase(Locale.ROOT) else "")
        }
        @JvmStatic fun parseHopEndpointLog(line: String?, `inner`: Boolean): String? {
            if ((line == null)) {
                return ""
            }
            var line: String? = collapseWs(line)
            var lc293: String? = (line)!!.lowercase(Locale.ROOT)
            // A failed attempt never becomes a hop (failure word
            // anywhere in the line, v3.03 audit).
            if (((lc293)!!.contains("failed") || (lc293)!!.contains("unreachable"))
                    || (lc293)!!.contains("timed out") || (lc293)!!.contains("timeout")
                    || (lc293)!!.contains("refused")
                    || (lc293)!!.contains("error")
                    || (lc293)!!.contains("retrying")
                    || (lc293)!!.contains("denied")) {
                return ""
            }
            // Real gool success line carries both hops.
            var gi: Int = (lc293)!!.indexOf("gool ready: masque ")
            if ((gi >= 0)) {
                var rest293: String? = (line)!!.substring(gi + "gool ready: masque ".length)
                var ci: Int = (rest293)!!.lowercase(Locale.ROOT).indexOf(" carries wireguard ")
                if ((ci > 0)) {
                    var part293: String? = (if (`inner`)
                        (rest293)!!.substring(ci + " carries wireguard ".length)
                        else (rest293)!!.substring(0, ci))
                    var mm293: java.util.regex.Matcher? = (java.util.regex.Pattern.compile(
                        "(\\[[0-9a-fA-F:]+(?:%[A-Za-z0-9._-]+)?\\]|\\d{1,3}(?:\\.\\d{1,3}){3}):(\\d{1,5})(?!\\d)"))!!.matcher(part293)
                    if ((mm293)!!.find()) {
                        var port293: Int = java.lang.Integer.parseInt((mm293)!!.group(2))
                        if ((port293 >= 1) && (port293 <= 65535) && validEndpointHost((mm293)!!.group(1))) {
                            return ((java.lang.String.valueOf((mm293)!!.group(1)) + ":") + port293)
                        }
                    }
                    return ""
                }
            }
            var gr: Int = indexOfMarkerIgnoreCase(line, "gool remembers")
            if ((gr >= 0)) {
                var gm: java.util.regex.Matcher? = (ENDPOINT_PATTERN)!!.matcher((line)!!.substring(gr))
                var eps: MutableList<String?>? = java.util.ArrayList<String?>()
                __loop36@ while (((gm)!!.find() && ((eps)!!.size < 2))) {
                    var port: Int = java.lang.Integer.parseInt((gm)!!.group(2))
                    if ((port >= 1) && (port <= 65535) && validEndpointHost((gm)!!.group(1))) {
                        (eps)!!.add(((java.lang.String.valueOf((gm)!!.group(1)) + ":") + port))
                    }
                }
                if (((eps)!!.size == 2)) {
                    return (if (`inner`) (eps)!!.`get`(1) else (eps)!!.`get`(0))
                }
                // Real engine line: "gool remembers <ip> as its
                // wireguard endpoint" — IP only, no port. Inner
                // WG default port 2408, same as the
                // "wireguard to <ip>" line (owner: inner hop
                // must be displayed).
                if (`inner` && (lc293)!!.contains("wireguard endpoint")) {
                    var im302: java.util.regex.Matcher? = (java.util.regex.Pattern.compile("(?<![0-9A-Za-z.:])(\\[[0-9a-fA-F:]+(?:%[A-Za-z0-9._-]+)?\\]|\\d{1,3}(?:\\.\\d{1,3}){3})(?![0-9A-Za-z.:])"))!!.matcher((line)!!.substring(gr))
                    if ((im302)!!.find() && validEndpointHost((im302)!!.group(1))) {
                        return (((im302)!!.group(1)) + ":2408")
                    }
                }
                return ""
            }
            var tag: String? = (if (`inner`) "(inner)" else "(outer)")
            var ti: Int = (lc293)!!.indexOf((tag)!!)
            if ((((ti > 0) && !((lc293)!!.contains("inner edge"))) && !((lc293)!!.contains("outer edge")))) {
                var tm: java.util.regex.Matcher? = (ENDPOINT_PATTERN)!!.matcher((line)!!.substring(0, ti))
                var found: String? = ""
                __loop37@ while ((tm)!!.find()) {
                    var port: Int = java.lang.Integer.parseInt((tm)!!.group(2))
                    if ((port >= 1) && (port <= 65535) && validEndpointHost((tm)!!.group(1))) {
                        found = ((java.lang.String.valueOf((tm)!!.group(1)) + ":") + port)
                    }
                }
                if (!((found)!!.isEmpty())) {
                    return found
                }
            }
            // Real engine lines (v2.95): gool inner is
            // "wireguard to <route> rides inside the masque
            // tunnel via ..." and the second half of
            // "gool ready: masque <outer> carries wireguard
            // <route>"; route may carry a NAT64 prefix after
            // the first ip:port, which is the inner endpoint.
            var marks: Array<String?>? = (if (`inner`) arrayOf("carries wireguard ", "wireguard to ", "inner endpoint ", "inner MASQUE tunnel established through ", "inner warp-in-warp endpoint given by hand: ", "inner wireguard via nat64 ", "wireguard via nat64 ", "selected wireguard endpoint ", "wg candidate ok ", "inner wg endpoint ", "gool inner ", "inner wireguard ", "inner MASQUE edge ") else arrayOf("establishing outer MASQUE tunnel to ", "establishing outer WARP tunnel to ", "outer warp-in-warp endpoint given by hand: ", "gool ready: masque ", "selected masque gateway ", "best gateway ", "outer MASQUE edge ", "outer edge ", "candidate ok ", "ironclad verified "))
            // Inner WG route without port: default 2408 (v3.02).
            if (`inner`) {
                var lc302: String? = (line)!!.lowercase(Locale.ROOT)
                var wi302: Int = (lc302)!!.indexOf("wireguard to ")
                if ((wi302 >= 0)) {
                    var im302: java.util.regex.Matcher? = (java.util.regex.Pattern.compile("(?<![0-9A-Za-z.:])(\\[[0-9a-fA-F:]+(?:%[A-Za-z0-9._-]+)?\\]|\\d{1,3}(?:\\.\\d{1,3}){3})(?![0-9A-Za-z.:])"))!!.matcher((line)!!.substring(wi302 + "wireguard to ".length))
                    if ((im302)!!.find() && validEndpointHost((im302)!!.group(1))) {
                        return (((im302)!!.group(1)) + ":2408")
                    }
                }
            }
            var lineLc293: String? = (line)!!.lowercase(Locale.ROOT)
            __loop38@ for (m in (marks)!!) {
                var i: Int = indexOfMarkerIgnoreCase(line, (m)!!.trim())
                if ((i < 0)) {
                    continue@__loop38
                }
                var rest: String = ((line)!!.substring((i + ((m)!!.trim())!!.length)))!!.trim { it <= ' ' }
                var mm: java.util.regex.Matcher? = (ENDPOINT_PATTERN)!!.matcher(rest)
                __loop38b@ while ((mm)!!.find()) {
                    var port: Int = java.lang.Integer.parseInt((mm)!!.group(2))
                    if ((port >= 1) && (port <= 65535) && validEndpointHost((mm)!!.group(1))) {
                        return ((java.lang.String.valueOf((mm)!!.group(1)) + ":") + port)
                    }
                }
            }
            return ""
        }
        @JvmField val SCAN_ACTIVE: java.util.concurrent.atomic.AtomicBoolean? = java.util.concurrent.atomic.AtomicBoolean(false)
        private @Volatile var activeScanSession: AetherEngine.ScanSession? = null
        private @Volatile var activeScanEngine: AetherEngine? = null
        private @Volatile var scanClaimOwner: Any? = null
        private @Volatile var scanClaimAt: Long = 0
        @JvmStatic fun claimScan(owner: Any?): Boolean {
            synchronized(AetherEngine::class.java) {
                if ((((owner == null) || (scanClaimOwner != null)) || !((SCAN_ACTIVE)!!.compareAndSet(false, true)))) {
                    return false
                }
                scanClaimOwner = owner
                scanClaimAt = System.currentTimeMillis()
                return true
            }
        }
        @JvmStatic fun releaseScanClaim(owner: Any?): Boolean {
            synchronized(AetherEngine::class.java) {
                if (((owner == null) || (scanClaimOwner != owner))) {
                    return false
                }
                scanClaimOwner = null
                if ((activeScanSession == owner)) {
                    activeScanSession = null
                    activeScanEngine = null
                }
                (SCAN_ACTIVE)!!.`set`(false)
                return true
            }
        }
        @JvmStatic fun registerScan(s: AetherEngine.ScanSession?, e: AetherEngine?): Boolean {
            synchronized(AetherEngine::class.java) {
                if (((s == null) || (scanClaimOwner != s))) {
                    return false
                }
                activeScanSession = s
                activeScanEngine = e
                return true
            }
        }
        @JvmStatic fun unregisterScan(s: AetherEngine.ScanSession?) {
            synchronized(AetherEngine::class.java) {
                if ((activeScanSession == s)) {
                    activeScanSession = null
                    activeScanEngine = null
                }
            }
        }
        @JvmStatic fun cancelActiveScan() {
            var s: AetherEngine.ScanSession? = activeScanSession
            var e: AetherEngine? = activeScanEngine
            if ((s != null)) {
                (s)!!.cancel()
            }
            if ((e == null)) {
                return
            }
            Thread({ run __lam39@{
                try {
                    (e)!!.stop()
                } catch (ignored: Exception) {
                }
            } }, "aether-scan-cancel").start()
        }
        private @JvmStatic fun addOpt(args: MutableList<String?>?, flag: String?, `value`: String?) {
            if ((`value` != null) && !(((`value`)!!.trim { it <= ' ' })!!.isEmpty())) {
                // A leading-dash value was silently dropped, turning
                // a fixed endpoint into a scan (v3.04 audit): fail
                // explicitly instead of changing the meaning.
                if (((`value`)!!.trim { it <= ' ' })!!.startsWith("-")) {
                    throw IllegalArgumentException(("bad value for " + flag) + ": leading dash")
                }
                (args)!!.add(flag)
                (args)!!.add((`value`)!!.trim { it <= ' ' })
            }
        }
        internal @JvmStatic fun truthy(v: String?): Boolean {
            return ((v != null) && (((((v)!!.equals("true", true) || (v)!!.equals("1")) || (v)!!.equals("yes", true)) || (v)!!.equals("on", true))))
        }
        @JvmStatic fun hasFixedEndpoint(p: Profile?): Boolean {
            if ((p == null)) {
                return false
            }
            var proto: String? = normalizeProtocol((p)!!.`param`("protocol"))
            var outer: String = ((p)!!.paramAny("outer_hop", "outerHop", "wiw_outer", "mim_outer", "gool_outer"))!!.trim { it <= ' ' }
            var `inner`: String? = ((p)!!.paramAny("inner_hop", "innerHop", "wiw_inner", "mim_inner", "gool_peer", "gool_inner"))!!.trim { it <= ' ' }
            // Only wiw/gool-classic scan both hops and need a
            // distinct pair (qa-fixed3 root diagnosis A1 + v2.95
            // scanRequiresPair). gool's inner WG hop comes from the
            // identity key (optional --gool-peer) and mim's inner
            // is engine-chosen, so a proven outer alone is a fixed
            // endpoint for both (outer-only).
            if ((((proto)!!.equals("gool-classic") || (proto)!!.equals("wiw")) || AetherEditor.scanRequiresPair(proto)) || AetherEditor.pairRequired(proto)) {
                return ((AetherEditor.validEndpointValue(outer) && AetherEditor.validEndpointValue(`inner`)) && !((outer)!!.equals(`inner`)))
            }
            var peer: String = (if (!((outer)!!.isEmpty())) outer else ((p)!!.paramAny("peer", "endpoint"))!!.trim { it <= ' ' })
            if (((proto)!!.equals("gool") || (proto)!!.equals("mim")) || AetherEditor.scanOuterOnly(proto)) {
                return AetherEditor.validEndpointValue(peer)
            }
            if (!((peer)!!.isEmpty())) {
                return AetherEditor.validEndpointValue(peer)
            }
            return (((((p)!!.port > 0) && ((p)!!.port <= 65535)) && ((p)!!.address != null)) && ManualProfile.validAddress(((p)!!.address)!!.trim { it <= ' ' }))
        }
        @JvmStatic fun needsManualScan(p: Profile?): Boolean {
            return ((((p != null) && !((p)!!.manualScan)) && !(hasFixedEndpoint(p))) && !(isPsiphonOnly(p)))
        }
        @JvmStatic fun isPsiphonOnly(p: Profile?): Boolean {
            if ((p == null)) {
                return false
            }
            var shape: String? = Profile.canonicalPsiphonShape((p)!!.paramAny("psiphon", "psiphon_shape"))
            return (shape)!!.equals("only")
        }
        internal @JvmStatic fun isSocks5NoAuth(version: Int, method: Int): Boolean {
            return ((version == 5) && (method == 0))
        }
        internal @JvmField val PROBE_URLS: Array<String?>? = arrayOf("https://www.gstatic.com/generate_204", "https://www.google.com/generate_204") // R3-13
        /** Probe a live session SOCKS owned by another engine
         *  instance (Aether ping while connected). */
        /** Authenticated variant: probe through the
         *  EngineSocksGateway (per-session random pair), never
         *  the engine listener directly. */
        @JvmStatic fun probeExternalSocksAuth(port: Int,
                user: String?, pass: String?, timeoutMs: Int): Long {
            // R3-14: at most two attempts (first URL, second
            // only on failure), each with the REMAINING
            // budget, no attempt starting under 1s, exact
            // 200/204 only. Signature kept for existing
            // callers; the budget is shared inside.
            var deadline14: Long = System.currentTimeMillis() + timeoutMs
            for (url in (PROBE_URLS)!!) {
                var remaining14: Long = deadline14 - System.currentTimeMillis()
                if (remaining14 < 1000L) return Health.PING_FAILED
                var ms14: Long = probeExternalSocksAuth(port, user,
                    pass, remaining14.toInt(), url)
                if (ms14 > 0L) return ms14
            }
            return Health.PING_FAILED
        }
        /** R3-14 single attempt: one URL, exact 200/204 only,
         *  timeout is the caller's remaining budget; an
         *  attempt never starts with under 1s left. */
        @JvmStatic fun probeExternalSocksAuth(port: Int,
                user: String?, pass: String?, timeoutMs: Int,
                url: String?): Long {
            if (timeoutMs < 1000) return Health.PING_FAILED
            var t0: Long = System.nanoTime()
            return try {
                var r: Health.SocksHttpResponse? =
                    Health.fetchViaSocks(port, user, pass, url, null,
                        timeoutMs, 65536)
                if (r != null && (r.status == 200 || r.status == 204))
                    Health.pingMsFromNanos(System.nanoTime() - t0)
                else Health.PING_FAILED
            } catch (e: Exception) { Health.PING_FAILED }
        }
        @JvmStatic fun probeExternalSocks(port: Int, timeoutMs: Int): Long {
            // v3.04 wiring: dial the engine loopback TCP SOCKS.
            if (port <= 0) return Health.PING_FAILED
            return probeUrlOnce(port, timeoutMs, (PROBE_URLS)!![0])
        }
        internal @JvmStatic fun probeUrlOnce(port: Int, timeoutMs: Int, url: String?): Long {
            return probeUrlOnce(port, timeoutMs, url, null, (-(1)).toLong())
        }
        internal @JvmStatic fun probeUrlOnce(port: Int, timeoutMs: Int, url: String?, owner: AetherEngine?, gen: Long): Long {
            var t0: Long = System.nanoTime()
            var holder: Health.SocketHolder? = Health.SocketHolder()
            try {
                if ((owner != null)) {
                    if ((gen != (owner)!!.generation)) {
                        return Health.PING_FAILED
                    }
                    (owner)!!.activeProbe = holder
                    (owner)!!.activeProbeGen = gen
                    if ((gen != (owner)!!.generation)) {
                        (holder)!!.close()
                        return Health.PING_FAILED
                    }
                }
                var t: Int = Math.max(1000, timeoutMs)
                var r: Health.SocksHttpResponse? = Health.fetchViaSocks(port, "", "", url, null, t, 65536, holder)
                if ((((r)!!.status >= 200) && ((r)!!.status < 400))) {
                    return Health.pingMsFromNanos((System.nanoTime() - t0))
                }
                return Health.PING_FAILED
            } catch (e: Exception) {
                return Health.PING_FAILED
            } finally {
                if (((owner != null) && ((owner)!!.activeProbe == holder))) {
                    (owner)!!.activeProbe = null
                    (owner)!!.activeProbeGen = (-(1)).toLong()
                }
                (holder)!!.close()
            }
        }
        internal @JvmStatic fun probeUrlOnceUnix(path: String, timeoutMs: Int, url: String?, owner: AetherEngine?, gen: Long): Long {
            if (path.isEmpty()) return Health.PING_FAILED
            var t0: Long = System.nanoTime()
            var conn: UnixSocket.Conn? = null
            try {
                if (owner != null && gen != owner.generation) {
                    return Health.PING_FAILED
                }
                var u: java.net.URL = java.net.URL(url)
                var https: Boolean = "https".equals(u.protocol, true)
                if (!https && !"http".equals(u.protocol, true)) {
                    return Health.PING_FAILED
                }
                var host: String = u.host ?: return Health.PING_FAILED
                if (host.isEmpty() || host.length > 255) {
                    return Health.PING_FAILED
                }
                var port: Int = if (u.port > 0) u.port else if (https) 443 else 80
                var t: Int = Math.max(1000, timeoutMs)
                conn = UnixSocket.connect(path, Math.min(t, 15000))
                if (owner != null) {
                    if (gen != owner.generation) {
                        return Health.PING_FAILED
                    }
                    owner.activeProbeConn = conn
                }
                conn.setSoTimeout(t)
                var out: java.io.OutputStream = conn.output
                var inp: java.io.InputStream = conn.input
                out.write(byteArrayOf(5, 1, 0))
                out.flush()
                var greet = ByteArray(2)
                if (!readFullyProbe(inp, greet) ||
                    greet[0].toInt() != 5 || greet[1].toInt() != 0) {
                    return Health.PING_FAILED
                }
                var hostBytes: ByteArray =
                    host.toByteArray(java.nio.charset.StandardCharsets.UTF_8)
                out.write(byteArrayOf(5, 1, 0, 3, hostBytes.size.toByte()))
                out.write(hostBytes)
                out.write(byteArrayOf((port shr 8).toByte(), port.toByte()))
                out.flush()
                var head = ByteArray(4)
                if (!readFullyProbe(inp, head) ||
                    head[0].toInt() != 5 || head[1].toInt() != 0) {
                    return Health.PING_FAILED
                }
                var addrLen: Int = when (head[3].toInt() and 0xff) {
                    1 -> 4 + 2
                    4 -> 16 + 2
                    3 -> {
                        var lb = ByteArray(1)
                        if (!readFullyProbe(inp, lb)) {
                            return Health.PING_FAILED
                        }
                        (lb[0].toInt() and 0xff) + 2
                    }
                    else -> return Health.PING_FAILED
                }
                if (!readFullyProbe(inp, ByteArray(addrLen))) {
                    return Health.PING_FAILED
                }
                var streamIn: java.io.InputStream = inp
                var streamOut: java.io.OutputStream = out
                if (https) {
                    var layered = object : java.net.Socket() {
                        override fun getInputStream() = inp
                        override fun getOutputStream() = out
                        override fun close() { try { conn?.close() } catch (ignored: Throwable) {} }
                    }
                    var tls = (javax.net.ssl.SSLSocketFactory.getDefault()
                        as javax.net.ssl.SSLSocketFactory)
                        .createSocket(layered, host, port, true)
                        as javax.net.ssl.SSLSocket
                    var params = tls.sslParameters
                    params.endpointIdentificationAlgorithm = "HTTPS"
                    if (!host.matches(Regex("[0-9.]+")) &&
                        !host.contains(":")) {
                        params.serverNames = java.util.Collections
                            .singletonList(javax.net.ssl.SNIHostName(host))
                    }
                    tls.sslParameters = params
                    tls.soTimeout = t
                    tls.startHandshake()
                    streamIn = tls.inputStream
                    streamOut = tls.outputStream
                }
                var reqPath: String =
                    if (u.file.isNullOrEmpty()) "/" else u.file
                var req: String = "GET " + reqPath + " HTTP/1.1\r\n" +
                    "Host: " + host + "\r\n" +
                    "User-Agent: IcyNG-probe\r\n" +
                    "Connection: close\r\n\r\n"
                streamOut.write(req.toByteArray(
                    java.nio.charset.StandardCharsets.UTF_8))
                streamOut.flush()
                var statusLine: String =
                    readLineProbe(streamIn) ?: return Health.PING_FAILED
                var parts = statusLine.split(" ")
                var status: Int = if (parts.size >= 2)
                    parts[1].toIntOrNull() ?: -1 else -1
                if (status >= 200 && status < 400) {
                    return Health.pingMsFromNanos(
                        System.nanoTime() - t0)
                }
                return Health.PING_FAILED
            } catch (e: Exception) {
                return Health.PING_FAILED
            } finally {
                if (owner != null && owner.activeProbeConn === conn) {
                    owner.activeProbeConn = null
                }
                try { conn?.close() } catch (ignored: Exception) {}
            }
        }
        private @JvmStatic fun readFullyProbe(
                inp: java.io.InputStream, buf: ByteArray): Boolean {
            var off = 0
            while (off < buf.size) {
                var n: Int = inp.read(buf, off, buf.size - off)
                if (n < 0) return false
                off += n
            }
            return true
        }
        private @JvmStatic fun readLineProbe(
                inp: java.io.InputStream): String? {
            var sb = StringBuilder()
            while (sb.length < 8192) {
                var b: Int = inp.read()
                if (b < 0) return if (sb.isEmpty()) null else sb.toString()
                if (b == '\n'.code) {
                    return sb.toString().trimEnd('\r')
                }
                sb.append(b.toChar())
            }
            return null
        }
        internal @JvmStatic fun waitExit(proc: Process?, timeoutMs: Long): Boolean {
            var deadline: Long = ((System.nanoTime() / 1000000L) + timeoutMs)
            __loop40@ while (((System.nanoTime() / 1000000L) < deadline)) {
                try {
                    (proc)!!.exitValue()
                    return true
                } catch (e: IllegalThreadStateException) {
                    try {
                        Thread.sleep((50).toLong())
                    } catch (ie: InterruptedException) {
                        (Thread.currentThread())!!.interrupt()
                        return false
                    }
                }
            }
            return false
        }
        internal @JvmStatic fun pidOf(proc: Process?): Int {
            if ((proc == null)) {
                return -(1)
            }
            try {
                var pid: Any? = (Process::class.java.getMethod("pid"))!!.invoke(proc)
                if ((pid is Number)) {
                    return (((pid) as Number?))!!.toInt()
                }
            } catch (ignored: Exception) {
            }
            try {
                var pf: java.lang.reflect.Field? = ((proc)!!.javaClass)!!.getDeclaredField("pid")
                (pf)!!.setAccessible(true)
                return (pf)!!.getInt(proc)
            } catch (e: Exception) {
                return -(1)
            }
        }
        internal @JvmStatic fun parseProcStat(line: String?): LongArray? {
            if ((line == null)) {
                return null
            }
            var close: Int = (line)!!.lastIndexOf(')')
            var `open`: Int = (line)!!.indexOf('(')
            if ((((close < 0) || (`open` < 0)) || (close < `open`))) {
                return null
            }
            try {
                var pid: Long = java.lang.Long.parseLong(((line)!!.substring(0, `open`))!!.trim { it <= ' ' })
                var rest: Array<String?>? = java.util.regex.Pattern.compile("\\s+").split((((line)!!.substring((close + 1)))!!.trim { it <= ' ' })!!)
                if (((rest)!!.size < 20)) {
                    return null
                }
                var ppid: Long = java.lang.Long.parseLong((rest)!![1])
                var starttime: Long = java.lang.Long.parseLong((rest)!![19])
                return longArrayOf(pid, ppid, starttime)
            } catch (e: Exception) {
                return null
            }
        }
        internal @JvmStatic fun descendantsOf(root: Int, ppidByPid: MutableMap<Int?, Int?>?): MutableList<Int?>? {
            var `out`: MutableList<Int?>? = ArrayList<Int?>()
            var queue: java.util.ArrayDeque<Int?>? = java.util.ArrayDeque<Int?>()
            var seen: MutableSet<Int?>? = java.util.HashSet<Int?>()
            (queue)!!.add(root)
            (seen)!!.add(root)
            __loop41@ while (!((queue)!!.isEmpty())) {
                var cur: Int = ((queue)!!.poll())!!
                __loop42@ for (e in ((ppidByPid)!!.entries)!!) {
                    if (((((e)!!.value != null) && ((e)!!.value == cur)) && (seen)!!.add((e)!!.key))) {
                        (`out`)!!.add((e)!!.key)
                        (queue)!!.add((e)!!.key)
                    }
                }
            }
            return `out`
        }
        internal @JvmStatic fun treeSnapshot(rootPid: Int): MutableList<LongArray?>? {
            var ppid: MutableMap<Int?, Int?>? = java.util.HashMap<Int?, Int?>()
            var start: MutableMap<Int?, Long?>? = java.util.HashMap<Int?, Long?>()
            var entries: Array<File?>? = File("/proc").listFiles()
            if ((entries == null)) {
                return ArrayList<LongArray?>()
            }
            __loop43@ for (f in (entries)!!) {
                var name: String? = (f)!!.getName()
                if (((name)!!.isEmpty() || !(java.lang.Character.isDigit((name)!![0])))) {
                    continue@__loop43
                }
                try {
                    var line: String? = String((File(f, "stat").readBytes())!!, java.nio.charset.StandardCharsets.UTF_8)
                    var st: LongArray? = parseProcStat(line)
                    if ((st == null)) {
                        continue@__loop43
                    }
                    (ppid)!!.put(((st)!![0]).toInt(), ((st)!![1]).toInt())
                    (start)!!.put(((st)!![0]).toInt(), (st)!![2])
                } catch (ignored: Exception) {
                }
            }
            var `out`: MutableList<LongArray?>? = ArrayList<LongArray?>()
            __loop44@ for (pid in (descendantsOf(rootPid, ppid))!!) {
                var st: Long? = (start)!!.`get`(pid)
                if ((st != null)) {
                    (`out`)!!.add(longArrayOf(((pid)!!).toLong(), (st)!!))
                }
            }
            return `out`
        }
        internal @JvmStatic fun sameProcessAlive(pid: Long, starttime: Long): Boolean {
            try {
                var line: String? = String((File((("/proc/" + pid) + "/stat")).readBytes())!!, java.nio.charset.StandardCharsets.UTF_8)
                var st: LongArray? = parseProcStat(line)
                if (((st == null) || ((st)!![2] != starttime))) {
                    return false
                }
                var close: Int = (line)!!.lastIndexOf(')')
                var state: String = (java.util.regex.Pattern.compile("\\s+").split((((line)!!.substring((close + 1)))!!.trim { it <= ' ' })!!))!![0]
                return (!("Z".equals(state)) && !("X".equals(state)))
            } catch (e: Exception) {
                return false
            }
        }
        internal @JvmStatic fun killPid(pid: Long, sig: Int) {
            if ((pid <= (1).toLong())) {
                return
            }
            try {
                ((Class.forName("android.system.Os"))!!.getMethod("kill", Int::class.javaPrimitiveType, Int::class.javaPrimitiveType))!!.invoke(null, (pid).toInt(), sig)
                return
            } catch (ignored: Exception) {
            }
            try {
                (ProcessBuilder("/system/bin/kill", ("-" + sig), java.lang.String.valueOf(pid)).redirectErrorStream(true))!!.start()
                return
            } catch (ignored: Exception) {
            }
            try {
                (ProcessBuilder("kill", ("-" + sig), java.lang.String.valueOf(pid)).redirectErrorStream(true))!!.start()
            } catch (ignored: Exception) {
            }
        }
        private @JvmStatic fun signalTree(tree: MutableList<LongArray?>?, sig: Int) {
            var i____loop45: Int = ((tree)!!.size - 1)
            __loop45@ while ((i____loop45 >= 0)) {
                var e: LongArray? = (tree)!!.`get`(i____loop45)
                if (sameProcessAlive((e)!![0], (e)!![1])) {
                    killPid((e)!![0], sig)
                }
                i____loop45--
            }
        }
        private @JvmStatic fun treeAlive(tree: MutableList<LongArray?>?): Boolean {
            __loop46@ for (e in (tree)!!) {
                if (sameProcessAlive((e)!![0], (e)!![1])) {
                    return true
                }
            }
            return false
        }
        private @JvmStatic fun forceKillProcess(proc: Process?) {
            try {
                (Process::class.java.getMethod("destroyForcibly"))!!.invoke(proc)
                return
            } catch (ignored: Exception) {
            }
            var pid: Int = pidOf(proc)
            if ((pid > 0)) {
                killPid((pid).toLong(), 9)
            } else {
                (proc)!!.destroy()
            }
        }
        @JvmStatic fun portFree(port: Int): Boolean {
            val probe: java.net.ServerSocket? = java.net.ServerSocket()
            try {
                var __ex47: Throwable? = null
                try {
                    (probe)!!.setReuseAddress(true)
                    (probe)!!.bind(InetSocketAddress("127.0.0.1", port))
                    return true
                } catch (__t: Throwable) { __ex47 = __t; throw __t } finally {
                    try { probe?.close() } catch (__ce: Throwable) { if (__ex47 == null) throw __ce else __ex47!!.addSuppressed(__ce) }
                }
            } catch (busy: java.io.IOException) {
                return false
            }
        }
        @JvmStatic fun waitPortsFree(ports: IntArray?, timeoutMs: Long): Boolean {
            var deadline: Long = ((System.nanoTime() / 1000000L) + Math.max((0).toLong(), timeoutMs))
            __loop48@ while (true) {
                var allFree: Boolean = true
                __loop49@ for (port in (ports)!!) {
                    if (!(portFree(port))) {
                        allFree = false
                        break@__loop49
                    }
                }
                if (allFree) {
                    return true
                }
                if (((System.nanoTime() / 1000000L) >= deadline)) {
                    return false
                }
                try {
                    Thread.sleep((50).toLong())
                } catch (ie: InterruptedException) {
                    (Thread.currentThread())!!.interrupt()
                    return false
                }
            }
        }
        /** Ports this session may hold: random session binds plus
             *  the legacy fixed defaults (orphan from an older build). */
        internal @JvmStatic fun enginePorts(): IntArray? {
            return enginePorts(sessionSocksPort, sessionPsiphonPort)
        }
        internal @JvmStatic fun enginePorts(socks: Int, psiphon: Int): IntArray? {
            var ports: java.util.LinkedHashSet<Int?>? = java.util.LinkedHashSet<Int?>()
            if ((socks > 0)) {
                (ports)!!.add(socks)
            }
            if ((psiphon > 0)) {
                (ports)!!.add(psiphon)
            }
            // Legacy fixed ports only for the no-session orphan check:
            // waiting on a squatter there delayed every disconnect of
            // a random-port session (audit v2.50).
            if ((ports)!!.isEmpty()) {
                (ports)!!.add(SOCKS_PORT)
                (ports)!!.add(PSIPHON_SOCKS_PORT)
            }
            var `out`: IntArray? = IntArray((ports)!!.size)
            var i: Int = 0
            __loop50@ for (p in (ports)!!) {
                (`out`)!![i++] = ((p)!!)!!
            }
            return `out`
        }
    }
}
