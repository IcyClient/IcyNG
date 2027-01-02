package com.ali.icyng

import java.util.regex.Pattern

/**
 * Pure connection-health decisions + log redaction (JVM-testable).
 * The service supplies probe results; this class decides reconnect of
 * the SAME profile or give-up so the policy is testable without Android.
 */
class Health {
    private constructor() {
    }
    enum class Decision {
        STAY, RECONNECT_SAME, GIVE_UP;
    }
    /** Ping sentinels: UNKNOWN = not measured yet this session (UI
         *  shows "—"); FAILED = a real probe ran and failed (UI shows
         *  exactly -1). The two must never be conflated, and a stale
         *  stored ping must never be shown as the live session ping. */
    /**
         * Connected may only be claimed when every real stage is done:
         * engine handshake ready, TUN established (or proxy-only mode),
         * and a probe through the tunnel answered. Anything less is
         * Connecting — never a false Connected.
         */
    /** A traffic probe is required whenever ping is applicable, and
         *  also in proxy-only mode for MITM/Serverless: without TUN,
         *  core-start alone proves nothing about the local proxy path,
         *  so Connected must not be claimed unprobed there. */
    /** No overall connect cap (owner/QA v2.46): a wait/probe with
         *  timeout <= 0 has NO deadline — it ends only on success, user
         *  cancel (generation change) or engine death, so a slow but
         *  healthy connection is never cut by a wall clock. A positive
         *  timeout remains a bounded per-attempt/trial budget. */
    /** Verdict for one wait/probe loop iteration: 0=keep waiting,
         *  1=stop (cancelled or engine dead), 2=stop (bounded budget
         *  exhausted). With no budget, elapsed time alone never stops
         *  a live, uncancelled wait. */
    /** Serverless TUN also needs traffic proof before Connected
         *  (v2.84); ping display stays N/A. MITM stays exempt: its
         *  personal CA is not trusted by the probe TLS stack. */
    /** What a health monitor may do after failed probes. A stale
         *  monitor (generation moved on / session stopped) must do
         *  NOTHING: it previously killed the new healthy session and
         *  reconnected the old profile, or leaked the restart claim
         *  while a scan was active and died, leaving fake Connected
         *  with auto-reconnect dead (audit v2.29). WAIT_SCAN keeps the
         *  monitor alive without consuming the restart claim. */
    enum class HealthAction {
        NONE, RESTART, WAIT_SCAN;
    }
    /** Psiphon selected-region verification (v2.85 rebuild):
         *  a measured code that differs is a real mismatch and must
         *  never keep carrying traffic on the wrong exit — reconnect
         *  the SAME profile (owner: never auto-disconnect by
         *  default), or fail closed only when the user explicitly
         *  turned autoReconnect off. An unknown measured country is
         *  inconclusive, not a mismatch: retry verification a
         *  bounded number of times, then keep the working session
         *  (a codeless geo reply must not disconnect Psiphon). */
    enum class RegionAction {
        KEEP, RETRY_VERIFY, RECONNECT, FAIL;
    }
    // Unknown country is not proof of the selected
    // region (owner/QA v2.85): retry, then fail or
    // reconnect; never keep as Connected.
    /** Connect button busy state: a connect started from widget /
         *  tile / boot / health-reconnect never sets the activity-local
         *  flag, so the in-app button must also honour the service
         *  CONNECTING state or a cancel tap starts a second connect. */
    /** Settings that only apply from the NEXT connection: changing
         *  them mid-session must warn instead of silently doing nothing
         *  (kill-switch false confidence, audit v2.29). */
    /**
         * Retry budget for one user tap. Engine (Aether/Psiphon) profiles
         * get exactly one attempt: each retry tears TUN down/up and the
         * user sees flapping. One attempt, then a clear error and stop.
         */
    /** Sheet scroll height fits window minus header (v2.81). */
    /** Probe targets: user URL first if valid (v2.81). */
    /** Widget size tier (dp): layout/font only. Every tier shows
         *  only the config name + coloured connection icon (v2.82). */
    /** Continuous widget scale (v2.91): every element grows
         *  smoothly with the actual widget size instead of jumping
         *  between fixed tiers. Base unit = min(width, height*1.6)
         *  so a wide-short pill and a tall-narrow widget both stay
         *  proportional; all values monotonic in both dimensions. */
    /** Probe round budget (v2.91, connect <1s): early rounds are
         *  short so a core that becomes ready mid-round is retried
         *  at once instead of waiting out a 2.25s TLS timeout;
         *  later rounds keep the full budget for slow-but-healthy
         *  configs. Serverless rounds stay bounded (inconclusive
         *  after 3), never 3 x 5s. */
    // Height decides content: a wide-but-short 4x2 widget
    // (~280x110dp) cannot fit speed/exit lines above the
    // button; width alone must not promote it to large
    // (audit v2.45: button pushed out of the frame).
    /** Back navigation decision (owner): sheet -> free page ->
         *  subs page -> help -> home tab -> exit. Separate pages
         *  always return to the previous page, never exit the app.
         *  0 exit, 1 sheet, 2 free, 3 subs, 4 help, 5 home. */
    /** Displayed home speed = proxy + direct (direct-heavy
         *  traffic must not read as zero on home). */
    /** EWMA smoothing for chunky (video) traffic: one empty
         *  1s sample decays the shown speed instead of flashing
         *  to zero; sustained zero still converges to zero. */
    /** Configured retries apply to engine profiles too (audit
         *  v2.63): returning 0 made autoReconnect-off disconnect an
         *  engine config after one failure, contradicting maxRetries. */
    /** Exponential backoff with cap. First retry is instant
         *  (owner v2.85: non-Aether connect must be immediate, no
         *  artificial delay), then 500ms,1s,2s,... max 30s. */
    /**
         * Decide after a failed probe / dropped core: reconnect the same
         * profile while retries remain, otherwise give up. The app never
         * switches to a different config on its own.
         */
    // Owner v2.57: a config never auto-disconnects. Keep
    // reconnecting the SAME profile (backoff caps the rate)
    // until it connects or the user stops it. Only an
    // explicit user opt-out (autoReconnect off) bounds the
    // retries, so that setting is real, not dead (v2.58).
    /** Settings that never affect the live session: toggling
         *  them must not restart a healthy VPN (audit v2.58). */
    /**
         * Parse core queryAllOutboundTrafficStats ("tag,uplink,bytes;...").
         * Sums every proxy outbound: tag "proxy" and balancer members
         * "proxy-*" (audit fix: previously only the single "proxy" tag).
         * Returns {uplinkDelta, downlinkDelta}.
         */
    // When real proxy/proxy-* tags exist they are the whole
    // story: also counting custom chain tags (frag/mitm/...)
    // double-counts the same bytes (audit v2.45). Custom-only
    // configs (no proxy tag) still count their outbounds so
    // their speed is not zero forever (audit v2.26).
    // A negative delta is a counter-reset artifact, never traffic
    // to subtract from the session totals.
    // proxy/proxy-* plus custom MITM/Serverless outbound tags
    // (frag/mitm/serverless/...): custom configs showed zero
    // speed forever when only proxy tags counted (audit v2.26).
    /** True when the core stats string carries at least one proxy /
         *  proxy-* outbound. False on null/empty or when only direct/chain
         *  tags are present — the stats loop logs that (throttled) instead
         *  of silently showing 0 speed forever. */
    /** True when stats carry a direct outbound (direct-only reads
         *  must still count direct traffic, audit v2.48). */
    /** Bytes/sec from a counter delta over the REAL elapsed time
         *  between the two reads (the stats tick is ~1s, never exactly 1s;
         *  after a failed tick the next delta spans the whole gap).
         *  Non-positive delta/elapsed -> 0, never a fabricated rate. */
    /** Duration of the first successful probe attempt, or PING_FAILED.
         *  Failed attempts before it are NOT added in: the reported ping
         *  is the successful attempt alone, not the cumulative time spent
         *  trying dead endpoints first (the 4375ms artifact). */
    /** Measured duration -> whole ms, rounded UP. Truncating would
         *  report a ping lower than the time that actually elapsed
         *  (a display number); the shown ping is never below reality. */
    /** A measured internet ping is always > 0 ms. A core/probe
         *  returning 0 (or any negative) did not measure anything, so
         *  the honest result is exactly PING_FAILED (-1 ms), never 0. */
    /** Median of measured samples (failed/negative samples ignored).
         *  Used to score a scanned endpoint: the lowest-median endpoint
         *  wins, so one lucky fast sample cannot understate its ping.
         *  No valid sample -> PING_FAILED. */
    // Upper median: never below either middle measurement.
    /** Connect-control animation policy: motion only while work is
         *  really running (connecting), plus a short settle pulse when
         *  the connection lands; then the ring is static (no forever
         *  redraw draining battery). Reduced motion -> never animate.
         *  state: 0 off, 1 connecting, 2 connected, 3 error. */
    /** Status dot (v2.91, approved icon): yellow dot fixed on
         *  top when idle (-1); while data really transfers it walks
         *  around the ring, one 45-degree frame per 0.1s. */
    /** Traffic direction from measured speeds only (v2.91):
         *  0 idle, 1 upload, 2 download, 3 both. */
    /** Real-delay test target: the user's stored URL when it is a
         *  valid HTTPS URL, else the default. The setting must really
         *  drive the test (it was stored but ignored), and a broken
         *  stored value must not silently turn every test into -1. */
    // userinfo (https://example.com@evil.example) would test
    // a different host than shown: reject.
    /** Link to share (QR/link): the stored raw link when present,
         *  else the link generated from the profile fields (manual /
         *  JSON-imported profiles have no raw link; sharing "" would
         *  produce an empty QR/text). Caller scrubs transient consent
         *  from whichever is chosen. */
    /** Bumped by every subscription/free refresh (which clears
         *  ping): a ping run started before the refresh must not
         *  resurrect its late results over the cleared values. */
    /** Tap another config while connected/connecting: switch
         *  immediately (owner), never just select and stay on old. */
    // Fresh generated link first (audit v2.80): rawLink is
    // the stale upstream text; rename/credential edits and
    // scrubbed detour/clash secrets must win in share/copy/
    // QR. rawLink stays fallback for custom profiles whose
    // generated form is empty.
    /** Scan/ping button animation runs only while the scan itself
         *  is really running and the user has not reduced motion. */
    // ------------------------------------------ v2.44A session guards
    /** A stats thread may publish speeds only for its own live
         *  generation while it is still the owning thread. A stale
         *  thread returning from a slow core query after a restart
         *  previously overwrote (or zeroed, on exit) the new
         *  session's speeds (audit v2.44A). */
    /** Total measured speed incl. direct: heavy direct traffic
         *  saturates the same link, so live-ping/health load checks
         *  that counted only proxy speed misjudged it as idle. */
    /** Above this total speed a live-ping probe only measures
         *  loaded latency and competes with the user's transfer. */
    /** Accept a live-ping result only when it really measured
         *  something and the link stayed light for the whole probe:
         *  a load spike mid-probe (or a starved probe returning -1)
         *  must not overwrite the last real ping (audit v2.44A). */
    enum class ProbeVerdict {
        ALIVE, INCONCLUSIVE, DEAD;
    }
    /** Native probe deadline verdict (see
     *  nativeProbeVerdict): accept the result, drop it as
     *  a timeout, or quarantine the still-running native
     *  call and discard its late result. */
    enum class NativeProbeVerdict {
        ACCEPT, TIMEOUT, QUARANTINE;
    }
    /** Health verdict after a probe. Real byte advance proves
         *  the data path even when the probe starved under load.
         *  But when the stats thread itself is stale (no successful
         *  read recently) or the link is saturated, a failed probe
         *  proves nothing either way: INCONCLUSIVE, so health does
         *  not restart a working transfer just because its byte
         *  counters froze (audit v2.44A). Callers cap consecutive
         *  inconclusive ticks so a truly dead tunnel still restarts.
         *  statsAgeMs < 0 means no successful stats read yet. */
    // Under load (v2.89): any real downlink advance proves
    // alive; saturated link = inconclusive, never cut.
    /** MITM/Serverless watchdog (ping is N/A for them, so they
         *  previously had NO monitor and a dead core showed fake
         *  Connected forever, audit v2.44A). A dead core is
         *  definitive; an unreachable local SOCKS needs 3 straight
         *  misses. autoReconnect off still stops the fake session
         *  with an error instead of leaving it Connected. */
    /** Flap guard as BACKOFF, never auto-disconnect (owner):
         *  repeated auto-restarts wait longer instead of stopping. */
    enum class WatchdogAction {
        NONE, RESTART, STOP_ERROR;
    }
    // Owner v2.57: never auto-disconnect by default;
    // restart instead of stopping. Only the user's explicit
    // autoReconnect opt-out stops with a clear error
    // (audit v2.62: parameter was ignored, UI dead).
    /** Geo asset usable at connect time: present, non-empty,
         *  and (for the bundled copy) exactly the asset size — a
         *  truncated extraction must fail the connect clearly
         *  instead of breaking routing inside the core. A
         *  user-updated file was hash-verified at install, so any
         *  non-empty size is accepted; expectedSize <= 0 means the
         *  asset size was unknown. */
    /** Interim 1xx (100 Continue, 103 Early Hints, ...): headers
         *  follow, then the REAL final response. Treating it as final
         *  made the next status line/headers the "body" (v2.56).
         *  101 Switching Protocols is final, not interim. */
    /** Loopback proxy credentials are usable only as a pair. */
    // --------------------------------- SOCKS5-auth HTTPS probe
    // The loopback SOCKS inbound requires username/password
    // (audit v2.44A), so internal probes cannot rely on a plain
    // java.net.Proxy (no credentials). This minimal client does
    // the RFC1928/1929 handshake itself, then TLS with hostname
    // verification; it never falls back to a direct connection.
    class HttpsResult {
        @JvmField var status: Int = 0
        @JvmField var body: String? = null
        internal constructor(status: Int, body: String?) {
            this.status = status
            this.body = body
        }
    }
    /** Open a TCP stream through the loopback SOCKS5 proxy to
         *  destHost:destPort (domain form, resolved by the core).
         *  Throws on any handshake/auth failure. */
    // Wall-clock deadline over connect+handshake (audit
    // v2.51): SoTimeout is per-read, so a slow-drip SOCKS
    // peer (one byte per read window) held probes/fetches
    // far past their budget. Closing the socket at the
    // deadline aborts whatever read is in flight.
    // no cap (v2.78)
    /** SOCKS5 greeting/auth/connect over already-open streams
         *  (split out so the protocol is JVM-testable without a
         *  loopback listener). Throws on any failure. */
    // Auth downgrade refused: with credentials set a
    // noauth answer means a squatter, not our core.
    // reserved
    /** Bounded engine-log line (audit v2.52): BufferedReader
         *  .readLine() allocates the whole line, so one endless
         *  engine line OOMs the app. Keeps at most max chars and
         *  discards the rest of the line; null only at EOF. */
    /** Chunked body with overflow-safe cap + in-loop deadline
         *  (audit v2.52): buf.size()+size wrapped negative for a
         *  near-Long.MAX chunk, and slow-drip inside one chunk
         *  never hit the deadline check. */
    // trailing CRLF
    /** HTTPS GET through the authenticated loopback SOCKS.
         *  Returns status + body (capped 64 KiB); throws on any
         *  transport/TLS failure — never a direct fallback. */
    // Wall-clock deadline (audit v2.48): SoTimeout is per-read,
    // so a slow-drip endpoint could hold a probe forever.
    // Closing the raw socket at the deadline aborts any read.
    // no cap (v2.79)
    // Skip interim 1xx responses (v2.56): each carries
    // headers only; the final response follows.
    // Duplicate differing/invalid values are
    // never last-wins (audit v2.72).
    // Trailer headers until the empty line.
    /* skip */
    // Stream with a fixed buffer (audit v2.52):
    // readFully(size) allocated the declared
    // chunk size up front, so a 1 GiB chunk
    // header OOMed before the 64 KiB cap ran.
    // CRLF after chunk
    /** Cached country first, then every other candidate: a
         *  dead cached winner is measured and falls back to the
         *  full trial instead of being trusted blind (v2.51). */
    // ----------------------- direct-fetch cancel registry
    // A direct fetch started while idle kept leaking real
    // IP/DNS after connecting began: the gate only refused NEW
    // fetches (audit v2.51). Every direct fetch registers a
    // cancel action; entering CONNECTING cancels them all.
    // --------------------------------- generic SOCKS HTTP fetch
    // java.net.Proxy SOCKS resolves the destination hostname with
    // the LOCAL resolver on Android before the SOCKS request, so
    // connected-state fetches (update/subscription/exit-IP/probe)
    // leaked DNS outside the tunnel and could not authenticate
    // with the ephemeral loopback pair (audit v2.48/v2.49). This
    // client sends the domain form (atyp=3) through the core,
    // authenticates when creds are given, verifies TLS hostname,
    // and never falls back direct.
    class SocksHttpResponse {
        @JvmField var status: Int = 0
        @JvmField var headers: MutableMap<String?, String?>? = null
        @JvmField var body: ByteArray? = null
        internal constructor(status: Int, headers: MutableMap<String?, String?>?, body: ByteArray?) {
            this.status = status
            this.headers = headers
            this.body = body
        }
        open fun header(name: String?): String? {
            var v: String? = (headers)!!.`get`((name)!!.lowercase(java.util.Locale.ROOT))
            return (if ((v == null)) "" else v)
        }
    }
    /** Sink asked to stop (cancel/cap): abort now, never
         *  drain the rest of the body (audit v2.56). */
    class SinkStopped : java.io.IOException {
        constructor() : super("sink stopped") {
        }
    }
    fun interface SocksBodySink {
        /** Return false to abort (cancel / cap exceeded). */
        fun write(buf: ByteArray?, off: Int, len: Int): Boolean
    }
    /** Cancellable socket holder so stop() can cut a fetch now.
     *  The socket must be attached BEFORE connect/handshake: a
     *  blackhole SOCKS listener accepts TCP and never answers the
     *  greeting, so a holder assigned only after socksConnect
     *  returns is still null when stop() closes it and the probe
     *  rides out its full timeout (V241 scan-cancel). close() is
     *  terminal and race-safe: attach() after close() closes the
     *  socket at once and reports false. */
    class SocketHolder {
        @Volatile @JvmField var socket: java.net.Socket? = null
        @Volatile private var closed: Boolean = false
        /** Register s for cancellation; false if already closed
         *  (s is closed here, caller must abort). */
        @Synchronized open fun attach(s: java.net.Socket?): Boolean {
            if (closed) {
                try {
                    s?.close()
                } catch (ignored: Exception) {
                }
                return false
            }
            socket = s
            return true
        }
        /** Forget s after normal completion (does not reopen a
         *  closed holder). */
        @Synchronized open fun detach(s: java.net.Socket?) {
            if (socket == s) {
                socket = null
            }
        }
        @Synchronized open fun close() {
            closed = true
            var s: java.net.Socket? = socket
            socket = null
            if ((s != null)) {
                try {
                    (s)!!.close()
                } catch (ignored: Exception) {
                }
            }
        }
    }
    companion object {
        const val PING_UNKNOWN: Long = (-(2)).toLong()
        const val PING_FAILED: Long = (-(1)).toLong()
        // batch2-23: total probe budget is timeoutMs, not
        // timeoutMs per phase/read.
        @JvmStatic fun deadlineExceeded(elapsedMs: Long, timeoutMs: Long): Boolean {
            return ((timeoutMs > (0).toLong()) && (elapsedMs >= timeoutMs))
        }
        @JvmStatic fun waitVerdict(cancelled: Boolean, engineAlive: Boolean, elapsedMs: Long, timeoutMs: Long): Int {
            if ((cancelled || !(engineAlive))) {
                return 1
            }
            if (deadlineExceeded(elapsedMs, timeoutMs)) {
                return 2
            }
            return 0
        }
        @JvmStatic fun probeRequired(pingApplicable: Boolean, proxyOnly: Boolean): Boolean {
            return (pingApplicable || proxyOnly)
        }
        /** fix2 defect 6: MITM/Serverless (dataPlaneProofRequired)
         *  always need a real bounded data-plane probe before
         *  Connected, TUN or not; a live listener/TUN alone is
         *  never proof and an inconclusive probe never claims
         *  success. MITM probes trust only the personal CA via
         *  mitmProbeFactory. */
        @JvmStatic fun probeRequired(pingApplicable: Boolean, proxyOnly: Boolean, dataPlaneProofRequired: Boolean): Boolean {
            return ((pingApplicable || proxyOnly) || dataPlaneProofRequired)
        }
        /** fix2 defect 3: shape=reverse carries WARP through
         *  Psiphon, so the selected exit country is the WARP
         *  exit: when the engine is the final exit it must be
         *  measured and a mismatch/unknown fails the attempt,
         *  exactly like a Psiphon exit. No selection, a non-
         *  reverse shape, or a later exit hop means no claim. */
        @JvmStatic fun reverseExitRegion(shape: String?,
                exitLoc: String?,
                engineIsFinalExit: Boolean): String {
            var loc: String = (exitLoc ?: "").trim { it <= ' ' }
                .uppercase(java.util.Locale.ROOT)
            return if (engineIsFinalExit
                    && "reverse".equals((shape ?: "")
                        .trim { it <= ' ' }, true)
                    && loc.isNotEmpty()) loc else ""
        }
        /** Region to re-check periodically (fix2 defect 17):
         *  Tor exit selection wins when set, else Psiphon. */
        @JvmStatic fun expectedRegionForCheck(
                torRegion: String?, psiRegion: String?): String {
            var tor: String = (torRegion ?: "").trim { it <= ' ' }
            return if (tor.isNotEmpty()) tor
                else (psiRegion ?: "").trim { it <= ' ' }
        }
        @JvmStatic fun healthAction(genMatch: Boolean, running: Boolean, failures: Int, scanActive: Boolean): Health.HealthAction? {
            if (((!(genMatch) || !(running)) || (failures < 3))) {
                return HealthAction.NONE
            }
            if (scanActive) {
                return HealthAction.WAIT_SCAN
            }
            return HealthAction.RESTART
        }
        @JvmStatic fun regionAction(expected: String?, measured: String?, attempt: Int, maxAttempts: Int, autoReconnect: Boolean): Health.RegionAction? =
            regionActionVerified(expected, measured, attempt,
                maxAttempts, autoReconnect, false)
        /** verifiedAtConnect (audit v3.04): the exit country was
         *  already measured correct before Connected; a later
         *  codeless geo reply keeps the session (inconclusive),
         *  while a true measured mismatch still reconnects/
         *  fails exactly as before. */
        @JvmStatic fun regionActionVerified(expected: String?, measured: String?, attempt: Int, maxAttempts: Int, autoReconnect: Boolean, verifiedAtConnect: Boolean): Health.RegionAction? {
            var exp: String = (if ((expected == null)) "" else ((expected)!!.trim { it <= ' ' })!!.uppercase(java.util.Locale.ROOT))
            var got: String = (if ((measured == null)) "" else ((measured)!!.trim { it <= ' ' })!!.uppercase(java.util.Locale.ROOT))
            if (((exp)!!.isEmpty() || (exp)!!.equals(got))) {
                return RegionAction.KEEP
            }
            if ((got)!!.isEmpty()) {
                if (((attempt + 1) < Math.max(1, maxAttempts))) {
                    return RegionAction.RETRY_VERIFY
                }
                if (verifiedAtConnect) return RegionAction.KEEP
                return (if (autoReconnect) RegionAction.RECONNECT else RegionAction.FAIL)
            }
            return (if (autoReconnect) RegionAction.RECONNECT else RegionAction.FAIL)
        }
        @JvmStatic fun connectBusy(running: Boolean, localConnecting: Boolean, serviceConnecting: Boolean): Boolean {
            return ((running || localConnecting) || serviceConnecting)
        }
        @JvmStatic fun nextConnectionWarning(key: String?, busy: Boolean): Boolean {
            if ((!(busy) || (key == null))) {
                return false
            }
            when (key) {
                "proxyOnly", "killSwitch", "localDns", "lanShare", "fakeDns", "hevTun" -> {
                    return true
                }
                else -> {
                    return false
                }
            }
        }
        /** VPN consent is only needed when a TUN will be
         *  established; proxy-only mode never calls
         *  VpnService.prepare (PattNG parity, audit #3). */
        /** Native probe deadline: a measureOutboundDelay
         *  style native call that has not answered within
         *  this budget is abandoned by the caller; the
         *  still-running native call is quarantined (its
         *  late result discarded, never applied to a newer
         *  session). Pure policy; the service owns threads. */
        const val PROBE_DEADLINE_MS: Long = 12000L
        /** Cap on concurrently quarantined native probes;
         *  at the cap no new native probe should start. */
        const val PROBE_QUARANTINE_CAP: Int = 8
        /** Decide a finished/abandoned native probe:
         *  answered within the deadline = ACCEPT; given up
         *  within the deadline (cancel/early timeout) =
         *  TIMEOUT; past the deadline (answered late or
         *  still running) = QUARANTINE, unless the
         *  quarantine cap is already reached, in which
         *  case the result is simply dropped as TIMEOUT. */
        @JvmStatic fun nativeProbeVerdict(elapsedMs: Long,
                answered: Boolean,
                quarantinedCount: Int): Health.NativeProbeVerdict {
            if (elapsedMs > PROBE_DEADLINE_MS) {
                return if (quarantinedCount
                        < PROBE_QUARANTINE_CAP)
                    NativeProbeVerdict.QUARANTINE
                else NativeProbeVerdict.TIMEOUT
            }
            return if (answered) NativeProbeVerdict.ACCEPT
                else NativeProbeVerdict.TIMEOUT
        }
        /** True when no new native probe should start
         *  because quarantined calls already fill the cap. */
        @JvmStatic fun nativeProbeQuarantineFull(
                quarantinedCount: Int): Boolean {
            return quarantinedCount >= PROBE_QUARANTINE_CAP
        }
        /** Milliseconds left in the native probe deadline
         *  (0 once it has passed). */
        @JvmStatic fun nativeProbeDeadlineRemainingMs(
                elapsedMs: Long): Long {
            return Math.max(0L, PROBE_DEADLINE_MS - elapsedMs)
        }
        /** Split one log line into {tag, content} for
         *  cockpit display: "[tag] content" and
         *  "tag: content" (short spaceless tag) split;
         *  anything else is {"", line}. Pure. */
        @JvmStatic fun splitLogLine(line: String?):
                MutableList<String?> {
            var out: MutableList<String?> = ArrayList()
            var t: String = (line ?: "").trim { it <= ' ' }
            if (t.startsWith("[")) {
                var close: Int = t.indexOf(']')
                if (close > 1 && close <= 34) {
                    out.add(t.substring(1, close)
                        .trim { it <= ' ' })
                    out.add(t.substring(close + 1)
                        .trim { it <= ' ' })
                    return out
                }
            }
            var colon: Int = t.indexOf(": ")
            if (colon in 1..32) {
                var tag: String = t.substring(0, colon)
                if (!tag.contains(" ")
                        && !tag.contains("/")) {
                    out.add(tag)
                    out.add(t.substring(colon + 2)
                        .trim { it <= ' ' })
                    return out
                }
            }
            out.add("")
            out.add(t)
            return out
        }
        /** Log lines matching a search query (case-insensitive
         *  substring); blank query returns the text unchanged. */
        @JvmStatic fun filterLog(text: String?,
                query: String?): String {
            var q: String = (query ?: "").trim { it <= ' ' }
                .lowercase(java.util.Locale.ROOT)
            if (q.isEmpty()) return text ?: ""
            var out: MutableList<String> = ArrayList()
            for (line in (text ?: "").split("\n")) {
                if (line.lowercase(java.util.Locale.ROOT)
                        .contains(q)) {
                    out.add(line)
                }
            }
            return if (out.isEmpty()) "\u2014"
                else out.joinToString("\n")
        }
        @JvmStatic fun vpnConsentRequired(proxyOnly: Boolean): Boolean {
            return !proxyOnly
        }
        @JvmStatic fun canClaimConnected(engineReady: Boolean, tunReady: Boolean, proxyOnly: Boolean, probeOk: Boolean): Boolean {
            return ((engineReady && ((tunReady || proxyOnly))) && probeOk)
        }
        @JvmStatic fun sheetScrollHeight(windowH: Int, headH: Int): Int {
            var want: Int = ((windowH * 0.82f)).toInt()
            var fit: Int = Math.max(120, (windowH - headH))
            return Math.min(want, fit)
        }
        @JvmStatic fun probeTargets(configured: String?): MutableList<String?>? {
            var `out`: MutableList<String?>? = java.util.ArrayList<String?>()
            var u: String? = realDelayUrl(configured)
            (`out`)!!.add(u)
            // R3-13: second delay URL next; trace targets
            // remain only as connect-proof fallbacks.
            __loop1@ for (d in arrayOf(REAL_DELAY_URL_SECOND, "https://www.cloudflare.com/cdn-cgi/trace", "https://one.one.one.one/cdn-cgi/trace")) {
                if (!((`out`)!!.contains((d)!!))) {
                    (`out`)!!.add(d)
                }
            }
            return `out`
        }
        @JvmStatic fun regionMatches(selected: String?, measured: String?): Boolean {
            if (((selected == null) || ((selected)!!.trim { it <= ' ' })!!.isEmpty())) {
                return true
            }
            if (((measured == null) || ((measured)!!.trim { it <= ' ' })!!.isEmpty())) {
                return true
            }
            return ((selected)!!.trim { it <= ' ' })!!.equals((measured)!!.trim { it <= ' ' }, true)
        }
        @JvmStatic fun portConflict(a: Int, b: Int, c: Int): Boolean {
            return (((a == b) || (a == c)) || (b == c))
        }
        @JvmStatic fun widgetUnit(widthDp: Int, heightDp: Int): Float {
            var w: Float = (Math.max(80, widthDp)).toFloat()
            var h: Float = (Math.max(40, heightDp)).toFloat()
            return Math.min(w, (h * 1.6f))
        }
        @JvmStatic fun widgetStatusSp(widthDp: Int, heightDp: Int): Float {
            return clampF((widgetUnit(widthDp, heightDp) / 9.5f), 12f, 48f)
        }
        @JvmStatic fun widgetConfigSp(widthDp: Int, heightDp: Int): Float {
            return clampF((widgetUnit(widthDp, heightDp) / 12.5f), 11f, 30f)
        }
        @JvmStatic fun widgetTitleSp(widthDp: Int, heightDp: Int): Float {
            return clampF((widgetUnit(widthDp, heightDp) / 14f), 10f, 34f)
        }
        @JvmStatic fun widgetAppIconDp(widthDp: Int, heightDp: Int): Float {
            return clampF((widgetUnit(widthDp, heightDp) / 6.5f), 14f, 80f)
        }
        @JvmStatic fun widgetConnIconDp(widthDp: Int, heightDp: Int): Float {
            var byUnit: Float = (widgetUnit(widthDp, heightDp) / 3.1f)
            var byHeight: Float = (Math.max(40, heightDp) * 0.72f)
            var byWidth: Float = (Math.max(80, widthDp) * 0.34f)
            return clampF(Math.min(byUnit, Math.min(byHeight, byWidth)), 24f, 220f)
        }
        @JvmStatic fun widgetPaddingDp(widthDp: Int, heightDp: Int): Float {
            return clampF((widgetUnit(widthDp, heightDp) / 16f), 4f, 36f)
        }
        /** Real current widget size from AppWidget options: the
         *  bundle carries both orientations (minW/maxH = portrait,
         *  maxW/minH = landscape); combining maxW+maxH sized the
         *  widget for a shape it never has (audit v3.02). */
        @JvmStatic fun widgetSize(minW: Int, maxW: Int, minH: Int, maxH: Int, landscape: Boolean): IntArray {
            return if (landscape) intArrayOf(Math.max(1, maxW), Math.max(1, minH))
                else intArrayOf(Math.max(1, minW), Math.max(1, maxH))
        }
        /** Widget tap toggles: while Connecting a tap stops the
         *  attempt, so the action label must say Disconnect, not
         *  Connect (audit v3.02). statusCode: 0 disc,1 conn-ing,
         *  2 connected,3 error (IcyVpnService ST_*). */
        @JvmStatic fun widgetActionDisconnect(running: Boolean, statusCode: Int): Boolean {
            return (running && statusCode == 2) || statusCode == 1
        }
        /** Notification state key: every non-connected state used
         *  to read "Connecting" (audit v3.02). */
        @JvmStatic fun notificationState(running: Boolean, statusCode: Int): String {
            return when {
                running && statusCode == 2 -> "connected"
                statusCode == 1 -> "connecting"
                statusCode == 3 -> "error"
                else -> "disconnected"
            }
        }
        /** Notification title from a profile name: subscription
         *  names are attacker-controlled text — strip controls /
         *  bidi overrides, collapse whitespace, redact link-like
         *  content, truncate on a code-point boundary (audit
         *  v3.02: raw name, surrogate-splitting substring). */
        @JvmStatic fun notificationTitle(name: String?, fallback: String?): String {
            var clean: String = redact(if (name == null) "" else name) ?: ""
            var sb: StringBuilder = StringBuilder()
            var lastSpace: Boolean = true
            for (c in clean) {
                var bad: Boolean = c < ' ' || c == '\u007f' ||
                    (c >= '\u202a' && c <= '\u202e') ||
                    (c >= '\u2066' && c <= '\u2069') || c == '\ufeff'
                if (bad || c.isWhitespace()) {
                    if (!lastSpace) { sb.append(' '); lastSpace = true }
                } else { sb.append(c); lastSpace = false }
            }
            var t: String = sb.toString().trim()
            if (t.isEmpty()) return if (fallback == null) "" else fallback
            if (t.codePointCount(0, t.length) > 40) {
                t = t.substring(0, t.offsetByCodePoints(0, 40)).trim() + "…"
            }
            return t
        }
        /** Constant-time-ish compare for the per-install
         *  autoConnect token; a missing/short stored token never
         *  matches (audit v3.02). */
        @JvmStatic fun tokenMatches(stored: String?, supplied: String?): Boolean {
            if (stored == null || supplied == null) return false
            if (stored.length < 32 || stored.length != supplied.length) return false
            var diff: Int = 0
            for (i in stored.indices) diff = diff or (stored[i].code xor supplied[i].code)
            return diff == 0
        }
        /** Byte count text; negatives (counter reset/race) clamp
         *  to 0 instead of "-2048 B" (audit v3.02). */
        @JvmStatic fun bytesText(v: Long): String {
            var n: Long = Math.max(0L, v)
            return when {
                n < 1024L -> "$n B"
                n < 1024L * 1024 -> String.format(java.util.Locale.US, "%.1f KB", n / 1024.0)
                n < 1024L * 1024 * 1024 -> String.format(java.util.Locale.US, "%.1f MB", n / 1048576.0)
                else -> String.format(java.util.Locale.US, "%.2f GB", n / 1073741824.0)
            }
        }
        /** Duration text; negatives clamp to 00:00:00 instead of
         *  "00:-1:-1" (audit v3.02). */
        @JvmStatic fun durationText(sec: Long): String {
            var n: Long = Math.max(0L, sec)
            return String.format(java.util.Locale.US, "%02d:%02d:%02d",
                n / 3600, (n % 3600) / 60, n % 60)
        }
        internal @JvmStatic fun clampF(v: Float, lo: Float, hi: Float): Float {
            return Math.max(lo, Math.min(hi, v))
        }
        // R3-16: no overall connect budget/deadline helpers;
        // each attempt keeps its own timeout and maxRetries.
        /** fix2 defect 15: escalating probe-loop backoff with
         *  bounded jitter (25ms first retry stays fast, then
         *  50/100/200/400/800ms cap) instead of a flat 25ms
         *  hammer. jitterMs is clamped to half the base. */
        @JvmStatic fun probeBackoffMs(round: Int,
                jitterMs: Long): Long {
            var base: Long = when {
                round <= 0 -> 25L
                round == 1 -> 50L
                round == 2 -> 100L
                round == 3 -> 200L
                round == 4 -> 400L
                else -> 800L
            }
            var jitter: Long = Math.max(0L,
                Math.min(jitterMs, base / 2L))
            return base + jitter
        }
        /** fix2 defect 16: health cadence is capped so a dead
         *  data plane cannot stay Connected for hours: base
         *  interval at most 300s (watchdog-only 15s), and once
         *  a failure is seen re-probe every 15s. */
        @JvmStatic fun healthIntervalSec(configuredSec: Int,
                watchdogOnly: Boolean, failures: Int): Int {
            if (watchdogOnly || failures > 0) return 15
            var sec: Int = if (configuredSec <= 0) 60
                else configuredSec
            return Math.max(30, Math.min(300, sec))
        }
        /** Independent cap after the first health failure
         *  (fix2 defect 16): restart/stop decision at most
         *  120s after it, regardless of interval/failure
         *  count arithmetic. */
        const val HEALTH_FAILURE_DEADLINE_MS: Long = 120000L
        @JvmStatic fun healthFailureDeadlineExceeded(
                firstFailureAtMs: Long, nowMs: Long,
                failures: Int): Boolean =
            failures > 0 && firstFailureAtMs > 0L &&
                (nowMs - firstFailureAtMs >=
                    HEALTH_FAILURE_DEADLINE_MS)
        /** fix2 defect 48: claim a new underlying network when
         *  none is claimed, it is the claimed one, or the
         *  claimed one is no longer a validated candidate
         *  (Wi-Fi -> mobile switch). A secondary network never
         *  hijacks a still-valid claimed network. */
        @JvmStatic fun shouldClaimUnderlying(
                hasCurrent: Boolean, sameAsCurrent: Boolean,
                currentIsCandidate: Boolean,
                newIsCandidate: Boolean): Boolean =
            newIsCandidate && (!hasCurrent || sameAsCurrent
                || !currentIsCandidate)
        /** fix2 defect 37: notification dedupe key covers
         *  everything buildNotification renders: direct speeds,
         *  notifSpeed, theme/appearance/dynamic color and
         *  language, not only proxy speed/name/status. */
        @JvmStatic fun notificationDedupeKey(
                statusCode: Int, running: Boolean,
                direction: Int, upSpeed: Long, downSpeed: Long,
                directUpSpeed: Long, directDownSpeed: Long,
                pingMs: Long, name: String?, protocol: String?,
                notifSpeed: Boolean, appearance: String?,
                theme: String?, themeId: String?,
                dynamicColor: Boolean,
                language: String?): String =
            listOf(statusCode.toString(), running.toString(),
                direction.toString(), upSpeed.toString(),
                downSpeed.toString(), directUpSpeed.toString(),
                directDownSpeed.toString(), pingMs.toString(),
                name ?: "", protocol ?: "",
                notifSpeed.toString(), appearance ?: "",
                theme ?: "", themeId ?: "",
                dynamicColor.toString(), language ?: "")
                .joinToString("|")
        /** Inner-hop scan grace (table 27): settle may not
         *  fail while the grace window after the first proven
         *  outer endpoint is still open. */
        const val INNER_SCAN_GRACE_MS: Long = 5000L
        @JvmStatic fun innerScanGraceActive(outerOnly: Boolean,
                innerKnown: Boolean, settleDeadlineMs: Long,
                nowMs: Long): Boolean =
            outerOnly && !innerKnown && settleDeadlineMs > 0L
                && nowMs < settleDeadlineMs + INNER_SCAN_GRACE_MS
        /** MITM probe trust (table 1): a factory trusting ONLY
         *  the user's personal CA, used solely for the connect
         *  probe through the tunnel; user traffic keeps the
         *  system trust store. Null on any parse failure. */
        @JvmStatic fun mitmProbeFactory(certPem: String?):
                javax.net.ssl.SSLSocketFactory? {
            return try {
                var der: ByteArray? = Profile.pemDerPublic(
                    certPem, "CERTIFICATE") ?: return null
                var cert = java.security.cert.CertificateFactory
                    .getInstance("X.509").generateCertificate(
                        java.io.ByteArrayInputStream(der))
                var ks = java.security.KeyStore.getInstance(
                    java.security.KeyStore.getDefaultType())
                ks.load(null, null)
                ks.setCertificateEntry("icyng-mitm-ca", cert)
                var tmf = javax.net.ssl.TrustManagerFactory
                    .getInstance(javax.net.ssl.TrustManagerFactory
                        .getDefaultAlgorithm())
                tmf.init(ks)
                var ctx = javax.net.ssl.SSLContext
                    .getInstance("TLS")
                ctx.init(null, tmf.trustManagers, null)
                ctx.socketFactory
            } catch (e: Throwable) { null }
        }
        @JvmStatic fun probeRoundTimeoutMs(round: Int, serverless: Boolean): Int {
            if (serverless) {
                // Per-host budget now (race does not divide,
                // v3.02): same effective per-try as before
                // (4000/4, 6000/4) so the bounded Serverless
                // inconclusive window is unchanged.
                return (if ((round <= 0)) 1600 else (if ((round == 1)) 6000 else 9000))
            }
            if ((round <= 0)) {
                return 1600
            }
            if ((round == 1)) {
                return 6000
            }
            return 9000
        }
        @JvmStatic fun widgetTier(widthDp: Int, heightDp: Int): Int {
            if (((widthDp < 180) || (heightDp < 132))) {
                return 0
            }
            if (((heightDp >= 170) && (widthDp >= 200))) {
                return 2
            }
            return 1
        }
        @JvmStatic fun backAction(sheetOpen: Boolean, freePage: Boolean, subsPage: Boolean, helpOpen: Boolean, tab: Int): Int {
            if (sheetOpen) {
                return 1
            }
            if (freePage) {
                return 2
            }
            if (subsPage) {
                return 3
            }
            if (((tab == 3) && helpOpen)) {
                return 4
            }
            if ((tab != 0)) {
                return 5
            }
            return 0
        }
        @JvmStatic fun displaySpeed(proxy: Long, direct: Long): Long {
            return (Math.max((0).toLong(), proxy) + Math.max((0).toLong(), direct))
        }
        /** Instant real speed for the normal-cadence notification (v2.95
         *  phone report: numbers stayed fixed / changed late).
         *  EWMA halving lagged seconds behind real traffic. */
        @JvmStatic fun instantSpeed(sample: Long): Long {
            return Math.max((0).toLong(), sample)
        }
        @JvmStatic fun smoothSpeed(prev: Long, sample: Long): Long {
            var sample = sample
            if ((prev <= (0).toLong())) {
                return Math.max((0).toLong(), sample)
            }
            if ((sample < (0).toLong())) {
                sample = (0).toLong()
            }
            var v: Long = (((prev + sample)) / 2)
            return ((if (((v < (1024).toLong()) && (sample == (0).toLong()))) (0).toLong() else v)).toLong()
        }
        @JvmStatic fun maxRetriesFor(engineProfile: Boolean, configured: Int): Int {
            return Math.max(0, configured)
        }
        @JvmStatic fun backoffMs(attempt: Int): Long {
            if ((attempt <= 0)) {
                return 0L
            }
            var a: Int = Math.min(attempt, 10)
            return Math.min(30000L, (250L shl a))
        }
        @JvmStatic fun decide(consecutiveFailures: Int, maxRetries: Int, autoReconnect: Boolean): Health.Decision? {
            if ((!(autoReconnect) && (consecutiveFailures > Math.max(0, maxRetries)))) {
                return Decision.GIVE_UP
            }
            return Decision.RECONNECT_SAME
        }
        /** vc32600 silent no-connect: auto-reconnect-forever is
         *  for a session that once connected. A profile that has
         *  never connected in this attempt must give up after
         *  maxRetries so ST_ERROR + stage error surface instead
         *  of an endless silent Connecting loop. */
        @JvmStatic fun decideInitial(consecutiveFailures: Int,
                maxRetries: Int, autoReconnect: Boolean,
                everConnected: Boolean): Health.Decision? {
            if (!everConnected
                    && consecutiveFailures > Math.max(0, maxRetries)) {
                return Decision.GIVE_UP
            }
            return decide(consecutiveFailures, maxRetries,
                autoReconnect)
        }
        @JvmStatic fun nonSessionToggle(key: String?): Boolean {
            if ((key == null)) {
                return false
            }
            when (key) {
                "dynamicColor", "twoColumn", "notifSpeed", "deleteConfirm", "allGroupTab", "connectAfterBoot", "autoDeleteInvalid", "autoReconnect", "updatePrerelease", "autoExitIp", "autoSort", "exitIpAuto", "sortAuto", "bootConnect" -> {
                    return true
                }
                else -> {
                    return false
                }
            }
        }
        @JvmStatic fun sumProxyStats(stats: String?): LongArray? {
            var up: Long = (0).toLong()
            var down: Long = (0).toLong()
            if ((stats == null)) {
                return longArrayOf((0).toLong(), (0).toLong())
            }
            var hasProxy: Boolean = false
            // batch8-perf17: stats parse uses char split, no regex compile per pass.
            __loop2@ for (part in ((stats)!!.split(';'))!!) {
                var f: Array<String?>? = (part)!!.split(',').toTypedArray()
                if ((((f)!!.size == 3) && isRealProxyTag((f)!![0]))) {
                    hasProxy = true
                    break@__loop2
                }
            }
            __loop3@ for (part in ((stats)!!.split(';'))!!) {
                var f: Array<String?>? = (part)!!.split(',').toTypedArray()
                if (((f)!!.size != 3)) {
                    continue@__loop3
                }
                if ((if (hasProxy) !(isRealProxyTag((f)!![0])) else !(isProxyTag((f)!![0])))) {
                    continue@__loop3
                }
                var v: Long = 0L
                try {
                    v = java.lang.Long.parseLong(((f)!![2])!!.trim { it <= ' ' })
                } catch (e: Exception) {
                    continue@__loop3
                }
                if ((v < (0).toLong())) {
                    continue@__loop3
                }
                if ("uplink".equals(((f)!![1])!!.trim { it <= ' ' }, true)) {
                    up = saturatingAdd(up, v)
                } else if ("downlink".equals(((f)!![1])!!.trim { it <= ' ' }, true)) {
                    down = saturatingAdd(down, v)
                }
            }
            return longArrayOf(up, down)
        }
        private @JvmStatic fun isRealProxyTag(rawTag: String?): Boolean {
            if ((rawTag == null)) {
                return false
            }
            var tag: String = ((rawTag)!!.trim { it <= ' ' })!!.lowercase(java.util.Locale.ROOT)
            return ((tag)!!.equals("proxy") || (tag)!!.startsWith("proxy-"))
        }
        private @JvmStatic fun isProxyTag(rawTag: String?): Boolean {
            if ((rawTag == null)) {
                return false
            }
            var tag: String = ((rawTag)!!.trim { it <= ' ' })!!.lowercase(java.util.Locale.ROOT)
            if (((((((((((tag)!!.isEmpty() || (tag)!!.equals("direct")) || (tag)!!.equals("dns-out")) || (tag)!!.equals("dns")) || (tag)!!.equals("api")) || (tag)!!.startsWith("dns-")) || (tag)!!.startsWith("api-")) || (tag)!!.equals("block")) || (tag)!!.startsWith("direct-")) || (tag)!!.startsWith("chain"))) {
                return false
            }
            return true
        }
        @JvmStatic fun statsHasDirectTag(stats: String?): Boolean {
            if ((stats == null)) {
                return false
            }
            __loop4@ for (part in ((stats)!!.split(';'))!!) {
                var f: Array<String?>? = (part)!!.split(',').toTypedArray()
                if ((((f)!!.size == 3) && "direct".equals(((f)!![0])!!.trim { it <= ' ' }, true))) {
                    return true
                }
            }
            return false
        }
        @JvmStatic fun statsHasProxyTag(stats: String?): Boolean {
            if ((stats == null)) {
                return false
            }
            __loop5@ for (part in ((stats)!!.split(';'))!!) {
                var f: Array<String?>? = (part)!!.split(',').toTypedArray()
                if ((((f)!!.size == 3) && isProxyTag((f)!![0]))) {
                    return true
                }
            }
            return false
        }
        @JvmStatic fun speedBytesPerSec(deltaBytes: Long, elapsedMs: Long): Long {
            if (((deltaBytes <= (0).toLong()) || (elapsedMs <= (0).toLong()))) {
                return (0).toLong()
            }
            return (Math.round(((deltaBytes * 1000.0) / elapsedMs))).toLong()
        }
        @JvmStatic fun firstSuccessfulAttemptMs(durationsMs: LongArray?, succeeded: BooleanArray?): Long {
            if (((durationsMs == null) || (succeeded == null))) {
                return PING_FAILED
            }
            var n: Int = Math.min((durationsMs)!!.size, (succeeded)!!.size)
            var i____loop6: Int = 0
            __loop6@ while ((i____loop6 < n)) {
                if ((succeeded)!![i____loop6]) {
                    return Math.max((1).toLong(), (durationsMs)!![i____loop6])
                }
                i____loop6++
            }
            return PING_FAILED
        }
        @JvmStatic fun pingMsFromNanos(nanos: Long): Long {
            if ((nanos <= (0).toLong())) {
                return (1).toLong()
            }
            return (((nanos + 999999L)) / 1000000L)
        }
        @JvmStatic fun normalizeMeasuredPing(rawMs: Long): Long {
            // 0 = measured sub-ms success, clamp to 1; a negative
            // value measured nothing and anything past the
            // real-delay budget is a late answer: both exactly
            // PING_FAILED, never a display number.
            return (if ((rawMs >= (0).toLong())
                    && rawMs <= REAL_DELAY_BUDGET_MS)
                Math.max(1L, rawMs) else PING_FAILED)
        }
        /** TCPing connect timeout, same 1s budget as the reference
         *  behavior; DNS stays untimed and public-only here, so the
         *  number is the connect RTT, not resolver latency. */
        const val TCP_PING_TIMEOUT_MS: Int = 1500
        /** Real-delay budget (PattNG parity): a probe that has
         *  not answered within 12s is a failure (-1), never a
         *  late number. The AAR measure call has no timeout
         *  parameter, so the caller enforces this with a
         *  bounded wait. */
        const val REAL_DELAY_BUDGET_MS: Long = 12000L
        /** Batch parallelism: real-delay uses the stored value
         *  clamped 1..128 (default 16); TCPing runs at twice that,
         *  capped 256, matching the reference worker. */
        @JvmStatic fun pingConcurrency(stored: Int, tcp: Boolean): Int {
            var base: Int = Math.max(1, Math.min(128, stored))
            return (if (tcp) Math.min(256, base * 2) else base)
        }
        /** Real-delay fast fail: a plain TCP endpoint that does not
         *  answer a 1s connect cannot carry the probe either, so
         *  the core measure is skipped. UDP-only and h3-only
         *  profiles have no TCP listener and are never prechecked. */
        @JvmStatic fun realPingTcpPrecheck(protocol: String?, alpn: String?): Boolean {
            return realPingTcpPrecheck(protocol, alpn, false, null, null)
        }
        /** Full precheck gate. Never precheck when the probe path
         *  is not a direct TCP dial to the profile server:
         *  chain/Aether hop active (direct probe would bypass the
         *  hop and leak), KCP/mkcp UDP transport, private/loopback
         *  literal server (core probe can reach it; public-only
         *  TCPing would fake -1), or ALPN starting with h3. */
        @JvmStatic fun realPingTcpPrecheck(protocol: String?, alpn: String?, chainActive: Boolean, transport: String?, address: String?): Boolean {
            if (chainActive) return false
            var t: String = (transport ?: "").trim { it <= ' ' }.lowercase(java.util.Locale.ROOT)
            if (t.equals("kcp") || t.equals("mkcp")) return false
            if (isPrivateLiteral(address)) return false
            var p: String = (protocol ?: "").lowercase(java.util.Locale.ROOT)
            if (p.equals("custom") || p.equals("aether") || p.equals("hysteria2") || p.equals("hy2")
                || p.equals("hysteria") || p.equals("wireguard") || p.equals("wg") || p.equals("masque")
                || p.equals("policygroup") || p.equals("proxychain")
                || p.equals("customoutbound") || p.equals("tor")) {
                return false
            }
            if (address != null && address.isBlank()) return false
            var a: String = (alpn ?: "").trim { it <= ' ' }.lowercase(java.util.Locale.ROOT)
            // h3 anywhere in the list (e.g. "h2,h3") means the
            // endpoint may be UDP-only (finding 19).
            if (a.split(",").any { it.trim().startsWith("h3") }) {
                return false
            }
            return true
        }
        /** Literal private/loopback/link-local IP (no DNS here). */
        @JvmStatic fun isPrivateLiteral(address: String?): Boolean {
            var a: String = (address ?: "").trim { it <= ' ' }.trim('[', ']')
                .lowercase(java.util.Locale.ROOT)
            if (a.isEmpty()) return false
            if (a.equals("localhost") || a.equals("::1") || a.startsWith("fe8")
                || a.startsWith("fe9") || a.startsWith("fea") || a.startsWith("feb")
                || a.startsWith("fc") && a.contains(":") || a.startsWith("fd") && a.contains(":")) {
                return true
            }
            var parts: List<String> = a.split(".")
            if (parts.size != 4) return false
            var nums: MutableList<Int> = ArrayList()
            for (part in parts) {
                var n: Int = part.toIntOrNull() ?: return false
                if (n < 0 || n > 255) return false
                nums.add(n)
            }
            return nums[0] == 10 || nums[0] == 127 || nums[0] == 0
                || (nums[0] == 172 && nums[1] in 16..31)
                || (nums[0] == 192 && nums[1] == 168)
                || (nums[0] == 169 && nums[1] == 254)
                || (nums[0] == 100 && nums[1] in 64..127)
        }
        @JvmStatic fun medianPingMs(samples: MutableList<Long?>?): Long {
            if ((samples == null)) {
                return PING_FAILED
            }
            var ok: MutableList<Long?>? = java.util.ArrayList<Long?>()
            __loop7@ for (v in (samples)!!) {
                if (((v != null) && ((v)!! > 0))) {
                    (ok)!!.add(v)
                }
            }
            if ((ok)!!.isEmpty()) {
                return PING_FAILED
            }
            (((ok) as java.util.List<*>?)!!.sort(null))
            var n: Int = (ok)!!.size
            if (((n % 2) == 1)) {
                return ((ok)!!.`get`((n / 2)))!!
            }
            return ((ok)!!.`get`((n / 2)))!!
        }
        const val CONNECTED_PULSE_MS: Long = (2400).toLong()
        @JvmStatic fun statusDotFrame(transferring: Boolean, nowMs: Long): Int {
            if (!(transferring)) {
                return -(1)
            }
            return (((Math.max(0L, nowMs) / 100L) % 8L)).toInt()
        }
        const val STATUS_TRAFFIC_THRESHOLD_BPS: Long = 1024L
        @JvmStatic fun trafficDirection(upSpeed: Long, downSpeed: Long): Int {
            var up: Boolean = (upSpeed >= STATUS_TRAFFIC_THRESHOLD_BPS)
            var down: Boolean = (downSpeed >= STATUS_TRAFFIC_THRESHOLD_BPS)
            return (if ((up && down)) 3 else (if (up) 1 else (if (down) 2 else 0)))
        }
        /** v2.94 fault hunt: raw-delta direction with a real
         *  threshold and at most 3 quiet 0.1s ticks of hysteresis,
         *  so keepalive/DNS noise cannot light the arrows and a
         *  stopped transfer returns to idle promptly. */
        @JvmStatic fun trafficDirectionHysteresis(prev: Int, upSpeed: Long, downSpeed: Long, quietTicks: Int): Int {
            var now: Int = trafficDirection(upSpeed, downSpeed)
            if (now != 0) return now
            return if ((prev in 1..3) && quietTicks < 2) prev else 0 // batch3: short hold only
        }
        @JvmStatic fun nextTickDelayMs(nextTickAtMs: Long, nowMs: Long): Long {
            return Math.max(0L, Math.min(1000L, nextTickAtMs - nowMs))
        }
        /** Notification refresh cadence: stats tick is 100ms for the
         *  status arrows, but the notification itself updates at
         *  the previous normal ~1s rate (0.1s update cancelled). */
        @JvmStatic fun notificationDue(tick: Int): Boolean {
            return ((tick % 10) == 0)
        }
        /** Speed progress callback gate: same sheet generation,
         *  same service session, still connected, usable sample. */
        @JvmStatic fun speedCallbackAccept(myGen: Int, gen: Int, mySvcGen: Long, svcGen: Long, connected: Boolean): Boolean {
            return (((myGen == gen) && (mySvcGen == svcGen)) && connected)
        }
        /** Live ping older than this is stale, not current. */
        @JvmStatic fun pingStale(atMs: Long, nowMs: Long): Boolean {
            return ((atMs <= (0).toLong()) || ((nowMs - atMs) > 90000L))
        }
        @JvmStatic fun orbitAnimating(state: Int, animateEnabled: Boolean, msSinceStateChange: Long): Boolean {
            if (!(animateEnabled)) {
                return false
            }
            if ((state == 1)) {
                return true
            }
            return (((state == 2) && (msSinceStateChange >= (0).toLong())) && (msSinceStateChange < CONNECTED_PULSE_MS))
        }
        const val REAL_DELAY_URL_DEFAULT: String = "https://www.gstatic.com/generate_204"
        const val REAL_DELAY_URL_SECOND: String = "https://www.google.com/generate_204"
        @JvmStatic fun realDelayUrl(stored: String?): String? {
            if ((stored == null)) {
                return REAL_DELAY_URL_DEFAULT
            }
            var v: String = (stored)!!.trim { it <= ' ' }
            if (((!((v)!!.lowercase(java.util.Locale.ROOT).startsWith("https://")) || ((v)!!.length <= 8)))) {
                return REAL_DELAY_URL_DEFAULT
            }
            // v2.92 audit: CR/tab/control/bad-port slipped through.
            for (c in (v)!!.toCharArray()) {
                if ((c <= ' ') || (c == '\u007f')) {
                    return REAL_DELAY_URL_DEFAULT
                }
            }
            var host: String? = (java.util.regex.Pattern.compile("[/?#]").split(((v)!!.substring(8))!!))!![0]
            if ((host)!!.contains("@")) {
                return REAL_DELAY_URL_DEFAULT
            }
            var hp: String? = host
            if ((host)!!.startsWith("[")) {
                var rb: Int = (host)!!.indexOf(']')
                if ((rb < 0)) return REAL_DELAY_URL_DEFAULT
                hp = (host)!!.substring(0, rb + 1)
                var rest: String? = (host)!!.substring(rb + 1)
                if (!((rest)!!.isEmpty())) {
                    if (!((rest)!!.startsWith(":"))) return REAL_DELAY_URL_DEFAULT
                    var pp: Int = Profile.parseInt((rest)!!.substring(1))
                    if ((pp < 1) || (pp > 65535) || !((rest)!!.substring(1))!!.matches(Regex("[0-9]+"))) return REAL_DELAY_URL_DEFAULT
                }
                // batch3-12: private/loopback probe hosts and
                // query/fragment tokens never ride the probe.
                var bracketHost: String = (host)!!.substring(1, rb)
                if (bracketHost.equals("localhost", true)
                    || bracketHost.endsWith(".local", true)
                    || Routing.isPrivateIp(bracketHost)) {
                    return REAL_DELAY_URL_DEFAULT
                }
                return (v)!!.substringBefore("#").substringBefore("?")
            }
            var colon: Int = (host)!!.lastIndexOf(':')
            if ((colon >= 0)) {
                var ps: String? = (host)!!.substring(colon + 1)
                var pp2: Int = Profile.parseInt(ps)
                if (!((ps)!!.matches(Regex("[0-9]+"))) || (pp2 < 1) || (pp2 > 65535)) {
                    return REAL_DELAY_URL_DEFAULT
                }
                hp = (host)!!.substring(0, colon)
            }
            // Private/loopback probe hosts and query/fragment
            // tokens never ride the probe (batch3-12).
            if ((hp)!!.equals("localhost", true)
                || (hp)!!.endsWith(".local", true)
                || Routing.isPrivateIp(hp)) {
                return REAL_DELAY_URL_DEFAULT
            }
            var clean: String = (v)!!.substringBefore("#").substringBefore("?")
            return (if ((hp)!!.contains(".")) clean else REAL_DELAY_URL_DEFAULT)
        }
        @JvmField val PING_EPOCH: java.util.concurrent.atomic.AtomicLong? = java.util.concurrent.atomic.AtomicLong()
        @JvmStatic fun switchOnTap(running: Boolean, connecting: Boolean, activeId: String?, tappedId: String?): Boolean {
            return (((((running || connecting)) && (tappedId != null)) && !((tappedId)!!.isEmpty())) && !((tappedId)!!.equals(activeId)))
        }
        @JvmStatic fun pingResultStale(epochAtStart: Long): Boolean {
            return (epochAtStart != (PING_EPOCH)!!.`get`())
        }
        @JvmStatic fun shareableLink(rawLink: String?, generated: String?): String? {
            if (((generated != null) && !(((generated)!!.trim { it <= ' ' })!!.isEmpty()))) {
                return (generated)!!.trim { it <= ' ' }
            }
            return (if ((rawLink == null)) "" else (rawLink)!!.trim { it <= ' ' })
        }
        @JvmStatic fun scanAnimating(running: Boolean, animatorScale: Float): Boolean {
            return (running && (animatorScale > 0f))
        }
        @JvmStatic fun statsPublishAllowed(genAtStart: Int, currentGen: Int, running: Boolean, ownerThread: Boolean): Boolean {
            return ((running && ownerThread) && (genAtStart == currentGen))
        }
        @JvmStatic fun totalSpeedBytesPerSec(up: Long, down: Long, directUp: Long, directDown: Long): Long {
            return (((Math.max((0).toLong(), up) + Math.max((0).toLong(), down)) + Math.max((0).toLong(), directUp)) + Math.max((0).toLong(), directDown))
        }
        const val LIVE_PING_MAX_SPEED_BPS: Long = 1048576L
        @JvmStatic fun livePingShouldStart(totalSpeedBps: Long): Boolean {
            return ((totalSpeedBps >= (0).toLong()) && (totalSpeedBps < LIVE_PING_MAX_SPEED_BPS))
        }
        @JvmStatic fun livePingAccept(ms: Long, speedBeforeBps: Long, speedAfterBps: Long): Boolean {
            return (((ms > (0).toLong()) && livePingShouldStart(speedBeforeBps)) && livePingShouldStart(speedAfterBps))
        }
        @JvmStatic fun healthProbeVerdict(probeOk: Boolean, bytesDelta: Long, statsAgeMs: Long, totalSpeedBps: Long): Health.ProbeVerdict? {
            if ((probeOk || (bytesDelta > 16384L))) {
                return ProbeVerdict.ALIVE
            }
            if ((((statsAgeMs < (0).toLong()) || (statsAgeMs > 15000L)) || (totalSpeedBps >= 262144L))) {
                return ProbeVerdict.INCONCLUSIVE
            }
            return ProbeVerdict.DEAD
        }
        @JvmStatic fun flapBackoffMs(recentRestarts: Int): Long {
            if ((recentRestarts <= 2)) {
                return (0).toLong()
            }
            var ms: Long = (30000L shl Math.min((recentRestarts - 3), 3))
            return Math.min(ms, 300000L)
        }
        @JvmStatic fun watchdogAction(coreRunning: Boolean, socksReachable: Boolean, consecutiveSocksFailures: Int, autoReconnect: Boolean): Health.WatchdogAction? {
            if ((coreRunning && socksReachable)) {
                return WatchdogAction.NONE
            }
            if ((coreRunning && (consecutiveSocksFailures < 3))) {
                return WatchdogAction.NONE
            }
            return (if (autoReconnect) WatchdogAction.RESTART else WatchdogAction.STOP_ERROR)
        }
        @JvmStatic fun geoAssetUsable(exists: Boolean, length: Long, expectedSize: Long, userUpdated: Boolean): Boolean {
            if ((!(exists) || (length <= (0).toLong()))) {
                return false
            }
            if ((userUpdated || (expectedSize <= (0).toLong()))) {
                return true
            }
            return (length == expectedSize)
        }
        /** Statuses that never carry a body (v3.04 audit):
         *  waiting for one hung until timeout. */
        @JvmStatic fun httpStatusHasNoBody(status: Int): Boolean {
            return status == 101 || status == 204 || status == 304
        }
        @JvmStatic fun isInterimStatus(status: Int): Boolean {
            return (((status >= 100) && (status < 200)) && (status != 101))
        }
        internal @JvmStatic fun parseStatusLine(statusLine: String?): Int {
            if ((statusLine == null)) {
                return -(1)
            }
            var parts: Array<String?>? = java.util.regex.Pattern.compile(" ").split((statusLine)!!)
            if (((parts)!!.size >= 2)) {
                try {
                    return java.lang.Integer.parseInt((parts)!![1])
                } catch (ignored: NumberFormatException) {
                }
            }
            return -(1)
        }
        @JvmStatic fun loopbackCredsUsable(user: String?, pass: String?): Boolean {
            // SOCKS5 user/pass sub-negotiation caps each field
            // at 255 UTF-8 bytes (v3.02): longer user proxy
            // credentials pass config generation but every
            // internal probe then fails.
            if (user == null || pass == null) return false
            val u = user.toByteArray(java.nio.charset.StandardCharsets.UTF_8).size
            val p = pass.toByteArray(java.nio.charset.StandardCharsets.UTF_8).size
            return u in 1..255 && p in 1..255
        }
        /** Parallel probe race per-host budget (v3.02): hosts
         *  run concurrently, so dividing by host count starved
         *  slow-but-working tunnels. */
        @JvmStatic fun probeRacePerTryMs(timeoutMs: Int, urlCount: Int): Int {
            return Math.max(400, timeoutMs)
        }
        /** Stale-cleanup TUN decision (v3.02). */
        @JvmStatic fun keepTunOnStaleCleanup(newerActive: Boolean, tunOwnerGen: Int, gen: Int): Boolean {
            return newerActive
        }
        /** Ephemeral loopback SOCKS password (144-bit, hex). Used
         *  when a config builder would otherwise open an
         *  unauthenticated loopback inbound because no session
         *  credentials were supplied: the inbound still requires
         *  username/password, never noauth. */
        /** Per-session random loopback SOCKS username, so the
         *  gateway pair is fully rotated every session and
         *  neither half is predictable. */
        @JvmStatic fun ephemeralLoopbackUser(): String {
            return "u" + ephemeralLoopbackPass().substring(0, 16)
        }
        @JvmStatic fun ephemeralLoopbackPass(): String {
            val rnd = ByteArray(18)
            java.security.SecureRandom().nextBytes(rnd)
            val hex = StringBuilder()
            for (b in rnd) {
                hex.append(String.format(java.util.Locale.ROOT, "%02x", b.toInt() and 0xff))
            }
            return hex.toString()
        }
        @JvmStatic fun socksConnect(socksPort: Int, user: String?, pass: String?, destHost: String?, destPort: Int, timeoutMs: Int): java.net.Socket? {
            return socksConnect(socksPort, user, pass, destHost, destPort, timeoutMs, null)
        }
        /** socksConnect whose socket is attached to holder before
         *  connect, so holder.close() cuts a probe stuck in the
         *  SOCKS greeting/connect reply, not only after it. */
        @JvmStatic fun socksConnect(socksPort: Int, user: String?, pass: String?, destHost: String?, destPort: Int, timeoutMs: Int, holder: Health.SocketHolder?): java.net.Socket? {
            var s: java.net.Socket? = java.net.Socket()
            if ((holder != null) && !(holder.attach(s))) {
                throw java.io.IOException("socks: cancelled")
            }
            var deadline: Thread? = Thread({ run __lam8@{
                if ((timeoutMs <= 0)) {
                    return@__lam8
                }
                try {
                    Thread.sleep((timeoutMs).toLong())
                } catch (e: InterruptedException) {
                    return@__lam8
                }
                try {
                    (s)!!.close()
                } catch (ignored: Exception) {
                }
            } }, "socks-handshake-deadline")
            (deadline)!!.setDaemon(true)
            (deadline)!!.start()
            try {
                (s)!!.connect(java.net.InetSocketAddress("127.0.0.1", socksPort), (if ((timeoutMs > 0)) timeoutMs else 0))
                (s)!!.setSoTimeout((if ((timeoutMs > 0)) timeoutMs else 0))
                socksHandshake((s)!!.getInputStream(), (s)!!.getOutputStream(), user, pass, destHost, destPort)
                return s
            } catch (e: java.io.IOException) {
                try {
                    (s)!!.close()
                } catch (ignored: Exception) {
                }
                throw (e)!!
            } catch (e: RuntimeException) {
                try {
                    (s)!!.close()
                } catch (ignored: Exception) {
                }
                throw (e)!!
            } finally {
                (deadline)!!.interrupt()
            }
        }
        @JvmStatic fun socksHandshake(`in`: java.io.InputStream?, `out`: java.io.OutputStream?, user: String?, pass: String?, destHost: String?, destPort: Int) {
            if (((destPort < 1) || (destPort > 65535))) {
                throw java.io.IOException("socks: bad port")
            }
            var hasUser: Boolean = ((user != null) && !((user)!!.isEmpty()))
            var hasPass: Boolean = ((pass != null) && !((pass)!!.isEmpty()))
            if ((hasUser != hasPass)) {
                throw java.io.IOException("socks: incomplete creds")
            }
            var auth: Boolean = loopbackCredsUsable(user, pass)
            if ((hasUser && !(auth))) {
                // Credentials were supplied but cannot be sent
                // (>255 UTF-8 bytes): fail instead of silently
                // probing unauthenticated (audit v3.02).
                throw java.io.IOException("socks: creds too long")
            }
            (`out`)!!.write(((if (auth) byteArrayOf((5).toByte(), (1).toByte(), (2).toByte()) else byteArrayOf((5).toByte(), (1).toByte(), (0).toByte())))!!)
            (`out`)!!.flush()
            var ver: Int = readByte(`in`)
            var method: Int = readByte(`in`)
            if (((ver != 5) || (method == 0xFF))) {
                throw java.io.IOException("socks: no method")
            }
            if ((method == 2)) {
                if (!(auth)) {
                    throw java.io.IOException("socks: auth required")
                }
                var u: ByteArray? = (user)!!.toByteArray(java.nio.charset.StandardCharsets.UTF_8)
                var pw: ByteArray? = (pass)!!.toByteArray(java.nio.charset.StandardCharsets.UTF_8)
                if ((((u)!!.size > 255) || ((pw)!!.size > 255))) {
                    throw java.io.IOException("socks: creds too long")
                }
                (`out`)!!.write(1)
                (`out`)!!.write(((u)!!.size)!!)
                (`out`)!!.write((u)!!)
                (`out`)!!.write(((pw)!!.size)!!)
                (`out`)!!.write((pw)!!)
                (`out`)!!.flush()
                var aver: Int = readByte(`in`)
                var astatus: Int = readByte(`in`)
                if (((aver != 1) || (astatus != 0))) {
                    throw java.io.IOException("socks: auth rejected")
                }
            } else if (((method != 0) || auth)) {
                throw java.io.IOException(("socks: bad method " + method))
            }
            // Address type by literal kind (v3.04 audit): IPv4
            // atyp=1, IPv6 atyp=4, domain atyp=3 in punycode.
            // A zone-id is an explicit error, never sent raw.
            var dest: String = (destHost ?: "").trim { it <= ' ' }
            if ((dest)!!.contains("%")) {
                throw java.io.IOException("socks: zone-id not supported")
            }
            if ((dest)!!.startsWith("[") && (dest)!!.endsWith("]")) {
                dest = (dest)!!.substring(1, (dest)!!.length - 1)
            }
            var v4: Long = Routing.ipv4ToLong(dest)
            var v6: IntArray? = if ((dest)!!.contains(":")) Routing.expandIpv6(dest) else null
            if ((dest)!!.contains(":") && v6 == null) {
                throw java.io.IOException("socks: bad host")
            }
            if (v4 >= 0L && (dest)!!.matches(Regex("(0|[1-9][0-9]{0,2})(\\.(0|[1-9][0-9]{0,2})){3}"))) {
                (`out`)!!.write(byteArrayOf((5).toByte(), (1).toByte(), (0).toByte(), (1).toByte()))
                for (shift in intArrayOf(24, 16, 8, 0)) {
                    (`out`)!!.write(((v4 shr shift) and 0xffL).toInt())
                }
            } else if (v6 != null) {
                (`out`)!!.write(byteArrayOf((5).toByte(), (1).toByte(), (0).toByte(), (4).toByte()))
                for (g in (v6)!!) {
                    (`out`)!!.write((g shr 8) and 0xff)
                    (`out`)!!.write(g and 0xff)
                }
            } else {
                var canon: String? = Profile.canonicalHost(dest)
                if (canon == null) {
                    throw java.io.IOException("socks: bad host")
                }
                var host: ByteArray? = (canon)!!.toByteArray(java.nio.charset.StandardCharsets.UTF_8)
                if ((((host)!!.size == 0) || ((host)!!.size > 255))) {
                    throw java.io.IOException("socks: bad host")
                }
                (`out`)!!.write(byteArrayOf((5).toByte(), (1).toByte(), (0).toByte(), (3).toByte(), ((host)!!.size).toByte()))
                (`out`)!!.write((host)!!)
            }
            (`out`)!!.write(((destPort shr 8) and 0xFF))
            (`out`)!!.write((destPort and 0xFF))
            (`out`)!!.flush()
            var rver: Int = readByte(`in`)
            var rep: Int = readByte(`in`)
            readByte(`in`)
            var atyp: Int = readByte(`in`)
            if (((rver != 5) || (rep != 0))) {
                throw java.io.IOException(("socks: connect rep " + rep))
            }
            var addrLen: Int = (if ((atyp == 1)) 4 else (if ((atyp == 4)) 16 else (if ((atyp == 3)) readByte(`in`) else -(1))))
            if ((addrLen < 0)) {
                throw java.io.IOException("socks: bad atyp")
            }
            readFully(`in`, (addrLen + 2))
        }
        private @JvmStatic fun readByte(`in`: java.io.InputStream?): Int {
            var b: Int = (`in`)!!.read()
            if ((b < 0)) {
                throw java.io.EOFException("socks: eof")
            }
            return b
        }
        private @JvmStatic fun readFully(`in`: java.io.InputStream?, n: Int): ByteArray? {
            var buf: ByteArray? = ByteArray(n)
            var off: Int = 0
            __loop9@ while ((off < n)) {
                var r: Int = (`in`)!!.read(buf, off, (n - off))
                if ((r < 0)) {
                    throw java.io.EOFException("socks: eof")
                }
                off = (off + r)
            }
            return buf
        }
        @JvmStatic fun readBoundedLine(`in`: java.io.Reader?, max: Int): String? {
            var sb: StringBuilder? = StringBuilder()
            var c: Int = 0
            var any: Boolean = false
            __loop10@ while (((run { c = (`in`)!!.read(); c }) >= 0)) {
                any = true
                if ((c == ('\n').toInt())) {
                    break@__loop10
                }
                if (((c != ('\r').toInt()) && ((sb)!!.length < max))) {
                    (sb)!!.append((c).toChar())
                }
            }
            return (if (any) (sb)!!.toString() else null)
        }
        @JvmStatic fun readChunkedBody(`in`: java.io.InputStream?, deadlineMs: Long, maxBytes: Int): ByteArray? {
            var buf: java.io.ByteArrayOutputStream? = java.io.ByteArrayOutputStream()
            var bin: java.io.BufferedInputStream? = java.io.BufferedInputStream(`in`)
            __loop11@ while (true) {
                var sizeLine: String? = readChunkLine(bin, deadlineMs)
                var semi: Int = (sizeLine)!!.indexOf(';')
                var size: Long = java.lang.Long.parseLong((((if ((semi >= 0)) (sizeLine)!!.substring(0, semi) else sizeLine)))!!.trim { it <= ' ' }, 16)
                if ((size == (0).toLong())) {
                    __loop12@ while (!((readChunkLine(bin, deadlineMs))!!.isEmpty())) {
                    }
                    break@__loop11
                }
                if (((size < (0).toLong()) || (size > ((maxBytes - (buf)!!.size())).toLong()))) {
                    throw Exception("body too large")
                }
                var left: Long = size
                var chunk: ByteArray? = ByteArray(16384)
                __loop13@ while ((left > (0).toLong())) {
                    var n: Int = (bin)!!.read(chunk, 0, (Math.min(((chunk)!!.size).toLong(), left)).toInt())
                    if ((n < 0)) {
                        throw Exception("truncated body")
                    }
                    if ((System.currentTimeMillis() > deadlineMs)) {
                        throw Exception("fetch deadline")
                    }
                    (buf)!!.write((chunk)!!, 0, n)
                    left = (left - (n).toLong())
                }
                readChunkLine(bin, deadlineMs)
                if ((System.currentTimeMillis() > deadlineMs)) {
                    throw Exception("fetch deadline")
                }
            }
            return (buf)!!.toByteArray()
        }
        private @JvmStatic fun readChunkLine(`in`: java.io.BufferedInputStream?, deadlineMs: Long): String? {
            var line: java.io.ByteArrayOutputStream? = java.io.ByteArrayOutputStream()
            var b: Int = 0
            __loop14@ while (((run { b = (`in`)!!.read(); b }) >= 0)) {
                if ((b == ('\n').toInt())) {
                    break@__loop14
                }
                if ((b != ('\r').toInt())) {
                    (line)!!.write(b)
                }
                if (((line)!!.size() > 8192)) {
                    throw Exception("line too long")
                }
                if ((System.currentTimeMillis() > deadlineMs)) {
                    throw Exception("fetch deadline")
                }
            }
            if ((System.currentTimeMillis() > deadlineMs)) {
                throw Exception("fetch deadline")
            }
            return (line)!!.toString("UTF-8")
        }
        @JvmStatic fun httpsGetViaSocks(socksPort: Int, user: String?, pass: String?, url: String?, timeoutMs: Int): Health.HttpsResult? {
            return httpsGetViaSocks(socksPort, user, pass, url,
                timeoutMs, null, null)
        }
        /** [factory] overrides TLS trust for this probe only
         *  (MITM personal CA); [holder] receives the raw socket
         *  so a race loser can really be closed (table 29). */
        @JvmStatic fun httpsGetViaSocks(socksPort: Int, user: String?, pass: String?, url: String?, timeoutMs: Int, factory: javax.net.ssl.SSLSocketFactory?, holder: Health.SocketHolder?): Health.HttpsResult? {
            var u: java.net.URL? = java.net.URL(url)
            if (!("https".equals((u)!!.getProtocol(), true))) {
                throw java.io.IOException("probe url must be https")
            }
            var host: String? = (u)!!.getHost()
            // batch8-priv5: no CRLF/space injection, no userinfo
            if ((u)!!.getUserInfo() != null || host == null
                || (host)!!.any { it <= ' ' || it == '\u007f' }) {
                throw java.io.IOException("probe url invalid")
            }
            var port: Int = (if (((u)!!.getPort() > 0)) (u)!!.getPort() else 443)
            var path: String? = (if ((((u)!!.getFile() == null) || ((u)!!.getFile())!!.isEmpty())) "/" else (u)!!.getFile())
            if ((path)!!.any { it <= ' ' }) throw java.io.IOException("probe url invalid")
            // v2.92 audit: one wall-clock budget for connect+exchange.
            var tStart: Long = System.nanoTime()
            var connectMs: Int = if (timeoutMs <= 0) timeoutMs
                else Math.min(timeoutMs, Math.max(1000, timeoutMs / 2))
            var raw: java.net.Socket? = socksConnect(socksPort, user, pass, host, port, connectMs, holder)
            val rawF: java.net.Socket? = raw
            var remainMs: Long = (if ((timeoutMs <= 0)) 0 else Math.max(1L, (timeoutMs).toLong() - ((System.nanoTime() - tStart) / 1000000L)))
            var deadline: Thread? = Thread({ run __lam15@{
                if ((timeoutMs <= 0)) {
                    return@__lam15
                }
                try {
                    Thread.sleep(remainMs)
                } catch (e: InterruptedException) {
                    return@__lam15
                }
                try {
                    (rawF)!!.close()
                } catch (ignored: Exception) {
                }
            } }, "probe-deadline")
            (deadline)!!.setDaemon(true)
            (deadline)!!.start()
            var tls: javax.net.ssl.SSLSocket? = null
            try {
                tls = (((factory ?: (javax.net.ssl.SSLSocketFactory.getDefault() as javax.net.ssl.SSLSocketFactory))!!.createSocket(raw, host, port, true)) as javax.net.ssl.SSLSocket?)
                (tls)!!.setSoTimeout(timeoutMs)
                // batch12-15: TLS 1.2 floor
                try { (tls)!!.setEnabledProtocols(arrayOf("TLSv1.2", "TLSv1.3")) } catch (ignored: Throwable) {}
                var params: javax.net.ssl.SSLParameters? = (tls)!!.getSSLParameters()
                (params)!!.setEndpointIdentificationAlgorithm("HTTPS")
                if ((!((host)!!.matches(Regex("[0-9.]+"))) && !((host)!!.contains(":")))) {
                    (params)!!.setServerNames((java.util.Collections.singletonList(javax.net.ssl.SNIHostName(host))) as MutableList<javax.net.ssl.SNIServerName>)
                }
                (tls)!!.setSSLParameters(params)
                (tls)!!.startHandshake()
                var `out`: java.io.OutputStream? = (tls)!!.getOutputStream()
                var req: String? = ((((("GET " + path) + " HTTP/1.1\r\nHost: ") + hostHeader(host, (if (((u)!!.getPort() > 0)) port else 0))) + "\r\nUser-Agent: IcyNG\r\nAccept: */*\r\n") + "Connection: close\r\n\r\n")
                (`out`)!!.write(((req)!!.toByteArray(java.nio.charset.StandardCharsets.UTF_8))!!)
                (`out`)!!.flush()
                var `in`: java.io.BufferedInputStream? = java.io.BufferedInputStream((tls)!!.getInputStream())
                var status: Int = -(1)
                var contentLength: Long = (-(1)).toLong()
                var chunked: Boolean = false
                var interim____loop16: Int = 0
                __loop16@ while (true) {
                    status = parseStatusLine(readLine(`in`))
                    contentLength = (-(1)).toLong()
                    chunked = false
                    var line: String? = null
                    var hdrCount: Int = 0
                    __loop17@ while (!(((run { line = readLine(`in`); line }))!!.isEmpty())) {
                        if ((++hdrCount > 200)) {
                            throw java.io.IOException("too many headers")
                        }
                        var low: String? = (line)!!.lowercase(java.util.Locale.ROOT)
                        if ((low)!!.startsWith("content-length:")) {
                            var cl: Long = 0L
                            try {
                                cl = java.lang.Long.parseLong(((low)!!.substring(15))!!.trim { it <= ' ' })
                            } catch (e: NumberFormatException) {
                                throw java.io.IOException("bad content-length")
                            }
                            if (((cl < (0).toLong()) || ((contentLength >= (0).toLong()) && (contentLength != cl)))) {
                                throw java.io.IOException("bad content-length")
                            }
                            contentLength = cl
                        } else if (((low)!!.startsWith("transfer-encoding:") && (low)!!.contains("chunked"))) {
                            chunked = true
                        }
                    }
                    if (!(isInterimStatus(status))) {
                        break@__loop16
                    }
                    if ((interim____loop16 >= 5)) {
                        throw java.io.IOException("too many interim responses")
                    }
                    interim____loop16++
                }
                var body: java.io.ByteArrayOutputStream? = java.io.ByteArrayOutputStream()
                if (((status < 100) || (status > 599))) {
                    throw java.io.IOException("bad http status")
                }
                if ((httpStatusHasNoBody(status) || (contentLength == (0).toLong()))) {
                    return Health.HttpsResult(status, "")
                }
                // Explicit 64KiB cap (v3.04 audit): a larger body
                // is an error, never silently truncated.
                if (!chunked && contentLength > 65536L) {
                    throw java.io.IOException("body too large")
                }
                if (chunked) {
                    __loop18@ while (true) {
                        var sizeLine: String = (readLine(`in`))!!.trim { it <= ' ' }
                        var semi: Int = (sizeLine)!!.indexOf(';')
                        if ((semi >= 0)) {
                            sizeLine = (sizeLine)!!.substring(0, semi)
                        }
                        var size: Int = 0
                        try {
                            size = java.lang.Integer.parseInt(sizeLine, 16)
                        } catch (e: NumberFormatException) {
                            throw java.io.IOException("bad chunk size")
                        }
                        if ((size < 0)) {
                            throw java.io.IOException("bad chunk size")
                        }
                        if ((size == 0)) {
                            __loop19@ while (!((readLine(`in`))!!.isEmpty())) {
                            }
                            break@__loop18
                        }
                        if ((size).toLong() > (65536 - (body)!!.size()).toLong()) {
                            throw java.io.IOException("body too large")
                        }
                        var left: Long = (size).toLong()
                        var buf: ByteArray? = ByteArray(8192)
                        __loop20@ while ((left > (0).toLong())) {
                            var r: Int = (`in`)!!.read(buf, 0, (Math.min(((buf)!!.size).toLong(), left)).toInt())
                            if ((r < 0)) {
                                throw java.io.EOFException("chunk eof")
                            }
                            left = (left - (r).toLong())
                            (body)!!.write((buf)!!, 0, r)
                        }
                        readLine(`in`)
                    }
                } else {
                    var remaining: Long = (if ((contentLength >= (0).toLong())) contentLength else (65537).toLong())
                    var buf: ByteArray? = ByteArray(8192)
                    __loop21@ while ((remaining > (0).toLong())) {
                        var r: Int = (`in`)!!.read(buf, 0, (Math.min(((buf)!!.size).toLong(), remaining)).toInt())
                        if ((r < 0)) {
                            // v2.92 audit: EOF before Content-Length
                            // is truncated, not a successful geo reply.
                            if ((contentLength >= (0).toLong())) {
                                throw java.io.EOFException("body truncated")
                            }
                            break@__loop21
                        }
                        (body)!!.write((buf)!!, 0, r)
                        if ((body)!!.size() > 65536) {
                            throw java.io.IOException("body too large")
                        }
                        remaining = (remaining - (r).toLong())
                    }
                }
                return Health.HttpsResult(status, (body)!!.toString("UTF-8"))
            } finally {
                (deadline)!!.interrupt()
                if ((tls != null)) {
                    try {
                        (tls)!!.close()
                    } catch (ignored: Exception) {
                    }
                } else {
                    try {
                        (raw)!!.close()
                    } catch (ignored: Exception) {
                    }
                }
            }
        }
        @JvmStatic fun trialOrderWithCachedFirst(cached: String?, candidates: Array<String?>?): Array<String?>? {
            var `out`: MutableList<String?>? = java.util.ArrayList<String?>()
            if (((cached != null) && !((cached)!!.isEmpty()))) {
                (`out`)!!.add(cached)
            }
            if ((candidates != null)) {
                __loop22@ for (c in (candidates)!!) {
                    if (((c != null) && !((`out`)!!.contains((c)!!)))) {
                        (`out`)!!.add(c)
                    }
                }
            }
            return (((`out`)!!) as java.util.Collection<*>).toArray(arrayOfNulls<String>(0))
        }
        private val DIRECT_FETCHES: MutableSet<Runnable?>? = java.util.Collections.newSetFromMap(java.util.concurrent.ConcurrentHashMap<Runnable?, Boolean>())
        @JvmStatic fun registerDirectFetch(cancel: Runnable?): Runnable? {
            if ((cancel != null)) {
                (DIRECT_FETCHES)!!.add(cancel)
            }
            return cancel
        }
        @JvmStatic fun unregisterDirectFetch(cancel: Runnable?) {
            if ((cancel != null)) {
                (DIRECT_FETCHES)!!.remove(cancel)
            }
        }
        @JvmStatic fun cancelDirectFetches(): Int {
            var n: Int = 0
            var snapshot8 = java.util.ArrayList(DIRECT_FETCHES)
            __loop23@ for (r in snapshot8) {
                try {
                    (r)!!.run()
                    n++
                } catch (ignored: Throwable) {
                }
            }
            // batch8-conc3: remove only cancelled snapshot
            (DIRECT_FETCHES)!!.removeAll(snapshot8)
            return n
        }
        internal @JvmStatic fun directFetchCountForTest(): Int {
            return (DIRECT_FETCHES)!!.size
        }
        @JvmStatic fun fetchViaSocks(socksPort: Int, user: String?, pass: String?, url: String?, headers: MutableMap<String?, String?>?, timeoutMs: Int, maxBodyBytes: Int): Health.SocksHttpResponse? {
            return fetchViaSocks(socksPort, user, pass, url, headers, timeoutMs, maxBodyBytes, null)
        }
        @JvmStatic fun fetchViaSocks(socksPort: Int, user: String?, pass: String?, url: String?, headers: MutableMap<String?, String?>?, timeoutMs: Int, maxBodyBytes: Int, holder: Health.SocketHolder?): Health.SocksHttpResponse? {
            val body: java.io.ByteArrayOutputStream? = java.io.ByteArrayOutputStream()
            val cap: Int = Math.max(0, maxBodyBytes)
            val overflow: BooleanArray? = booleanArrayOf(false)
            var head: Health.SocksHttpResponse? = null
            try {
                head = streamViaSocks(socksPort, user, pass, url, headers, timeoutMs, holder, object : Health.SocksBodySink { override fun write(buf: ByteArray?, off: Int, len: Int): Boolean { return run __lam24@{
                    // Overflow is an error, never a silent
                    // truncation a merge would treat as complete
                    // and delete missing profiles (audit v2.50).
                    if ((len > (cap - (body)!!.size()))) {
                        (overflow)!![0] = true
                        return@__lam24 false
                    }
                    (body)!!.write((buf)!!, off, len)
                    return@__lam24 true
                } } })
            } catch (e: SinkStopped) {
                if (!((overflow)!![0])) {
                    throw (e)!!
                }
                throw java.io.IOException((("response body too large (>" + cap) + " bytes)"))
            }
            if ((overflow)!![0]) {
                throw java.io.IOException((("response body too large (>" + cap) + " bytes)"))
            }
            return Health.SocksHttpResponse((head)!!.status, (head)!!.headers, (body)!!.toByteArray())
        }
        /** Stream the response body to sink; returns status+headers.
             *  Wall-clock deadline = timeoutMs for the whole exchange. */
        @JvmStatic fun streamViaSocks(socksPort: Int, user: String?, pass: String?, url: String?, headers: MutableMap<String?, String?>?, timeoutMs: Int, holder: Health.SocketHolder?, sink: Health.SocksBodySink?): Health.SocksHttpResponse? {
            var u: java.net.URL? = java.net.URL(url)
            var https: Boolean = "https".equals((u)!!.getProtocol(), true)
            if ((!(https) && !("http".equals((u)!!.getProtocol(), true)))) {
                throw java.io.IOException("fetch url must be http(s)")
            }
            var host: String? = (u)!!.getHost()
            if (((host == null) || (host)!!.isEmpty())) {
                throw java.io.IOException("fetch url has no host")
            }
            var port: Int = (if (((u)!!.getPort() > 0)) (u)!!.getPort() else (if (https) 443 else 80))
            var path: String? = (if ((((u)!!.getFile() == null) || ((u)!!.getFile())!!.isEmpty())) "/" else (u)!!.getFile())
            // timeoutMs<=0 = no wall-clock deadline (audit v2.74):
            // a fixed cap killed healthy slow downloads mid-stream;
            // socket read timeouts still bound stalls.
            var t: Int = (if ((timeoutMs <= 0)) 0 else Math.max(1000, timeoutMs))
            var tStart2: Long = System.nanoTime()
            var raw: java.net.Socket? = socksConnect(socksPort, user, pass, host, port, (if ((t == 0)) 15000 else Math.min(t, 15000)), holder)
            if ((t > 0)) {
                t = Math.max(1, t - (((System.nanoTime() - tStart2) / 1000000L)).toInt())
            }
            val rawF: java.net.Socket? = raw
            var deadline: Thread? = null
            if ((t > 0)) {
                deadline = Thread({ run __lam25@{
                    try {
                        Thread.sleep((t).toLong())
                    } catch (e: InterruptedException) {
                        return@__lam25
                    }
                    try {
                        (rawF)!!.close()
                    } catch (ignored: Exception) {
                    }
                } }, "socks-fetch-deadline")
                (deadline)!!.setDaemon(true)
                (deadline)!!.start()
            }
            var sock: java.net.Socket? = raw
            try {
                if (https) {
                    var tls: javax.net.ssl.SSLSocket? = (((((javax.net.ssl.SSLSocketFactory.getDefault()) as javax.net.ssl.SSLSocketFactory?))!!.createSocket(raw, host, port, true)) as javax.net.ssl.SSLSocket?)
                    var params: javax.net.ssl.SSLParameters? = (tls)!!.getSSLParameters()
                    (params)!!.setEndpointIdentificationAlgorithm("HTTPS")
                    // IP-literal hosts get no SNI (invalid); hostname
                    // verification still runs against the literal.
                    if ((!((host)!!.matches(Regex("[0-9.]+"))) && !((host)!!.contains(":")))) {
                        (params)!!.setServerNames((java.util.Collections.singletonList(javax.net.ssl.SNIHostName(host))) as MutableList<javax.net.ssl.SNIServerName>)
                    }
                    (tls)!!.setSSLParameters(params)
                    sock = tls
                    if ((holder != null) && !(holder.attach(tls))) {
                        throw java.io.IOException("socks: cancelled")
                    }
                    (tls)!!.setSoTimeout((if ((t == 0)) 30000 else t))
                    (tls)!!.startHandshake()
                }
                (sock)!!.setSoTimeout((if ((t == 0)) 30000 else t))
                return exchangeHttp((sock)!!.getInputStream(), (sock)!!.getOutputStream(), host, (if (((u)!!.getPort() > 0)) port else 0), path, headers, sink)
            } finally {
                if ((deadline != null)) {
                    (deadline)!!.interrupt()
                }
                if ((holder != null)) {
                    (holder)!!.detach(sock)
                }
                try {
                    (sock)!!.close()
                } catch (ignored: Exception) {
                }
                if ((sock != raw)) {
                    try {
                        (raw)!!.close()
                    } catch (ignored: Exception) {
                    }
                }
            }
        }
        /** Host header value: IPv6 literals need brackets. */
        @JvmStatic fun hostHeader(host: String?): String? {
            return hostHeader(host, 0)
        }
        /** Host header with explicit non-default port (audit
             *  v2.72): virtual-hosted endpoints on a custom port
             *  routed by Host alone otherwise hit the wrong vhost. */
        @JvmStatic fun hostHeader(host: String?, explicitPort: Int): String? {
            if ((host == null)) {
                return ""
            }
            var h: String? = (if (((host)!!.contains(":") && !((host)!!.startsWith("[")))) (("[" + host) + "]") else host)
            return (if ((explicitPort > 0)) ((h + ":") + explicitPort) else h)
        }
        /** HTTP/1.1 exchange over an already-connected stream
             *  (split out so chunked/headers/injection are JVM-testable
             *  without a loopback listener). */
        internal @JvmStatic fun exchangeHttp(rawIn: java.io.InputStream?, `out`: java.io.OutputStream?, host: String?, explicitPort: Int, path: String?, headers: MutableMap<String?, String?>?, sink: Health.SocksBodySink?): Health.SocksHttpResponse? {
            var port: Int = explicitPort
            if (path == null || path.isEmpty() || path.contains("\r") || path.contains("\n") || path.contains(" ")) {
                throw IllegalArgumentException("bad request path")
            }
            var req: StringBuilder? = StringBuilder()
            (((req)!!.append("GET "))!!.append(path))!!.append(" HTTP/1.1\r\n")
            ((req)!!.append("Host: "))!!.append(hostHeader(host, explicitPort))
            (req)!!.append("\r\n")
            var hasUa: Boolean = false
            if ((headers != null)) {
                __loop26@ for (e in ((headers)!!.entries)!!) {
                    var k: String? = (e)!!.key
                    var v: String? = (e)!!.value
                    if (((k == null) || (v == null))) {
                        continue@__loop26
                    }
                    // Header injection via stored subscription
                    // headers must not smuggle a second request.
                    // v3.04: header names must be RFC tokens and
                    // values control-free.
                    if (!(k)!!.matches(Regex("[!#$%&'*+\\-.^_`|~0-9A-Za-z]{1,128}")) || (v)!!.any { it.code < 0x20 && it != '\t' || it.code == 0x7f }) {
                        continue@__loop26
                    }
                    // batch7-35: framing headers never from user
                    if ((((k)!!.equals("host", true) || (k)!!.equals("connection", true)) || (k)!!.equals("accept-encoding", true)) || (k)!!.equals("content-length", true) || (k)!!.equals("transfer-encoding", true) || (k)!!.equals("te", true) || (k)!!.equals("trailer", true) || (k)!!.equals("upgrade", true) || (k)!!.lowercase(java.util.Locale.ROOT).startsWith("proxy-")) {
                        continue@__loop26
                    }
                    if ((k)!!.equals("user-agent", true)) {
                        hasUa = true
                    }
                    ((((req)!!.append(k))!!.append(": "))!!.append(v))!!.append("\r\n")
                }
            }
            if (!(hasUa)) {
                (req)!!.append("User-Agent: IcyNG\r\n")
            }
            (req)!!.append("Accept-Encoding: identity\r\n")
            (req)!!.append("Connection: close\r\n\r\n")
            (`out`)!!.write((((req)!!.toString())!!.toByteArray(java.nio.charset.StandardCharsets.UTF_8))!!)
            (`out`)!!.flush()
            var `in`: java.io.BufferedInputStream? = java.io.BufferedInputStream(rawIn)
            var status: Int = -(1)
            var respHeaders: MutableMap<String?, String?>? = java.util.LinkedHashMap<String?, String?>()
            var contentLength: Long = (-(1)).toLong()
            var chunked: Boolean = false
            // Skip interim 1xx responses (v2.56): headers only,
            // final response follows; interim headers (e.g. 103
            // Link) must not pollute the final header map.
            var interim____loop27: Int = 0
            __loop27@ while (true) {
                status = parseStatusLine(readLine(`in`))
                if ((status < 0)) {
                    throw java.io.IOException("bad HTTP status line")
                }
                (respHeaders)!!.clear()
                contentLength = (-(1)).toLong()
                chunked = false
                var line: String? = null
                var headerLines: Int = 0
                __loop28@ while (!(((run { line = readLine(`in`); line }))!!.isEmpty())) {
                    if ((++headerLines > 200)) {
                        throw java.io.IOException("too many HTTP headers")
                    }
                    var colon: Int = (line)!!.indexOf(':')
                    if ((colon > 0)) {
                        var k: String = (((line)!!.substring(0, colon))!!.trim { it <= ' ' })!!.lowercase(java.util.Locale.ROOT)
                        var v: String = ((line)!!.substring((colon + 1)))!!.trim { it <= ' ' }
                        try { (respHeaders)!!.put(k, Subscription.mergeDupHeader309(k, (respHeaders)!!.`get`(k), v)) }
                        catch (e: Exception) { throw java.io.IOException(e.message) }
                        if ((k)!!.equals("content-length")) {
                            var cl: Long = 0L
                            try {
                                cl = java.lang.Long.parseLong(v)
                            } catch (e: NumberFormatException) {
                                throw java.io.IOException("bad content-length")
                            }
                            if (((cl < (0).toLong()) || ((contentLength >= (0).toLong()) && (contentLength != cl)))) {
                                throw java.io.IOException("bad content-length")
                            }
                            contentLength = cl
                        } else if ((k)!!.equals("transfer-encoding")) {
                            // v3.04: only exactly "chunked" framing
                            // is decoded; "gzip, chunked" bodies
                            // were delivered still-encoded as plain.
                            var te304: String = ((v)!!.lowercase(java.util.Locale.ROOT))!!.trim { it <= ' ' }
                            if (!(te304)!!.equals("chunked")) {
                                throw java.io.IOException("unsupported transfer-encoding: " + te304)
                            }
                            chunked = true
                        }
                    }
                }
                if (!(isInterimStatus(status))) {
                    break@__loop27
                }
                if ((interim____loop27 >= 5)) {
                    throw java.io.IOException("too many interim responses")
                }
                interim____loop27++
            }
            // Redirect bodies are never consumed: a large 3xx
            // body must not overflow the sink and kill the
            // redirect itself (audit v2.56).
            if (((sink != null) && !(httpStatusHasNoBody(status))) && (!(((status >= 300) && (status < 400))))) {
                var buf: ByteArray? = ByteArray(32768)
                if (chunked) {
                    var go: Boolean = true
                    __loop29@ while (go) {
                        var sizeLine: String = (readLine(`in`))!!.trim { it <= ' ' }
                        var semi: Int = (sizeLine)!!.indexOf(';')
                        if ((semi >= 0)) {
                            sizeLine = (sizeLine)!!.substring(0, semi)
                        }
                        var size: Int = 0
                        try {
                            size = java.lang.Integer.parseInt(sizeLine, 16)
                        } catch (e: NumberFormatException) {
                            throw java.io.IOException("bad chunk size")
                        }
                        if ((size < 0)) {
                            throw java.io.IOException("bad chunk size")
                        }
                        if ((size == 0)) {
                            var trailers304: Int = 0
                            __loop30@ while (!((readLine(`in`))!!.isEmpty())) {
                                if (++trailers304 > 100) throw java.io.IOException("too many trailers")
                            }
                            break@__loop29
                        }
                        var left: Int = size
                        __loop31@ while ((left > 0)) {
                            var r: Int = (`in`)!!.read(buf, 0, Math.min((buf)!!.size, left))
                            if ((r < 0)) {
                                throw java.io.EOFException("chunk eof")
                            }
                            left = (left - r)
                            if (!((sink)!!.write((buf)!!, 0, r))) {
                                throw Health.SinkStopped()
                            }
                        }
                        readLine(`in`)
                    }
                } else {
                    // chunk CRLF
                    var remaining: Long = (if ((contentLength >= (0).toLong())) contentLength else java.lang.Long.MAX_VALUE)
                    __loop32@ while ((remaining > (0).toLong())) {
                        var r: Int = (`in`)!!.read(buf, 0, (Math.min(((buf)!!.size).toLong(), remaining)).toInt())
                        if ((r < 0)) {
                            break@__loop32
                        }
                        remaining = (remaining - (r).toLong())
                        if (!((sink)!!.write((buf)!!, 0, r))) {
                            throw Health.SinkStopped()
                        }
                    }
                    if (((contentLength >= (0).toLong()) && (remaining > (0).toLong()))) {
                        throw java.io.EOFException("body truncated")
                    }
                }
            }
            return Health.SocksHttpResponse(status, respHeaders, ByteArray(0))
        }
        private @JvmStatic fun readLine(`in`: java.io.InputStream?): String? {
            var sb: StringBuilder? = StringBuilder()
            var b: Int = 0
            __loop33@ while (((run { b = (`in`)!!.read(); b }) >= 0)) {
                if ((b == ('\n').toInt())) {
                    break@__loop33
                }
                if ((b != ('\r').toInt())) {
                    (sb)!!.append((b).toChar())
                }
                // Overlong line: truncating silently left the rest
                // in the stream and corrupted the next parse (v2.56).
                if (((sb)!!.length > 8192)) {
                    throw java.io.IOException("HTTP line too long")
                }
            }
            return (sb)!!.toString()
        }
        // ------------------------------------------------------------ redaction
        private val LINK: Pattern? = Pattern.compile("(?i)\\b(vless|vmess|trojan-go|trojan|ss|ssr|socks5h|socks5?|httpproxy|httpsproxy|hysteria2|hysteria|hy2|wireguard|wg|aether|masque|tor|tuic|anytls|naive\\+https|naive|shadowtls|psiphon)://\\S+")
        private val UUID: Pattern? = Pattern.compile("(?i)\\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\\b")
        // Optional prefix segment (client_secret, session_token,
        // auth_token) must not defeat redaction: \b before "secret"
        // never matches after "_" (audit v2.76).
        private val SECRET_KV: Pattern? = Pattern.compile((((((((("(?i)\\b((?:[a-z0-9]+[-_])*(?:password|passwd|pass|auth|authorization|token|secret|" + "clientSecret|authToken|sessionToken|accessToken|refreshToken|") + "secretkey|secret[-_]?key|privatekey|private[-_]?key|") + "wg_private_key|wg_peer_public_key|key_pem|") + "presharedkey|pre_shared_key|api[-_]?key|access[-_]?token|") + "refresh[-_]?token|obfs[-_]?password|pinsha256|pbk|sid|shortid|") + "encryption|credential|psk|key|auth[-_]?str|bridges?|cert|fingerprint))\\b\\s*[:=]\\s*") + "(?:\"(?:\\\\.|[^\"\\\\])*\"") + "|(?:[A-Za-z]+\\s+)?\\S+)"))
        private val AUTH_HEADER: Pattern? = Pattern.compile("(?i)\\bauthorization\\s*[:=][^\\r\\n]*")
        private val COOKIE: Pattern? = Pattern.compile("(?i)\\b(cookie|set-cookie)\\s*[:=][^\\r\\n]*")
        private val BEARER: Pattern? = Pattern.compile("(?i)\\bBearer\\s+[A-Za-z0-9._~+/-]+=*")
        private val JWT: Pattern? = Pattern.compile("\\beyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\b")
        private val B64_KEY: Pattern? = Pattern.compile("\\b[A-Za-z0-9+/_-]{43,}={0,2}\\b")
        private val JSON_SECRET: Pattern? = Pattern.compile(((("(?i)\"((?:[a-z0-9]+[-_])*(?:password|passwd|pass|auth|token|secret|secretKey|secret_key|privateKey|private_key|wg_private_key|key_pem|pbk|" + "presharedKey|pre_shared_key|apiKey|api_key|accessToken|") + "refreshToken|obfsPassword|obfs[-_]?password|pinSHA256|sid|shortId|credential|psk|auth[-_]?str|key))\"") + "\\s*:\\s*(?:\"(?:\\\\.|[^\"\\\\])*\"|[^,}\\s]+)"))
        private val URL_TOKEN: Pattern? = Pattern.compile("(?i)\\bhttps?://\\S*[?&/][A-Za-z0-9_-]{12,}\\S*")
        private val URL_WITH_AUTH: Pattern? = Pattern.compile("(?i)\\bhttps?://[^\\s/@:]+:[^\\s/@]+@\\S+")
        /**
             * Redact secrets from a log line before it is stored/shown/shared:
             * share links, UUIDs, key=value secrets, 44-char base64 keys and
             * credentialed URLs. Hosts/ports/protocol names stay for debugging.
             */
        @JvmStatic fun redact(s: String?): String? {
            if ((s == null)) {
                return ""
            }
            var `out`: String? = ((LINK)!!.matcher(s))!!.replaceAll("\$1://[redacted]")
            `out` = ((URL_WITH_AUTH)!!.matcher(`out`))!!.replaceAll("https://[redacted]")
            `out` = ((UUID)!!.matcher(`out`))!!.replaceAll("[uuid]")
            `out` = ((BEARER)!!.matcher(`out`))!!.replaceAll("Bearer [redacted]")
            `out` = ((JWT)!!.matcher(`out`))!!.replaceAll("[jwt]")
            `out` = ((AUTH_HEADER)!!.matcher(`out`))!!.replaceAll("Authorization=[redacted]")
            `out` = ((SECRET_KV)!!.matcher(`out`))!!.replaceAll("\$1=[redacted]")
            `out` = ((COOKIE)!!.matcher(`out`))!!.replaceAll("\$1=[redacted]")
            `out` = ((JSON_SECRET)!!.matcher(`out`))!!.replaceAll("\"\$1\":\"[redacted]\"")
            `out` = ((URL_TOKEN)!!.matcher(`out`))!!.replaceAll("https://[redacted]")
            `out` = ((B64_KEY)!!.matcher(`out`))!!.replaceAll("[key]")
            // batch8-priv7: multiword password + short token url
            `out` = `out`!!.replace(Regex("(?i)(password|passwd|pwd)\\s*[:=]\\s*.+"), "$1=[redacted]")
            `out` = `out`!!.replace(Regex("https?://[^\\s/]+/[^\\s]*[?&](token|key|auth)=[^\\s&]+"), "https://[redacted]")
            return `out`
        }
        /** Saturating add (batch11-27): traffic sums must
         *  never wrap negative. */
        // batch9-27: wrong-clock hint from cert validity errors
        @JvmStatic fun isClockError(msg: String?): Boolean {
            if (msg == null) return false
            var m = msg.lowercase(java.util.Locale.ROOT)
            return m.contains("certificate") && (m.contains("not yet valid") || m.contains("expired") || m.contains("validity"))
        }
        internal @JvmStatic fun saturatingAdd(a: Long, b: Long): Long {
            if (b > 0 && a > Long.MAX_VALUE - b) return Long.MAX_VALUE
            if (b < 0 && a < Long.MIN_VALUE - b) return Long.MIN_VALUE
            return a + b
        }
        /** Log entry cap (ag fz batch8-privacy-9): 2000 chars
         *  + ellipsis marker; null -> "". */
        @JvmStatic fun capLog(s: String?): String {
            if (s == null) return ""
            return if (s.length <= 2000) s else s.substring(0, 2000) + "…"
        }

    }
}
