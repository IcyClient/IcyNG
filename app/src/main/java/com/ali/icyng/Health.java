package com.ali.icyng;

import java.util.List;
import java.util.regex.Pattern;

/**
 * Pure connection-health decisions + log redaction (JVM-testable).
 * The service supplies probe results; this class decides reconnect of
 * the SAME profile or give-up so the policy is testable without Android.
 */
public final class Health {
    private Health() {}

    public enum Decision { STAY, RECONNECT_SAME, GIVE_UP }

    /** Ping sentinels: UNKNOWN = not measured yet this session (UI
     *  shows "—"); FAILED = a real probe ran and failed (UI shows
     *  exactly -1). The two must never be conflated, and a stale
     *  stored ping must never be shown as the live session ping. */
    public static final long PING_UNKNOWN = -2;
    public static final long PING_FAILED = -1;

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
    public static boolean deadlineExceeded(long elapsedMs, long timeoutMs) {
        return timeoutMs > 0 && elapsedMs >= timeoutMs;
    }

    /** Verdict for one wait/probe loop iteration: 0=keep waiting,
     *  1=stop (cancelled or engine dead), 2=stop (bounded budget
     *  exhausted). With no budget, elapsed time alone never stops
     *  a live, uncancelled wait. */
    public static int waitVerdict(boolean cancelled, boolean engineAlive,
                                  long elapsedMs, long timeoutMs) {
        if (cancelled || !engineAlive) return 1;
        if (deadlineExceeded(elapsedMs, timeoutMs)) return 2;
        return 0;
    }

    public static boolean probeRequired(boolean pingApplicable,
                                        boolean proxyOnly) {
        return pingApplicable || proxyOnly;
    }

    /** What a health monitor may do after failed probes. A stale
     *  monitor (generation moved on / session stopped) must do
     *  NOTHING: it previously killed the new healthy session and
     *  reconnected the old profile, or leaked the restart claim
     *  while a scan was active and died, leaving fake Connected
     *  with auto-reconnect dead (audit v2.29). WAIT_SCAN keeps the
     *  monitor alive without consuming the restart claim. */
    public enum HealthAction { NONE, RESTART, WAIT_SCAN }
    public static HealthAction healthAction(boolean genMatch,
                                            boolean running,
                                            int failures,
                                            boolean scanActive) {
        if (!genMatch || !running || failures < 3) return HealthAction.NONE;
        if (scanActive) return HealthAction.WAIT_SCAN;
        return HealthAction.RESTART;
    }

    /** Connect button busy state: a connect started from widget /
     *  tile / boot / health-reconnect never sets the activity-local
     *  flag, so the in-app button must also honour the service
     *  CONNECTING state or a cancel tap starts a second connect. */
    public static boolean connectBusy(boolean running,
                                      boolean localConnecting,
                                      boolean serviceConnecting) {
        return running || localConnecting || serviceConnecting;
    }

    /** Settings that only apply from the NEXT connection: changing
     *  them mid-session must warn instead of silently doing nothing
     *  (kill-switch false confidence, audit v2.29). */
    public static boolean nextConnectionWarning(String key, boolean busy) {
        if (!busy || key == null) return false;
        switch (key) {
            case "proxyOnly": case "killSwitch": case "localDns":
            case "lanShare": case "fakeDns":
                return true;
            default:
                return false;
        }
    }

    public static boolean canClaimConnected(boolean engineReady,
                                            boolean tunReady,
                                            boolean proxyOnly,
                                            boolean probeOk) {
        return engineReady && (tunReady || proxyOnly) && probeOk;
    }

    /**
     * Retry budget for one user tap. Engine (Aether/Psiphon) profiles
     * get exactly one attempt: each retry tears TUN down/up and the
     * user sees flapping. One attempt, then a clear error and stop.
     */
    /** Widget content tier by real size (dp): 0 small (status+button),
     *  1 medium (+server/ping), 2 large (+speed/traffic/exit IP). */
    public static int widgetTier(int widthDp, int heightDp) {
        // Height decides content: a wide-but-short 4x2 widget
        // (~280x110dp) cannot fit speed/exit lines above the
        // button; width alone must not promote it to large
        // (audit v2.45: button pushed out of the frame).
        if (widthDp < 180 || heightDp < 90) return 0;
        if (heightDp >= 170 && widthDp >= 200) return 2;
        return 1;
    }

    /** Back navigation decision (owner): sheet -> free page ->
     *  subs page -> help -> home tab -> exit. Separate pages
     *  always return to the previous page, never exit the app.
     *  0 exit, 1 sheet, 2 free, 3 subs, 4 help, 5 home. */
    public static int backAction(boolean sheetOpen, boolean freePage,
                                 boolean subsPage, boolean helpOpen,
                                 int tab) {
        if (sheetOpen) return 1;
        if (freePage) return 2;
        if (subsPage) return 3;
        if (tab == 4 && helpOpen) return 4;
        if (tab != 0) return 5;
        return 0;
    }

    /** Displayed home speed = proxy + direct (direct-heavy
     *  traffic must not read as zero on home). */
    public static long displaySpeed(long proxy, long direct) {
        return Math.max(0, proxy) + Math.max(0, direct);
    }

    /** EWMA smoothing for chunky (video) traffic: one empty
     *  1s sample decays the shown speed instead of flashing
     *  to zero; sustained zero still converges to zero. */
    public static long smoothSpeed(long prev, long sample) {
        if (prev <= 0) return Math.max(0, sample);
        if (sample < 0) sample = 0;
        long v = (prev + sample) / 2;
        return v < 1024 && sample == 0 ? 0 : v;
    }

    /** Initial-connect retries only: engine profiles get one
     *  attempt per connect call; the health loop then keeps
     *  reconnecting the same profile (decide), so 0 here never
     *  means auto-disconnect. */
    public static int maxRetriesFor(boolean engineProfile, int configured) {
        return engineProfile ? 0 : Math.max(0, configured);
    }

    /** Exponential backoff with cap: 2s,4s,8s,... max 60s. attempt>=0. */
    public static long backoffMs(int attempt) {
        int a = Math.max(0, Math.min(attempt, 10));
        return Math.min(60_000L, 2_000L << a);
    }

    
    /**
     * Decide after a failed probe / dropped core: reconnect the same
     * profile while retries remain, otherwise give up. The app never
     * switches to a different config on its own.
     */
    public static Decision decide(int consecutiveFailures, int maxRetries,
                                  boolean autoReconnect) {
        // Owner v2.57: a config never auto-disconnects. Keep
        // reconnecting the SAME profile (backoff caps the rate)
        // until it connects or the user stops it. Only an
        // explicit user opt-out (autoReconnect off) bounds the
        // retries, so that setting is real, not dead (v2.58).
        if (!autoReconnect && consecutiveFailures > Math.max(0, maxRetries))
            return Decision.GIVE_UP;
        return Decision.RECONNECT_SAME;
    }

    /** Settings that never affect the live session: toggling
     *  them must not restart a healthy VPN (audit v2.58). */
    public static boolean nonSessionToggle(String key) {
        if (key == null) return false;
        switch (key) {
            case "dynamicColor": case "twoColumn": case "notifSpeed":
            case "deleteConfirm": case "allGroupTab":
            case "connectAfterBoot": case "autoDeleteInvalid":
            case "autoReconnect": case "updatePrerelease": case "autoExitIp": case "autoSort":
            case "exitIpAuto": case "sortAuto": case "bootConnect":
                return true;
            default: return false;
        }
    }

    

    
    /**
     * Parse core queryAllOutboundTrafficStats ("tag,uplink,bytes;...").
     * Sums every proxy outbound: tag "proxy" and balancer members
     * "proxy-*" (audit fix: previously only the single "proxy" tag).
     * Returns {uplinkDelta, downlinkDelta}.
     */
    public static long[] sumProxyStats(String stats) {
        long up = 0, down = 0;
        if (stats == null) return new long[]{0, 0};
        // When real proxy/proxy-* tags exist they are the whole
        // story: also counting custom chain tags (frag/mitm/...)
        // double-counts the same bytes (audit v2.45). Custom-only
        // configs (no proxy tag) still count their outbounds so
        // their speed is not zero forever (audit v2.26).
        boolean hasProxy = false;
        for (String part : stats.split(";")) {
            String[] f = part.split(",");
            if (f.length == 3 && isRealProxyTag(f[0])) { hasProxy = true; break; }
        }
        for (String part : stats.split(";")) {
            String[] f = part.split(",");
            if (f.length != 3) continue;
            if (hasProxy ? !isRealProxyTag(f[0]) : !isProxyTag(f[0])) continue;
            long v;
            try { v = Long.parseLong(f[2].trim()); } catch (Exception e) { continue; }
            // A negative delta is a counter-reset artifact, never traffic
            // to subtract from the session totals.
            if (v < 0) continue;
            if ("uplink".equalsIgnoreCase(f[1].trim())) up += v;
            else if ("downlink".equalsIgnoreCase(f[1].trim())) down += v;
        }
        return new long[]{up, down};
    }

    private static boolean isRealProxyTag(String rawTag) {
        if (rawTag == null) return false;
        String tag = rawTag.trim().toLowerCase(java.util.Locale.ROOT);
        return tag.equals("proxy") || tag.startsWith("proxy-");
    }

    private static boolean isProxyTag(String rawTag) {
        if (rawTag == null) return false;
        String tag = rawTag.trim().toLowerCase(java.util.Locale.ROOT);
        if (tag.isEmpty() || tag.equals("direct") || tag.equals("dns-out")
                || tag.equals("dns") || tag.equals("api")
                || tag.startsWith("dns-") || tag.startsWith("api-")
                || tag.equals("block") || tag.startsWith("direct-")
                || tag.startsWith("chain")) return false;
        // proxy/proxy-* plus custom MITM/Serverless outbound tags
        // (frag/mitm/serverless/...): custom configs showed zero
        // speed forever when only proxy tags counted (audit v2.26).
        return true;
    }

    /** True when the core stats string carries at least one proxy /
     *  proxy-* outbound. False on null/empty or when only direct/chain
     *  tags are present — the stats loop logs that (throttled) instead
     *  of silently showing 0 speed forever. */
    /** True when stats carry a direct outbound (direct-only reads
     *  must still count direct traffic, audit v2.48). */
    public static boolean statsHasDirectTag(String stats) {
        if (stats == null) return false;
        for (String part : stats.split(";")) {
            String[] f = part.split(",");
            if (f.length == 3 && "direct".equalsIgnoreCase(f[0].trim()))
                return true;
        }
        return false;
    }

    public static boolean statsHasProxyTag(String stats) {
        if (stats == null) return false;
        for (String part : stats.split(";")) {
            String[] f = part.split(",");
            if (f.length == 3 && isProxyTag(f[0])) return true;
        }
        return false;
    }

    /** Bytes/sec from a counter delta over the REAL elapsed time
     *  between the two reads (the stats tick is ~1s, never exactly 1s;
     *  after a failed tick the next delta spans the whole gap).
     *  Non-positive delta/elapsed -> 0, never a fabricated rate. */
    public static long speedBytesPerSec(long deltaBytes, long elapsedMs) {
        if (deltaBytes <= 0 || elapsedMs <= 0) return 0;
        return Math.round(deltaBytes * 1000.0 / elapsedMs);
    }

    /** Duration of the first successful probe attempt, or PING_FAILED.
     *  Failed attempts before it are NOT added in: the reported ping
     *  is the successful attempt alone, not the cumulative time spent
     *  trying dead endpoints first (the 4375ms artifact). */
    public static long firstSuccessfulAttemptMs(long[] durationsMs,
                                                boolean[] succeeded) {
        if (durationsMs == null || succeeded == null) return PING_FAILED;
        int n = Math.min(durationsMs.length, succeeded.length);
        for (int i = 0; i < n; i++) {
            if (succeeded[i]) return Math.max(1, durationsMs[i]);
        }
        return PING_FAILED;
    }

    /** Measured duration -> whole ms, rounded UP. Truncating would
     *  report a ping lower than the time that actually elapsed
     *  (a display number); the shown ping is never below reality. */
    public static long pingMsFromNanos(long nanos) {
        if (nanos <= 0) return 1;
        return (nanos + 999_999L) / 1_000_000L;
    }

    /** A measured internet ping is always > 0 ms. A core/probe
     *  returning 0 (or any negative) did not measure anything, so
     *  the honest result is exactly PING_FAILED (-1 ms), never 0. */
    public static long normalizeMeasuredPing(long rawMs) {
        return rawMs > 0 ? rawMs : PING_FAILED;
    }

    /** Median of measured samples (failed/negative samples ignored).
     *  Used to score a scanned endpoint: the lowest-median endpoint
     *  wins, so one lucky fast sample cannot understate its ping.
     *  No valid sample -> PING_FAILED. */
    public static long medianPingMs(java.util.List<Long> samples) {
        if (samples == null) return PING_FAILED;
        java.util.List<Long> ok = new java.util.ArrayList<>();
        for (Long v : samples) if (v != null && v > 0) ok.add(v);
        if (ok.isEmpty()) return PING_FAILED;
        java.util.Collections.sort(ok);
        int n = ok.size();
        if (n % 2 == 1) return ok.get(n / 2);
        // Upper median: never below either middle measurement.
        return ok.get(n / 2);
    }

    /** Ping the widget may show: only the LIVE session ping while
     *  really connected. A stored ping from an earlier test is
     *  stale and must not pose as current; not running -> UNKNOWN
     *  (widget shows nothing), a failed live probe -> exactly -1. */
    public static long widgetPingMs(boolean running, long activePingMs) {
        if (!running) return PING_UNKNOWN;
        if (activePingMs == PING_UNKNOWN) return PING_UNKNOWN;
        return normalizeMeasuredPing(activePingMs);
    }

    /** Connect-control animation policy: motion only while work is
     *  really running (connecting), plus a short settle pulse when
     *  the connection lands; then the ring is static (no forever
     *  redraw draining battery). Reduced motion -> never animate.
     *  state: 0 off, 1 connecting, 2 connected, 3 error. */
    public static final long CONNECTED_PULSE_MS = 2400;
    public static boolean orbitAnimating(int state, boolean animateEnabled,
                                         long msSinceStateChange) {
        if (!animateEnabled) return false;
        if (state == 1) return true;
        return state == 2 && msSinceStateChange >= 0
                && msSinceStateChange < CONNECTED_PULSE_MS;
    }

    /** Real-delay test target: the user's stored URL when it is a
     *  valid HTTPS URL, else the default. The setting must really
     *  drive the test (it was stored but ignored), and a broken
     *  stored value must not silently turn every test into -1. */
    public static final String REAL_DELAY_URL_DEFAULT =
            "https://www.google.com/generate_204";
    public static String realDelayUrl(String stored) {
        if (stored == null) return REAL_DELAY_URL_DEFAULT;
        String v = stored.trim();
        if (!v.startsWith("https://") || v.length() <= 8
                || v.contains(" ") || v.contains("\n")) {
            return REAL_DELAY_URL_DEFAULT;
        }
        String host = v.substring(8).split("[/?#]")[0];
        // userinfo (https://example.com@evil.example) would test
        // a different host than shown: reject.
        if (host.contains("@")) return REAL_DELAY_URL_DEFAULT;
        return host.contains(".") ? v : REAL_DELAY_URL_DEFAULT;
    }

    /** Link to share (QR/link): the stored raw link when present,
     *  else the link generated from the profile fields (manual /
     *  JSON-imported profiles have no raw link; sharing "" would
     *  produce an empty QR/text). Caller scrubs transient consent
     *  from whichever is chosen. */
    /** Bumped by every subscription/free refresh (which clears
     *  ping): a ping run started before the refresh must not
     *  resurrect its late results over the cleared values. */
    public static final java.util.concurrent.atomic.AtomicLong
            PING_EPOCH = new java.util.concurrent.atomic.AtomicLong();
    /** Tap another config while connected/connecting: switch
     *  immediately (owner), never just select and stay on old. */
    public static boolean switchOnTap(boolean running, boolean connecting,
                                      String activeId, String tappedId) {
        return (running || connecting) && tappedId != null
                && !tappedId.isEmpty() && !tappedId.equals(activeId);
    }
    public static boolean pingResultStale(long epochAtStart) {
        return epochAtStart != PING_EPOCH.get();
    }

    public static String shareableLink(String rawLink, String generated) {
        if (rawLink != null && !rawLink.trim().isEmpty()) {
            return rawLink.trim();
        }
        return generated == null ? "" : generated.trim();
    }

    /** Scan/ping button animation runs only while the scan itself
     *  is really running and the user has not reduced motion. */
    public static boolean scanAnimating(boolean running,
                                        float animatorScale) {
        return running && animatorScale > 0f;
    }

    // ------------------------------------------ v2.44A session guards

    /** A stats thread may publish speeds only for its own live
     *  generation while it is still the owning thread. A stale
     *  thread returning from a slow core query after a restart
     *  previously overwrote (or zeroed, on exit) the new
     *  session's speeds (audit v2.44A). */
    public static boolean statsPublishAllowed(int genAtStart,
                                              int currentGen,
                                              boolean running,
                                              boolean ownerThread) {
        return running && ownerThread && genAtStart == currentGen;
    }

    /** Total measured speed incl. direct: heavy direct traffic
     *  saturates the same link, so live-ping/health load checks
     *  that counted only proxy speed misjudged it as idle. */
    public static long totalSpeedBytesPerSec(long up, long down,
                                             long directUp,
                                             long directDown) {
        return Math.max(0, up) + Math.max(0, down)
                + Math.max(0, directUp) + Math.max(0, directDown);
    }

    /** Above this total speed a live-ping probe only measures
     *  loaded latency and competes with the user's transfer. */
    public static final long LIVE_PING_MAX_SPEED_BPS = 1_048_576L;

    public static boolean livePingShouldStart(long totalSpeedBps) {
        return totalSpeedBps >= 0
                && totalSpeedBps < LIVE_PING_MAX_SPEED_BPS;
    }

    /** Accept a live-ping result only when it really measured
     *  something and the link stayed light for the whole probe:
     *  a load spike mid-probe (or a starved probe returning -1)
     *  must not overwrite the last real ping (audit v2.44A). */
    public static boolean livePingAccept(long ms, long speedBeforeBps,
                                         long speedAfterBps) {
        return ms > 0 && livePingShouldStart(speedBeforeBps)
                && livePingShouldStart(speedAfterBps);
    }

    public enum ProbeVerdict { ALIVE, INCONCLUSIVE, DEAD }

    /** Health verdict after a probe. Real byte advance proves
     *  the data path even when the probe starved under load.
     *  But when the stats thread itself is stale (no successful
     *  read recently) or the link is saturated, a failed probe
     *  proves nothing either way: INCONCLUSIVE, so health does
     *  not restart a working transfer just because its byte
     *  counters froze (audit v2.44A). Callers cap consecutive
     *  inconclusive ticks so a truly dead tunnel still restarts.
     *  statsAgeMs < 0 means no successful stats read yet. */
    public static ProbeVerdict healthProbeVerdict(boolean probeOk,
                                                  long bytesDelta,
                                                  long statsAgeMs,
                                                  long totalSpeedBps) {
        if (probeOk || bytesDelta > 262_144L) return ProbeVerdict.ALIVE;
        if (statsAgeMs < 0 || statsAgeMs > 15_000L
                || totalSpeedBps >= LIVE_PING_MAX_SPEED_BPS) {
            return ProbeVerdict.INCONCLUSIVE;
        }
        return ProbeVerdict.DEAD;
    }

    /** MITM/Serverless watchdog (ping is N/A for them, so they
     *  previously had NO monitor and a dead core showed fake
     *  Connected forever, audit v2.44A). A dead core is
     *  definitive; an unreachable local SOCKS needs 3 straight
     *  misses. autoReconnect off still stops the fake session
     *  with an error instead of leaving it Connected. */
    /** Flap guard as BACKOFF, never auto-disconnect (owner):
     *  repeated auto-restarts wait longer instead of stopping. */
    public static long flapBackoffMs(int recentRestarts) {
        if (recentRestarts <= 2) return 0;
        long ms = 30_000L << Math.min(recentRestarts - 3, 3);
        return Math.min(ms, 300_000L);
    }

    public enum WatchdogAction { NONE, RESTART, STOP_ERROR }
    public static WatchdogAction watchdogAction(boolean coreRunning,
                                                boolean socksReachable,
                                                int consecutiveSocksFailures,
                                                boolean autoReconnect) {
        if (coreRunning && socksReachable) return WatchdogAction.NONE;
        if (coreRunning && consecutiveSocksFailures < 3) {
            return WatchdogAction.NONE;
        }
        // Owner v2.57: never auto-disconnect by default;
        // restart instead of stopping. Only the user's explicit
        // autoReconnect opt-out stops with a clear error
        // (audit v2.62: parameter was ignored, UI dead).
        return autoReconnect ? WatchdogAction.RESTART
                : WatchdogAction.STOP_ERROR;
    }

    /** Geo asset usable at connect time: present, non-empty,
     *  and (for the bundled copy) exactly the asset size — a
     *  truncated extraction must fail the connect clearly
     *  instead of breaking routing inside the core. A
     *  user-updated file was hash-verified at install, so any
     *  non-empty size is accepted; expectedSize <= 0 means the
     *  asset size was unknown. */
    public static boolean geoAssetUsable(boolean exists, long length,
                                         long expectedSize,
                                         boolean userUpdated) {
        if (!exists || length <= 0) return false;
        if (userUpdated || expectedSize <= 0) return true;
        return length == expectedSize;
    }

    /** Interim 1xx (100 Continue, 103 Early Hints, ...): headers
     *  follow, then the REAL final response. Treating it as final
     *  made the next status line/headers the "body" (v2.56).
     *  101 Switching Protocols is final, not interim. */
    public static boolean isInterimStatus(int status) {
        return status >= 100 && status < 200 && status != 101;
    }
    static int parseStatusLine(String statusLine) {
        if (statusLine == null) return -1;
        String[] parts = statusLine.split(" ");
        if (parts.length >= 2) {
            try { return Integer.parseInt(parts[1]); }
            catch (NumberFormatException ignored) {}
        }
        return -1;
    }

    /** Loopback proxy credentials are usable only as a pair. */
    public static boolean loopbackCredsUsable(String user, String pass) {
        return user != null && !user.isEmpty()
                && pass != null && !pass.isEmpty();
    }

    // --------------------------------- SOCKS5-auth HTTPS probe
    // The loopback SOCKS inbound requires username/password
    // (audit v2.44A), so internal probes cannot rely on a plain
    // java.net.Proxy (no credentials). This minimal client does
    // the RFC1928/1929 handshake itself, then TLS with hostname
    // verification; it never falls back to a direct connection.

    public static final class HttpsResult {
        public final int status;
        public final String body;
        HttpsResult(int status, String body) {
            this.status = status; this.body = body;
        }
    }

    /** Open a TCP stream through the loopback SOCKS5 proxy to
     *  destHost:destPort (domain form, resolved by the core).
     *  Throws on any handshake/auth failure. */
    public static java.net.Socket socksConnect(int socksPort,
                                               String user, String pass,
                                               String destHost,
                                               int destPort,
                                               int timeoutMs)
            throws java.io.IOException {
        java.net.Socket s = new java.net.Socket();
        // Wall-clock deadline over connect+handshake (audit
        // v2.51): SoTimeout is per-read, so a slow-drip SOCKS
        // peer (one byte per read window) held probes/fetches
        // far past their budget. Closing the socket at the
        // deadline aborts whatever read is in flight.
        Thread deadline = new Thread(() -> {
            try { Thread.sleep(Math.max(1, timeoutMs)); }
            catch (InterruptedException e) { return; }
            try { s.close(); } catch (Exception ignored) {}
        }, "socks-handshake-deadline");
        deadline.setDaemon(true);
        deadline.start();
        try {
            s.connect(new java.net.InetSocketAddress(
                    "127.0.0.1", socksPort), timeoutMs);
            s.setSoTimeout(timeoutMs);
            socksHandshake(s.getInputStream(), s.getOutputStream(),
                    user, pass, destHost, destPort);
            return s;
        } catch (java.io.IOException | RuntimeException e) {
            try { s.close(); } catch (Exception ignored) {}
            throw e;
        } finally {
            deadline.interrupt();
        }
    }

    /** SOCKS5 greeting/auth/connect over already-open streams
     *  (split out so the protocol is JVM-testable without a
     *  loopback listener). Throws on any failure. */
    public static void socksHandshake(java.io.InputStream in,
                                      java.io.OutputStream out,
                                      String user, String pass,
                                      String destHost, int destPort)
            throws java.io.IOException {
            boolean auth = loopbackCredsUsable(user, pass);
            out.write(auth ? new byte[]{5, 1, 2} : new byte[]{5, 1, 0});
            out.flush();
            int ver = readByte(in), method = readByte(in);
            if (ver != 5 || method == 0xFF) {
                throw new java.io.IOException("socks: no method");
            }
            if (method == 2) {
                if (!auth) throw new java.io.IOException("socks: auth required");
                byte[] u = user.getBytes(java.nio.charset.StandardCharsets.UTF_8);
                byte[] pw = pass.getBytes(java.nio.charset.StandardCharsets.UTF_8);
                if (u.length > 255 || pw.length > 255) {
                    throw new java.io.IOException("socks: creds too long");
                }
                out.write(1); out.write(u.length); out.write(u);
                out.write(pw.length); out.write(pw); out.flush();
                int aver = readByte(in), astatus = readByte(in);
                if (aver != 1 || astatus != 0) {
                    throw new java.io.IOException("socks: auth rejected");
                }
            } else if (method != 0 || auth) {
                // Auth downgrade refused: with credentials set a
                // noauth answer means a squatter, not our core.
                throw new java.io.IOException("socks: bad method " + method);
            }
            byte[] host = destHost.getBytes(
                    java.nio.charset.StandardCharsets.UTF_8);
            if (host.length == 0 || host.length > 255) {
                throw new java.io.IOException("socks: bad host");
            }
            out.write(new byte[]{5, 1, 0, 3, (byte) host.length});
            out.write(host);
            out.write((destPort >> 8) & 0xFF); out.write(destPort & 0xFF);
            out.flush();
            int rver = readByte(in), rep = readByte(in);
            readByte(in); // reserved
            int atyp = readByte(in);
            if (rver != 5 || rep != 0) {
                throw new java.io.IOException("socks: connect rep " + rep);
            }
            int addrLen = atyp == 1 ? 4 : atyp == 4 ? 16
                    : atyp == 3 ? readByte(in) : -1;
            if (addrLen < 0) throw new java.io.IOException("socks: bad atyp");
            readFully(in, addrLen + 2);
    }

    private static int readByte(java.io.InputStream in)
            throws java.io.IOException {
        int b = in.read();
        if (b < 0) throw new java.io.EOFException("socks: eof");
        return b;
    }

    private static byte[] readFully(java.io.InputStream in, int n)
            throws java.io.IOException {
        byte[] buf = new byte[n];
        int off = 0;
        while (off < n) {
            int r = in.read(buf, off, n - off);
            if (r < 0) throw new java.io.EOFException("socks: eof");
            off += r;
        }
        return buf;
    }

    /** Bounded engine-log line (audit v2.52): BufferedReader
     *  .readLine() allocates the whole line, so one endless
     *  engine line OOMs the app. Keeps at most max chars and
     *  discards the rest of the line; null only at EOF. */
    public static String readBoundedLine(java.io.Reader in, int max)
            throws java.io.IOException {
        StringBuilder sb = new StringBuilder();
        int c;
        boolean any = false;
        while ((c = in.read()) >= 0) {
            any = true;
            if (c == '\n') break;
            if (c != '\r' && sb.length() < max) sb.append((char) c);
        }
        return any ? sb.toString() : null;
    }

    /** Chunked body with overflow-safe cap + in-loop deadline
     *  (audit v2.52): buf.size()+size wrapped negative for a
     *  near-Long.MAX chunk, and slow-drip inside one chunk
     *  never hit the deadline check. */
    public static byte[] readChunkedBody(java.io.InputStream in,
            long deadlineMs, int maxBytes) throws Exception {
        java.io.ByteArrayOutputStream buf =
                new java.io.ByteArrayOutputStream();
        java.io.BufferedInputStream bin =
                new java.io.BufferedInputStream(in);
        while (true) {
            String sizeLine = readChunkLine(bin, deadlineMs);
            int semi = sizeLine.indexOf(';');
            long size = Long.parseLong((semi >= 0
                    ? sizeLine.substring(0, semi) : sizeLine).trim(), 16);
            if (size == 0) {
                while (!readChunkLine(bin, deadlineMs).isEmpty()) {}
                break;
            }
            if (size < 0 || size > maxBytes - buf.size()) {
                throw new Exception("body too large");
            }
            long left = size;
            byte[] chunk = new byte[16384];
            while (left > 0) {
                int n = bin.read(chunk, 0,
                        (int) Math.min(chunk.length, left));
                if (n < 0) throw new Exception("truncated body");
                if (System.currentTimeMillis() > deadlineMs)
                    throw new Exception("fetch deadline");
                buf.write(chunk, 0, n);
                left -= n;
            }
            readChunkLine(bin, deadlineMs); // trailing CRLF
            if (System.currentTimeMillis() > deadlineMs)
                throw new Exception("fetch deadline");
        }
        return buf.toByteArray();
    }

    private static String readChunkLine(
            java.io.BufferedInputStream in, long deadlineMs)
            throws Exception {
        java.io.ByteArrayOutputStream line =
                new java.io.ByteArrayOutputStream();
        int b;
        while ((b = in.read()) >= 0) {
            if (b == '\n') break;
            if (b != '\r') line.write(b);
            if (line.size() > 8192)
                throw new Exception("line too long");
            if (System.currentTimeMillis() > deadlineMs)
                throw new Exception("fetch deadline");
        }
        if (System.currentTimeMillis() > deadlineMs)
            throw new Exception("fetch deadline");
        return line.toString("UTF-8");
    }

    /** HTTPS GET through the authenticated loopback SOCKS.
     *  Returns status + body (capped 64 KiB); throws on any
     *  transport/TLS failure — never a direct fallback. */
    public static HttpsResult httpsGetViaSocks(int socksPort,
                                               String user, String pass,
                                               String url, int timeoutMs)
            throws java.io.IOException {
        java.net.URL u = new java.net.URL(url);
        if (!"https".equalsIgnoreCase(u.getProtocol())) {
            throw new java.io.IOException("probe url must be https");
        }
        String host = u.getHost();
        int port = u.getPort() > 0 ? u.getPort() : 443;
        String path = u.getFile() == null || u.getFile().isEmpty()
                ? "/" : u.getFile();
        java.net.Socket raw = socksConnect(socksPort, user, pass,
                host, port, timeoutMs);
        // Wall-clock deadline (audit v2.48): SoTimeout is per-read,
        // so a slow-drip endpoint could hold a probe forever.
        // Closing the raw socket at the deadline aborts any read.
        final java.net.Socket rawF = raw;
        Thread deadline = new Thread(() -> {
            try { Thread.sleep(Math.max(1, timeoutMs)); }
            catch (InterruptedException e) { return; }
            try { rawF.close(); } catch (Exception ignored) {}
        }, "probe-deadline");
        deadline.setDaemon(true);
        deadline.start();
        javax.net.ssl.SSLSocket tls = null;
        try {
            tls = (javax.net.ssl.SSLSocket) ((javax.net.ssl
                    .SSLSocketFactory) javax.net.ssl
                    .SSLSocketFactory.getDefault())
                    .createSocket(raw, host, port, true);
            tls.setSoTimeout(timeoutMs);
            javax.net.ssl.SSLParameters params = tls.getSSLParameters();
            params.setEndpointIdentificationAlgorithm("HTTPS");
            if (!host.matches("[0-9.]+") && !host.contains(":")) {
                params.setServerNames(java.util.Collections.singletonList(
                        new javax.net.ssl.SNIHostName(host)));
            }
            tls.setSSLParameters(params);
            tls.startHandshake();
            java.io.OutputStream out = tls.getOutputStream();
            String req = "GET " + path + " HTTP/1.1\r\nHost: " + hostHeader(host)
                    + "\r\nUser-Agent: IcyNG\r\nAccept: */*\r\n"
                    + "Connection: close\r\n\r\n";
            out.write(req.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            out.flush();
            java.io.BufferedInputStream in =
                    new java.io.BufferedInputStream(tls.getInputStream());
            int status = -1;
            long contentLength = -1;
            boolean chunked = false;
            // Skip interim 1xx responses (v2.56): each carries
            // headers only; the final response follows.
            for (int interim = 0; ; interim++) {
                status = parseStatusLine(readLine(in));
                contentLength = -1;
                chunked = false;
                String line;
                while (!(line = readLine(in)).isEmpty()) {
                    String low = line.toLowerCase(
                            java.util.Locale.ROOT);
                    if (low.startsWith("content-length:")) {
                        try {
                            contentLength = Long.parseLong(
                                    low.substring(15).trim());
                        } catch (NumberFormatException ignored) {}
                    } else if (low.startsWith("transfer-encoding:")
                            && low.contains("chunked")) {
                        chunked = true;
                    }
                }
                if (!isInterimStatus(status)) break;
                if (interim >= 5) throw new java.io.IOException(
                        "too many interim responses");
            }
            java.io.ByteArrayOutputStream body =
                    new java.io.ByteArrayOutputStream();
            if (chunked) {
                while (true) {
                    String sizeLine = readLine(in).trim();
                    int semi = sizeLine.indexOf(';');
                    if (semi >= 0) sizeLine = sizeLine.substring(0, semi);
                    int size;
                    try { size = Integer.parseInt(sizeLine, 16); }
                    catch (NumberFormatException e) { break; }
                    if (size <= 0) {
                        // Trailer headers until the empty line.
                        while (!readLine(in).isEmpty()) { /* skip */ }
                        break;
                    }
                    // Stream with a fixed buffer (audit v2.52):
                    // readFully(size) allocated the declared
                    // chunk size up front, so a 1 GiB chunk
                    // header OOMed before the 64 KiB cap ran.
                    long left = size;
                    byte[] buf = new byte[8192];
                    while (left > 0) {
                        int r = in.read(buf, 0, (int) Math.min(
                                buf.length, left));
                        if (r < 0) throw new java.io.EOFException(
                                "chunk eof");
                        left -= r;
                        int room = 65536 - body.size();
                        if (room > 0) {
                            body.write(buf, 0, Math.min(r, room));
                        }
                    }
                    readLine(in); // CRLF after chunk
                    if (body.size() >= 65536) break;
                }
            } else {
                long remaining = contentLength >= 0
                        ? Math.min(contentLength, 65536) : 65536;
                byte[] buf = new byte[8192];
                while (remaining > 0) {
                    int r = in.read(buf, 0,
                            (int) Math.min(buf.length, remaining));
                    if (r < 0) break;
                    body.write(buf, 0, r);
                    remaining -= r;
                }
            }
            return new HttpsResult(status,
                    body.toString("UTF-8"));
        } finally {
            deadline.interrupt();
            if (tls != null) {
                try { tls.close(); } catch (Exception ignored) {}
            } else {
                try { raw.close(); } catch (Exception ignored) {}
            }
        }
    }


    /** Cached country first, then every other candidate: a
     *  dead cached winner is measured and falls back to the
     *  full trial instead of being trusted blind (v2.51). */
    public static String[] trialOrderWithCachedFirst(
            String cached, String[] candidates) {
        java.util.List<String> out = new java.util.ArrayList<>();
        if (cached != null && !cached.isEmpty()) out.add(cached);
        if (candidates != null) {
            for (String c : candidates) {
                if (c != null && !out.contains(c)) out.add(c);
            }
        }
        return out.toArray(new String[0]);
    }

    // ----------------------- direct-fetch cancel registry
    // A direct fetch started while idle kept leaking real
    // IP/DNS after connecting began: the gate only refused NEW
    // fetches (audit v2.51). Every direct fetch registers a
    // cancel action; entering CONNECTING cancels them all.
    private static final java.util.Set<Runnable> DIRECT_FETCHES =
            java.util.Collections.newSetFromMap(
                    new java.util.concurrent.ConcurrentHashMap<>());
    public static Runnable registerDirectFetch(Runnable cancel) {
        if (cancel != null) DIRECT_FETCHES.add(cancel);
        return cancel;
    }
    public static void unregisterDirectFetch(Runnable cancel) {
        if (cancel != null) DIRECT_FETCHES.remove(cancel);
    }
    public static int cancelDirectFetches() {
        int n = 0;
        for (Runnable r : new java.util.ArrayList<>(DIRECT_FETCHES)) {
            try { r.run(); n++; } catch (Throwable ignored) {}
        }
        DIRECT_FETCHES.clear();
        return n;
    }
    static int directFetchCountForTest() {
        return DIRECT_FETCHES.size();
    }

    // --------------------------------- generic SOCKS HTTP fetch
    // java.net.Proxy SOCKS resolves the destination hostname with
    // the LOCAL resolver on Android before the SOCKS request, so
    // connected-state fetches (update/subscription/exit-IP/probe)
    // leaked DNS outside the tunnel and could not authenticate
    // with the ephemeral loopback pair (audit v2.48/v2.49). This
    // client sends the domain form (atyp=3) through the core,
    // authenticates when creds are given, verifies TLS hostname,
    // and never falls back direct.

    public static final class SocksHttpResponse {
        public final int status;
        public final java.util.Map<String,String> headers;
        public final byte[] body;
        SocksHttpResponse(int status,
                java.util.Map<String,String> headers, byte[] body) {
            this.status = status; this.headers = headers;
            this.body = body;
        }
        public String header(String name) {
            String v = headers.get(name.toLowerCase(
                    java.util.Locale.ROOT));
            return v == null ? "" : v;
        }
    }

    /** Sink asked to stop (cancel/cap): abort now, never
     *  drain the rest of the body (audit v2.56). */
    public static final class SinkStopped
            extends java.io.IOException {
        public SinkStopped() { super("sink stopped"); }
    }

    public interface SocksBodySink {
        /** Return false to abort (cancel / cap exceeded). */
        boolean write(byte[] buf, int off, int len) throws Exception;
    }

    /** Cancellable socket holder so stop() can cut a fetch now. */
    public static final class SocketHolder {
        public volatile java.net.Socket socket;
        public void close() {
            java.net.Socket s = socket;
            if (s != null) {
                try { s.close(); } catch (Exception ignored) {}
            }
        }
    }

    public static SocksHttpResponse fetchViaSocks(
            int socksPort, String user, String pass, String url,
            java.util.Map<String,String> headers, int timeoutMs,
            int maxBodyBytes) throws Exception {
        return fetchViaSocks(socksPort, user, pass, url, headers,
                timeoutMs, maxBodyBytes, null);
    }

    public static SocksHttpResponse fetchViaSocks(
            int socksPort, String user, String pass, String url,
            java.util.Map<String,String> headers, int timeoutMs,
            int maxBodyBytes, SocketHolder holder) throws Exception {
        final java.io.ByteArrayOutputStream body =
                new java.io.ByteArrayOutputStream();
        final int cap = Math.max(0, maxBodyBytes);
        final boolean[] overflow = {false};
        SocksHttpResponse head;
        try {
        head = streamViaSocks(socksPort, user,
                pass, url, headers, timeoutMs, holder,
                (buf, off, len) -> {
                    // Overflow is an error, never a silent
                    // truncation a merge would treat as complete
                    // and delete missing profiles (audit v2.50).
                    if (len > cap - body.size()) {
                        overflow[0] = true;
                        return false;
                    }
                    body.write(buf, off, len);
                    return true;
                });
        } catch (SinkStopped e) {
            if (!overflow[0]) throw e;
            throw new java.io.IOException(
                    "response body too large (>" + cap + " bytes)");
        }
        if (overflow[0]) throw new java.io.IOException(
                "response body too large (>" + cap + " bytes)");
        return new SocksHttpResponse(head.status, head.headers,
                body.toByteArray());
    }

    /** Stream the response body to sink; returns status+headers.
     *  Wall-clock deadline = timeoutMs for the whole exchange. */
    public static SocksHttpResponse streamViaSocks(
            int socksPort, String user, String pass, String url,
            java.util.Map<String,String> headers, int timeoutMs,
            SocketHolder holder, SocksBodySink sink)
            throws Exception {
        java.net.URL u = new java.net.URL(url);
        boolean https = "https".equalsIgnoreCase(u.getProtocol());
        if (!https && !"http".equalsIgnoreCase(u.getProtocol())) {
            throw new java.io.IOException("fetch url must be http(s)");
        }
        String host = u.getHost();
        if (host == null || host.isEmpty()) {
            throw new java.io.IOException("fetch url has no host");
        }
        int port = u.getPort() > 0 ? u.getPort() : (https ? 443 : 80);
        String path = u.getFile() == null || u.getFile().isEmpty()
                ? "/" : u.getFile();
        int t = Math.max(1000, timeoutMs);
        java.net.Socket raw = socksConnect(socksPort, user, pass,
                host, port, Math.min(t, 15000));
        if (holder != null) holder.socket = raw;
        final java.net.Socket rawF = raw;
        Thread deadline = new Thread(() -> {
            try { Thread.sleep(t); }
            catch (InterruptedException e) { return; }
            try { rawF.close(); } catch (Exception ignored) {}
        }, "socks-fetch-deadline");
        deadline.setDaemon(true);
        deadline.start();
        java.net.Socket sock = raw;
        try {
            if (https) {
                javax.net.ssl.SSLSocket tls =
                        (javax.net.ssl.SSLSocket)
                        ((javax.net.ssl.SSLSocketFactory)
                        javax.net.ssl.SSLSocketFactory.getDefault())
                        .createSocket(raw, host, port, true);
                javax.net.ssl.SSLParameters params =
                        tls.getSSLParameters();
                params.setEndpointIdentificationAlgorithm("HTTPS");
                // IP-literal hosts get no SNI (invalid); hostname
                // verification still runs against the literal.
                if (!host.matches("[0-9.]+") && !host.contains(":")) {
                    params.setServerNames(
                            java.util.Collections.singletonList(
                            new javax.net.ssl.SNIHostName(host)));
                }
                tls.setSSLParameters(params);
                sock = tls;
                if (holder != null) holder.socket = tls;
                tls.setSoTimeout(t);
                tls.startHandshake();
            }
            sock.setSoTimeout(t);
            return exchangeHttp(sock.getInputStream(),
                    sock.getOutputStream(), host,
                    u.getPort() > 0 ? port : 0, path, headers, sink);
        } finally {
            deadline.interrupt();
            if (holder != null && holder.socket == sock) {
                holder.socket = null;
            }
            try { sock.close(); } catch (Exception ignored) {}
            if (sock != raw) {
                try { raw.close(); } catch (Exception ignored) {}
            }
        }
    }

    /** Host header value: IPv6 literals need brackets. */
    public static String hostHeader(String host) {
        if (host == null) return "";
        return host.contains(":") && !host.startsWith("[")
                ? "[" + host + "]" : host;
    }

    /** HTTP/1.1 exchange over an already-connected stream
     *  (split out so chunked/headers/injection are JVM-testable
     *  without a loopback listener). */
    static SocksHttpResponse exchangeHttp(
            java.io.InputStream rawIn, java.io.OutputStream out,
            String host, int explicitPort, String path,
            java.util.Map<String,String> headers,
            SocksBodySink sink) throws Exception {
            int port = explicitPort;
            StringBuilder req = new StringBuilder();
            req.append("GET ").append(path).append(" HTTP/1.1\r\n");
            req.append("Host: ").append(hostHeader(host));
            if (explicitPort > 0) req.append(':').append(port);
            req.append("\r\n");
            boolean hasUa = false;
            if (headers != null) {
                for (java.util.Map.Entry<String,String> e
                        : headers.entrySet()) {
                    String k = e.getKey(), v = e.getValue();
                    if (k == null || v == null) continue;
                    // Header injection via stored subscription
                    // headers must not smuggle a second request.
                    if (k.contains("\r") || k.contains("\n")
                            || k.contains(":")
                            || v.contains("\r") || v.contains("\n")) {
                        continue;
                    }
                    if (k.equalsIgnoreCase("host")
                            || k.equalsIgnoreCase("connection")
                            || k.equalsIgnoreCase("accept-encoding")) {
                        continue;
                    }
                    if (k.equalsIgnoreCase("user-agent")) hasUa = true;
                    req.append(k).append(": ").append(v)
                            .append("\r\n");
                }
            }
            if (!hasUa) req.append("User-Agent: IcyNG\r\n");
            req.append("Accept-Encoding: identity\r\n");
            req.append("Connection: close\r\n\r\n");
            out.write(req.toString().getBytes(
                    java.nio.charset.StandardCharsets.UTF_8));
            out.flush();
            java.io.BufferedInputStream in =
                    new java.io.BufferedInputStream(rawIn);
            int status = -1;
            java.util.Map<String,String> respHeaders =
                    new java.util.LinkedHashMap<>();
            long contentLength = -1;
            boolean chunked = false;
            // Skip interim 1xx responses (v2.56): headers only,
            // final response follows; interim headers (e.g. 103
            // Link) must not pollute the final header map.
            for (int interim = 0; ; interim++) {
            status = parseStatusLine(readLine(in));
            if (status < 0) {
                throw new java.io.IOException(
                        "bad HTTP status line");
            }
            respHeaders.clear();
            contentLength = -1;
            chunked = false;
            String line;
            int headerLines = 0;
            while (!(line = readLine(in)).isEmpty()) {
                if (++headerLines > 200) {
                    throw new java.io.IOException(
                            "too many HTTP headers");
                }
                int colon = line.indexOf(':');
                if (colon > 0) {
                    String k = line.substring(0, colon).trim()
                            .toLowerCase(java.util.Locale.ROOT);
                    String v = line.substring(colon + 1).trim();
                    if (!respHeaders.containsKey(k)) {
                        respHeaders.put(k, v);
                    }
                    if (k.equals("content-length")) {
                        try {
                            contentLength = Long.parseLong(v);
                        } catch (NumberFormatException ignored) {}
                    } else if (k.equals("transfer-encoding")
                            && v.toLowerCase(java.util.Locale.ROOT)
                                    .contains("chunked")) {
                        chunked = true;
                    }
                }
            }
            if (!isInterimStatus(status)) break;
            if (interim >= 5) throw new java.io.IOException(
                    "too many interim responses");
            }
            // Redirect bodies are never consumed: a large 3xx
            // body must not overflow the sink and kill the
            // redirect itself (audit v2.56).
            if (sink != null && status != 204 && status != 304
                    && !(status >= 300 && status < 400)) {
                byte[] buf = new byte[32768];
                if (chunked) {
                    boolean go = true;
                    while (go) {
                        String sizeLine = readLine(in).trim();
                        int semi = sizeLine.indexOf(';');
                        if (semi >= 0) {
                            sizeLine = sizeLine.substring(0, semi);
                        }
                        int size;
                        try {
                            size = Integer.parseInt(sizeLine, 16);
                        } catch (NumberFormatException e) {
                            throw new java.io.IOException(
                                    "bad chunk size");
                        }
                        if (size <= 0) {
                            while (!readLine(in).isEmpty()) {}
                            break;
                        }
                        int left = size;
                        while (left > 0) {
                            int r = in.read(buf, 0,
                                    Math.min(buf.length, left));
                            if (r < 0) {
                                throw new java.io.EOFException(
                                        "chunk eof");
                            }
                            left -= r;
                            if (!sink.write(buf, 0, r))
                                throw new SinkStopped();
                        }
                        readLine(in); // chunk CRLF
                    }
                } else {
                    long remaining = contentLength >= 0
                            ? contentLength : Long.MAX_VALUE;
                    while (remaining > 0) {
                        int r = in.read(buf, 0, (int) Math.min(
                                buf.length, remaining));
                        if (r < 0) break;
                        remaining -= r;
                        if (!sink.write(buf, 0, r))
                            throw new SinkStopped();
                    }
                    if (contentLength >= 0 && remaining > 0) {
                        throw new java.io.EOFException(
                                "body truncated");
                    }
                }
            }
            return new SocksHttpResponse(status, respHeaders,
                    new byte[0]);
    }

    private static String readLine(java.io.InputStream in)
            throws java.io.IOException {
        StringBuilder sb = new StringBuilder();
        int b;
        while ((b = in.read()) >= 0) {
            if (b == '\n') break;
            if (b != '\r') sb.append((char) b);
            // Overlong line: truncating silently left the rest
            // in the stream and corrupted the next parse (v2.56).
            if (sb.length() > 8192) throw new java.io.IOException(
                    "HTTP line too long");
        }
        return sb.toString();
    }

    // ------------------------------------------------------------ redaction

    private static final Pattern LINK = Pattern.compile(
            "(?i)\\b(vless|vmess|trojan-go|trojan|ss|ssr|socks5h|socks5?|httpproxy|httpsproxy|hysteria2|hysteria|hy2|wireguard|wg|aether|masque|tuic|anytls|naive\\+https|naive|shadowtls|psiphon)://\\S+");
    private static final Pattern UUID = Pattern.compile(
            "(?i)\\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\\b");
    private static final Pattern SECRET_KV = Pattern.compile(
            "(?i)\\b(password|passwd|pass|auth|authorization|token|secret|"
                    + "secretkey|secret[-_]?key|privatekey|private[-_]?key|"
                    + "wg_private_key|wg_peer_public_key|key_pem|"
                    + "presharedkey|pre_shared_key|api[-_]?key|access[-_]?token|"
                    + "refresh[-_]?token|obfs-password|pinsha256|pbk|sid|shortid|"
                    + "encryption|credential|psk|auth[-_]?str)\\b\\s*[:=]\\s*"
                    + "(?:\"(?:\\\\.|[^\"\\\\])*\""
                    + "|(?:[A-Za-z]+\\s+)?\\S+)");
    private static final Pattern AUTH_HEADER = Pattern.compile(
            "(?i)\\bauthorization\\s*[:=][^\\r\\n]*");
    private static final Pattern COOKIE = Pattern.compile(
            "(?i)\\b(cookie|set-cookie)\\s*[:=][^\\r\\n]*");
    private static final Pattern BEARER = Pattern.compile(
            "(?i)\\bBearer\\s+[A-Za-z0-9._~+/-]+=*");
    private static final Pattern JWT = Pattern.compile(
            "\\beyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\b");
    private static final Pattern B64_KEY = Pattern.compile(
            "\\b[A-Za-z0-9+/_-]{43,}={0,2}\\b");
    private static final Pattern JSON_SECRET = Pattern.compile(
            "(?i)\"(password|passwd|pass|auth|token|secret|secretKey|secret_key|privateKey|private_key|wg_private_key|key_pem|pbk|"
                    + "presharedKey|pre_shared_key|apiKey|api_key|accessToken|"
                    + "refreshToken|obfs-password|pinSHA256|sid|shortId|credential)\""
                    + "\\s*:\\s*(?:\"[^\"]*\"|[^,}\\s]+)");
    private static final Pattern URL_TOKEN = Pattern.compile(
            "(?i)\\bhttps?://\\S*[?&/][A-Za-z0-9_-]{16,}\\S*");
    private static final Pattern URL_WITH_AUTH = Pattern.compile(
            "(?i)\\bhttps?://[^\\s/@:]+:[^\\s/@]+@\\S+");

    /**
     * Redact secrets from a log line before it is stored/shown/shared:
     * share links, UUIDs, key=value secrets, 44-char base64 keys and
     * credentialed URLs. Hosts/ports/protocol names stay for debugging.
     */
    public static String redact(String s) {
        if (s == null) return "";
        String out = LINK.matcher(s).replaceAll("$1://[redacted]");
        out = URL_WITH_AUTH.matcher(out).replaceAll("https://[redacted]");
        out = UUID.matcher(out).replaceAll("[uuid]");
        out = BEARER.matcher(out).replaceAll("Bearer [redacted]");
        out = JWT.matcher(out).replaceAll("[jwt]");
        out = AUTH_HEADER.matcher(out)
                .replaceAll("Authorization=[redacted]");
        out = SECRET_KV.matcher(out).replaceAll("$1=[redacted]");
        out = COOKIE.matcher(out).replaceAll("$1=[redacted]");
        out = JSON_SECRET.matcher(out).replaceAll("\"$1\":\"[redacted]\"");
        out = URL_TOKEN.matcher(out).replaceAll("https://[redacted]");
        out = B64_KEY.matcher(out).replaceAll("[key]");
        return out;
    }
}
