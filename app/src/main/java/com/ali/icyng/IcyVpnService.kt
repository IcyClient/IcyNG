package com.ali.icyng

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import libv2ray.CoreCallbackHandler
import libv2ray.CoreController
import libv2ray.Libv2ray
import java.io.File
import java.io.FileOutputStream
import java.io.InputStream
import java.net.InetSocketAddress
import java.util.ArrayList

/**
 * Original VpnService for IcyNG. Single source of truth for connection
 * state used by UI, widget, QS tile and notification.
 *
 * CONNECTED is only asserted after a real probe through the core
 * SOCKS inbound succeeds; geo assets are extracted to filesDir before
 * core start (core reads geoip:/geosite: from the asset path); per-app
 * split tunnel, DNS/MTU settings, proxy-only mode, auto-reconnect of
 * the same profile with backoff (Health.decide; never switches to a
 * different config), policy-group stats summed over proxy-*.
 * Loop prevention: own package disallowed from TUN (allow-mode: own
 * package is never in the allowed list unless user added it, and the
 * core sockets are protected by the disallow in disallow/off modes;
 * in allow mode other apps not listed bypass, core itself bypasses
 * because it is not listed).
 */
open class IcyVpnService : VpnService() {
    /** Live session ping: Health.PING_UNKNOWN (-2, UI "—") until this
         *  session's probe through the tunnel succeeds; never the stored
         *  profile ping and never -1 (that means a probe really failed). */
    private @Volatile var livePingBusy: Boolean = false
    /** Real direct-outbound speed (core stats "direct" tag). */
    /** Direct-outbound session bytes (health load verdict only;
         *  upBytes/downBytes stay the proxy totals the UI shows). */
    /** Last successful stats read (epoch ms, 0 = none this
         *  session): health must know when its byte counters are
         *  stale instead of restarting on frozen numbers. */
    /** Session loopback proxy credentials (audit v2.44A): user
         *  proxy credentials when configured, else ephemeral. Never
         *  logged; cleared on teardown. Internal fetchers/probes
         *  authenticate with them; other apps cannot ride the
         *  loopback SOCKS/HTTP unauthenticated. */
    /** Actual SOCKS port of the live session (dynamicPort-safe). */
    /** Log entries {stringResName|"raw", arg1, arg2}; args are redacted. */
    private var tun: ParcelFileDescriptor? = null
    private @Volatile var tunOwnerGen: Int = -(1)
    private val aetherEngine: AetherEngine? = AetherEngine()
    private val hysteria1Engine: Hysteria1Engine = Hysteria1Engine()
    @Volatile private var engineGateway: EngineSocksGateway? = null
    @Volatile private var hevActive: Boolean = false
    /** Root mode (vc32800): teardown script of the live root
     *  session; non-null from setup attempt until teardown ran,
     *  so partial setup is always rolled back. */
    /** Browser Dialer session live (WebView engine + core hook). */
    @Volatile private var browserDialerActive: Boolean = false
    private var core: CoreController? = null
    @Volatile private var statsThread: Thread? = null
    @Volatile private var healthThread: Thread? = null
    private @Volatile var lastProfileId: String? = ""
    // Static: state is static, so generation must survive
    // destroy/recreate or a stale instance teardown can clear
    // a newer session (audit v2.54).
    private @Volatile var trialEngineRef: AetherEngine? = null
    /** fix7 S2: Aether stop() returned unconfirmed death;
     *  aetherActive stays true and teardown is retried
     *  (health/watchdog slices + bounded retry thread)
     *  until death is confirmed. Never reported clean. */
    @Volatile private var aetherStopPending: Boolean = false
    @Volatile private var aetherStopRetryThread: Thread? = null
    /** fix7 N-a: DEAD verdict deferred while a scan is
     *  active, carried into the health monitor for this
     *  exact generation (not diluted into its failure
     *  counter). */
    @Volatile private var deferredDeadGen: Int = -(1)
    @Volatile private var deferredDeadThread: Thread? = null
    @Volatile private var deferredDeadThreadGen: Int = -(1)
    // Anti-flapping: bounded automatic restarts, debounced network events.
    private val autoRestartTimes: java.util.ArrayDeque<Long?>? = java.util.ArrayDeque<Long?>()
    // fix2 defect 19: short dedicated claim lock. claimAutoRestart
    // must never queue behind startCoreOnce's synchronized(this)
    // for a whole connect attempt (Aether waits have no total cap).
    private val autoRestartClaimLock: Any = Any()
    private @Volatile var lastNetworkEventMs: Long = (0).toLong()
    private @Volatile var autoRestartInFlight: Boolean = false
    // Item 31 (long outage / network switch): the session
    // intent survives the retry cap. reconnectIntent31 is
    // set by every connect/recovery entry and cleared only
    // by an explicit stop/revoke or a terminal error, so a
    // physical-network return can wake Connecting and
    // reconnect in TUN and proxy-only alike (proxy-only
    // has no TUN for the underlying-network claim).
    @Volatile private var reconnectIntent31: Boolean = false
    @Volatile private var physicalNetwork31:
        android.net.Network? = null
    @Volatile private var networkWake31: Boolean = false
    @Volatile private var networkLossConnecting31:
        Boolean = false
    private val networkCheckInFlight31:
        java.util.concurrent.atomic.AtomicBoolean =
        java.util.concurrent.atomic.AtomicBoolean(false)
    // Lifecycle ownership: teardown/publish decisions are made
    // under this lock with the generation rechecked inside, so a
    // stale recovery/health thread can never kill a newer
    // session (audit v2.33). Long start work stays outside it.
    private var coreOwnerGen: Int = -(1)
    /** Flap guard = backoff, never auto-disconnect (owner):
         *  claim always succeeds (unless one is in flight); the
         *  caller waits flapBackoffMs() before restarting. */
    internal open fun claimAutoRestart(): Boolean {
        synchronized(autoRestartClaimLock) {
            var now: Long = System.currentTimeMillis()
            __loop1@ while ((!((autoRestartTimes)!!.isEmpty()) && ((now - ((autoRestartTimes)!!.peekFirst())!!) > 600000L))) {
                (autoRestartTimes)!!.pollFirst()
            }
            if (autoRestartInFlight) {
                return false
            }
            (autoRestartTimes)!!.addLast(now)
            autoRestartInFlight = true
            return true
        }
    }
    internal open fun flapBackoffMs(): Long {
        synchronized(autoRestartClaimLock) {
            return Health.flapBackoffMs((autoRestartTimes)!!.size)
        }
    }
    /** Sliced wait so user stop / generation change is
     *  instant. Item 31: a validated physical network
     *  returning during flap backoff wakes the reconnect
     *  at once instead of sleeping out up to 5 minutes. */
    internal open fun sleepFlapBackoff(gen: Int): Boolean {
        var wait: Long = flapBackoffMs()
        var slept: Long = (0).toLong()
        __loop2@ while ((slept < wait)) {
            if ((!(running) || (gen != (generation)!!.`get`()))) {
                return false
            }
            if (networkWake31) {
                networkWake31 = false
                break@__loop2
            }
            var slice31: Long = Math.min(250L, (wait - slept))
            try {
                Thread.sleep(slice31)
            } catch (e: InterruptedException) {
                return false
            }
            slept = (slept + slice31)
        }
        return (running && (gen == (generation)!!.`get`()))
    }
    /** Engine log lines arrive already redacted by the engine's
         *  log thread; running the 11-regex redactor a second time
         *  per line is pure CPU under heavy traffic (audit v2.42). */
    protected override fun attachBaseContext(base: Context?) {
        super.attachBaseContext(L10n.wrap(base))
    }
    override fun onStartCommand(intent: Intent?,  flags: Int,  startId: Int): Int {
        try {
            return onStartCommandInner(intent, flags, startId)
        } catch (e: Throwable) {
            // Stored data / native load must never crash the service
            // on start (always-on VPN restarts it after an update).
            log("log_stage_failed", "start", Health.redact(java.lang.String.valueOf((e)!!.message)))
            running = false
            statusCode = ST_ERROR
            statusArg = Health.redact(java.lang.String.valueOf((e)!!.message))
            // Teardown off the main thread (audit v2.52 ANR):
            // engine stop can wait seconds.
            try {
                stopAllAsync((generation)!!.`get`())
            } catch (ignored: Throwable) {
            }
            try {
                stopForeground(true)
            } catch (ignored: Throwable) {
            }
            stopSelf()
            try {
                refreshSurfaces()
            } catch (ignored: Throwable) {
            }
            return START_NOT_STICKY
        }
    }
    private fun onStartCommandInner(intent: Intent?, flags: Int, startId: Int): Int {
        var action: String? = (if ((intent == null)) "" else java.lang.String.valueOf((intent)!!.getAction()))
        // Every FGS start must call startForeground promptly, even
        // stop/invalid paths (audit v2.18: Android 12+ crash).
        try {
            startForegroundWith(activeName)
        } catch (ignored: Throwable) {
        }
        if (((intent == null) || "android.net.VpnService".equals(action))) {
            // Always-on VPN / sticky restart: connect selected profile.
            var sel: Profile? = selectedProfile()
            if ((sel == null)) {
                stopForeground(true)
                stopSelf()
                return START_NOT_STICKY
            }
            if ((!(running) && (statusCode != ST_CONNECTING))) {
                startProfile(sel)
            }
            return START_STICKY
        }
        if ((ACTION_REFRESH)!!.equals(action)) {
            // Language/theme change: re-render notification + widget
            // in the new locale without touching the connection.
            if ((running || (statusCode == ST_CONNECTING))) {
                updateNotification()
            }
            refreshSurfaces()
            if ((!(running) && (statusCode != ST_CONNECTING))) {
                stopForeground(true)
                stopSelf()
            }
            return START_NOT_STICKY
        }
        if ((ACTION_STOP)!!.equals(action)) {
            reconnectIntent31 = false
            networkLossConnecting31 = false
            persistWasConnected(false, "")
            var stopGen: Int = (generation)!!.incrementAndGet()
            generationSnapshot = stopGen
            stopAllAsync(stopGen)
            return START_NOT_STICKY
        }
        if ((ACTION_RESTART)!!.equals(action)) {
            var wasRunning: Boolean = running
            // fix7 S1: consult the removed-features scrub
            // BEFORE ST_CONNECTING/session work.
            if (removedFeaturesScrubBlocks()) {
                failRemovedFeaturesScrub(wasRunning)
                return START_NOT_STICKY
            }
            statusCode = ST_CONNECTING
            syncFetchGate()
            if ((AetherEngine.SCAN_ACTIVE)!!.`get`()) {
                // Scan owns the engine ports: keep a healthy live
                // session untouched instead of showing ERROR while
                // traffic still flows (audit v2.28).
                statusCode = (if (wasRunning) ST_CONNECTED else ST_DISCONNECTED)
                statusArg = ""
                syncFetchGate()
                refreshSurfaces()
                return START_NOT_STICKY
            }
            // Settings-apply reconnect (owner): the UI sends
            // ACTION_RESTART after a config/global settings save.
            // An explicit profileId carries the EDITED config (its
            // id changed with the edit, so lastProfileId alone
            // would miss it and keep the old settings); without
            // one, the live profile is re-read fresh and Store
            // options are re-read in startCoreOnce, so new global
            // settings really apply. TUN is held across the
            // reconnect (runRecovery), no direct-leak window.
            var pid: String? = (if ((intent == null)) "" else (intent)!!.getStringExtra("profileId"))
            var p: Profile? = (if (((pid != null) && !((pid)!!.isEmpty()))) profileById(pid) else profileById(lastProfileId))
            // Restart means THIS profile: if it was deleted/replaced
            // while connected, silently connecting the selected
            // other server is wrong (audit v2.29). Only a restart
            // with no recorded profile may use the selection.
            if ((((p == null) && (((pid == null) || (pid)!!.isEmpty()))) && (((lastProfileId == null) || (lastProfileId)!!.isEmpty())))) {
                p = selectedProfile()
            }
            if ((p != null)) {
                lastProfileId = (p)!!.id
            }
            if ((p == null)) {
                if (wasRunning) {
                    // Invalid restart must not kill a healthy
                    // session (audit v2.39).
                    statusCode = ST_CONNECTED
                    statusArg = ""
                    syncFetchGate()
                    refreshSurfaces()
                    return START_NOT_STICKY
                }
                statusCode = ST_ERROR
                statusArg = getString(R.string.log_invalid_config)
                log("log_invalid_config")
                refreshSurfaces()
                stopForeground(true)
                stopSelf()
                return START_NOT_STICKY
            }
            expectedExitRegion = ""
            // v2.83 restart never stale
            val target: Profile? = p
            val gen: Int = (generation)!!.incrementAndGet()
            generationSnapshot = gen
            log("log_restarting")
            startForegroundWith((target)!!.name)
            reconnectIntent31 = true
            watchNetwork()
            Thread({ runRecovery(target, gen, wasRunning) }).start()
            return START_STICKY
        }
        if ((ACTION_TOGGLE)!!.equals(action)) {
            if ((running || (statusCode == ST_CONNECTING))) {
                reconnectIntent31 = false
                networkLossConnecting31 = false
                persistWasConnected(false, "")
                var stopGen: Int = (generation)!!.incrementAndGet()
                generationSnapshot = stopGen
                stopAllAsync(stopGen)
                return START_NOT_STICKY
            }
            var sel: Profile? = selectedProfile()
            if ((sel == null)) {
                log("log_invalid_config")
                stopForeground(true)
                stopSelf()
                return START_NOT_STICKY
            }
            startProfile(sel)
            return START_STICKY
        }
        if (!(ACTION_START)!!.equals(action)) return START_NOT_STICKY
        // ACTION_START: profileId preferred, link kept for compatibility.
        var p: Profile? = null
        var pid: String? = (if ((intent == null)) "" else (intent)!!.getStringExtra("profileId"))
        if (((pid != null) && !((pid)!!.isEmpty()))) {
            p = profileById(pid)
        }
        if ((p == null)) {
            var link: String? = (if ((intent == null)) "" else (intent)!!.getStringExtra("link"))
            var parsed: MutableList<Profile?>? = Profile.parseImport((if ((link == null)) "" else link))
            if (!((parsed)!!.isEmpty())) {
                p = (parsed)!!.`get`(0)
                var stored: Profile? = profileById((p)!!.id)
                if ((stored != null)) {
                    p = stored
                }
            }
        }
        // Bare ACTION_START (connect-after-boot sends no profileId/
        // link) falls back to the selected profile, like toggle/
        // always-on already did (audit v2.23: boot never connected).
        // An explicit id/link that no longer resolves must NOT
        // silently connect a different selected server.
        var explicit: Boolean = (((pid != null) && !((pid)!!.isEmpty())) || (((intent != null) && ((intent)!!.getStringExtra("link") != null)) && !(((intent)!!.getStringExtra("link"))!!.isEmpty())))
        if (((p == null) && !(explicit))) {
            p = selectedProfile()
        }
        if (((p == null) && running)) {
            // Stale/invalid start intent must not destroy a
            // healthy live session (audit v2.39).
            log("log_invalid_config")
            refreshSurfaces()
            return START_NOT_STICKY
        }
        if (((p == null) && explicit)) {
            statusCode = ST_ERROR
            statusArg = getString(R.string.log_invalid_config)
            log("log_invalid_config")
            refreshSurfaces()
        }
        if ((p == null)) {
            log("log_invalid_config")
            stopForeground(true)
            stopSelf()
            return START_NOT_STICKY
        }
        startProfile(p)
        return START_STICKY
    }
    // Any CONNECTING state blocks direct fetch, even while the
    // old session is still tearing down (audit v2.39): the old
    // SOCKS is dying, so neither direct nor stale-proxy fetch
    // is proven safe.
    // Idle-started direct fetches must not keep leaking
    // real IP/DNS into the connecting window (v2.51).
    /** Persist was-connected (v2.56): an app update kills the
         *  process and TUN; BootReceiver reconnects on
         *  MY_PACKAGE_REPLACED only when this flag says the VPN was
         *  actually connected, regardless of connectAfterBoot.
         *  Commit, not apply: the process may die immediately. */
    internal open fun persistWasConnected(connected: Boolean, profileId: String?) {
        try {
            var st: Store? = Store(this)
            (st)!!.setWasConnectedCommit(connected, (if (connected) System.currentTimeMillis() else 0L), (if ((connected && (profileId != null))) profileId else ""))
        } catch (ignored: Throwable) {
        }
    }
    /** Zero ALL speeds incl. direct: several paths zeroed only
         *  proxy speed, so direct speed stayed stale after
         *  disconnect/restart (audit v2.44A). */
    // Downlink only (audit v2.80): uplink advance only proves
    // the core wrote to its outbound socket; a blackhole
    // server accepting TCP while an app uploads/retries kept
    // a dead tunnel "alive" forever. Downlink is the only
    // data-plane proof. Total speed still feeds saturation.
    /** Install the session credentials for HttpURLConnection
         *  SOCKS users (updater/subscription/exit-IP UI). Only ever
         *  answered for the loopback session port, never for a
         *  remote server's 401 challenge. The critical connect
         *  probe does not rely on this (Health.httpsGetViaSocks). */
    /** fix7 S1: true while orphan Root teardown from
     *  RemovedFeatures is in flight; a scrub-state read
     *  failure also blocks (fail closed). */
    private fun removedFeaturesScrubBlocks(): Boolean {
        return try {
            RemovedFeatures.scrubBlocksConnect()
        } catch (ignored: Throwable) {
            true
        }
    }
    /** fix7 S1: named fail before any session work; a
     *  healthy live session is left untouched. */
    private fun failRemovedFeaturesScrub(wasRunning: Boolean) {
        logRaw("NR:removed-features-scrub")
        if (wasRunning) {
            statusCode = ST_CONNECTED
            statusArg = "removed-features-scrub"
            syncFetchGate()
            refreshSurfaces()
            return
        }
        running = false
        reconnectIntent31 = false
        networkLossConnecting31 = false
        statusCode = ST_ERROR
        statusArg = "removed-features-scrub"
        syncFetchGate()
        refreshSurfaces()
        try {
            stopForeground(true)
        } catch (ignored: Throwable) {
        }
        stopSelf()
    }
    private fun startProfile(p: Profile?) {
        // fix7 S1: every external entry path (start,
        // toggle, always-on, boot, widget/tile via the
        // service) funnels here or ACTION_RESTART; gate
        // before ST_CONNECTING/session work.
        if (removedFeaturesScrubBlocks()) {
            failRemovedFeaturesScrub(running)
            return
        }
        expectedExitRegion = ""
        // v2.82: never stale
        // Write-then-read ordering with scan claim (CAS + recheck):
        // either scan sees CONNECTING or we see SCAN_ACTIVE.
        var wasRunning: Boolean = running
        statusCode = ST_CONNECTING
        if ((AetherEngine.SCAN_ACTIVE)!!.`get`()) {
            log("log_invalid_config")
            // Never kill a healthy live session because a scan is
            // running; only an idle service stops itself.
            statusCode = (if (wasRunning) ST_CONNECTED else ST_DISCONNECTED)
            statusArg = ""
            syncFetchGate()
            if (!(wasRunning)) {
                stopForeground(true)
                stopSelf()
            }
            refreshSurfaces()
            return
        }
        autoRestartInFlight = false
        // Item 31: watch the physical network from the first
        // attempt, not only after a successful connect, so
        // an offline start (incl. proxy-only) reconnects
        // when internet returns.
        reconnectIntent31 = true
        networkLossConnecting31 = false
        watchNetwork()
        lastProfileId = (p)!!.id
        // Not p.pingMs: that stored value is stale and would be shown
        // as if it were this session's live ping before any probe ran.
        activePingMs = Health.PING_UNKNOWN
        exitIp = ""
        exitCountry = ""
        exitCity = ""
        startedAt = (0).toLong()
        startedElapsedMs = (0).toLong()
        upBytes = (0).toLong()
        downBytes = (0).toLong()
        directUpBytes = (0).toLong()
        directDownBytes = (0).toLong()
        zeroSpeeds()
        lastStatsOkAtMs = (0).toLong()
        livePingBusy = false
        clearLoopbackCreds()
        statusCode = ST_CONNECTING
        syncFetchGate()
        val gen: Int = (generation)!!.incrementAndGet()
        generationSnapshot = gen
        startForegroundWith((p)!!.name)
        Thread({ runRecovery(p, gen, wasRunning) }).start()
    }
    private fun selectedProfile(): Profile? {
        var store: Store? = Store(this)
        var `data`: StoreData.Data? = (store)!!.loadData()
        var list: MutableList<Profile?>? = (`data`)!!.profiles
        var sel: String? = (store)!!.getSelectedId()
        __loop3@ for (p in (list)!!) {
            if (((p)!!.id)!!.equals(sel)) {
                return p
            }
        }
        __loop4@ for (p in (list)!!) {
            if (((p)!!.id)!!.equals((`data`)!!.selectedId)) {
                return p
            }
        }
        // A set-but-missing selection must not silently connect a
        // different server (boot/widget/tile, audit v2.26). First
        // profile only when nothing was ever selected.
        var everSelected: Boolean = (((sel != null) && !((sel)!!.isEmpty())) || (((`data`)!!.selectedId != null) && !(((`data`)!!.selectedId)!!.isEmpty())))
        return (if ((everSelected || (list)!!.isEmpty())) null else (list)!!.`get`(0))
    }
    /** Recovery thread body: a native/Error failure must surface as
         *  ST_ERROR, never a dead thread stuck on Connecting. */
    private fun runRecovery(p: Profile?, gen: Int,
            everConnected: Boolean = false) {
        // Item 31: every recovery entry (health, network,
        // region, restart, fresh start) keeps the intent
        // and the physical-network watcher alive.
        reconnectIntent31 = true
        watchNetwork()
        try {
            // A stale recovery thread must not stop the core/TUN
            // of a newer session (audit v2.28 ownership race).
            // Claim CONNECTING + teardown atomically for THIS
            // generation only: a stale thread must not stop the
            // core/TUN of a newer session (audit v2.33).
            synchronized((lifecycleLock)!!) {
                if ((gen != (generation)!!.`get`())) {
                    return
                }
                statusCode = ST_CONNECTING
                // Switch/restart: hold the TUN (routes stay up,
                // traffic blackholes) until the new core's
                // establish replaces it: no direct leak window.
                stopCoreOnlyLocked(true)
            }
            // No coreOwnerGen claim here: ownership is claimed
            // atomically at each resource start (claimResources),
            // so a stale start still in flight keeps owning its
            // engine/core until its own cleanup runs.
            startWithRecovery(p, gen, everConnected)
        } catch (e: Throwable) {
            if ((gen != (generation)!!.`get`())) {
                stopCoreOnlyOwned(gen)
                return
            }
            log("log_stage_failed", currentStage, Health.redact(java.lang.String.valueOf((e)!!.message)))
            autoRestartInFlight = false
            running = false
            statusCode = ST_ERROR
            statusArg = Health.redact(java.lang.String.valueOf((e)!!.message))
            try {
                if (!(stopAllIfCurrent(gen))) {
                    return
                }
            } catch (ignored: Throwable) {
            }
            try {
                stopForeground(true)
            } catch (ignored: Throwable) {
            }
            stopSelf()
            try {
                refreshSurfaces()
            } catch (ignored: Throwable) {
            }
        }
    }
    /** Bounded small-file read (cert/key PEM), "" on any failure. */
    private fun profileById(id: String?): Profile? {
        if (((id == null) || (id)!!.isEmpty())) {
            return null
        }
        __loop5@ for (p in (Store(this).loadProfiles())!!) {
            if (((p)!!.id)!!.equals(id)) {
                return p
            }
        }
        return null
    }
    private @Volatile var lastSurfaceKey8: String? = null
    private @Volatile var lastSurfaceMs8: Long = 0L
    internal open fun refreshSurfaces() {
        // batch8-perf7: skip identical widget/tile refreshes
        // within 5s; state changes always go through.
        var key8: String? = statusCode.toString() + "|" + activeId + "|" + running
        var now8: Long = System.nanoTime() / 1000000L
        if ((key8)!!.equals(lastSurfaceKey8) && (now8 - lastSurfaceMs8) < 5000L) return
        lastSurfaceKey8 = key8
        lastSurfaceMs8 = now8
        IcyWidgetProvider.refreshAll(this)
        IcyTileService.requestUpdate(this)
    }
    /** Extract geoip/geosite from APK assets to filesDir (core
         *  asset path). Returns true only when BOTH files are really
         *  usable afterwards (audit v2.44A): extraction failures and
         *  truncated files previously only logged, then the core
         *  started with missing geo data and routing broke inside
         *  it. A user-updated file (hash-verified at install) wins
         *  over the bundled copy; a corrupt/empty updated file falls
         *  back to the bundled copy instead of being kept. */
    // v2.82 geo race: whole extract under the GeoUpdate class
    // lock, same lock as update/install/rollback/recover, so a
    // connect-time extract can never interleave with an update
    // install (shared .tmp, marker!=file, bundled-over-updated).
    // Fast path (v2.91): bundled size cached per process
    // and file length already matches -> skip opening
    // the APK asset on every connect.
    // Fallback: direct copy over, then verify.
    // Asset itself unavailable (broken APK): an
    // existing non-empty file from a previous install
    // is still usable; nothing usable = fail closed.
    /** Idempotent + synchronized: geo extract/init once per process
         *  AFTER success. A failed native init is not latched: the next
         *  connect retries it instead of every later start failing (or
         *  crashing) on an uninitialized core. Returns success. */
    // Geo guard on EVERY connect (audit v2.44A): a geo file
    // deleted/corrupted after the first init was never
    // re-extracted because coreInited latched. The native
    // env init itself still runs only once, after success.
    /** Start with probe verification + same-profile auto-reconnect. */
    private fun startWithRecovery(first: Profile?, gen: Int,
            everConnected: Boolean = false) {
        // No overall connect cap (owner/QA): a slow-but-alive
        // config with ping must not be killed by a 45/200s wall.
        // Each attempt stays bounded (probe/engine timeouts).
        // Item 31: maxRetries bounds only a never-connected
        // profile failing on a present network; an
        // established session, or any start with no
        // validated physical network, stays Connecting and
        // keeps reconnecting (capped backoff, woken by the
        // network watcher) instead of GIVE_UP on a long
        // outage. Invalid config (NR:) still fails at once,
        // and autoReconnect off still bounds the retries.
        var store: Store? = Store(this)
        var autoReconnect: Boolean = (store)!!.getBool("autoReconnect", true)
        // Clamp a stored retry count: an old/corrupt value must not
        // turn recovery into an unbounded flap loop.
        var configuredRetries: Int = Math.max(0, Math.min(5, (store)!!.getInt("maxRetries", 3)))
        var maxRetries: Int = Health.maxRetriesFor(XrayConfig.needsEngine(first), configuredRetries)
        var current: Profile? = first
        var storedFirst: Boolean = (profileById((first)!!.id) != null)
        var failures: Int = 0
        // R3-16: no overall connect deadline/budget; each
        // attempt keeps its own timeouts and maxRetries.
        // R3-02: dynamic SOCKS port is chosen+saved once per
        // connect start; options() then reads the saved port.
        // Failure is explicit (runRecovery surfaces ST_ERROR).
        (store)!!.refreshRuntimeSocksPort()
        networkWake31 = false
        __loop6@ while ((gen == (generation)!!.`get`())) {
            if (((failures > 0) && storedFirst)) {
                // Deleted/edited during backoff: never retry the
                // stale captured credential (audit v2.38).
                var fresh: Profile? = profileById((current)!!.id)
                if ((fresh == null)) {
                    autoRestartInFlight = false
                    running = false
                    statusCode = ST_ERROR
                    statusArg = getString(R.string.log_invalid_config)
                    if (!(stopAllIfCurrent(gen))) {
                        return
                    }
                    stopForeground(true)
                    stopSelf()
                    refreshSurfaces()
                    return
                }
                current = fresh
            }
            var error: String? = startCoreOnce(current, gen)
            if ((error == null)) {
                autoRestartInFlight = false
                networkLossConnecting31 = false
                networkWake31 = false
                // Verified connected.
                startHealthMonitor(current, gen)
                return
            }
            if (((gen != (generation)!!.`get`()) || "cancelled".equals(error))) {
                // Superseded/stopped: never overwrite the new state,
                // and never leave this session's engine/core/TUN
                // alive behind the newer one (start-after-stop).
                stopCoreOnlyOwned(gen)
                autoRestartInFlight = false
                return
            }
            if ((failures < 100000)) {
                failures++
            }
            // Settings changed during retry apply to the next
            // decision (audit v2.58 Health/retry).
            autoReconnect = Store(this).getBool("autoReconnect", true)
            maxRetries = Health.maxRetriesFor(XrayConfig.needsEngine(current), Math.max(0, Math.min(5, Store(this).getInt("maxRetries", 3))))
            if (!(stopCoreOnlyIfCurrent(gen))) {
                autoRestartInFlight = false
                return
            }
            // Non-retryable errors carry an internal NR: prefix
            // (bad config/profile/per-app/native init): retrying the
            // same thing cannot fix them.
            var nonRetryable: Boolean = (error)!!.startsWith("NR:")
            if (nonRetryable) {
                error = (error)!!.substring(3)
            }
            if (nonRetryable) {
                failures = (maxRetries + 1)
            }
            // Item 31: established session or no validated
            // physical network (offline start, captive
            // portal, long outage) waits/reconnects; the
            // retry cap must not turn
            // that into GIVE_UP while autoReconnect is on.
            var physicalPresent31: Boolean =
                hasValidatedPhysicalNetwork31()
            var waitForNetwork31: Boolean = !nonRetryable &&
                autoReconnect &&
                (everConnected || !physicalPresent31)
            var giveUpNow: Boolean = nonRetryable
            var decision: Health.Decision? = when {
                giveUpNow -> Health.Decision.GIVE_UP
                waitForNetwork31 ->
                    Health.Decision.RECONNECT_SAME
                else -> Health.decideInitial(failures,
                    maxRetries, autoReconnect, everConnected)
            }
            if ((decision == Health.Decision.GIVE_UP)) {
                autoRestartInFlight = false
                running = false
                statusCode = ST_ERROR
                statusArg = error
                log("log_connection_error", error)
                // Atomic: a fresh user start in this window owns
                // the service and must not be stopSelf-ed.
                if (!(stopAllIfCurrent(gen))) {
                    return
                }
                stopForeground(true)
                stopSelf()
                refreshSurfaces()
                return
            }
            // A validated network that returned during the
            // attempt retries at once; otherwise plain capped
            // backoff (R3-16: no budget cap on the wait).
            var wait: Long
            if (networkWake31) {
                networkWake31 = false
                failures = 0
                wait = 0L
            } else {
                wait = Health.backoffMs(failures - 1)
            }
            log("log_reconnecting", (current)!!.name, java.lang.String.valueOf((wait / 1000)))
            // vc32600 owner defect: silent no-connect. A retryable
            // failure stayed ST_CONNECTING with statusArg cleared,
            // so the user saw no error for minutes of probe/retry.
            // Surface the stage error immediately while retrying.
            log("log_connection_error", error)
            statusCode = ST_CONNECTING
            statusArg = error
            syncFetchGate()
            updateNotification()
            refreshSurfaces()
            var until: Long = (System.currentTimeMillis() + wait)
            __loop7@ while ((gen == (generation)!!.`get`())) {
                // Item 31: internet returned / switched
                // during backoff: reconnect now, fresh
                // failure count.
                if (networkWake31) {
                    networkWake31 = false
                    failures = 0
                    logRaw("network returned: reconnecting now")
                    break@__loop7
                }
                var left: Long = (until - System.currentTimeMillis())
                if ((left <= (0).toLong())) {
                    break@__loop7
                }
                try {
                    Thread.sleep(Math.min(left, 100L))
                } catch (e: InterruptedException) {
                    autoRestartInFlight = false
                    return
                }
            }
            if ((gen != (generation)!!.`get`())) {
                autoRestartInFlight = false
                return
            }
        }
        autoRestartInFlight = false
    }
    /** Re-apply transient consent after a toLink/parse round-trip
         *  (toLink scrubs it; audit v2.27 Aether exit/best-country). */
    // toLink/parse scrubs the dns-outside provenance marker
    // (it must never travel in a link); restore it only
    // from the original profile's explicit UI choice.
    /**
         * One start attempt. Returns null only after the post-start probe
         * through the tunnel succeeds; otherwise an error string.
         */
    /** Aether failure detail for the user log (fix2): engine
         *  exit code or still-running, seconds waited, and the
         *  last engine log lines — or an explicit "no engine
         *  output" so a silent engine is visible as such. */
    private fun aetherFailureDetail(): String {
        val eng: AetherEngine = aetherEngine!!
        val exit: Int? = eng.exitCodeOrNull()
        val waitedSec: Long = eng.engineElapsedMs() / 1000L
        val tail: String = eng.lastLogTail(3)
        val state: String = if (exit != null)
            "engine exited (code " + exit + ")"
            else "engine still running, listener/traffic not ready"
        return state + " after " + waitedSec + "s; " +
            if (tail.isEmpty()) "engine produced no log output"
            else "last engine log: " + tail
    }
    private fun startCoreOnce(profile: Profile?, gen: Int): String? {
        synchronized(this) {
            var result: String? = startCoreOnceInner(profile, gen)
            if (((result != null) && (gen != (generation)!!.`get`()))) {
                // Every error/cancel path of a superseded session
                // cleans up the resources IT started (engine/core/TUN
                // may have come up after stopAll already ran); a newer
                // session's resources are never touched. Current-gen
                // errors are torn down by the recovery loop, which
                // holds the TUN across retries (no leak window).
                stopCoreOnlyOwned(gen)
            }
            return result
        }
    }
    /** Atomically claim resource ownership for gen, or fail if a
         *  stop/newer start already superseded it. Called immediately
         *  before each irreversible start (engine, TUN, core loop) so
         *  stopAllAsync/stopCoreOnlyOwned always know whose resources
         *  are live (start-after-stop). */
    private fun claimResources(gen: Int): Boolean {
        synchronized((lifecycleLock)!!) {
            if ((gen != (generation)!!.`get`())) {
                return false
            }
            coreOwnerGen = gen
            return true
        }
    }
    /** allowInsecure TOFU pin (vc32800): under recorded
     *  per-profile consent, reuse the stored captured pin or
     *  capture it now over a protected direct TLS handshake,
     *  then inject it transiently as pcs. Capture failure
     *  leaves the profile unpinned and the builder fails
     *  explicitly -- never silent insecure. */
    private fun applyCapturedPin(p: Profile?, store: Store?) {
        if (p == null || store == null) return
        if (!((p)!!.certPin())!!.isEmpty()) return
        var stored: String? = (store)!!.getStr(StoreData.allowInsecurePinKey((p)!!.id), "")
        // Table 33: a stored pin applies only to the exact
        // endpoint it was captured for; an unbound legacy pin
        // or an endpoint change recaptures under consent.
        var binding29: String = CertPinCapture.endpointBinding(p)
        var storedBinding: String? = (store)!!.getStr(
            StoreData.allowInsecurePinEndpointKey((p)!!.id), "")
        if (CertPinCapture.isHexPin(stored)
                && binding29.equals(storedBinding)) {
            ((p)!!.params)!!.put("pcs", (stored)!!.lowercase())
            return
        }
        if (!CertPinCapture.capturable(p)) return
        // R3-16: fixed nominal 10s capture cap, fail-closed
        // on failure (no shared connect budget any more).
        var pin: String = CertPinCapture.capture(p, 10000) { sock -> protect(sock) }
        if (CertPinCapture.isHexPin(pin)) {
            (store)!!.setStrCommit(StoreData.allowInsecurePinKey((p)!!.id), pin)
            (store)!!.setStrCommit(StoreData.allowInsecurePinEndpointKey((p)!!.id), binding29)
            ((p)!!.params)!!.put("pcs", pin)
            logRaw("allowInsecure pin captured for " + (p)!!.name + " (TOFU; certificate change will fail)")
        } else {
            logRaw("allowInsecure pin capture failed for " + (p)!!.name)
        }
    }
    /** Atomic owner-only write (finding 8): tmp+chmod+rename,
     *  never a world-readable window for credential files. */
    private fun writeOwnerOnly(f: java.io.File, content: String) {
        f.parentFile?.mkdirs()
        val tmp = java.io.File(f.parentFile, f.name + ".tmp")
        tmp.delete()
        tmp.createNewFile()
        tmp.setReadable(false, false); tmp.setReadable(true, true)
        tmp.setWritable(false, false); tmp.setWritable(true, true)
        tmp.setExecutable(false, false)
        java.io.FileOutputStream(tmp).use {
            it.write(content.toByteArray(Charsets.UTF_8)) }
        tmp.setReadable(false, false); tmp.setReadable(true, true)
        tmp.setWritable(false, false); tmp.setWritable(true, true)
        tmp.setExecutable(false, false)
        if (!tmp.renameTo(f)) {
            java.io.FileOutputStream(f).use {
                it.write(content.toByteArray(Charsets.UTF_8)) }
            tmp.delete()
            f.setReadable(false, false); f.setReadable(true, true)
            f.setWritable(false, false); f.setWritable(true, true)
            f.setExecutable(false, false)
        }
    }
    /** Credential-bearing files never survive teardown (8). */
    private fun deleteCredentialFiles(includeScripts: Boolean = false) {
        // Final audit 8: tmp files (crash mid-write), pid and
        // teardown script go too; failures are logged, never
        // silently claimed clean. includeScripts=false keeps
        // teardown.sh only while a teardown retry may need it
        // (rootTeardownPath still set).
        val rels = mutableListOf("hev/hev.yml", "hev/hev.yml.tmp",
            "root/hev.yml", "root/hev.yml.tmp", "root/setup.sh",
            "root/setup.sh.tmp", "root/hold.sh", "root/hold.sh.tmp",
            "root/hev.pid", "hysteria1/client.json",
            "hysteria1-ping/client.json")
        rels.add("root/teardown.sh")
        rels.add("root/teardown.sh.tmp")
        for (rel in rels) {
            try {
                val f = java.io.File(getFilesDir(), rel)
                if (f.exists() && !f.delete()) {
                    logRaw("credential file delete failed: " + rel)
                }
            } catch (ignored: Throwable) {}
        }
    }
    /** Finding 42: TOFU pin capture for the first detour
     *  hop under the main profile's recorded consent. The
     *  captured pin is folded back as detour_param_pcs so
     *  connectability/builder see a pinned hop; without a
     *  pin the hop stays fail-closed (detour unsupported),
     *  never a silent direct/insecure dial. Nested hops
     *  beyond the first remain fail-closed. */
    private fun applyDetourCapturedPin(p: Profile?,
            store: Store?) {
        if (p == null || store == null) return
        var hop: Profile? = try { (p)!!.detourHopRaw() }
            catch (ignored: Throwable) { null }
        if (hop == null) return
        if (!((hop)!!.certPin())!!.isEmpty()) return
        var stored: String? = (store)!!.getStr(
            StoreData.allowInsecurePinKey((hop)!!.id), "")
        var hopBinding: String =
            CertPinCapture.endpointBinding(hop)
        var hopStoredBinding: String? = (store)!!.getStr(
            StoreData.allowInsecurePinEndpointKey((hop)!!.id), "")
        var pin: String = if (CertPinCapture.isHexPin(stored)
                && hopBinding.equals(hopStoredBinding)) {
            (stored)!!.lowercase()
        } else if (CertPinCapture.capturable(hop)) {
            // R3-16: same fixed nominal 10s cap as the
            // main/pool capture; failure stays fail-closed.
            CertPinCapture.capture(hop, 10000) {
                sock -> protect(sock) }
        } else ""
        if (CertPinCapture.isHexPin(pin)) {
            (store)!!.setStrCommit(
                StoreData.allowInsecurePinKey((hop)!!.id), pin)
            (store)!!.setStrCommit(
                StoreData.allowInsecurePinEndpointKey(
                    (hop)!!.id), hopBinding)
            ((p)!!.params)!!.put("detour_param_pcs", pin)
            logRaw("allowInsecure pin captured for detour hop" +
                " (TOFU; certificate change will fail)")
        } else {
            logRaw("allowInsecure pin capture failed for" +
                " detour hop")
        }
    }
    private fun startCoreOnceInner(profile: Profile?, gen: Int): String? {
        if ((gen != (generation)!!.`get`())) {
            return "cancelled"
        }
        if (removedFeaturesScrubBlocks()) {
            return "NR:removed-features-scrub"
        }
        // Root removed: stored rootMode=true is preserved
        // and fails closed by name, never rerouted.
        if (Store(this).getBool("rootMode", false)) {
            return "NR:root-removed"
        }
        // Finding 31 (suspected, fail-closed): always-on is
        // declared, but proxy-only builds no VpnService TUN
        // for Android lockdown to guard, and a user STOP is
        // restarted by the system. Refuse explicitly instead
        // of claiming a protected Connected.
        if (alwaysOn5(this) && Store(this).getBool("proxyOnly", false)) {
            return "NR:always-on-requires-tun"
        }
        // Real measured connect time (owner v2.85): logged at
        // Connected, never estimated or faked.
        var connectAttemptStartMs: Long = System.currentTimeMillis()
        var stage: String? = "profile"
        currentStage = stage
        // Work on a copy: transient user consent below must never
        // mutate the stored/shared profile (it could be saved back).
        var p: Profile? = (profile)!!.copy()
        (p)!!.stripUserAllowInsecure()
        try {
            var consentStore: Store? = Store(this)
            var allowInsecure: Boolean = (consentStore)!!.getBool(StoreData.allowInsecureKey((p)!!.id), false)
            var hasPin: Boolean = (p)!!.hasValidPin()
            // Consent is recorded even when the main profile is
            // pinned: the detour hop may still need it, and every
            // builder keeps pin winning over insecure (audit v2.30).
            if (allowInsecure) {
                ((p)!!.params)!!.put("user_allow_insecure", "1")
                // Scope is explicit in the log: per-profile user setting,
                // this connect only, certificate check skipped.
                if (!(hasPin)) {
                    logRaw((("allowInsecure applied by user setting for " + (p)!!.name) + " (certificate check skipped)"))
                }
            }
            if (allowInsecure) applyCapturedPin(p, consentStore)
            if (allowInsecure) applyDetourCapturedPin(p, consentStore)
            if (!((p)!!.isConnectable())) {
                return ("NR:" + getString(R.string.log_unsupported_profile, (p)!!.connectability()))
            }
            // MITM/Serverless guards enforced in the service, so
            // widget/tile/boot/reconnect cannot bypass them. The
            // personal CA pair is really validated (parse, validity
            // window, CA constraints, self-signature, key match),
            // not just file existence: a corrupt/expired/mismatched
            // pair fails here with a clear code instead of breaking
            // traffic inside the core (audit v2.42).
            mitmProbeFactory = null
            if ((p)!!.isCustomKind("mitm") || Profile.profileIsMitm306(p)) {
                var mitmPem: String? = readSmallFile(java.io.File(getFilesDir(), "mycert.crt"))
                var certStatus: String? = MitmCertStore.status(getFilesDir(), System.currentTimeMillis())
                if (!("ok".equals(certStatus))) {
                    logRaw(("mitm cert not usable: " + certStatus))
                    return (((("NR:" + getString(R.string.mitm_cert_missing)) + " (") + certStatus) + ")")
                }
                // Table 2: Android must actually trust the
                // personal CA before Connected is claimed;
                // fingerprint match, never alias. A confirmed
                // fingerprint flag alone is not trust.
                var mitmFp: String? =
                    Profile.certFingerprintSha256(mitmPem)
                var caTrusted: Boolean = false
                try {
                    var ks = java.security.KeyStore
                        .getInstance("AndroidCAStore")
                    ks.load(null, null)
                    var aliases = ks.aliases()
                    while (aliases.hasMoreElements()
                            && !caTrusted) {
                        var c = ks.getCertificate(
                            aliases.nextElement())
                        if (c != null && mitmFp != null
                                && mitmFp.isNotEmpty()
                                && mitmFp.equals(
                                    Profile.certFingerprintDer(
                                        c.encoded), true)) {
                            caTrusted = true
                        }
                    }
                } catch (e: Throwable) { caTrusted = false }
                if (!caTrusted) {
                    logRaw("mitm CA not trusted in AndroidCAStore")
                    return ("NR:" + getString(
                        R.string.mitm_ca_not_trusted))
                }
                // Table 1: probe trusts only this CA.
                mitmProbeFactory =
                    Health.mitmProbeFactory(mitmPem)
                if (mitmProbeFactory == null) {
                    return ("NR:" + getString(
                        R.string.mitm_cert_missing)
                        + " (probe-factory)")
                }
            }
            pingApplicableActive = (p)!!.pingApplicable()
            statusCode = ST_CONNECTING
            statusArg = ""
            // Restart/reconnect retries bypass startProfile: clear the
            // previous session's ping/speed here too, so nothing stale
            // is displayed while this attempt is still connecting.
            activePingMs = Health.PING_UNKNOWN
            zeroSpeeds()
            activeName = (p)!!.name
            activeId = (p)!!.id
            activeProtocol = (p)!!.protocol ?: ""
            refreshSurfaces()
            var store: Store? = Store(this)
            var o: XrayConfig.Options? = (store)!!.options()
            (o)!!.processUidResolver = { packageName ->
                try {
                    getPackageManager().getPackageUid(packageName, 0)
                } catch (e: Exception) {
                    null
                }
            }
            configuredProbeUrl = (o)!!.probeUrl
            if ((o)!!.chainMissing) {
                return ("NR:" + getString(R.string.log_chain_unsupported))
            }
            // Consent/connectability apply to chain and pool too, not
            // only the main profile (audit v2.25).
            if (((o)!!.chainProfile != null)) {
                var chain: Profile? = ((o)!!.chainProfile)!!.copy()
                (chain)!!.stripUserAllowInsecure()
                if (((consentStore)!!.getBool(StoreData.allowInsecureKey((chain)!!.id), false) && !((chain)!!.hasValidPin()))) {
                    ((chain)!!.params)!!.put("user_allow_insecure", "1")
                }
                if ((consentStore)!!.getBool(StoreData.allowInsecureKey((chain)!!.id), false)) applyCapturedPin(chain, consentStore)
                if (!((chain)!!.isConnectable())) {
                    return ("NR:" + getString(R.string.log_unsupported_profile, (chain)!!.connectability()))
                }
                (o)!!.chainProfile = chain
            }
            if (((o)!!.pool != null)) {
                // Pool consent/connectability (vc32800): Store
                // .options() fills Options.pool with ALL stored
                // profiles whenever any policy group exists (so
                // an unselected group can be probed), so this
                // loop must run only over the members this
                // connect will actually dial: the selected
                // policy group's members, or the eligible
                // balancer pool when a global balancer strategy
                // is set. An unrelated unconnectable stored
                // profile (e.g. hysteria v1) must never NR a
                // normal connection. Eligibility mirrors
                // XrayConfig.policyGroupMembers / effectivePool:
                // policygroup/proxychain/custom/customoutbound/
                // aether/hysteria-v1/removed, unconnectable,
                // Aether-engine and detour-carrying profiles are
                // not members. Consent is applied to candidate
                // copies first (param only, no pin capture, no
                // NR) so a consented insecure member is not
                // filtered out before its consent is seen; pin
                // capture + the strict NR check then run only
                // on actual members, exactly like the chain hop
                // above. chainMembers below stays strict.
                var poolCandidates295: MutableList<Profile?> =
                    ArrayList<Profile?>()
                __loopPoolCand@ for (cand295 in ((o)!!.pool)!!) {
                    if (cand295 == null) continue@__loopPoolCand
                    var cc295: Profile? = (cand295)!!.copy()
                    (cc295)!!.stripUserAllowInsecure()
                    if (((consentStore)!!.getBool(StoreData.allowInsecureKey((cc295)!!.id), false) && !((cc295)!!.hasValidPin()))) {
                        ((cc295)!!.params)!!.put("user_allow_insecure", "1")
                    }
                    (poolCandidates295)!!.add(cc295)
                }
                var poolMembers295: MutableList<Profile?>? = null
                if ("policygroup".equals((p)!!.protocol)) {
                    poolMembers295 = try {
                        XrayConfig.policyGroupMembers(p,
                            poolCandidates295)
                    } catch (e: IllegalArgumentException) {
                        return ("NR:" + getString(R.string.log_unsupported_profile, (e)!!.message ?: "unsupported:policy-group-filter"))
                    }
                } else if (!(((o)!!.balancerStrategy)!!.isEmpty())) {
                    var eligible295: MutableList<Profile?> =
                        ArrayList<Profile?>()
                    __loopPoolElig@ for (cand295 in poolCandidates295) {
                        if (cand295 == null) continue@__loopPoolElig
                        var proto295: String = (((cand295)!!.protocol ?: "").trim { it <= ' ' }).lowercase(java.util.Locale.ROOT)
                        if ((proto295 in listOf("policygroup", "proxychain", "custom", "customoutbound", "aether", "hysteria")) || Profile.isRemovedProtocol(proto295)) {
                            continue@__loopPoolElig
                        }
                        if (!((cand295)!!.isConnectable())) continue@__loopPoolElig
                        if (XrayConfig.needsAetherEngine(cand295)) continue@__loopPoolElig
                        if (!(((cand295)!!.param("detour_protocol") ?: "").trim { it <= ' ' }.isEmpty()) && !(((cand295)!!.id)!!.equals((p)!!.id))) {
                            continue@__loopPoolElig
                        }
                        (eligible295)!!.add(cand295)
                    }
                    poolMembers295 = eligible295
                }
                if (poolMembers295 != null) {
                    var pool: MutableList<Profile?>? = ArrayList<Profile?>()
                    __loop8@ for (member in (poolMembers295)!!) {
                        var m: Profile? = member
                        if ((consentStore)!!.getBool(StoreData.allowInsecureKey((m)!!.id), false)) applyCapturedPin(m, consentStore)
                        if (!((m)!!.isConnectable())) {
                            return ("NR:" + getString(R.string.log_unsupported_profile, (m)!!.connectability()))
                        }
                        (pool)!!.add(m)
                    }
                    (o)!!.pool = pool
                } else {
                    // Normal single-exit connect: the pool was
                    // filled only because an unrelated policy
                    // group exists. Drop it so no unrelated
                    // stored profile reaches the builder or the
                    // browser-dialer member check below.
                    (o)!!.pool = ArrayList<Profile?>()
                }
            }
            // Proxychain members (vc32800): Options.chainMembers
            // (filled by Store.options from chainMemberIds) gets
            // the same consent/connectability loop as chain/pool,
            // on copies assigned back so consent reaches the
            // builder. Missing member fails closed here, never
            // a silently shortened chain.
            if (((o)!!.chainMembersMissing)) {
                return "NR:proxychain-members-missing"
            }
            if (((o)!!.chainMembers != null && !(((o)!!.chainMembers)!!.isEmpty()))) {
                var chainMembers295: MutableList<Profile?>? = ArrayList<Profile?>()
                __loopChainMembers@ for (member295b in ((o)!!.chainMembers)!!) {
                    var cm295: Profile? = (member295b)!!.copy()
                    (cm295)!!.stripUserAllowInsecure()
                    if (((consentStore)!!.getBool(StoreData.allowInsecureKey((cm295)!!.id), false) && !((cm295)!!.hasValidPin()))) {
                        ((cm295)!!.params)!!.put("user_allow_insecure", "1")
                    }
                    if ((consentStore)!!.getBool(StoreData.allowInsecureKey((cm295)!!.id), false)) applyCapturedPin(cm295, consentStore)
                    if (!((cm295)!!.isConnectable())) {
                        return ("NR:" + getString(R.string.log_unsupported_profile, (cm295)!!.connectability()))
                    }
                    (chainMembers295)!!.add(cm295)
                }
                (o)!!.chainMembers = chainMembers295
            }
            // Belt-and-braces: a proxychain profile whose ids
            // were not resolved into Options (unselected chain
            // paths) is still member-checked from chainMemberIds.
            var chainIds295: String = ((p)!!.param("chainMemberIds"))!!.trim { it <= ' ' }
            if (!((chainIds295)!!.isEmpty()) || ((p)!!.param("chainMembersMissing"))!!.equals("1")) {
                if (((p)!!.param("chainMembersMissing"))!!.equals("1") || (chainIds295)!!.isEmpty()) {
                    return "NR:proxychain-members-missing"
                }
                var allProfiles295: MutableList<Profile?>? = (store)!!.loadProfiles()
                __loopChainIds@ for (cid295 in (chainIds295)!!.split(",")) {
                    var cidTrim: String = (cid295)!!.trim { it <= ' ' }
                    if ((cidTrim)!!.isEmpty()) continue@__loopChainIds
                    var member295: Profile? = null
                    __loopChainFind@ for (cand295 in (allProfiles295)!!) {
                        if ((cidTrim)!!.equals((cand295)!!.id)) member295 = cand295
                    }
                    if ((member295 == null)) {
                        return "NR:proxychain-members-missing"
                    }
                    var mc295: Profile? = (member295)!!.copy()
                    (mc295)!!.stripUserAllowInsecure()
                    if (((consentStore)!!.getBool(StoreData.allowInsecureKey((mc295)!!.id), false) && !((mc295)!!.hasValidPin()))) {
                        ((mc295)!!.params)!!.put("user_allow_insecure", "1")
                    }
                    if ((consentStore)!!.getBool(StoreData.allowInsecureKey((mc295)!!.id), false)) applyCapturedPin(mc295, consentStore)
                    if (!((mc295)!!.isConnectable())) {
                        return ("NR:" + getString(R.string.log_unsupported_profile, (mc295)!!.connectability()))
                    }
                }
            }
            if ((p)!!.isCustomKind("serverless")) {
                (o)!!.socksPort = 10808
            }
            XrayConfig.clampOptions(o)
            if (((o)!!.hevTun && !((o)!!.proxyOnly) && !HevTun.available((getApplicationInfo())!!.nativeLibraryDir))) {
                return "NR:hev-tun-unavailable"
            }
            // http-vpn is authenticated with the session pair;
            // ProxyInfo (no credentials) is not advertised.
            // Never open it where it cannot be consumed
            // (SDK<29 or proxy-only), and never on fixed 10809.
            if (((o)!!.httpProxyVpn && !(XrayConfig.effectiveHttpProxyVpn(true, Build.VERSION.SDK_INT, (o)!!.proxyOnly)))) {
                (o)!!.httpProxyVpn = false
                logRaw("http-vpn disabled: no ProxyInfo consumer")
            } else if ((o)!!.httpProxyVpn) {
                var hp: Int = AetherEngine.allocateSessionPort(java.util.HashSet<Int?>(java.util.Arrays.asList((o)!!.socksPort, (o)!!.lanSocksPort, (o)!!.lanHttpPort)))
                if ((hp == 0)) {
                    return "NR:http-vpn port unavailable"
                }
                (o)!!.httpPort = hp
            }
            // R3-09: a foreign listener on a bind port must
            // fail by name here, not as a generic core/probe
            // error (or worse, probes hitting the foreign
            // listener). Check-then-bind is not atomic
            // (TOCTOU); this only makes the diagnosis explicit.
            // Custom-config inbound ports are not listed;
            // their conflicts stay config-build errors (R3-39).
            var bindPorts09 = mutableListOf((o)!!.socksPort)
            if ((o)!!.localProxy || (o)!!.httpProxyVpn) bindPorts09 += (o)!!.httpPort
            if ((o)!!.lanShare) { bindPorts09 += (o)!!.lanSocksPort; bindPorts09 += (o)!!.lanHttpPort }
            // Brief wait first: our own previous core may
            // still be releasing the port on a rapid restart;
            // a foreign listener still fails by name after it.
            AetherEngine.waitPortsFree(
                bindPorts09.distinct().toIntArray(), 2000L)
            for (port09 in bindPorts09.distinct()) {
                if (!AetherEngine.portFree(port09)) {
                    logRaw("port in use before core start: " + port09)
                    return "NR:" + getString(R.string.log_port_in_use, port09.toString())
                }
            }
            // Loopback proxy auth for this attempt (audit
            // v2.44A): the user's proxy credentials when set (so
            // their own apps can use the local proxy with them),
            // else an ephemeral pair only internal probes know.
            // Assigned before ANY config is built below.
            // Local proxy OFF must really be off (audit v2.46):
            // the internal SOCKS stays for probes, but only with
            // an ephemeral pair — never the user's known proxy
            // credentials other apps could ride.
            if (((o)!!.localProxy && Health.loopbackCredsUsable((o)!!.proxyUser, (o)!!.proxyPass))) {
                (o)!!.loopbackUser = (o)!!.proxyUser
                (o)!!.loopbackPass = (o)!!.proxyPass
            } else {
                var rnd: ByteArray? = ByteArray(18)
                java.security.SecureRandom().nextBytes(rnd)
                var hex: StringBuilder? = StringBuilder()
                __loop9@ for (b in (rnd)!!) {
                    (hex)!!.append(java.lang.String.format("%02x", ((b).toInt() and 0xff)))
                }
                (o)!!.loopbackUser = "icyng"
                (o)!!.loopbackPass = (hex)!!.toString()
            }
            sessionLoopbackUser = (o)!!.loopbackUser
            sessionLoopbackPass = (o)!!.loopbackPass
            // Effective TUN MTU in [1280,1500] BEFORE any config is
            // built, so Builder and core tun-in agree: >1500
            // blackholes/fragments under heavy transfer on a 1500
            // link, <1280 breaks IPv6 PMTU. No rate limit involved.
            // Clamp even in proxy-only (v2.85C): there is no TUN
            // there, so a stored jumbo value must not leak into
            // the core tun-in MTU or disagree with the Settings
            // effective value. No Hev binary is involved.
            var clampedMtu: Int = Profile.clampTunMtu((o)!!.mtu, false)
            if ((clampedMtu != (o)!!.mtu)) {
                logRaw((((("TUN MTU " + (o)!!.mtu) + " -> ") + clampedMtu) + " (PMTU-safe range)"))
                (o)!!.mtu = clampedMtu
            }
            sessionSocksPort = (o)!!.socksPort
            installLoopbackAuthenticator()
            proxyOnlyActive = (o)!!.proxyOnly
            stage = "core-init"
            currentStage = stage
            log("log_stage_core_init", (p)!!.badge())
            if (!(initCore(this))) {
                return ("NR:" + getString(R.string.log_stage_error, stage, "core init failed"))
            }
            __loop10@ for (w in (XrayConfig.dnsWarnings(o))!!) {
                logRaw(("dns/mode warning: " + w))
            }
            if (((store)!!.getBool("killSwitch", true) && (o)!!.proxyOnly)) {
                logRaw("kill switch has no effect in proxy-only mode")
            }
            // Validate the direct-Xray config BEFORE establishing TUN:
            // a bad config must fail without touching the user's internet
            // (establishing/tearing down TUN per retry = visible flapping).
            var prebuiltConfig: String? = null
            // Chain hop through the engine must NOT prebuild: the
            // random session port is allocated at engine start, so
            // a prebuilt config dials the dead fixed port (v2.50).
            var proxychainEngineMember: Boolean = "proxychain".equals((p)!!.protocol) &&
                ((o)!!.chainMembers ?: ArrayList<Profile?>()).any {
                    it != null && XrayConfig.needsEngine(it) }
            if ((!(XrayConfig.needsEngine(p)) && !(XrayConfig.needsEngine((o)!!.chainProfile)) && !proxychainEngineMember)) {
                prebuiltConfig = XrayConfig.build(p, o)
                try {
                    MiniJson.parseObject(prebuiltConfig)
                } catch (bad: Exception) {
                    stopEngineGateway()
                var msg: String? = getString(R.string.log_config_invalid, java.lang.String.valueOf((bad)!!.message))
                    log("log_stage_failed", "config", msg)
                    return ("NR:" + msg)
                }
            }
            core = Libv2ray.newCoreController(object : CoreCallbackHandler {
            override fun startup(): Long {
                log("log_core_started")
                return (0).toLong()
            }
            override fun shutdown(): Long {
                log("log_core_stopped")
                return (0).toLong()
            }
            override fun onEmitStatus(code: Long, msg: String?): Long {
                logRawRedacted(msg)
                return (0).toLong()
            }
            })
            stage = "config"
            currentStage = stage
            log("log_stage_config", (p)!!.badge())
            var config: String? = null
            // Configured chain that cannot be applied must fail
            // clearly, never silently connect without the first hop
            // (audit v2.23): custom mains ignore chainProfile,
            // and Xray cannot dial custom/removed chain hops.
            if ((o)!!.chainProfile != null && ("custom".equals((p)!!.protocol) || Profile.isRemovedProtocol((p)!!.protocol) || Profile.isRemovedProtocol(((o)!!.chainProfile)!!.protocol) || "custom".equals(((o)!!.chainProfile)!!.protocol))) {
                return ("NR:" + getString(R.string.log_chain_unsupported))
            }
            var engineHandled: Boolean = false
            // Exactly one child-process engine per session:
            // main + chain + proxychain-member engines would
            // share one gateway and silently misroute.
            var engineCount: Int = 0
            if (XrayConfig.needsEngine(p)) engineCount++
            if (XrayConfig.needsEngine((o)!!.chainProfile)) engineCount++
            if (proxychainEngineMember) engineCount++
            if (engineCount > 1) {
                return "NR:multiple-engine-profiles"
            }
            var engineCandidate: Profile? = (if (XrayConfig.needsEngine(p)) p else if (proxychainEngineMember)
                ((o)!!.chainMembers ?: ArrayList<Profile?>()).firstOrNull {
                    it != null && XrayConfig.needsEngine(it) }
                else (o)!!.chainProfile)
            if ((engineCandidate != null)
                    && "hysteria".equals((engineCandidate)!!.protocol)) {
                // Hysteria v1 extra engine, as main profile or
                // first hop. Starts BEFORE TUN like Tor/Aether;
                // gateway + buildSocksHop path is shared, UDP
                // rides the gateway ASSOCIATE relay into the
                // engine SOCKS5 (disable_udp=false). Binary
                // absence fails closed NR before TUN.
                var engineProfile: Profile? = engineCandidate
                var nativeDir: String? = (getApplicationInfo())!!.nativeLibraryDir
                if (!Hysteria1Engine.available(nativeDir)) {
                    return "NR:hysteria1-engine-missing"
                }
                (o)!!.dnsInsideTunnel = true
                if (gen != (generation)!!.`get`()) {
                    stopCoreOnlyOwned(gen)
                    return "cancelled"
                }
                log("log_hysteria1_starting", (engineProfile)!!.name)
                stage = "engine"
                currentStage = stage
                if (!(claimResources(gen))) {
                    return "cancelled"
                }
                var avoid: MutableSet<Int> = java.util.HashSet<Int>(
                    java.util.Arrays.asList((o)!!.socksPort, (o)!!.httpPort,
                        (o)!!.lanSocksPort, (o)!!.lanHttpPort))
                var enginePort: Int = 0
                try {
                    var hy1State: java.io.File = java.io.File(getFilesDir(), "hysteria1")
                    enginePort = hysteria1Engine.start(engineProfile, nativeDir, hy1State, avoid,
                        object : Hysteria1Engine.LogSink { override fun log(line: String?) { logRawRedacted(line) } })
                    hysteria1Active = true
                } catch (engineErr: Throwable) {
                    hysteria1Engine.stop(); hysteria1Active = false
                    return ("NR:" + getString(R.string.log_hysteria1_failed,
                        Health.redact(engineErr.message ?: "hysteria1 start failed")))
                }
                if (gen != (generation)!!.`get`()) {
                    stopCoreOnlyOwned(gen)
                    return "cancelled"
                }
                // R3-16: fixed nominal 30s readiness wait
                // (no shared connect budget cap).
                var engineReady: Boolean = hysteria1Engine.waitReady(30000L)
                if (gen != (generation)!!.`get`()) {
                    stopCoreOnlyOwned(gen)
                    return "cancelled"
                }
                if (!engineReady) {
                    var last: String? = hysteria1Engine.lastLog()
                    hysteria1Engine.stop(); hysteria1Active = false
                    return ("NR:" + getString(R.string.log_hysteria1_failed,
                        if ((last ?: "").isEmpty()) "timeout"
                        else Health.redact(last)))
                }
                try {
                    val gwUser = "icygw"; val gwPass = Health.ephemeralLoopbackPass()
                    val gw = EngineSocksGateway(hysteria1Engine.socksSocketPath, gwUser, gwPass, hysteria1Engine.unixDirPath, hysteria1Engine.upstreamUser, hysteria1Engine.upstreamPass); val gwPort = gw.start()
                    engineGateway = gw; (o)!!.engineSocksUser = gwUser; (o)!!.engineSocksPass = gwPass; (o)!!.engineSocksPort = gwPort
                    if (!(o.reservedPorts?.contains(enginePort) ?: false)) o.reservedPorts = (o.reservedPorts ?: intArrayOf()) + enginePort
                } catch (gwErr: Throwable) {
                    hysteria1Engine.stop(); hysteria1Active = false
                    return "engine gateway failed"
                }
                if (gen != (generation)!!.`get`()) { stopCoreOnlyOwned(gen); return "cancelled" }
                if (XrayConfig.needsEngine(p)) {
                    (o)!!.dnsInsideTunnel = (engineProfile)!!.effectiveDnsInside()
                    var exitProfile: Profile? = null
                    var exitId: String? = (engineProfile)!!.exitNodeId()
                    if (!((exitId)!!.isEmpty())) {
                        __loopHy1Exit@ for (cand in (Store(this).loadProfiles())!!) {
                            if ((exitId)!!.equals((cand)!!.id)) {
                                exitProfile = cand
                            }
                        }
                        if ((exitProfile != null) && !((exitProfile)!!.isConnectable())) {
                            stopEngineGateway()
                            hysteria1Engine.stop(); hysteria1Active = false
                            return "NR:exit_node profile not connectable"
                        }
                        if ((exitProfile == null)) {
                            stopEngineGateway()
                            hysteria1Engine.stop(); hysteria1Active = false
                            return "NR:exit_node profile not found"
                        }
                    }
                    config = XrayConfig.buildSocksHop((o)!!.engineSocksPort, o, engineProfile, exitProfile)
                } else {
                    config = (if ((prebuiltConfig != null)) prebuiltConfig else XrayConfig.build(p, o))
                }
                engineHandled = true
            }
            if (!engineHandled && (XrayConfig.needsEngine(p) || XrayConfig.needsEngine((o)!!.chainProfile) || proxychainEngineMember)) {
                // Aether engine (incl. Psiphon shapes): as the main profile, or as the
                // first hop under the user's own config (chainProfile).
                // The engine starts BEFORE TUN is established, so a slow
                // scan/handshake or a failure never flaps the user's net.
                var engineProfile: Profile? = engineCandidate
                var nativeDir: String? = (getApplicationInfo())!!.nativeLibraryDir
                if (!(AetherEngine.available(nativeDir))) {
                    return ("NR:" + getString(R.string.log_aether_unavailable))
                }
                // Exit country must really exit there (owner: every
                // country gave US IP). WARP/MASQUE anycast cannot
                // guarantee country (--exit-loc is only a hint and
                // Cloudflare often exits US), so a chosen exit
                // country routes through Psiphon egress of that
                // country, which really exits there.
                var exitLoc: String? = AetherEngine.normalizeRegion((engineProfile)!!.paramAny("exit_loc", "exitLoc", "exit-loc", "exit_country"))
                // Selected Psiphon region is the exit (v2.81:
                // SE selected, NL exit): a stale exit_loc must
                // not override it.
                var psiRegionSel: String? = AetherEngine.normalizeRegion((engineProfile)!!.paramAny("psiphon_region", "psiphonRegion", "psiphon-region", "region", "exit_loc", "exitLoc", "exit-loc"))
                var psiShapeSel: String? = Profile.canonicalPsiphonShape((engineProfile)!!.paramAny("psiphon", "psiphon_shape"))
                var psiExit: Boolean = ((psiShapeSel)!!.equals("only") || (psiShapeSel)!!.equals("chain") || (psiShapeSel)!!.equals("inside") || (psiShapeSel)!!.equals("true") || (psiShapeSel)!!.equals("1"))
                if ("unknown-psiphon-shape".equals(psiShapeSel)) {
                    return "unknown-psiphon-shape"
                }
                expectedExitRegion = (if (psiExit) psiRegionSel else "")
                if (((psiExit && !((psiRegionSel)!!.isEmpty())) && !((psiRegionSel)!!.equals(exitLoc)))) {
                    engineProfile = reapplyConsent(Profile.parse((engineProfile)!!.toLink()), (consentStore)!!.getBool(StoreData.allowInsecureKey((engineProfile)!!.id), false), (engineProfile)!!.userChoseDnsOutside())
                    ((engineProfile)!!.params)!!.remove("exit_loc")
                    ((engineProfile)!!.params)!!.remove("exitLoc")
                    ((engineProfile)!!.params)!!.remove("exit-loc")
                    ((engineProfile)!!.params)!!.remove("exit_country")
                    ((engineProfile)!!.params)!!.put("psiphon_region", psiRegionSel)
                    ((engineProfile)!!.params)!!.put("region", psiRegionSel)
                    exitLoc = psiRegionSel
                }
                if (!((exitLoc)!!.isEmpty())) {
                    var shape0: String? = Profile.canonicalPsiphonShape((engineProfile)!!.paramAny("psiphon", "psiphon_shape"))
                    var region0: String? = (engineProfile)!!.paramAny("region", "psiphon_region", "psiphon-region")
                    if (((shape0)!!.isEmpty() || (shape0)!!.equals("off"))) {
                        engineProfile = reapplyConsent(Profile.parse((engineProfile)!!.toLink()), (consentStore)!!.getBool(StoreData.allowInsecureKey((engineProfile)!!.id), false), (engineProfile)!!.userChoseDnsOutside())
                        ((engineProfile)!!.params)!!.put("psiphon", "chain")
                        ((engineProfile)!!.params)!!.remove("exit_loc")
                        ((engineProfile)!!.params)!!.remove("exitLoc")
                        ((engineProfile)!!.params)!!.remove("exit-loc")
                        ((engineProfile)!!.params)!!.remove("exit_country")
                        ((engineProfile)!!.params)!!.put("psiphon_region", exitLoc)
                        ((engineProfile)!!.params)!!.put("region", exitLoc)
                        logRaw(("exit-country via psiphon " + exitLoc))
                    } else if ((((region0)!!.trim { it <= ' ' })!!.isEmpty() && AetherEngine.psiphonRegionFromExitLoc(shape0))) {
                        engineProfile = reapplyConsent(Profile.parse((engineProfile)!!.toLink()), (consentStore)!!.getBool(StoreData.allowInsecureKey((engineProfile)!!.id), false), (engineProfile)!!.userChoseDnsOutside())
                        ((engineProfile)!!.params)!!.put("psiphon_region", exitLoc)
                        ((engineProfile)!!.params)!!.put("region", exitLoc)
                    } else if ((shape0)!!.equals("reverse")) {
                        // Reverse: Psiphon only carries the WARP
                        // tunnel, the exit is the WARP side. Never
                        // derive the carrier region from the chosen
                        // exit country. fix2 defect 3: the selected
                        // country is still the required final exit
                        // (expectedExitRegion below), measured
                        // before Connected; mismatch/unknown fails
                        // the attempt, never Connected elsewhere.
                        logRaw("exit-country reverse: selected country not applied to carrier; warp exit must measure " + exitLoc)
                    }
                }
                // Expected region from the FINAL transformed
                // profile (v2.82): exit_loc-derived chain and
                // true/1 shapes are checked too. fix2 defect 3:
                // reverse with a selected exit_loc is checked
                // against the measured WARP exit as well.
                run {
                    var fShape: String? = Profile.canonicalPsiphonShape((engineProfile)!!.paramAny("psiphon", "psiphon_shape"))
                    var fPsi: Boolean = ((fShape)!!.equals("only") || (fShape)!!.equals("chain") || (fShape)!!.equals("inside") || (fShape)!!.equals("true") || (fShape)!!.equals("1"))
                    var engineIsFinalExit: Boolean = (XrayConfig.needsEngine(p) && ((engineProfile)!!.exitNodeId())!!.isEmpty())
                    expectedExitRegion = (if ((fPsi && engineIsFinalExit)) AetherEngine.normalizeRegion((engineProfile)!!.paramAny("psiphon_region", "psiphonRegion", "psiphon-region", "region", "exit_loc", "exitLoc", "exit-loc"))
                        else Health.reverseExitRegion(fShape,
                            AetherEngine.normalizeRegion((engineProfile)!!.paramAny("exit_loc", "exitLoc", "exit-loc", "exit_country")),
                            engineIsFinalExit))
                }
                // Engine-as-chain-hop must see the transformed
                // profile (v2.79), else exit-country/Psiphon is
                // bypassed by the prebuilt chain config.
                if (!(XrayConfig.needsEngine(p))) {
                    (o)!!.chainProfile = engineProfile
                }
                // Engine hop UDP rides the authenticated gateway
                // UDP ASSOCIATE relay (vc32800); the user's SOCKS
                // UDP setting decides, never forced off here.
                (o)!!.dnsInsideTunnel = true
                // No lowest-ping country trial (v2.78): Psiphon
                // country on Any stays engine-auto, like the
                // reference; no app-side ping ranking anywhere.
                if (AetherEngine.needsManualScan(engineProfile)) {
                    return ("NR:" + getString(R.string.log_stage_error, "engine", ("No endpoint saved: run the manual " + "endpoint scan first")))
                }
                if ((gen != (generation)!!.`get`())) {
                    stopCoreOnlyOwned(gen)
                    return "cancelled"
                }
                log("log_aether_starting", (engineProfile)!!.name)
                stage = "engine"
                currentStage = stage
                if (!(claimResources(gen))) {
                    return "cancelled"
                }
                AetherEngine.avoidPorts = java.util.HashSet<Int?>(java.util.Arrays.asList((o)!!.socksPort, (o)!!.httpPort, (o)!!.lanSocksPort, (o)!!.lanHttpPort))
                AetherEngine.preferredSocksPort = Store(this).getInt("aetherListenPort", 0) // v3.04: store listen port
                // R3-41: app log level feeds the engine mapping.
                AetherEngine.appLogLevel = (o)!!.logLevel ?: "warning"
                (aetherEngine)!!.start(this, engineProfile, nativeDir, java.io.File(getFilesDir(), "aether"), object : AetherEngine.LogSink { override fun log(line: String?) { logRawRedacted(line) } })
                aetherActive = true
                // fix7 S2: this start owns the engine now;
                // a stale stop-pending flag must not make
                // health tear down the live session engine.
                aetherStopPending = false
                // Stop may have landed during engine.start: tear
                // down now instead of orphaning the engine until
                // the post-probe check (audit v2.40).
                if ((gen != (generation)!!.`get`())) {
                    stopCoreOnlyOwned(gen)
                    return "cancelled"
                }
                // Chain shapes exit on their own SOCKS bind
                // (Psiphon 1821), not the WARP bind.
                // Instance exit port (fix2): the static session
                // port is stale/zero when another engine
                // instance owns the session, which made
                // waitSocks fail at once on a dead path.
                var enginePort: Int = (aetherEngine)!!.exitPortFor(engineProfile)
                // Registration/scan/handshake can take a while, and
                // the SOCKS listener can accept TCP long before the
                // tunnel carries traffic. Wait for the listener, then
                // prove real traffic through it BEFORE establishing
                // TUN: no false Connected, no TUN flapping on failure.
                // No total cap while the engine lives (fix2/th,
                // v2.46): MASQUE handshake + validation + rescan
                // can take many minutes; -1 = ready / cancel /
                // engine death only.
                var socksReady: Boolean = (aetherEngine)!!.waitSocks(enginePort, 3000L)
                // no cap (v2.46)
                if ((gen != (generation)!!.`get`())) {
                    stopCoreOnlyOwned(gen)
                    return "cancelled"
                }
                // PattNG reference: Aether warm-up is async; TUN/Xray
                // start while the engine scans/connects. A slow
                // listener must not block connection forever.
                if (!(socksReady)) {
                    logRaw("aether warmup: listener not ready yet")
                }
                stage = "engine-probe"
                currentStage = stage
                var engineProbeMs: Long = if (socksReady) (aetherEngine)!!.probeSocks(enginePort, 5000L) else 0L
                // no cap (v2.46)
                if ((gen != (generation)!!.`get`())) {
                    stopCoreOnlyOwned(gen)
                    return "cancelled"
                }
                // Traffic probe is diagnostic only (PattNG): a slow
                // first HTTPS probe must not tear down a warming
                // tunnel or block TUN establishment.
                if (engineProbeMs >= 0L) {
                    log("log_stage_probe_ok", java.lang.String.valueOf(engineProbeMs))
                } else {
                    logRaw("aether engine probe inconclusive (diagnostic only)")
                }
                // v3.04 wiring: no Unix gateway for Aether;
                // buildSocksHop dials enginePort directly.
                (o)!!.engineSocksUser = ""; (o)!!.engineSocksPass = ""; (o)!!.engineSocksPort = enginePort
                if (!(o.reservedPorts?.contains(enginePort) ?: false)) o.reservedPorts = (o.reservedPorts ?: intArrayOf()) + enginePort
                if ((gen != (generation)!!.`get`())) { stopCoreOnlyOwned(gen); return "cancelled" }
                if (XrayConfig.needsEngine(p)) {
                    (o)!!.dnsInsideTunnel = (engineProfile)!!.effectiveDnsInside()
                    // UDP rides the gateway UDP ASSOCIATE relay
                    // (vc32800), never a direct freedom path; DNS
                    // stays inside the tunnel above.
                    (o)!!.targetStrategy = (engineProfile)!!.paramAny("target_strategy", "targetStrategy")
                    // exit_node must really apply (v2.77): resolve
                    // by id, explicit error when missing.
                    var exitProfile: Profile? = null
                    var exitId: String? = (engineProfile)!!.exitNodeId()
                    if (!((exitId)!!.isEmpty())) {
                        __loop11@ for (cand in (Store(this).loadProfiles())!!) {
                            if ((exitId)!!.equals((cand)!!.id)) {
                                exitProfile = cand
                            }
                        }
                        // v303-34: exit_node must be connectable
                        if ((exitProfile != null) && !((exitProfile)!!.isConnectable())) {
                            stopEngineGateway()
                            stopAetherConfirmed()
                            return "NR:exit_node profile not connectable"
                        }
                        if ((exitProfile == null)) {
                            stopEngineGateway()
                            stopAetherConfirmed()
                            return "NR:exit_node profile not found"
                        }
                    }
                    config = XrayConfig.buildSocksHop((o)!!.engineSocksPort, o, engineProfile, exitProfile)
                } else {
                    // User config is main; engine is its first hop (the
                    // prebuilt config dials through the engine SOCKS).
                    config = (if ((prebuiltConfig != null)) prebuiltConfig else XrayConfig.build(p, o))
                }
            } else if (!engineHandled) {
                config = (if ((prebuiltConfig != null)) prebuiltConfig else XrayConfig.build(p, o))
            }
            // Never hand the core a malformed config silently: parse it
            // first so a builder bug is reported as a config-stage error
            // instead of a mysterious probe failure. Config content (which
            // contains credentials) is never logged.
            try {
                MiniJson.parseObject(config)
            } catch (bad: Exception) {
                var msg: String? = getString(R.string.log_config_invalid, java.lang.String.valueOf((bad)!!.message))
                log("log_stage_failed", stage, msg)
                return ("NR:" + msg)
            }
            log("log_stage_config_ready", (p)!!.badge())
            if ((gen != (generation)!!.`get`())) {
                return "cancelled"
            }
            var tunFd: Int = 0
            // Root mode mirrors per-app into iptables, so the
            // proxy-only per-app rejection does not apply there.
            var perAppIssue: String? = Routing.perAppIssue((store)!!.loadPerApp(), ((o)!!.proxyOnly), getPackageName())
            if (!((perAppIssue)!!.isEmpty())) {
                var msg: String? = getString((if ("perapp-proxy-only".equals(perAppIssue)) R.string.perapp_proxy_only else R.string.perapp_empty_allow))
                log("log_stage_failed", "per-app", msg)
                return ("NR:" + msg)
            }
            if ((gen != (generation)!!.`get`())) {
                return "cancelled"
            }
            if (((o)!!.proxyOnly && (tun != null))) {
                // Switching to proxy-only: release the held TUN.
                // (Gen checked above: a stale session must not
                // close the TUN a newer switch is holding.)
                try {
                    (tun)!!.close()
                } catch (ignored: Throwable) {
                }
                tun = null
                tunOwnerGen = -(1)
            }
            if (!((o)!!.proxyOnly)) {
                stage = "tun"
                currentStage = stage
                log("log_stage_tun")
                var b: Builder? = Builder()
                (b)!!.setSession("IcyNG")
                (b)!!.setMtu((o)!!.mtu)
                // already PMTU-clamped above
                // Single source: Options.tunAddrV4 (clamped in
                // Store.options) is also what the custom-config
                // source guard judged against (v2.43).
                var iface: String? = (o)!!.tunAddrV4
                (b)!!.addAddress((iface)!!.trim { it <= ' ' }, 30)
                // Bypass LAN (PattNG meaning): LAN ranges are
                // excluded from the TUN routes themselves, so
                // router/NAS/printer/local DNS stay reachable;
                // the core direct rule remains for proxy clients.
                if ((o)!!.lanBypass) {
                    for (cidr in PUBLIC_V4_ROUTES) {
                        var parts: List<String> = cidr.split("/")
                        (b)!!.addRoute(parts[0], parts[1].toInt())
                    }
                    // Finding 60: the chosen VPN DNS server must
                    // stay inside the TUN even when it is a LAN
                    // address (e.g. the router): a /32 route is
                    // more specific than the LAN exclusion, so
                    // DNS is never the designed-in bypass leak.
                    // (The underlying network's own resolver is
                    // replaced by addDnsServer below; a Private
                    // DNS DoT endpoint on the LAN cannot be
                    // enumerated here and remains a documented
                    // residual -- the log warning below fires
                    // when Private DNS is active.)
                    var dnsRoute59: String? =
                        XrayConfig.tunDnsServer((o)!!.vpnDns)
                    if (dnsRoute59 != null &&
                        dnsRoute59.matches(Regex("\\d{1,3}(\\.\\d{1,3}){3}"))) {
                        (b)!!.addRoute(dnsRoute59, 32)
                    }
                } else {
                    (b)!!.addRoute("0.0.0.0", 0)
                }
                // IPv6 always routed into TUN (leak guard,
                // vc32900 review: the ali pc PattNG-meaning
                // switch-off route removal was rejected — for
                // existing ipv6-off users it would silently
                // leak v6 outside the tunnel). The ipv6 pref
                // controls DNS query strategy only. Bypass LAN
                // narrows the v6 route to global unicast.
                (b)!!.addAddress("fdfe:dcba:9876::1", 126)
                if ((o)!!.lanBypass) {
                    (b)!!.addRoute("2000::", 3)
                } else {
                    (b)!!.addRoute("::", 0)
                }
                // batch9-32: multicast/mDNS stays in TUN via default routes; no bypass added
                logRaw("multicast/mDNS routed via TUN (no bypass)")
                if ((store)!!.getBool("killSwitch", true)) {
                    if ((Build.VERSION.SDK_INT >= 29)) {
                        (b)!!.setBlocking(true)
                    } else {
                        // setBlocking is Android 10+; on older SDKs
                        // say so instead of silently not blocking.
                        logRaw(((("kill switch blocking unavailable on " + "Android <10 (SDK ") + Build.VERSION.SDK_INT) + ")"))
                    }
                }
                if (XrayConfig.tunDnsFallback((o)!!.vpnDns)) {
                    logRaw(("TUN DNS fallback 8.8.8.8 (chosen VPN DNS " + "is not an IP literal)"))
                }
                (b)!!.addDnsServer((XrayConfig.tunDnsServer((o)!!.vpnDns))!!)
                // Android Private DNS (DoT) can resolve outside the
                // tunnel DNS path; detect and warn in the log
                // instead of silently leaking (v2.96).
                try {
                    if ((Build.VERSION.SDK_INT >= 28)) {
                        var cmP: android.net.ConnectivityManager? = getSystemService(android.net.ConnectivityManager::class.java)
                        var actP: android.net.Network? = (if ((cmP == null)) null else (cmP)!!.getActiveNetwork())
                        var lpP: android.net.LinkProperties? = (if (((cmP == null) || (actP == null))) null else (cmP)!!.getLinkProperties(actP))
                        if (((lpP != null) && (lpP)!!.isPrivateDnsActive())) {
                            // batch9-15: strict Private DNS named
                            var strict15: Boolean = (lpP)!!.getPrivateDnsServerName() != null
                            logRaw("warning: Android Private DNS is active" + (if (strict15) " (strict)" else "") + "; DNS may bypass the tunnel - turn Private DNS off for full DNS protection")
                        }
                    }
                } catch (ignored: Throwable) {
                }
                // No ProxyInfo advertisement: it cannot carry the
                // session credentials the http-vpn inbound now
                // requires. TUN routing is untouched.
                var perAppError: String? = applyPerApp(b, (store)!!.loadPerApp())
                if ((perAppError != null)) {
                    log("log_stage_failed", stage, perAppError)
                    return ("NR:" + perAppError)
                }
                if ((Build.VERSION.SDK_INT >= 29)) {
                    // Metered follows the physical network
                    // (v2.56): unconditional false hid mobile
                    // data metering from apps.
                    var notMetered: Boolean = true
                    try {
                        var cmM: android.net.ConnectivityManager? = getSystemService(android.net.ConnectivityManager::class.java)
                        var act: android.net.Network? = (if ((cmM == null)) null else (cmM)!!.getActiveNetwork())
                        var caps: android.net.NetworkCapabilities? = (if ((act == null)) null else (cmM)!!.getNetworkCapabilities(act))
                        if (((caps != null) && (caps)!!.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_VPN))) {
                            notMetered = (caps)!!.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
                        }
                    } catch (ignored: Throwable) {
                    }
                    (b)!!.setMetered(!(notMetered))
                }
                if (!(claimResources(gen))) {
                    return "cancelled"
                }
                // Physical network BEFORE establish replaces the
                // default with our own TUN (v2.56).
                var physical: android.net.Network? = null
                try {
                    var cm0: android.net.ConnectivityManager? = getSystemService(android.net.ConnectivityManager::class.java)
                    var active: android.net.Network? = (if ((cm0 == null)) null else (cm0)!!.getActiveNetwork())
                    if (isUnderlyingCandidate(cm0, active)) {
                        physical = active
                    }
                } catch (ignored: Throwable) {
                }
                var oldTun: android.os.ParcelFileDescriptor? = tun
                var newTun: android.os.ParcelFileDescriptor? = null
                try {
                    newTun = (b)!!.establish()
                } catch (e: Throwable) {
                    newTun = null
                }
                if ((newTun == null)) {
                    // Previous TUN kept + NR fail-closed (audit
                    // v2.52): closing oldTun then retrying with
                    // backoff left a direct-leak window with no
                    // TUN while Connecting.
                    log("log_stage_failed", stage, getString(R.string.log_tun_failed))
                    return ("NR:" + getString(R.string.log_tun_failed))
                }
                tun = newTun
                tunOwnerGen = gen
                // batch10-17: surface always-on/lockdown state
                if (alwaysOn5(this)) logRaw("always-on VPN active (lockdown may block bypass)")
                // batch9-27: wrong device clock hint
                try {
                    var yr27: Int = java.util.Calendar.getInstance().get(java.util.Calendar.YEAR)
                    if (yr27 < 2024 || yr27 > 2035) {
                        logRaw("device clock looks wrong; TLS may fail until date/time is corrected")
                    }
                } catch (ignored: Throwable) {}
                // batch10-21: battery restricted guidance in log
                try {
                    var pm21 = getSystemService(android.os.PowerManager::class.java)
                    if (pm21 != null && !pm21.isIgnoringBatteryOptimizations(packageName)) {
                        logRaw("battery optimization may restrict VPN; allow unrestricted in settings")
                    }
                } catch (ignored: Throwable) {}
                // batch10-18: work profile detection in log
                try {
                    var um18 = getSystemService(android.os.UserManager::class.java)
                    if (um18 != null && um18.isManagedProfile) {
                        logRaw("running in work profile; VPN applies to this profile only")
                    }
                    // batch10-26: work quiet mode
                    if (um18 != null && android.os.Build.VERSION.SDK_INT >= 28 && um18.isQuietModeEnabled(android.os.Process.myUserHandle())) {
                        logRaw("work profile is paused (quiet mode); VPN may be restricted")
                    }
                    // batch10-27: force-stop note
                    logRaw("note: force-stop stops VPN until app is opened again")
                } catch (ignored: Throwable) {}
                applyUnderlyingNetworks(physical)
                if (((oldTun != null) && (oldTun != tun))) {
                    try {
                        (oldTun)!!.close()
                    } catch (ignored: Throwable) {
                    }
                }
                tunFd = (tun)!!.getFd()
                if ((gen != (generation)!!.`get`())) {
                    stopCoreOnlyOwned(gen)
                    return "cancelled"
                }
                log("log_stage_tun_ready")
            }
            stage = "core-start"
            currentStage = stage
            log("log_starting_core", ((((p)!!.name + " [") + (p)!!.badge()) + "]"))
            // Browser Dialer (vc32800): OkHttp/WebView values on
            // ws/xhttp only, served by the WebView engine (no
            // OkHttp dependency in tree; see BrowserDialer).
            // ref22-6: dialer gate outside the native try, so a
            // native failure cannot skip the explicit error.
            var bd295: String = (((p)!!.paramAny("browserDialer", "browser_dialer"))!!.trim { it <= ' ' })!!.lowercase(java.util.Locale.ROOT)
            var bdWanted: Boolean = ((bd295)!!.equals("okhttp") || (bd295)!!.equals("webview"))
            var bdPort: Int = 0
            if ((!((bd295)!!.isEmpty()) && !((bd295)!!.equals("0")) && !((bd295)!!.equals("false")))) {
                if (!bdWanted) {
                    return "NR:browser-dialer-unsupported"
                }
                var bdTransport: String = (((p)!!.param("type", "tcp"))!!.trim { it <= ' ' })!!.lowercase(java.util.Locale.ROOT)
                if ((bdTransport)!!.equals("websocket")) bdTransport = "ws"
                if ((bdTransport)!!.equals("splithttp")) bdTransport = "xhttp"
                if (!((bdTransport)!!.equals("ws") || (bdTransport)!!.equals("xhttp"))) {
                    return "NR:browser-dialer-transport-unsupported"
                }
                // The dialer hook is global to the core: a chain
                // or pool member asking for it cannot be served
                // per-member, so fail explicitly instead of
                // silently dialing that member without it.
                var bdMember: Boolean = false
                if (((o)!!.chainProfile != null)) {
                    var bdChain: String = (((((o)!!.chainProfile)!!.paramAny("browserDialer", "browser_dialer"))!!.trim { it <= ' ' })!!.lowercase(java.util.Locale.ROOT))
                    if ((!((bdChain)!!.isEmpty()) && !((bdChain)!!.equals("0")) && !((bdChain)!!.equals("false")))) bdMember = true
                }
                if (((o)!!.pool != null)) {
                    __loopBdPool@ for (bdM in ((o)!!.pool)!!) {
                        var bdPoolV: String = ((((bdM)!!.paramAny("browserDialer", "browser_dialer"))!!.trim { it <= ' ' })!!.lowercase(java.util.Locale.ROOT))
                        if ((!((bdPoolV)!!.isEmpty()) && !((bdPoolV)!!.equals("0")) && !((bdPoolV)!!.equals("false")))) bdMember = true
                    }
                }
                if (((o)!!.chainMembers != null)) {
                    __loopBdChainMembers@ for (bdM in ((o)!!.chainMembers)!!) {
                        if (bdM == null) continue@__loopBdChainMembers
                        var bdChainV: String = ((((bdM)!!.paramAny("browserDialer", "browser_dialer"))!!.trim { it <= ' ' })!!.lowercase(java.util.Locale.ROOT))
                        if ((!((bdChainV)!!.isEmpty()) && !((bdChainV)!!.equals("0")) && !((bdChainV)!!.equals("false")))) bdMember = true
                    }
                }
                if (bdMember) {
                    return "NR:browser-dialer-unsupported"
                }
                bdPort = AetherEngine.allocateSessionPort(java.util.HashSet<Int?>(java.util.Arrays.asList((o)!!.socksPort, (o)!!.httpPort, (o)!!.lanSocksPort, (o)!!.lanHttpPort, (o)!!.engineSocksPort)))
                if ((bdPort == 0)) {
                    return "NR:browser-dialer-port-unavailable"
                }
            }
            if (!bdWanted) {
                // A pool/chain member asking for the browser
                // dialer while the main profile does not is
                // the same unservable case: fail explicitly
                // instead of dialing that member without it.
                // (o)!!.pool here holds only actual members.
                var bdOnlyMember: Boolean = false
                var bdScan295: MutableList<Profile?> = ArrayList<Profile?>()
                if (((o)!!.chainProfile != null)) (bdScan295)!!.add((o)!!.chainProfile)
                if (((o)!!.pool != null)) (bdScan295)!!.addAll((o)!!.pool!!)
                if (((o)!!.chainMembers != null)) (bdScan295)!!.addAll((o)!!.chainMembers!!)
                __loopBdOnly@ for (bdM in bdScan295) {
                    if (bdM == null) continue@__loopBdOnly
                    var bdOnlyV: String = ((((bdM)!!.paramAny("browserDialer", "browser_dialer"))!!.trim { it <= ' ' })!!.lowercase(java.util.Locale.ROOT))
                    if ((!((bdOnlyV)!!.isEmpty()) && !((bdOnlyV)!!.equals("0")) && !((bdOnlyV)!!.equals("false")))) bdOnlyMember = true
                }
                if (bdOnlyMember) {
                    return "NR:browser-dialer-unsupported"
                }
            }
            if (!(claimResources(gen))) {
                return "cancelled"
            }
            var hevMode: Boolean = ((o)!!.hevTun && !((o)!!.proxyOnly) && tunFd > 0)
            if (hevMode && !HevTun.available((getApplicationInfo())!!.nativeLibraryDir)) {
                return "NR:hev-tun-unavailable"
            }
            try {
                // BrowserDialer API takes a dialer address, not
                // the config JSON (v2.95): feeding the whole
                // config left a dead dialer for WS/XHTTP until
                // process death. Wanted: point the core at the
                // loopback dialer port BEFORE startLoop; not
                // wanted: clear any stale dialer as before.
                if (bdWanted) {
                    browserDialerActive = true
                    Libv2ray.reconcileBrowserDialer("127.0.0.1:" + bdPort)
                } else {
                    Libv2ray.reconcileBrowserDialer("")
                }
            } catch (bdErr: Throwable) {
                if (bdWanted) {
                    browserDialerActive = false
                    return "NR:browser-dialer-start-failed"
                }
            }
            if (MitmCertStore.configNeedsMaterializedKey(config)) {
                try {
                    MitmCertStore.materializeKeyForCore(getFilesDir())
                } catch (e: Throwable) {
                    logRaw("mitm key materialize failed: " + e.message)
                    return "NR:" + getString(R.string.mitm_cert_missing) + " (" + e.message + ")"
                }
            }
            (core)!!.startLoop(config, (if (hevMode) 0 else tunFd))
            if (bdWanted) {
                // Dialer page engine starts after the core (the
                // core serves the page on bdPort).
                BrowserDialer.onFailure = { reason ->
                    logRaw("browser dialer failure: " + reason)
                }
                if (!BrowserDialer.start(this, bdPort)) {
                    browserDialerActive = false
                    // Finding 28: stop unconditionally; a late
                    // posted start must not leak a WebView.
                    BrowserDialer.stop()
                    try { Libv2ray.reconcileBrowserDialer("") } catch (ignored: Throwable) {}
                    return "NR:browser-dialer-start-failed"
                }
                logRaw("browser dialer started (" + bd295 + " via WebView engine, 127.0.0.1:" + bdPort + ")")
            }
            if ((gen != (generation)!!.`get`())) {
                stopCoreOnlyOwned(gen)
                return "cancelled"
            }
            if (hevMode) {
                // Hev TUN (vc32800): TUN fd -> hev -> authenticated
                // loopback SOCKS (TCP+UDP). Config file is private
                // (contains the session loopback password).
                try {
                    var hevDir: java.io.File = java.io.File(getFilesDir(), "hev")
                    (hevDir)!!.mkdirs()
                    var hevCfg: java.io.File = java.io.File(hevDir, "hev.yml")
                    var yaml: String = HevTun.configYaml((o)!!.mtu, (o)!!.tunAddrV4, (o)!!.socksPort, (o)!!.loopbackUser, (o)!!.loopbackPass, (o)!!.hevLogLevel, (o)!!.hevTcpTimeoutSec, (o)!!.hevUdpTimeoutSec)
                    writeOwnerOnly(hevCfg, yaml)
                    if (!HevTun.start((hevCfg)!!.absolutePath, tunFd)) {
                        return "NR:hev-tun-start-failed"
                    }
                    hevActive = true
                    logRaw("hev TUN started (hev-socks5-tunnel " + HevTun.VERSION + ")")
                } catch (hevErr: Throwable) {
                    return "NR:hev-tun-start-failed"
                }
                if ((gen != (generation)!!.`get`())) {
                    stopCoreOnlyOwned(gen)
                    return "cancelled"
                }
            }
            // NOT running/connected yet: only after the probe through
            // the tunnel succeeds (false-connected bug fix).
            // Duration is the user session, not each recovery
            // attempt (audit v2.48): explicit start zeroes it in
            // startProfile; recovery keeps the original start.
            if ((startedAt == (0).toLong())) {
                startedAt = System.currentTimeMillis()
                startedElapsedMs = android.os.SystemClock.elapsedRealtime()
            }
            // Session totals survive auto-reconnect/health restart:
            // zeroing them here made upload/download visibly drop
            // to 0 mid-transfer. Explicit start/stop still zero.
            exitIp = ""
            exitCountry = ""
            exitCity = ""
            // Probe before claiming CONNECTED (audit fix).
            stage = "probe"
            currentStage = stage
            log("log_stage_probe", java.lang.String.valueOf((o)!!.socksPort))
            // fix2 defect 6: MITM/Serverless need real bounded
            // data-plane proof before Connected in every mode
            // (TUN or proxy-only); a live listener/TUN alone is
            // not proof. MITM probe TLS trusts only the personal
            // CA (mitmProbeFactory); Serverless probes through
            // the core SOCKS inbound like any other profile.
            var dataPlaneProof: Boolean =
                (p)!!.isCustomKind("serverless")
                    || (p)!!.isCustomKind("mitm")
                    || Profile.profileIsMitm306(p)
            var needProbe: Boolean = Health.probeRequired((p)!!.pingApplicable(), (o)!!.proxyOnly, dataPlaneProof)
            // No overall probe cap (v2.46): a slow-but-healthy
            // config keeps probing (each attempt bounded) until
            // traffic answers, the user cancels (generation), or
            // the engine/core demonstrably died (engine process
            // gone, or loopback SOCKS listener absent across
            // consecutive checks after a full probe round).
            var probeMs: Long = Health.PING_UNKNOWN
            // fix2 defect 6: Serverless+TUN probing stays
            // bounded by probeDeadlineMs below, but an
            // inconclusive result no longer proceeds to
            // Connected on listener/TUN alone. After 3 rounds
            // it is logged inconclusive-so-far and probing
            // continues within the bound (frag/oob warm-up);
            // only a real probe answer claims Connected, else
            // the attempt fails explicitly as unverified.
            var serverlessProbeInconclusive: Boolean = false
            if (needProbe) {
                var listenerMisses: Int = 0
                var listenerMissSinceMs: Long = 0L
                var probeRounds: Int = 0
                // Engine profiles: no total post-TUN probe
                // deadline (fix2/th); non-engine keeps 90s.
                var probeDeadlineMs: Long = System.currentTimeMillis() + 20000L
                __loop12@ while ((gen == (generation)!!.`get`())) {
                    // Escalating rounds (v2.91): first round short
                    // so ready-mid-round retries at once (<1s
                    // normal connect); slow-healthy keeps full
                    // later budget; Serverless bounded ~4.5s.
                    var round: Int = probeRounds++
                    probeMs = probeThroughTunnel((o)!!.socksPort, Health.probeRoundTimeoutMs(round, (p)!!.isCustomKind("serverless")), gen)
                    if ((probeMs >= (0).toLong())) {
                        // Real data-plane proof: any earlier
                        // inconclusive rounds are superseded.
                        serverlessProbeInconclusive = false
                        break@__loop12
                    }
                    if ((gen != (generation)!!.`get`())) {
                        break@__loop12
                    }
                    if (((((p)!!.isCustomKind("serverless") && !((o)!!.proxyOnly)) && (tun != null)) && (probeRounds >= 3))) {
                        // fix2 defect 6: inconclusive-so-far is
                        // logged once and probing continues to
                        // the bounded deadline; it never breaks
                        // into Connected. Listener absence is
                        // handled by the listenerMisses check.
                        if (socksListening((o)!!.socksPort)
                                && !serverlessProbeInconclusive) {
                            serverlessProbeInconclusive = true
                            logRaw((("serverless probe inconclusive after " + probeRounds) + " rounds; TUN+core up, still probing"))
                            // Inconclusive stays unknown (audit
                            // v3.04): never a fake 0ms/probe_ok.
                            probeMs = Health.PING_UNKNOWN
                        }
                    }
                    if (System.currentTimeMillis() > probeDeadlineMs) {
                        probeMs = Health.PING_FAILED
                        break@__loop12
                    }
                    if ((aetherActive && !aetherStopPending && !((aetherEngine)!!.isRunning()))) {
                        stopAetherConfirmed()
                        probeMs = Health.PING_FAILED
                        break@__loop12
                    }
                    if ((hysteria1Active && !(hysteria1Engine.isRunning()))) {
                        probeMs = Health.PING_FAILED
                        break@__loop12
                    }
                    if (socksListening((o)!!.socksPort)) {
                        listenerMisses = 0
                        listenerMissSinceMs = 0L
                    } else {
                        // Core may need seconds to bind after
                        // start; 3 fast probe rounds (~2s on
                        // phone) killed healthy connects.
                        // Only a listener absent continuously
                        // for 20s is a dead core.
                        if (listenerMissSinceMs == 0L) listenerMissSinceMs = System.currentTimeMillis()
                        listenerMisses++
                        if (System.currentTimeMillis() - listenerMissSinceMs >= 20000L) {
                            logRaw("probe: SOCKS listener absent 20s on " + (o)!!.socksPort)
                            probeMs = Health.PING_FAILED
                            break@__loop12
                        }
                    }
                    try {
                        // fix2 defect 15: escalating backoff
                        // with jitter, capped by the finite
                        // probe deadline when there is one
                        // (Aether keeps its no-total-cap wait).
                        var backoffMs: Long = Health.probeBackoffMs(
                            round,
                            java.util.concurrent.ThreadLocalRandom
                                .current().nextLong(0L, 401L))
                        if (probeDeadlineMs != Long.MAX_VALUE) {
                            backoffMs = Math.min(backoffMs,
                                Math.max(0L, probeDeadlineMs
                                    - System.currentTimeMillis()))
                        }
                        if (backoffMs > 0L) Thread.sleep(backoffMs)
                    } catch (ie: InterruptedException) {
                        (Thread.currentThread())!!.interrupt()
                        probeMs = Health.PING_FAILED
                        break@__loop12
                    }
                }
            }
            if ((gen != (generation)!!.`get`())) {
                stopCoreOnlyOwned(gen)
                return "cancelled"
            }
            // PattNG reference: ordinary configs are Connected when
            // the core/TUN are up; the traffic probe is a ping/
            // diagnostic, never a gate that tears down a working
            // tunnel because one HTTPS probe was slow/blocked.
            if ((needProbe && (probeMs < (0).toLong()))) {
                // R3-38: name the exact cause (real SOCKS
                // greeting, R3-18) instead of one generic
                // probe-failed label; no budget label exists.
                var greeting38 = socksListening((o)!!.socksPort)
                var cause38 = when {
                    aetherActive && !((aetherEngine)!!.isRunning()) -> "engine-dead"
                    AetherEngine.portFree((o)!!.socksPort) -> "listener-absent"
                    !greeting38 -> "listener-no-greeting"
                    else -> "data-plane-no-answer"
                }
                logRaw("probe failed cause=" + cause38 + " stage=" + stage +
                    " port=" + (o)!!.socksPort +
                    (if (serverlessProbeInconclusive) " (serverless data-plane unverified)"
                     else if (dataPlaneProof) " (data-plane unverified)" else ""))
                logRaw("probe inconclusive; keeping tunnel (diagnostic only)")
                probeMs = Health.PING_UNKNOWN
            }
            if (probeMs >= 0L) {
                log("log_stage_probe_ok", java.lang.String.valueOf(probeMs))
            }
            // Probe result is a ping only when ping applies and
            // a real probe answered; otherwise unknown, never
            // a relabelled inconclusive value.
            activePingMs = (if ((probeMs >= (0).toLong())
                    && (p)!!.pingApplicable()) probeMs
                else Health.PING_UNKNOWN)
            // Psiphon Connected only with measured exit in the
            // selected country (owner/QA v2.85): verify BEFORE
            // publishing Connected; unknown/mismatch fails this
            // attempt so recovery reconnects, never Connected.
            var expectedRegionAny: String? =
                Health.expectedRegionForCheck(
                    "", expectedExitRegion)
            if (!((expectedRegionAny)!!.isEmpty())) {
                stage = "exit-region"
                currentStage = stage
                var regionOk: Boolean = false
                var mismatchStreak: Int = 0
                var clearPsiphonAfterStop304: Boolean = false
                var attempt____loop13: Int = 0
                __loop13@ while (((attempt____loop13 < 6) && (gen == (generation)!!.`get`()))) {
                    var info: ExitInfo.Result? = measureExit((o)!!.socksPort)
                    if ((((info != null) && (info)!!.hasIp()) && !(((info)!!.countryCode ?: "").isEmpty()))) {
                        if ((expectedRegionAny)!!.equals(((info)!!.countryCode ?: "").trim { it <= ' ' }, true)) {
                            exitIp = (info)!!.ip
                            exitCountry = (info)!!.country
                            exitCity = (info)!!.city
                            regionOk = true
                        } else {
                            logRaw(((("exit region mismatch selected=" + expectedRegionAny) + " measured=") + (info)!!.country))
                        if ((++mismatchStreak) >= 3) {
                            // Clear only AFTER the engine stops
                            // (audit v3.04): deleting its data
                            // dir under a running engine races it.
                            clearPsiphonAfterStop304 = true
                            break@__loop13
                        }
                        try { Thread.sleep(700L) } catch (ie: InterruptedException) { (Thread.currentThread())!!.interrupt(); break@__loop13 }
                        attempt____loop13++; continue@__loop13
                        }
                        break@__loop13
                    }
                    logRaw((((("exit region unverified selected=" + expectedRegionAny) + " measured=unknown attempt=") + ((attempt____loop13 + 1))) + "/4"))
                    if ((attempt____loop13 < 3)) {
                        try {
                            Thread.sleep((500).toLong())
                        } catch (ie: InterruptedException) {
                            (Thread.currentThread())!!.interrupt()
                            break@__loop13
                        }
                    }
                    attempt____loop13++
                }
                if ((gen != (generation)!!.`get`())) {
                    stopCoreOnlyOwned(gen)
                    return "cancelled"
                }
                if (!(regionOk)) {
                    // Row 85: any confirmed mismatch clears stale
                    // Psiphon state after stop, not only a 3-streak,
                    // so the retry cannot repeat the wrong exit.
                    if (((clearPsiphonAfterStop304 || (mismatchStreak > 0)))
                            ) {
                        stopCoreOnlyOwned(gen)
                        clearPsiphonAfterStop(gen)
                    }
                    return getString(R.string.log_stage_error, stage, ("exit region not verified: " + expectedRegionAny))
                }
            }
            if (!(Health.canClaimConnected(true, (tun != null), (o)!!.proxyOnly, true))) { // probe diagnostic only (PattNG)
                // R3-38: same cause differentiation in the
                // user-facing message.
                var greeting38b = socksListening((o)!!.socksPort)
                var cause38b = when {
                    aetherActive && !((aetherEngine)!!.isRunning()) -> "engine-dead"
                    AetherEngine.portFree((o)!!.socksPort) -> "listener-absent"
                    !greeting38b -> "listener-no-greeting"
                    else -> "data-plane-no-answer"
                }
                logRaw("probe failed cause=" + cause38b + " stage=" + stage +
                    " port=" + (o)!!.socksPort)
                return getString(R.string.log_probe_failed_detail,
                    java.lang.String.valueOf((o)!!.socksPort)) + " (" + cause38b + ")" +
                    (if (serverlessProbeInconclusive) " (serverless data-plane unverified)"
                     else if (dataPlaneProof) " (data-plane unverified)" else "")
            }
            synchronized((lifecycleLock)!!) {
                if ((gen != (generation)!!.`get`())) {
                } else {
                    // handled below outside the lock
                    running = true
                    statusCode = ST_CONNECTED
                    statusArg = ""
                    persistWasConnected(true, activeId)
                    syncFetchGate()
                    Updater.sessionSocksPort = (o)!!.socksPort
                    Updater.sessionSocksUser = sessionLoopbackUser
                    Updater.sessionSocksPass = sessionLoopbackPass
                    Updater.noteFetchGateChanged()
                }
            }
            if (((gen != (generation)!!.`get`()) || !(running))) {
                stopCoreOnlyOwned(gen)
                return "cancelled"
            }
            logRaw((((("connect time " + ((System.currentTimeMillis() - connectAttemptStartMs))) + " ms (probe ") + ((if ((probeMs >= (0).toLong())) (java.lang.String.valueOf(probeMs) + " ms") else "n/a"))) + ")"))
            // Stop landing in the publish window must not resurrect
            // the VPN (audit v2.23 race): stopAll bumps generation,
            // so re-check after publishing and tear down if stale.
            if ((gen != (generation)!!.`get`())) {
                stopCoreOnlyOwned(gen)
                return "cancelled"
            }
            watchNetwork()
            log("log_connected", (p)!!.name)
            updateNotification()
            refreshSurfaces()
            startStats(gen)
            // Exit-IP auto-check toggle (v2.56): off means no
            // third-party trace/ipapi call on connect; the Home
            // row stays and a manual tap still checks.
            if (((store)!!.getBool("exitIpAuto", false) || !((expectedExitRegion)!!.isEmpty()))) {
                fetchExitIp((o)!!.socksPort, (p)!!.copy(), (profileById((p)!!.id) != null))
            }
            return null
        } catch (e: Throwable) {
            // Native core/engine failures surface as Error
            // (UnsatisfiedLinkError etc.), not Exception: catching
            // only Exception killed the recovery thread and left
            // the UI stuck on Connecting.
            var msg: String? = (if (((e)!!.message == null)) ((e)!!.javaClass)!!.getSimpleName() else (e)!!.message)
            log("log_stage_failed", stage, Health.redact(msg))
            var fatal: Boolean = (((e is Error) || (e is IllegalArgumentException)) || (msg)!!.contains("manual endpoint scan"))
            // R3-39: internal config errors map to localized
            // user messages; technical text stays in the log.
            return (((if (fatal) "NR:" else "")) +
                if (e is IllegalArgumentException) userMessage(e)
                else getString(R.string.log_stage_error, stage, Health.redact(msg)))
        }
    }
    /** Apply per-app rules to the TUN builder. Returns an explicit
         *  error string when the selection cannot be applied (never a
         *  silent fall-back to all-apps), or null on success. */
    private fun applyPerApp(b: Builder?, perApp: Routing.PerApp?): String? {
        try {
            var mode: String? = Routing.normalizePerAppMode((perApp)!!.mode)
            var candidates: MutableList<String?>? = Routing.perAppCandidates(perApp, getPackageName())
            if ((Routing.PER_APP_ALLOW)!!.equals(mode)) {
                var applied: Int = 0
                var missing: MutableList<String?>? = ArrayList<String?>()
                __loop14@ for (pkg in (candidates)!!) {
                    try {
                        (b)!!.addAllowedApplication((pkg)!!)
                        applied++
                    } catch (e: PackageManager.NameNotFoundException) {
                        // Deleted app: skip it with a visible warning;
                        // the remaining selected apps still apply.
                        // Only zero applied is a hard error (that
                        // would silently mean all-apps or no-apps).
                        (missing)!!.add(pkg)
                        log("log_perapp_failed", pkg)
                    }
                }
                if ((applied == 0)) {
                    return getString(R.string.perapp_empty_allow)
                }
                if (!((missing)!!.isEmpty())) {
                    // A selected app that is gone (deleted/renamed)
                    // would silently go direct in allow mode while
                    // Connected is claimed (audit v2.32): fail
                    // explicitly with the package name.
                    logRaw(("per-app allow missing: " + missing))
                    return ((java.lang.String.valueOf(getString(R.string.perapp_empty_allow)) + ": ") + (missing)!!.`get`(0))
                }
                log("log_perapp_applied", "allow", java.lang.String.valueOf(applied))
                return null
            }
            try {
                (b)!!.addDisallowedApplication((getPackageName())!!)
            } catch (ignored: PackageManager.NameNotFoundException) {
            }
            if ((!((Routing.PER_APP_DISALLOW)!!.equals(mode)) && !((Routing.PER_APP_OFF)!!.equals(mode)))) {
                return ((java.lang.String.valueOf(getString(R.string.perapp_empty_allow)) + ": invalid mode ") + (perApp)!!.mode)
            }
            if ((Routing.PER_APP_DISALLOW)!!.equals(mode)) {
                var applied: Int = 0
                var missing: MutableList<String?>? = ArrayList<String?>()
                __loop15@ for (pkg in (candidates)!!) {
                    try {
                        (b)!!.addDisallowedApplication((pkg)!!)
                        applied++
                    } catch (e: PackageManager.NameNotFoundException) {
                        (missing)!!.add(pkg)
                        log("log_perapp_failed", pkg)
                    }
                }
                if (!((missing)!!.isEmpty())) {
                    logRaw(((((("per-app bypass partial: " + applied) + "/") + (candidates)!!.size) + " applied, missing ") + missing))
                }
                log("log_perapp_applied", "bypass", java.lang.String.valueOf(applied))
            }
            return null
        } catch (e: Throwable) {
            log("log_perapp_failed", java.lang.String.valueOf((e)!!.message))
            return getString(R.string.perapp_empty_allow)
        }
    }
    /** Loopback SOCKS listener presence: distinguishes a dead
         *  core (listener gone = engine error, fail) from a slow
         *  healthy tunnel (listener up, probe retrying, no cap). */
    /** Real probe via core SOCKS inbound; returns ms or -1. */
    /** Generation-cancelled probe: a stop/newer start between
         *  attempts aborts at once instead of probing the next
         *  session's SOCKS and crediting the old session. */
    // Race every probe host at once (owner: fastest connect):
    // sequential tries paid a full per-host timeout whenever
    // the first host was blocked. First 2xx/3xx wins; losers
    // are abandoned inside their own bounded timeout. The
    // winner's own duration is the reported ping.
    private @Volatile var storedAtConnect: Boolean = false
    private fun startHealthMonitor(p: Profile?, gen: Int) {
        storedAtConnect = (profileById((p)!!.id) != null)
        // MITM/Serverless: ping is N/A, but they still need a
        // death watchdog — previously this returned at once and
        // a dead core showed fake Connected forever (v2.44A).
        val watchdogOnly: Boolean = !((p)!!.pingApplicable())
        // Monitor always lives for the session and re-reads
        // settings every tick: enabling autoReconnect or
        // changing the interval mid-session takes effect
        // without reconnecting (audit v2.33).
        // Lifecycle: a monitor from an older generation must not linger
        // (it would probe a dead/new tunnel and fight recovery).
        if ((((healthThread != null) && (healthThread)!!.isAlive()) && (healthThread != Thread.currentThread()))) {
            (healthThread)!!.interrupt()
        }
        val self: Array<Thread?>? = arrayOfNulls<Thread>(1)
        healthThread = Thread({ run __lam16@{
            var failures: Int = 0
            // fix2 defect 16: independent deadline from the
            // first failure/inconclusive verdict.
            var firstFailureAtMs: Long = 0L
            var inconclusive: Int = 0
            var regionMismatchTicks: Int = 0
            var socksFailures: Int = 0
            __loop17@ while (((running && (gen == (generation)!!.`get`())) && (healthThread == Thread.currentThread()))) {
                var st0: Store? = Store(this@IcyVpnService)
                var intervalSec: Int = (st0)!!.getInt("healthIntervalSec", 60)
                // fix2 defect 16: capped cadence (max 300s,
                // 15s after any failure/inconclusive), never
                // the old up-to-3600s Connected-with-dead-plane.
                var healthIntervalSec: Int = Health.healthIntervalSec(
                    intervalSec, watchdogOnly,
                    failures + inconclusive)
                // Sleep in slices so a settings change is seen
                // promptly instead of after the old interval.
                var slept: Long = (0).toLong()
                var engineDead: Boolean = false
                __loop18@ while ((slept < (healthIntervalSec * 1000L)
                        && !networkChanged5)) {
                    try {
                        Thread.sleep(5000L)
                    } catch (e: InterruptedException) {
                        // fix2 defect 20: an interrupted current
                        // monitor must not leave TUN/core running
                        // unmonitored. A superseded monitor
                        // (newer thread/generation) just exits.
                        if (running && gen == (generation)!!.`get`()
                                && healthThread
                                    == Thread.currentThread()) {
                            healthMonitorDied(gen,
                                "health monitor interrupted")
                        }
                        return@__lam16
                    }
                    slept = (slept + 5000L)
                    if (((!(running) || (gen != (generation)!!.`get`())) || (healthThread != Thread.currentThread()))) {
                        return@__lam16
                    }
                    // 5s slice (v2.79): keep Psiphon child tree
                    // fresh (respawned child never orphaned) and
                    // detect engine death promptly instead of
                    // fake-Connected until the next health tick.
                    try {
                        // Keep update-reconnect freshness
                        // alive for long sessions (batch5-15).
                        try {
                            var now5: Long =
                                System.currentTimeMillis()
                            if (now5 - lastWasRefreshMs
                                    >= 600000L) {
                                lastWasRefreshMs = now5
                                var st5 = Store(
                                    this@IcyVpnService)
                                if (st5.getBool(
                                        "wasConnected", false)) {
                                    st5.setLong(
                                        "wasConnectedAtMs", now5)
                                }
                            }
                        } catch (ignored: Throwable) {
                        }
                        // Plain Xray death watchdog (batch5-18).
                        try {
                            var c5: CoreController? = core
                            if (running && statusCode == ST_CONNECTED
                                && c5 != null && !(c5)!!.getIsRunning()
                                && (!aetherActive || aetherStopPending) && !hysteria1Active) {
                                engineDead = true
                                break@__loop18
                            }
                        } catch (ignored: Throwable) {
                        }
                        if (hysteria1Active && !(hysteria1Engine.isRunning())) {
                            engineDead = true
                            break@__loop18
                        }
                        if (aetherStopPending) {
                            // fix7 S2: retry teardown on the
                            // health/watchdog slice until
                            // death is confirmed; a pending
                            // zombie is not this session's
                            // engine, so no engineDead verdict
                            // and no clean claim while pending.
                            stopAetherConfirmed(quiet = true)
                        } else if (aetherActive) {
                            (aetherEngine)!!.refreshTreeSnapshot()
                            if (!((aetherEngine)!!.isRunning())) {
                                engineDead = true
                                break@__loop18
                            }
                        }
                        // Finding 3 watchdog: every data-plane
                        // component, not only core/Tor/Aether.
                        if (hevActive && !HevTun.isRunning()) {
                            engineDead = true; break@__loop18
                        }
                        if (browserDialerActive &&
                                BrowserDialer.activePort <= 0) {
                            engineDead = true; break@__loop18
                        }
                        var gw5 = engineGateway
                        if (gw5 != null && !gw5.isAlive()) {
                            engineDead = true; break@__loop18
                        }
                    } catch (ignored: Throwable) {
                    }
                }
                if (networkChanged5) {
                    networkChanged5 = false
                    logRaw("network changed: probing now")
                }
                if (engineDead) {
                    logRaw("watchdog: engine process died")
                    failures = 5
                }
                // fix7 N-a: a DEAD verdict deferred during
                // a scan is consumed here, after the scan
                // ended, seeding failures=5 so recovery
                // starts promptly instead of diluting into
                // ~5 more probe intervals.
                var deferredDeadNow: Boolean =
                    consumeDeferredDead(gen)
                if (deferredDeadNow) {
                    logRaw("network DEAD verdict deferred for scan: starting recovery")
                    failures = 5
                }
                if (((!(running) || (gen != (generation)!!.`get`())) || (healthThread != Thread.currentThread()))) {
                    return@__lam16
                }
                // Keep the engine child tree current (v2.78):
                // a Psiphon child spawned after connect is then
                // still killed with the tree, never orphaned.
                try {
                    var ae: AetherEngine? = aetherEngine
                    if (((ae != null) && aetherActive)) {
                        (ae)!!.refreshTreeSnapshot()
                    }
                } catch (ignored: Throwable) {
                }
                if (deferredDeadNow || engineDead) {
                } else if (watchdogOnly) {
                    // fall through to restart path below
                    var coreRunning: Boolean = false
                    try {
                        var c: CoreController? = core
                        coreRunning = ((c != null) && (c)!!.getIsRunning())
                    } catch (ignored: Throwable) {
                        coreRunning = false
                    }
                    var socksReachable: Boolean = false
                    if (coreRunning) {
                        val sock: java.net.Socket? = java.net.Socket()
                        try {
                            var __ex19: Throwable? = null
                            try {
                                (sock)!!.connect(InetSocketAddress("127.0.0.1", sessionSocksPort), 1500)
                                socksReachable = true
                            } catch (__t: Throwable) { __ex19 = __t; throw __t } finally {
                                try { sock?.close() } catch (__ce: Throwable) { if (__ex19 == null) throw __ce else __ex19!!.addSuppressed(__ce) }
                            }
                        } catch (ignored: Exception) {
                        }
                    }
                    socksFailures = (if (socksReachable) 0 else (socksFailures + 1))
                    var autoReconnect: Boolean = Store(this@IcyVpnService).getBool("autoReconnect", true)
                    var act: Health.WatchdogAction? = Health.watchdogAction(coreRunning, socksReachable, socksFailures, autoReconnect)
                    if ((act == Health.WatchdogAction.NONE)) {
                        continue@__loop17
                    }
                    logRaw(((("watchdog: coreRunning=" + coreRunning) + " socksReachable=") + socksReachable))
                    if ((act == Health.WatchdogAction.STOP_ERROR)) {
                        running = false
                        statusCode = ST_ERROR
                        statusArg = getString(R.string.log_connection_error, "core stopped")
                        if (!(stopAllIfCurrent(gen))) {
                            return@__lam16
                        }
                        stopForeground(true)
                        stopSelf()
                        refreshSurfaces()
                        return@__lam16
                    }
                    failures = 5
                } else {
                    // shared restart path below
                    // healthInterval<=0 never disables probing:
                    // interval above already falls back to 60s,
                    // so a dead tunnel cannot stay fake-Connected.
                    var socksPort: Int = sessionSocksPort
                    var bytesBeforeProbe: Long = totalBytesForHealth()
                    var speedBefore: Long = totalSpeedNow()
                    var probeOk: Boolean = (probeThroughTunnel(socksPort, 15000, gen) >= (0).toLong())
                    // Verdict, not raw byte dependence (v2.44A):
                    // byte advance proves alive; stale stats or
                    // a saturated link make a failed probe
                    // inconclusive (capped, so a dead tunnel
                    // still restarts) instead of cutting a
                    // working transfer on frozen counters.
                    var verdict: Health.ProbeVerdict? = Health.healthProbeVerdict(probeOk, (totalBytesForHealth() - bytesBeforeProbe), statsAgeMs(), Math.max(speedBefore, totalSpeedNow()))
                    if ((verdict == Health.ProbeVerdict.ALIVE)) {
                        failures = 0
                        firstFailureAtMs = 0L
                        inconclusive = 0
                        // Item 31: the tunnel really survived
                        // the network loss/switch (probe just
                        // proved it), so the Connecting shown
                        // on loss returns to Connected.
                        if (networkLossConnecting31
                                && gen == (generation)!!.`get`()
                                && running) {
                            networkLossConnecting31 = false
                            statusCode = ST_CONNECTED
                            statusArg = ""
                            syncFetchGate()
                            updateNotification()
                            refreshSurfaces()
                        }
                        // Selected-country periodic recheck:
                        // exit can drift after connect; two
                        // confirmed mismatches restart, unknown
                        // never kills a working session.
                        // fix2 defect 17: Tor selection is
                        // rechecked too, not only Psiphon.
                        var expRegion: String? =
                            Health.expectedRegionForCheck(
                                "",
                                expectedExitRegion)
                        var torRegionCheck: Boolean = false
                        if ((expRegion != null) && !(expRegion.isEmpty())) {
                            var info: ExitInfo.Result? = measureExit(socksPort)
                            if ((info != null) && (info.hasIp()) && !((info.countryCode ?: "").isEmpty())) {
                                if (expRegion.equals((info.countryCode ?: "").trim(), true)) {
                                    regionMismatchTicks = 0
                                } else if ((++regionMismatchTicks) >= 2) {
                                    logRaw("exit region drift selected=" + expRegion + " measured=" + info.country)
                                    regionMismatchTicks = 0
                                    // Shared mismatch handler stops
                                    // engine; stale Psiphon state is
                                    // cleared only for Psiphon, never
                                    // for a Tor exit drift.
                                    handlePsiphonRegionMismatch(gen, p, storedAtConnect, Store(this@IcyVpnService).getBool("autoReconnect", true), !torRegionCheck)
                                    return@__lam16
                                } else {
                                    continue@__loop17
                                }
                            } else {
                                continue@__loop17
                            }
                            if (failures < 5) continue@__loop17
                        } else {
                            continue@__loop17
                        }
                    }
                    if ((verdict == Health.ProbeVerdict.INCONCLUSIVE)) {
                        inconclusive++
                        if (firstFailureAtMs == 0L) {
                            firstFailureAtMs =
                                System.currentTimeMillis()
                        }
                        // fix2 defect 16: inconclusive verdicts
                        // share the first-failure deadline; they
                        // cannot stretch Connected for hours.
                        if ((inconclusive < 6)
                                && !Health.healthFailureDeadlineExceeded(
                                    firstFailureAtMs,
                                    System.currentTimeMillis(), 1)) {
                            continue@__loop17
                        }
                    }
                    if (true) { failures = 0; firstFailureAtMs = 0L; inconclusive = 0; continue@__loop17 } // engine probe diagnostic only, never flap (PattNG)
                    inconclusive = 0
                    if (firstFailureAtMs == 0L) {
                        firstFailureAtMs =
                            System.currentTimeMillis()
                    }
                    failures++
                    log("log_health_failed", java.lang.String.valueOf(failures))
                    if (Health.healthFailureDeadlineExceeded(
                            firstFailureAtMs,
                            System.currentTimeMillis(), failures)
                            && failures < 5) {
                        logRaw("health failure deadline exceeded; restarting")
                        failures = 5
                    }
                }
                if ((failures >= 5)) {
                    // Explicit autoReconnect opt-out: stop with a
                    // clear error instead of fake Connected
                    // (audit v2.62, same policy as watchdog).
                    if (!(Store(this@IcyVpnService).getBool("autoReconnect", true))) {
                        if (((gen != (generation)!!.`get`()) || !(running))) {
                            return@__lam16
                        }
                        running = false
                        statusCode = ST_ERROR
                        statusArg = getString(R.string.log_connection_error, "health check failed")
                        if (!(stopAllIfCurrent(gen))) {
                            return@__lam16
                        }
                        stopForeground(true)
                        stopSelf()
                        refreshSurfaces()
                        return@__lam16
                    }
                    // Re-validate AFTER the probe: the user may have
                    // stopped and connected another profile (or a
                    // scan started) while the probe was in flight.
                    var act: Health.HealthAction? = Health.healthAction(((gen == (generation)!!.`get`()) && (healthThread == Thread.currentThread())), running, failures, (AetherEngine.SCAN_ACTIVE)!!.`get`())
                    if ((act == Health.HealthAction.NONE)) {
                        return@__lam16
                    }
                    if ((act == Health.HealthAction.WAIT_SCAN)) {
                        failures = 2
                        // stay alive, claim not consumed
                        continue@__loop17
                    }
                    if (!(claimAutoRestart())) {
                        // Another restart in flight: wait, never
                        // auto-disconnect (owner).
                        failures = 2
                        continue@__loop17
                    }
                    // Honest status during flap backoff (v2.80):
                    // TUN is held and traffic blackholes; showing
                    // Connected for up to 5 min was fake.
                    statusCode = ST_CONNECTING
                    syncFetchGate()
                    updateNotification()
                    if (!(sleepFlapBackoff(gen))) {
                        autoRestartInFlight = false
                        return@__lam16
                    }
                    if ((AetherEngine.SCAN_ACTIVE)!!.`get`()) {
                        autoRestartInFlight = false
                        failures = 2
                        continue@__loop17
                    }
                    // Deleted/edited profile must not be revived
                    // from the captured object (audit v2.38): only
                    // reconnect the stored current version; a
                    // profile that was never stored (explicit
                    // link) keeps its captured object.
                    var fresh: Profile? = profileById((p)!!.id)
                    if (((fresh == null) && storedAtConnect)) {
                        autoRestartInFlight = false
                        running = false
                        statusCode = ST_ERROR
                        statusArg = getString(R.string.log_invalid_config)
                        if (!(stopAllIfCurrent(gen))) {
                            return@__lam16
                        }
                        stopForeground(true)
                        stopSelf()
                        refreshSurfaces()
                        return@__lam16
                    }
                    // Stop/newer start during the checks above must
                    // not be overridden by a health reconnect
                    // (start-after-stop).
                    if (((gen != (generation)!!.`get`()) || !(running))) {
                        autoRestartInFlight = false
                        return@__lam16
                    }
                    // Hand over to the recovery loop with a fresh generation.
                    val newGen: Int = (generation)!!.incrementAndGet()
                    generationSnapshot = newGen
                    runRecovery((if ((fresh != null)) fresh else p), newGen, true)
                    return@__lam16
                }
            }
        } })
        (self)!![0] = healthThread
        // fix2 defect 20: health thread death tears the session
        // down fail-closed (TUN/core/engine), never leaves it
        // running unmonitored with only an error label. A stale
        // monitor dying after a newer monitor took over is
        // ignored; a monitor that handed over to recovery and
        // died before the new monitor started still owns
        // healthThread, so its death tears down the current gen.
        (healthThread)!!.setUncaughtExceptionHandler { t32, e32 ->
            try {
                logRawRedacted("health thread died: " + e32.message)
                if (running && healthThread == t32) {
                    healthMonitorDied((generation)!!.`get`(),
                        "health check failed")
                }
            } catch (ignored: Throwable) {}
        }
        (healthThread)!!.setDaemon(true)
        (healthThread)!!.start()
    }
    /** fix2 defect 20: fail-closed teardown when the current
     *  health monitor dies/is interrupted mid-session. */
    private fun healthMonitorDied(gen: Int, detail: String) {
        if (!running || gen != (generation)!!.`get`()) return
        statusCode = ST_ERROR
        statusArg = getString(R.string.log_connection_error,
            detail)
        logRaw("health monitor died; tearing session down")
        if (!(stopAllIfCurrent(gen))) {
            refreshSurfaces()
            return
        }
        stopForeground(true)
        stopSelf()
        refreshSurfaces()
    }
    /** Exit IP + country from the real check-service response through
         *  the tunnel; country stays empty when the service omits it.
         *  Psiphon selected-region verification (v2.85 rebuild):
         *  unknown measured country retries verification (bounded)
         *  and then keeps the working session; a true mismatch
         *  reconnects the SAME profile with the TUN held (no wrong-
         *  exit traffic, no direct leak), or fails closed with a
         *  real teardown only when autoReconnect is off. */
    /** One measured exit lookup through the session SOCKS. */
    private fun measureExit(socksPort: Int): ExitInfo.Result? {
        // Region verification is the user-selected-country
        // check; no other automatic external call happens.
        var infoUrl: String = ExitInfo.resolveInfoUrl(
            Store(this).getStr("connInfoUrl", ""), true)
        var custom: Boolean = !ExitInfo.isDefaultInfoUrl(infoUrl)
        var info: ExitInfo.Result? = ExitInfo.parse("")
        try {
            var r: Health.HttpsResult? = Health.httpsGetViaSocks(socksPort, sessionLoopbackUser, sessionLoopbackPass, infoUrl, 6000)
            if (((r)!!.status == 200)) {
                info = ExitInfo.parse((r)!!.body)
            }
        } catch (ignored: Exception) {
        }
        if ((!(custom) && ((info)!!.countryCode ?: "").isEmpty())) {
            try {
                var r2: Health.HttpsResult? = Health.httpsGetViaSocks(socksPort, sessionLoopbackUser, sessionLoopbackPass, "https://ipapi.co/json/", 6000)
                if (((r2)!!.status == 200)) {
                    var second: ExitInfo.Result? = ExitInfo.parse((r2)!!.body)
                    info = ExitInfo.mergeSameIp(info, second)
                }
            } catch (ignored: Exception) {
            }
        }
        return info
    }
    private fun fetchExitIp(socksPort: Int, connected: Profile?, storedAtConnect: Boolean) {
        val gen: Int = (generation)!!.`get`()
        val user: String? = sessionLoopbackUser
        val pass: String? = sessionLoopbackPass
        // fix2 defect 17: Tor selection verified here too.
        val expectedRegion: String? =
            Health.expectedRegionForCheck(
                "", expectedExitRegion)
        val torRegionFetch: Boolean = false
        Thread({ run __lam20@{
            // Bounded exit-IP retries (v2.85C): one attempt 1.2s
            // after connect left the exit blank forever when a
            // frag/oob Serverless tunnel was still warming up.
            // A selected Psiphon region gets more verification
            // attempts: unknown is retried, never instantly
            // treated as a mismatch and never silently accepted
            // on the first codeless reply.
            val maxAttempts: Int = (if ((expectedRegion)!!.isEmpty()) 3 else 6)
            var attempt____loop21: Int = 0
            __loop21@ while ((attempt____loop21 < maxAttempts)) {
                try {
                    Thread.sleep(((if ((attempt____loop21 == 0)) 1200 else (if ((attempt____loop21 < 3)) 3000 else 10000))).toLong())
                    if ((!(running) || (gen != (generation)!!.`get`()))) {
                        return@__lam20
                    }
                    // User connInfoUrl really applies (v2.56: it was
                    // only read by the dead manual path); status is
                    // checked before parsing an error body.
                    // fetchExitIp runs only under exitIpAuto
                    // opt-in or selected-country verification.
                    var infoUrl: String = ExitInfo.resolveInfoUrl(
                        Store(this).getStr("connInfoUrl", ""), true)
                    var customInfoUrl: Boolean =
                        !ExitInfo.isDefaultInfoUrl(infoUrl)
                    var r: Health.HttpsResult? = Health.httpsGetViaSocks(socksPort, user, pass, infoUrl, 10000)
                    var info: ExitInfo.Result? = (if (((r)!!.status == 200)) ExitInfo.parse((r)!!.body) else ExitInfo.parse(""))
                    // Measured city/country through the same tunnel
                    // (country selection is country-level only; the
                    // real city is shown, never promised).
                    try {
                        // Custom connInfoUrl is the user's chosen
                        // source: no extra third party (audit v2.56).
                        // batch8-priv2: skip second third party when first complete
                        if (!(customInfoUrl) && !((info)!!.hasIp() && !(((info)!!.countryCode)!!.isEmpty()))) {
                            var r2: Health.HttpsResult? = Health.httpsGetViaSocks(socksPort, user, pass, "https://ipapi.co/json/", 10000)
                            var second: ExitInfo.Result? = (if (((r2)!!.status == 200)) ExitInfo.parse((r2)!!.body) else ExitInfo.parse(""))
                            // Same-IP merge only (v3.04 audit): a
                            // second reply for a different IP must
                            // not replace the first exit/country.
                            info = ExitInfo.mergeSameIp(info, second)
                        }
                    } catch (ignored: Exception) {
                    }
                    /* trace result stands */
                    if ((!(running) || (gen != (generation)!!.`get`()))) {
                        return@__lam20
                    }
                    if ((info)!!.hasIp()) {
                        // Selection must equal measured exit (v2.81).
                        var autoReconnect: Boolean = Store(this).getBool("autoReconnect", true)
                        // Session was region-verified before
                        // Connected was published (audit v3.04):
                        // a codeless geo reply on re-verify is
                        // inconclusive, never a session failure.
                        var action: Health.RegionAction? = Health.regionActionVerified(expectedRegion, (info)!!.countryCode ?: "", attempt____loop21, maxAttempts, autoReconnect, !(expectedRegion)!!.isEmpty())
                        if ((action == Health.RegionAction.RETRY_VERIFY)) {
                            // Unknown measured country is
                            // inconclusive, not a mismatch: publish
                            // the measured IP, keep the session and
                            // verify again instead of returning
                            // unverified on the first codeless reply.
                            logRaw(((((("psiphon region unverified selected=" + expectedRegion) + " measured=unknown attempt=") + ((attempt____loop21 + 1))) + "/") + maxAttempts))
                            exitIp = (info)!!.ip
                            exitCountry = (info)!!.country
                            exitCity = (info)!!.city
                            updateNotification()
                            refreshSurfaces()
                            attempt____loop21++
                            continue@__loop21
                        }
                        if (((action == Health.RegionAction.RECONNECT) || (action == Health.RegionAction.FAIL))) {
                            // True mismatch: no silent fallback to
                            // another country and no stopSelf-only
                            // teardown that left running/TUN/engine
                            // to async destroy.
                            logRaw(((("psiphon region mismatch selected=" + expectedRegion) + " measured=") + (info)!!.country))
                            exitIp = (info)!!.ip
                            exitCountry = (info)!!.country
                            exitCity = (info)!!.city
                            handlePsiphonRegionMismatch(gen, connected, storedAtConnect, (action == Health.RegionAction.RECONNECT), !torRegionFetch)
                            return@__lam20
                        }
                        if ((!((expectedRegion)!!.isEmpty()) && ((info)!!.countryCode ?: "").isEmpty())) {
                            logRaw((("psiphon region unverified selected=" + expectedRegion) + " measured=unknown"))
                        }
                        exitIp = (info)!!.ip
                        exitCountry = (info)!!.country
                        exitCity = (info)!!.city
                        updateNotification()
                        refreshSurfaces()
                        // widget exit line now
                        return@__lam20
                    }
                    if ((!((expectedRegion)!!.isEmpty()) && ((attempt____loop21 + 1) >= maxAttempts))) {
                        // No measured exit at all after bounded
                        // retries: unverified, never faked, and a
                        // working session is not disconnected on a
                        // geo-service failure alone.
                        logRaw((("psiphon region unverified selected=" + expectedRegion) + " measured=unknown"))
                    }
                } catch (ignored: Exception) {
                    if ((!(running) || (gen != (generation)!!.`get`()))) {
                        return@__lam20
                    }
                    if ((!((expectedRegion)!!.isEmpty()) && ((attempt____loop21 + 1) >= maxAttempts))) {
                        logRaw((("psiphon region unverified selected=" + expectedRegion) + " measured=unknown"))
                    }
                }
                attempt____loop21++
            }
        } }).start()
    }
    /* bounded retry; then stays unknown, never faked */
    /** Fail closed for a Psiphon region mismatch when reconnect
         *  is not allowed/possible: real teardown under the
         *  lifecycle lock (engine/core/TUN), error state preserved,
         *  never a bare stopSelf with running still true. */
    // Row 85: clear stale Psiphon state after stop so a retry
    // cannot repeat the same wrong exit. Caller stopped engine
    // and gen still owns the data dir.
    private fun clearPsiphonAfterStop(gen: Int) {
        if ((gen != (generation)!!.`get`())) return
        if (!(AetherEngine.clearPsiphonData(java.io.File(getFilesDir(), "aether")))) {
            logRaw("psiphon data clear failed after region mismatch")
        }
    }
    private fun failPsiphonRegion(gen: Int, detail: String?, clearPsiphonState: Boolean = true) {
        synchronized((lifecycleLock)!!) {
            if ((gen != (generation)!!.`get`())) {
                return
            }
            running = false
            statusCode = ST_ERROR
            statusArg = getString(R.string.log_connection_error, detail)
            // Row 85: stop + clear under lock, before
            // stopAllIfCurrent bumps the generation.
            stopCoreOnlyLocked(false)
            if (clearPsiphonState) clearPsiphonAfterStop(gen)
        }
        if (!(stopAllIfCurrent(gen))) {
            return
        }
        stopForeground(true)
        stopSelf()
        refreshSurfaces()
    }
    /** True Psiphon region mismatch: reconnect the SAME profile
         *  (owner: never auto-disconnect by default). The core and
         *  engine stop immediately with the TUN held, so no traffic
         *  keeps flowing on the wrong exit and none leaks direct
         *  during flap backoff; then recovery re-reads the stored
         *  profile (a deleted stored profile is never revived). */
    private fun handlePsiphonRegionMismatch(gen: Int, connected: Profile?, storedAtConnect: Boolean, reconnect: Boolean, clearPsiphonState: Boolean = true) {
        if (!(reconnect)) {
            failPsiphonRegion(gen, "psiphon region mismatch", clearPsiphonState)
            return
        }
        if ((AetherEngine.SCAN_ACTIVE)!!.`get`()) {
            failPsiphonRegion(gen, "psiphon region mismatch", clearPsiphonState)
            return
        }
        var fresh: Profile? = (if ((connected == null)) null else profileById((connected)!!.id))
        if (((fresh == null) && ((storedAtConnect || (connected == null))))) {
            failPsiphonRegion(gen, "psiphon region mismatch", clearPsiphonState)
            return
        }
        if (!(claimAutoRestart())) {
            // Wrong-country exit must never stay connected just
            // because another restart holds the claim: fail
            // closed for this generation (gen-checked inside).
            logRaw("psiphon region mismatch: restart in flight, failing closed")
            failPsiphonRegion(gen, "psiphon region mismatch", clearPsiphonState)
            return
        }
        // fix2 defect 18: the restart claim is released in
        // finally on EVERY post-claim exit (generation/status
        // change or interrupt during backoff, scan, deleted
        // profile, fail-closed, or recovery returning), never
        // leaked to block later auto-restarts.
        try {
        var wait: Long = flapBackoffMs()
        synchronized((lifecycleLock)!!) {
            if ((((gen != (generation)!!.`get`()) || !(running)) || (statusCode != ST_CONNECTED))) {
                autoRestartInFlight = false
                return
            }
            statusCode = ST_CONNECTING
            statusArg = ""
            syncFetchGate()
            // Hold the TUN (blackhole, no leak, no wrong exit)
            // while the engine/core stop and backoff runs.
            stopCoreOnlyLocked(true)
            // Row 85: clear stale Psiphon state after stop
            // (Psiphon only; Tor drift must not wipe it).
            if (clearPsiphonState) clearPsiphonAfterStop(gen)
        }
        log("log_reconnecting", (((if ((fresh != null)) fresh else connected)))!!.name, java.lang.String.valueOf((wait / 1000)))
        updateNotification()
        refreshSurfaces()
        var slept: Long = (0).toLong()
        __loop22@ while ((slept < wait)) {
            if (((gen != (generation)!!.`get`()) || (statusCode != ST_CONNECTING))) {
                return
            }
            try {
                Thread.sleep(Math.min(100L, (wait - slept)))
            } catch (e: InterruptedException) {
                (Thread.currentThread())!!.interrupt()
                return
            }
            slept = (slept + 100L)
        }
        if (((gen != (generation)!!.`get`()) || (statusCode != ST_CONNECTING))) {
            return
        }
        if ((AetherEngine.SCAN_ACTIVE)!!.`get`()) {
            autoRestartInFlight = false
            failPsiphonRegion(gen, "psiphon region mismatch", clearPsiphonState)
            return
        }
        fresh = profileById((connected)!!.id)
        if (((fresh == null) && storedAtConnect)) {
            autoRestartInFlight = false
            failPsiphonRegion(gen, "psiphon region mismatch", clearPsiphonState)
            return
        }
        val newGen: Int = (generation)!!.incrementAndGet()
        generationSnapshot = newGen
        runRecovery((if ((fresh != null)) fresh else connected), newGen, true)
        } finally {
            autoRestartInFlight = false
        }
    }
    /** Screen on / user present. Defaults true on any failure so
         *  stats/notification behavior never silently stalls. */
    private fun isInteractive(): Boolean {
        try {
            var pm: PowerManager? = ((getSystemService(Context.POWER_SERVICE)) as PowerManager?)
            return ((pm == null) || (pm)!!.isInteractive())
        } catch (e: Throwable) {
            return true
        }
    }
    @Volatile private var screenWakePending: Boolean = false
    private var screenReceiver: android.content.BroadcastReceiver? = null
    private fun registerScreenReceiver() {
        if (screenReceiver != null) return
        try {
            screenReceiver = object : android.content.BroadcastReceiver() {
                override fun onReceive(c: Context?, i: Intent?) {
                    if (i?.action == Intent.ACTION_SCREEN_ON) {
                        // v303-22: widget refresh even when idle
                        try {
                            var wm22 = android.appwidget.AppWidgetManager.getInstance(this@IcyVpnService)
                            for (cls22 in arrayOf(IcyWidgetProvider::class.java)) {
                                var ids22 = wm22.getAppWidgetIds(android.content.ComponentName(this@IcyVpnService, cls22))
                                if (ids22.isNotEmpty()) {
                                    var upd22 = Intent(this@IcyVpnService, cls22)
                                    upd22.action = android.appwidget.AppWidgetManager.ACTION_APPWIDGET_UPDATE
                                    upd22.putExtra(android.appwidget.AppWidgetManager.EXTRA_APPWIDGET_IDS, ids22)
                                    sendBroadcast(upd22)
                                }
                            }
                        } catch (ignored: Throwable) {}
                    }
                    // Screen on: refresh notification/widget
                    // immediately instead of waiting a tick.
                    screenWakePending = true
                    try { updateNotification() } catch (ignored: Throwable) { }
                    try { refreshSurfaces() } catch (ignored: Throwable) { }
                }
            }
            registerReceiver(screenReceiver,
                android.content.IntentFilter(Intent.ACTION_SCREEN_ON))
        } catch (ignored: Throwable) {
            screenReceiver = null
        }
    }
    private fun unregisterScreenReceiver() {
        try {
            if (screenReceiver != null) unregisterReceiver(screenReceiver)
        } catch (ignored: Throwable) { }
        screenReceiver = null
    }
    private fun startStats(gen: Int) {
        registerScreenReceiver()
        if ((((statsThread != null) && (statsThread)!!.isAlive()) && (statsThread != Thread.currentThread()))) {
            (statsThread)!!.interrupt()
        }
        // Capture this session's core: reading the field per tick could
        // hit a nulled/replaced core mid-stop and kill the loop.
        val statsCore: CoreController? = core
        if ((statsCore == null)) {
            return
        }
        livePingBusy = false
        val self: Array<Thread?>? = arrayOfNulls<Thread>(1)
        statsThread = Thread({ run __lam23@{
            var tick: Int = 0
            var failures: Int = 0
            // consecutive query/refresh errors
            var emptyStreak: Int = 0
            // consecutive reads with no proxy tag
            var emptyLogged: Boolean = false
            var statusQuietTicks: Int = 99
            var nextTickAtMs: Long = System.currentTimeMillis()
            // Speed divides by the real time since the last successful
            // read, not an assumed exactly-1s tick.
            var lastReadNanos: Long = System.nanoTime()
            var lastGoodNanos: Long = System.nanoTime()
            var firstRead: Boolean = true
            // Generation + owner guard on every publish (v2.44A):
            // a stale thread returning from a slow query after a
            // restart must not overwrite/zero the new session's
            // speeds or byte totals.
            __loop24@ while (Health.statsPublishAllowed(gen, (generation)!!.`get`(), running, (statsThread == (self)!![0]))) {
                try {
                    var raw: String? = (statsCore)!!.queryAllOutboundTrafficStats()
                    var nowNanos: Long = System.nanoTime()
                    if (!(Health.statsPublishAllowed(gen, (generation)!!.`get`(), running, (statsThread == (self)!![0])))) {
                        break@__loop24
                    }
                    if ((!(Health.statsHasProxyTag(raw)) && !(Health.statsHasDirectTag(raw)))) {
                        // Transient empty reads under heavy load
                        // must not flash speed to 0 while traffic
                        // flows: hold the last real speed up to
                        // 3s, then zero honestly. The query DID
                        // succeed (core counters reset), so the
                        // next delta spans only since this read.
                        lastReadNanos = nowNanos
                        // Hold last real speed up to 10s: core
                        // stats starving under heavy load is not
                        // zero traffic (audit v2.45).
                        if ((emptyStreak + 1) >= 2) statusDirection = 0
                        // Empty reads: zero after 3 ticks
                        // (0.3s), never hold stale numbers 10s
                        // (v2.95 notification report).
                        if ((emptyStreak + 1) >= 3) {
                            zeroSpeeds()
                        }
                        if (((++emptyStreak >= 5) && !(emptyLogged))) {
                            emptyLogged = true
                            logRaw(((("stats: no proxy outbound in core stats" + " (empty=") + (((raw == null) || ((raw)!!.trim { it <= ' ' })!!.isEmpty()))) + ")"))
                        }
                    } else {
                        emptyStreak = 0
                        emptyLogged = false
                        failures = 0
                        var elapsedMs: Long = (((nowNanos - lastReadNanos)) / 1000000L)
                        lastReadNanos = nowNanos
                        lastGoodNanos = nowNanos
                        lastStatsOkAtMs = System.currentTimeMillis()
                        var delta: LongArray? = Health.sumProxyStats(raw)
                        upBytes = (upBytes + (delta)!![0])
                        downBytes = (downBytes + (delta)!![1])
                        // First read includes traffic since core
                        // start (probe etc.) over ~0 elapsed: count
                        // bytes, but speed baseline is 0, no spike.
                        var wasFirst: Boolean = firstRead
                        firstRead = false
                        upSpeed = ((if (wasFirst) (0).toLong() else Health.instantSpeed(Health.speedBytesPerSec((delta)!![0], elapsedMs)))).toLong()
                        downSpeed = ((if (wasFirst) (0).toLong() else Health.instantSpeed(Health.speedBytesPerSec((delta)!![1], elapsedMs)))).toLong()
                        var direct: LongArray? = XrayConfig.statsDeltaForTag(raw, "direct")
                        directUpBytes = (directUpBytes + Math.max((0).toLong(), (direct)!![0]))
                        directDownBytes = (directDownBytes + Math.max((0).toLong(), (direct)!![1]))
                        directUpSpeed = ((if (wasFirst) (0).toLong() else Health.instantSpeed(Health.speedBytesPerSec((direct)!![0], elapsedMs)))).toLong()
                        directDownSpeed = ((if (wasFirst) (0).toLong() else Health.instantSpeed(Health.speedBytesPerSec((direct)!![1], elapsedMs)))).toLong()
                        // Status arrows from the raw delta of this
                        // tick only (v2.94), tunnel traffic only.
                        // Proxy + direct both count as activity
                        // (qa v3.03): direct-only traffic must
                        // not read as idle.
                        var rawUp: Long = if (wasFirst) 0L else Health.speedBytesPerSec((delta)!![0] + Math.max(0L, (direct)!![0]), elapsedMs)
                        var rawDown: Long = if (wasFirst) 0L else Health.speedBytesPerSec((delta)!![1] + Math.max(0L, (direct)!![1]), elapsedMs)
                        if (Health.trafficDirection(rawUp, rawDown) != 0) statusQuietTicks = 0 else statusQuietTicks += Math.max(1, (elapsedMs / 1000L).toInt())
                        statusDirection = Health.trafficDirectionHysteresis(statusDirection, rawUp, rawDown, statusQuietTicks)
                    }
                    // Battery: with the screen off nobody sees the
                    // notification/widget and a live-ping HTTPS probe
                    // only wakes the radio. Counters keep accumulating
                    // (speed divides by real elapsed time); surface
                    // refresh and live ping pause until interactive.
                    var interactive: Boolean = isInteractive()
                    tick = (tick + (if (interactive) 1 else 5))
                    // Screen-off speed is an elapsed-time
                    // average, and the first wake tick resets
                    // the baseline below via screenWakePending
                    // (batch3-21).
                    // Notification real up/down at the normal
                    // ~1s cadence (0.1s update cancelled by owner,
                    // qa-fixed3 + v2.95; instant raw numbers, never
                    // stale/fixed). The merged stats tick itself is
                    // 1s, so every interactive tick is due; the
                    // qa-fixed3 notificationDue tick%10 gate assumed
                    // a 100ms tick and would stretch this to 10s.
                    // Widget surfaces refresh every 5 ticks (5s).
                    if (interactive) {
                        updateNotification()
                    }
                    if ((interactive && ((tick % 5) == 0))) {
                        refreshSurfaces()
                    }
                    // No live-ping probe under heavy transfer
                    // (proxy + direct, v2.44A): it competes with
                    // the user's traffic and only measures loaded
                    // latency. The result is also discarded if
                    // load spiked during the probe or it failed,
                    // so the last real ping is never overwritten
                    // with an inflated/-1 value.
                    val speedBefore: Long = totalSpeedNow()
                    if ((((((interactive && ((tick % 30) == 0)) && (statusCode == ST_CONNECTED)) && Health.livePingShouldStart(speedBefore)) && pingApplicableActive) && !(livePingBusy))) {
                        livePingBusy = true
                        val sp: Int = sessionSocksPort
                        Thread({ run __lam25@{
                            var ms: Long = measureRealPing(sp, 9000, gen)
                            if ((((running && (gen == (generation)!!.`get`())) && (statusCode == ST_CONNECTED)) && Health.livePingAccept(ms, speedBefore, totalSpeedNow()))) {
                                activePingMs = ms
                                refreshSurfaces()
                            }
                            // Only this generation clears the flag;
                            // a stale ping must not clear the new
                            // session's busy state (startStats of
                            // the new session resets it).
                            if ((gen == (generation)!!.`get`())) {
                                livePingBusy = false
                            }
                        } }, "live-ping").start()
                    }
                    if (interactive) {
                        nextTickAtMs += 1000L
                        var nowMs: Long = System.currentTimeMillis()
                        if (nextTickAtMs < nowMs - 1000L) nextTickAtMs = nowMs
                        var delayMs: Long = Health.nextTickDelayMs(nextTickAtMs, nowMs)
                        if (delayMs > 0) Thread.sleep(delayMs)
                    } else {
                        nextTickAtMs = System.currentTimeMillis()
                        Thread.sleep(5000L)
                    }
                } catch (e: InterruptedException) {
                    // Stop/replace interrupts us; the loop condition is
                    // the authority on whether to actually exit.
                    if (!(Health.statsPublishAllowed(gen, (generation)!!.`get`(), running, (statsThread == (self)!![0])))) {
                        break@__loop24
                    }
                } catch (e: Exception) {
                    // One bad tick must not kill stats for the whole
                    // session (that left download pinned at 0). Log the
                    // first failure and every 30th, back off briefly,
                    // and keep going; lastReadNanos is untouched so the
                    // next delta is averaged over the full gap.
                    if (!(Health.statsPublishAllowed(gen, (generation)!!.`get`(), running, (statsThread == (self)!![0])))) {
                        break@__loop24
                    }
                    failures++
                    if (((failures == 1) || ((failures % 30) == 0))) {
                        logRaw(((("stats: query failed x" + failures) + ": ") + Health.redact(((java.lang.String.valueOf(((e)!!.javaClass)!!.getSimpleName()) + " ") + java.lang.String.valueOf((e)!!.message)))))
                    }
                    if ((failures >= 3)) {
                        zeroSpeeds()
                        // Widget/notification kept showing the
                        // last nonzero speeds forever (v2.50).
                        refreshSurfaces()
                    }
                    try {
                        Thread.sleep((1000).toLong())
                    } catch (ie: InterruptedException) {
                        if (!(Health.statsPublishAllowed(gen, (generation)!!.`get`(), running, (statsThread == (self)!![0])))) {
                            break@__loop24
                        }
                    }
                }
            }
            // Zero on exit only while still the owning thread: a
            // replaced stale thread zeroing here was wiping the
            // new session's live speeds (audit v2.44A). On plain
            // disconnect the teardown paths already zeroed.
            if ((statsThread == (self)!![0])) {
                zeroSpeeds()
            }
        } })
        (self)!![0] = statsThread
        (statsThread)!!.setDaemon(true)
        (statsThread)!!.start()
    }
    /** Interrupt monitor threads (never the calling thread itself). */
    private fun stopMonitorThreads() {
        unregisterScreenReceiver()
        var cur: Thread? = Thread.currentThread()
        if (((healthThread != null) && (healthThread != cur))) {
            (healthThread)!!.interrupt()
        }
        if (((statsThread != null) && (statsThread != cur))) {
            (statsThread)!!.interrupt()
        }
        if ((healthThread != cur)) {
            healthThread = null
        }
        if ((statsThread != cur)) {
            statsThread = null
        }
    }
    private fun stopCoreOnly() {
        synchronized((lifecycleLock)!!) {
            stopCoreOnlyLocked()
        }
    }
    /** Tear down only if gen is still the current generation. */
    private fun stopCoreOnlyIfCurrent(gen: Int): Boolean {
        synchronized((lifecycleLock)!!) {
            if ((gen != (generation)!!.`get`())) {
                return false
            }
            stopCoreOnlyLocked(true)
            // retry: hold TUN, no leak
            coreOwnerGen = gen
            return true
        }
    }
    /** Tear down only the resources this generation started; a
         *  newer session's engine/core/TUN is never touched, and an
         *  old session never leaves its own alive (start-after-stop,
         *  audit v2.42). Ownership is claimed at each resource start
         *  (claimResources), and startCoreOnce is synchronized, so a
         *  newer session cannot have claimed resources while this
         *  cleanup runs from the old start thread. */
    private fun stopCoreOnlyOwned(gen: Int) {
        synchronized((lifecycleLock)!!) {
            if ((coreOwnerGen == gen)) {
                // A newer generation may already hold/replace the
                // TUN for a switch: never close its interface.
                stopCoreOnlyLocked((tunOwnerGen > gen))
                return
            }
            if ((coreOwnerGen > gen)) {
                // A newer session owns the live resources (incl.
                // any trial engine): touch nothing.
                return
            }
            // Nobody owns the core (coreOwnerGen < 0) and this
            // generation is stale: its engine/core/TUN may have
            // come up after stopAll already ran. Stop them all;
            // the TUN is closed only when no newer session is
            // connecting/connected holding it for a switch
            // (closing it then would open a direct-leak window),
            // or when it is this generation's own interface.
            if ((gen != (generation)!!.`get`())) {
                var newerActive: Boolean = ((statusCode == ST_CONNECTING) || (statusCode == ST_CONNECTED))
                stopCoreOnlyLocked((newerActive && (tunOwnerGen != gen)))
            }
        }
    }
    private fun stopEngineGateway() {
        try { engineGateway?.stop() } catch (ignored: Throwable) {}
        engineGateway = null
    }
    /** fix7 S2: stop the Aether engine and report only
     *  CONFIRMED death. aetherActive stays true while
     *  death is unconfirmed (aetherStopPending), teardown
     *  is retried by the health/watchdog slices and a
     *  bounded deduped retry thread, and clean is never
     *  reported on unconfirmed death. */
    private fun stopAetherConfirmed(
            quiet: Boolean = false): Boolean {
        var confirmed: Boolean = try {
            (aetherEngine)!!.stop()
        } catch (ignored: Throwable) {
            false
        }
        if (confirmed) {
            aetherActive = false
            aetherStopPending = false
        } else {
            aetherActive = true
            if (!aetherStopPending && !quiet) {
                logRaw("aether stop unconfirmed; will retry teardown (health/watchdog)")
            }
            aetherStopPending = true
            scheduleAetherStopRetry()
        }
        return confirmed
    }
    /** Bounded retry for when no health monitor is
     *  running (error/give-up paths). Generation- and
     *  status-guarded: it never stops a newer session's
     *  engine, and a connecting/connected session's
     *  engine is left to that session/health. */
    private fun scheduleAetherStopRetry() {
        synchronized((lifecycleLock)!!) {
            var existing: Thread? = aetherStopRetryThread
            if (existing != null && existing.isAlive) return
            val retryGen: Int = (generation)!!.`get`()
            var t: Thread = Thread({
                var attempts: Int = 0
                while (attempts < 24 && aetherStopPending &&
                        retryGen == (generation)!!.`get`()) {
                    try {
                        Thread.sleep(5000L)
                    } catch (e: InterruptedException) {
                        return@Thread
                    }
                    attempts++
                    if (!aetherStopPending ||
                            retryGen !=
                                (generation)!!.`get`()) {
                        return@Thread
                    }
                    if (running ||
                            statusCode == ST_CONNECTING ||
                            statusCode == ST_CONNECTED) {
                        // A live/connecting session owns
                        // the engine now (its start cleared
                        // pending, or health retries a
                        // zombie beside it); never stop it
                        // from here.
                        continue
                    }
                    var confirmed: Boolean = try {
                        (aetherEngine)!!.stop()
                    } catch (ignored: Throwable) {
                        false
                    }
                    if (confirmed) {
                        aetherActive = false
                        aetherStopPending = false
                        return@Thread
                    }
                }
                if (aetherStopPending &&
                        retryGen == (generation)!!.`get`()) {
                    logRaw("aether stop still unconfirmed after bounded retry; aetherActive kept")
                }
            }, "aether-stop-retry")
            t.setDaemon(true)
            aetherStopRetryThread = t
            t.start()
        }
    }
    private fun stopCoreOnlyLocked() {
        stopCoreOnlyLocked(false)
    }
    private fun stopCoreOnlyLocked(keepTun: Boolean) {
        coreOwnerGen = -(1)
        running = false
        // fix7 N-a: teardown supersedes any deferred
        // DEAD verdict for the ending session.
        deferredDeadGen = -(1)
        Updater.sessionSocksPort = 0
        Updater.sessionSocksUser = ""
        Updater.sessionSocksPass = ""
        Updater.noteFetchGateChanged()
        syncFetchGate()
        stopMonitorThreads()
        // Browser Dialer: stop the WebView engine and clear the
        // core hook so no stale dialer survives the session.
        // Finding 28: unconditional -- the flag can already be
        // false while a late start runnable is still queued.
        var bdWasActive: Boolean = browserDialerActive
        browserDialerActive = false
        BrowserDialer.stop()
        if (bdWasActive) {
            try { Libv2ray.reconcileBrowserDialer("") } catch (ignored: Throwable) {}
        }
        // Gateway first: close the authenticated boundary before
        // the engine listener goes away.
        stopEngineGateway()
        if (hevActive) {
            // Finding 63: a failed hev stop must not be
            // forgotten -- the stale TUN fd/config would be
            // carried into the next session. Keep the flag so
            // the next teardown retries, and log it.
            var hevStopped63: Boolean = try {
                HevTun.stop()
            } catch (ignored: Throwable) {
                false
            }
            if (hevStopped63 || !HevTun.isRunning()) {
                hevActive = false
            } else {
                logRaw("hev TUN stop unconfirmed; config deleted, will retry on next teardown")
            }
        }
        // Credential configs die with every stop; root scripts
        // survive only while a hold/teardown still needs them.
        for (rel in listOf("hev/hev.yml", "root/hev.yml")) {
            try { java.io.File(getFilesDir(), rel).delete() }
            catch (ignored: Throwable) {}
        }
        try {
            hysteria1Engine.stop()
        } catch (ignored: Throwable) {
        }
        hysteria1Active = false
        var aetherConfirmed: Boolean = stopAetherConfirmed()
        var te: AetherEngine? = trialEngineRef
        if ((te != null)) {
            var trialConfirmed: Boolean = try {
                (te)!!.stop()
            } catch (ignored: Throwable) {
                false
            }
            if (trialConfirmed) {
                trialEngineRef = null
            } else {
                aetherActive = true
                aetherStopPending = true
                logRaw("aether trial engine stop unconfirmed; will retry on next teardown")
                scheduleAetherStopRetry()
            }
        }
        if (aetherConfirmed && trialEngineRef == null) {
            aetherActive = false
            aetherStopPending = false
        }
        try {
            val coreStop: CoreController? = core
            if ((coreStop != null)) {
                (coreStop)!!.stopLoop()
            }
        } catch (ignored: Throwable) {
        }
        core = null
        try {
            if (!MitmCertStore.deleteMaterializedKey(getFilesDir())) {
                logRaw("mitm plaintext key delete failed")
            }
        } catch (e: Throwable) {
            logRaw("mitm plaintext key delete failed: " + e.message)
        }
        if (!(keepTun)) {
            try {
                if ((tun != null)) {
                    (tun)!!.close()
                }
            } catch (ignored: Throwable) {
            }
            tun = null
            tunOwnerGen = -(1)
        }
        zeroSpeeds()
        lastStatsOkAtMs = (0).toLong()
        clearLoopbackCreds()
    }
    private var netCallback: android.net.ConnectivityManager.NetworkCallback? = null
    private var underlyingCallback: android.net.ConnectivityManager.NetworkCallback? = null
    private @Volatile var underlyingNetwork: android.net.Network? = null
    @Volatile @JvmField var networkChanged5: Boolean = false
    /** True for a real (non-VPN) network with internet. */
    private fun isUnderlyingCandidate(cm: android.net.ConnectivityManager?, n: android.net.Network?): Boolean {
        if (((cm == null) || (n == null))) {
            return false
        }
        try {
            var caps: android.net.NetworkCapabilities? = (cm)!!.getNetworkCapabilities(n)
            // batch9-13: captive portal surfaced (never claimed
            // as the underlying network).
            if (caps != null && caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)) {
                return false
            }
            // VALIDATED too (audit v2.62): a secondary/captive
            // network must not replace the real physical one.
            return ((((caps != null) && (caps)!!.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET)) && (caps)!!.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) && (caps)!!.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_VALIDATED))
        } catch (e: Throwable) {
            return false
        }
    }
    /** Tell Android which physical network carries the VPN
         *  (v2.56): without setUnderlyingNetworks the system cannot
         *  attribute meteredness/roaming correctly and may keep
         *  sockets bound to a dead Wi-Fi after a switch. Null
         *  restores system default selection. */
    private fun applyUnderlyingNetworks(n: android.net.Network?) {
        // Always re-apply (batch5-21): after TUN replacement
        // the cached value may not be in effect; retry once.
        underlyingNetwork = n
        var ok5: Boolean = false
        for (attempt5 in 0..1) {
            try {
                ok5 = setUnderlyingNetworks(
                    (if ((n == null)) null else arrayOf(n)))
                if (ok5) break
            } catch (ignored: Throwable) {
            }
        }
        if (!ok5) logRaw("underlying networks apply failed")
        if (n != null) logNetworkTraits(n)
    }
    /** fix2 defect 48: claim a validated underlying network
     *  when none is claimed, it is the claimed one, or the
     *  claimed one is no longer a validated candidate
     *  (Wi-Fi -> mobile switch, where onAvailable for the new
     *  network arrives before/without onLost for the old).
     *  A secondary network still cannot hijack a valid claim.
     *  Returns true when claimed. */
    private fun claimUnderlyingIfEligible(
            cm: android.net.ConnectivityManager?,
            network: android.net.Network,
            markChanged: Boolean): Boolean {
        if (!(running && (tun != null))) return false
        var current: android.net.Network? = underlyingNetwork
        var claim: Boolean = Health.shouldClaimUnderlying(
            current != null,
            current != null && network.equals(current),
            current != null
                && isUnderlyingCandidate(cm, current),
            isUnderlyingCandidate(cm, network))
        if (!claim) return false
        var sameNetwork: Boolean = current != null && network.equals(current)
        if (markChanged && !sameNetwork) networkChanged5 = true
        if (!sameNetwork) applyUnderlyingNetworks(network)
        return true
    }
    /** One-shot trait log on underlying-network change
     *  (batch9-13/14/17/28/29): logged, never bypassed. */
    private fun logNetworkTraits(n: android.net.Network) {
        try {
            var cm: android.net.ConnectivityManager? = getSystemService(android.net.ConnectivityManager::class.java)
            if (cm == null) return
            var caps = cm.getNetworkCapabilities(n)
            if (caps != null && caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)) {
                logRaw("captive portal network; sign in to Wi-Fi first")
            }
            // batch9-28: roaming/metered logged
            if (caps != null && !caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_ROAMING)) {
                logRaw("roaming network")
            }
            if (caps != null && !caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_METERED)) {
                logRaw("metered network")
            }
            if (caps != null && !caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_SUSPENDED)) {
                logRaw("suspended network")
            }
            if (caps != null && !caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_CONGESTED)) {
                logRaw("congested network")
            }
            var lp17 = cm.getLinkProperties(n)
            if (lp17 != null) {
                // batch9-17: IPv6-only/NAT64 logged
                var hasV4: Boolean = false
                var hasV6: Boolean = false
                for (la17 in lp17.getLinkAddresses()) {
                    var a17 = la17.getAddress()
                    if (a17 is java.net.Inet4Address) hasV4 = true
                    if (a17 is java.net.Inet6Address) hasV6 = true
                }
                if (hasV6 && !hasV4) logRaw("IPv6-only network (NAT64 may apply)")
                // batch9-14: system HTTP proxy logged
                try {
                    var hp14 = lp17.getHttpProxy()
                    if (hp14 != null) logRaw("system HTTP proxy present on underlying network")
                } catch (ignored: Throwable) {}
                // batch9-29: search domains not added to TUN (leak-safe), logged
                try {
                    var dom29: String? = lp17.getDomains()
                    if (!dom29.isNullOrBlank()) logRaw("search domains present (not added to TUN)")
                } catch (ignored: Throwable) {}
            }
        } catch (ignored: Throwable) {}
    }
    private fun deferDeadVerdictForScan(gen: Int) {
        synchronized((lifecycleLock)!!) {
            deferredDeadGen = gen
            var existing: Thread? = deferredDeadThread
            if (existing != null && existing.isAlive &&
                    deferredDeadThreadGen == gen) {
                return
            }
            var t: Thread = Thread({
                var waitedMs: Long = (0).toLong()
                while (running &&
                        gen == (generation)!!.`get`() &&
                        (AetherEngine.SCAN_ACTIVE)!!.`get`()) {
                    try {
                        Thread.sleep(5000L)
                    } catch (e: InterruptedException) {
                        return@Thread
                    }
                    waitedMs += 5000L
                    if (waitedMs >= 600000L) {
                        // Cap recheck: scan still active
                        // (loop condition), generation
                        // still current: do not wake into
                        // the wrong state; the flag stays
                        // for consumption after scan end.
                        waitedMs = (0).toLong()
                        logRaw("network DEAD verdict still deferred: scan active after 600s, not waking health monitor")
                    }
                }
                if (running &&
                        gen == (generation)!!.`get`() &&
                        !(AetherEngine.SCAN_ACTIVE)!!.`get`() &&
                        deferredDeadGen == gen) {
                    networkChanged5 = true
                }
            }, "network-dead-scan-reprobe")
            t.setDaemon(true)
            deferredDeadThread = t
            deferredDeadThreadGen = gen
            t.start()
        }
    }
    /** fix7 N-a: consume the deferred DEAD verdict for
     *  gen, only once no scan is active. */
    private fun consumeDeferredDead(gen: Int): Boolean {
        synchronized((lifecycleLock)!!) {
            if (deferredDeadGen != gen) return false
            if ((AetherEngine.SCAN_ACTIVE)!!.`get`()) {
                return false
            }
            deferredDeadGen = -(1)
            return true
        }
    }

    /** Item 31: a validated non-VPN physical network is
     *  present. API failure counts as present so the
     *  ordinary retry cap still bounds a broken query. */
    private fun hasValidatedPhysicalNetwork31(): Boolean {
        return validatedPhysicalNetwork31(null) != null ||
            physicalQueryFailed31
    }
    @Volatile private var physicalQueryFailed31:
        Boolean = false
    private fun validatedPhysicalNetwork31(
            except: android.net.Network?):
            android.net.Network? {
        var cm: android.net.ConnectivityManager? =
            getSystemService(
                android.net.ConnectivityManager::class.java)
        if (cm == null) {
            physicalQueryFailed31 = true
            return null
        }
        return try {
            physicalQueryFailed31 = false
            (cm)!!.allNetworks.firstOrNull { n ->
                (except == null || !n.equals(except)) &&
                    isUnderlyingCandidate(cm, n)
            }
        } catch (ignored: Throwable) {
            physicalQueryFailed31 = true
            null
        }
    }
    /** Item 31 physical-network event, TUN and proxy-only
     *  alike: loss shows Connecting at once (never fake
     *  Connected), return/switch wakes recovery backoff
     *  and probes/restarts an established session. The
     *  underlying-network claim alone cannot do this in
     *  proxy-only mode, where there is no TUN to claim. */
    private fun onPhysicalNetwork31(
            network: android.net.Network,
            available: Boolean) {
        if (!reconnectIntent31) return
        if (available) {
            var cm: android.net.ConnectivityManager? =
                getSystemService(
                    android.net.ConnectivityManager::class.java)
            if (!isUnderlyingCandidate(cm, network)) return
            var previous: android.net.Network? =
                physicalNetwork31
            var switched31: Boolean = previous != null &&
                !previous.equals(network)
            var returned31: Boolean = previous == null
            physicalNetwork31 = network
            networkWake31 = true
            networkChanged5 = true
            if (statusCode == ST_CONNECTING) {
                updateNotification()
                refreshSurfaces()
                if (networkLossConnecting31 && running) {
                    scheduleNetworkCheck31(true)
                }
            } else if (statusCode == ST_CONNECTED &&
                    running && (switched31 || returned31)) {
                // Initial registration events right after
                // connect are not a switch.
                if (System.currentTimeMillis() - startedAt
                        < 15000L) return
                scheduleNetworkCheck31(switched31)
            }
            return
        }
        var current31: android.net.Network? =
            physicalNetwork31
        if (current31 != null &&
                !current31.equals(network)) return
        var other31: android.net.Network? =
            validatedPhysicalNetwork31(network)
        if (other31 != null) {
            // Switch with the replacement already up.
            physicalNetwork31 = other31
            networkWake31 = true
            networkChanged5 = true
            if ((statusCode == ST_CONNECTED && running) ||
                    (statusCode == ST_CONNECTING &&
                        networkLossConnecting31 && running)) {
                scheduleNetworkCheck31(true)
            }
            return
        }
        physicalNetwork31 = null
        networkChanged5 = true
        lastNetworkEventMs = 0L
        if (running && statusCode == ST_CONNECTED) {
            networkLossConnecting31 = true
            statusCode = ST_CONNECTING
            statusArg = getString(R.string.log_network_changed)
            syncFetchGate()
            logRaw("physical network lost: Connecting, " +
                "will reconnect on return")
            updateNotification()
            refreshSurfaces()
        } else if (statusCode == ST_CONNECTING) {
            updateNotification()
            refreshSurfaces()
        }
    }
    /** Probe an established session after a physical
     *  return/switch; restart the same profile only on a
     *  DEAD verdict, or directly when ping is N/A
     *  (MITM/Serverless) and the switch/loss is confirmed.
     *  A successful probe restores Connected. */
    private fun scheduleNetworkCheck31(
            restartIfNoProbe: Boolean) {
        if (!networkCheckInFlight31.compareAndSet(
                false, true)) return
        var genAtEvent: Int = (generation)!!.`get`()
        Thread({
            var claimed31: Boolean = false
            try {
                if (!reconnectIntent31 ||
                        genAtEvent !=
                            (generation)!!.`get`()) return@Thread
                if ((AetherEngine.SCAN_ACTIVE)!!.`get`()) {
                    if (running) {
                        deferDeadVerdictForScan(genAtEvent)
                    }
                    return@Thread
                }
                if (pingApplicableActive) {
                    var bytesBefore31: Long =
                        totalBytesForHealth()
                    var speedBefore31: Long = totalSpeedNow()
                    var alive31: Boolean =
                        probeThroughTunnel(sessionSocksPort,
                            6000, genAtEvent) >= 0L
                    if (!alive31) {
                        try {
                            Thread.sleep(3000L)
                        } catch (e: InterruptedException) {
                            return@Thread
                        }
                        if (!reconnectIntent31 ||
                                genAtEvent !=
                                    (generation)!!.`get`()) {
                            return@Thread
                        }
                        alive31 = probeThroughTunnel(
                            sessionSocksPort, 6000,
                            genAtEvent) >= 0L
                    }
                    if (!alive31) {
                        var verdict31 =
                            Health.healthProbeVerdict(false,
                                totalBytesForHealth() -
                                    bytesBefore31,
                                statsAgeMs(),
                                Math.max(speedBefore31,
                                    totalSpeedNow()))
                        if (verdict31 ==
                                Health.ProbeVerdict.ALIVE) {
                            alive31 = true
                        } else if (verdict31 !=
                                Health.ProbeVerdict.DEAD) {
                            // Inconclusive: health monitor
                            // owns the next verdict.
                            return@Thread
                        }
                    }
                    if (alive31) {
                        if (networkLossConnecting31 &&
                                running &&
                                genAtEvent ==
                                    (generation)!!.`get`()) {
                            networkLossConnecting31 = false
                            statusCode = ST_CONNECTED
                            statusArg = ""
                            syncFetchGate()
                            updateNotification()
                            refreshSurfaces()
                        }
                        return@Thread
                    }
                } else if (!restartIfNoProbe) {
                    return@Thread
                }
                if (!Store(this@IcyVpnService)
                        .getBool("autoReconnect", true)) {
                    return@Thread
                }
                if ((AetherEngine.SCAN_ACTIVE)!!.`get`()) {
                    if (running) {
                        deferDeadVerdictForScan(genAtEvent)
                    }
                    return@Thread
                }
                if (!claimAutoRestart()) return@Thread
                claimed31 = true
                if (genAtEvent != (generation)!!.`get`() ||
                        !running || !reconnectIntent31) {
                    return@Thread
                }
                statusCode = ST_CONNECTING
                syncFetchGate()
                updateNotification()
                refreshSurfaces()
                if (!sleepFlapBackoff(genAtEvent)) {
                    return@Thread
                }
                if (genAtEvent != (generation)!!.`get`() ||
                        !running || !reconnectIntent31) {
                    return@Thread
                }
                if ((AetherEngine.SCAN_ACTIVE)!!.`get`()) {
                    deferDeadVerdictForScan(genAtEvent)
                    return@Thread
                }
                var cur31: Profile? = findProfile(activeId)
                    ?: findProfile(lastProfileId)
                if (cur31 == null) {
                    running = false
                    statusCode = ST_ERROR
                    statusArg = getString(
                        R.string.log_invalid_config)
                    if (!stopAllIfCurrent(genAtEvent)) {
                        return@Thread
                    }
                    stopForeground(true)
                    stopSelf()
                    refreshSurfaces()
                    return@Thread
                }
                log("log_network_changed")
                var newGen31: Int =
                    (generation)!!.incrementAndGet()
                generationSnapshot = newGen31
                networkLossConnecting31 = false
                runRecovery(cur31, newGen31, true)
            } finally {
                if (claimed31) autoRestartInFlight = false
                networkCheckInFlight31.set(false)
            }
        }, "network-return-check").start()
    }
    /** R3-39: map internal config-build errors to localized
     *  user messages (port conflicts/reserved/unsupported);
     *  the raw internal text goes to the log only. */
    private fun userMessage(e: Throwable): String {
        val m = e.message ?: ""
        val port = Regex("(\\d{2,5})").find(m)?.groupValues?.get(1) ?: ""
        return when {
            m.startsWith("port conflict:") && m.contains("reserved") ->
                getString(R.string.log_port_reserved, port)
            m.startsWith("port conflict:") ->
                getString(R.string.log_port_conflict, port)
            m.contains("inbound port reserved") || m.contains("port reserved") ->
                getString(R.string.log_port_reserved, port)
            m.startsWith("unsupported:") || m.startsWith("unsupported ") ->
                getString(R.string.log_unsupported_profile, Health.redact(m))
            else -> getString(R.string.log_config_invalid, Health.redact(m))
        }
    }
    // R3-20 handover debounce state.
    @Volatile private var handoverGen: Int = -1
    @Volatile private var handoverAtMs: Long = 0L
    /** R3-20: physical-network handover reloads at once
     *  (1s debounce, no probe gate) through the existing
     *  recovery, which holds the TUN and rebuilds the
     *  config. The default-callback probe path remains for
     *  data-plane death without a physical switch; both
     *  paths share claimAutoRestart so they cannot double. */
    private fun scheduleHandoverReload(genAtEvent: Int) {
        handoverGen = genAtEvent
        handoverAtMs = System.currentTimeMillis()
        Thread({
            try { Thread.sleep(1000L) } catch (e: InterruptedException) { return@Thread }
            // Debounce: a newer event inside this second wins.
            if (handoverGen != genAtEvent ||
                System.currentTimeMillis() - handoverAtMs < 1000L) return@Thread
            if (!running || statusCode != ST_CONNECTED ||
                !reconnectIntent31 ||
                genAtEvent != (generation)!!.`get`()) return@Thread
            if (!Store(this).getBool("autoReconnect", true)) return@Thread
            if ((AetherEngine.SCAN_ACTIVE)!!.`get`()) {
                deferDeadVerdictForScan(genAtEvent); return@Thread
            }
            if (!claimAutoRestart()) return@Thread
            if (!sleepFlapBackoff(genAtEvent)) { autoRestartInFlight = false; return@Thread }
            if (genAtEvent != (generation)!!.`get`() || !running ||
                !reconnectIntent31) { autoRestartInFlight = false; return@Thread }
            if ((AetherEngine.SCAN_ACTIVE)!!.`get`()) {
                autoRestartInFlight = false
                deferDeadVerdictForScan(genAtEvent); return@Thread
            }
            var cur: Profile? = findProfile(activeId)
            if (cur == null) {
                autoRestartInFlight = false
                running = false
                statusCode = ST_ERROR
                statusArg = getString(R.string.log_invalid_config)
                if (!stopAllIfCurrent(genAtEvent)) return@Thread
                stopForeground(true)
                stopSelf()
                refreshSurfaces()
                return@Thread
            }
            log("log_network_changed")
            var gen: Int = (generation)!!.incrementAndGet()
            generationSnapshot = gen
            networkLossConnecting31 = false
            runRecovery(cur, gen, true)
            autoRestartInFlight = false
        }, "network-handover").start()
    }
    private fun watchNetwork() {
        var cm: android.net.ConnectivityManager? = getSystemService(android.net.ConnectivityManager::class.java)
        if ((cm == null)) {
            return
        }
        if ((netCallback == null)) {
          try {
            netCallback = object : android.net.ConnectivityManager.NetworkCallback() {
            override fun onLost(network: android.net.Network) {
                // Network GONE is not network-available (audit
                // v2.48): probing/restarting into a dead network
                // burned the flap budget and debounced away the
                // real onAvailable. Only clear the debounce so
                // the genuine return is handled at once; the
                // health monitor covers a permanent loss.
                lastNetworkEventMs = (0).toLong()
            }
            override fun onAvailable(network: android.net.Network) {
                // The VPN itself becomes the default network, so this
                // callback fires for our own TUN too. Ignore events in
                // the first 15s after connect and debounce bursts;
                // otherwise probe-fail -> restart -> callback loops
                // and the internet flaps on/off.
                var now: Long = System.currentTimeMillis()
                if ((!(running) || (statusCode != ST_CONNECTED))) {
                    return
                }
                if (((now - startedAt) < 15000L)) {
                    return
                }
                if (((now - lastNetworkEventMs) < 10000L)) {
                    return
                }
                lastNetworkEventMs = now
                val genAtEvent: Int = (generation)!!.`get`()
                Thread({ run __lam26@{
                    if ((genAtEvent != (generation)!!.`get`())) {
                        return@__lam26
                    }
                    var st: Store? = Store(this@IcyVpnService)
                    // MITM/Serverless: ping N/A; the watchdog
                    // in startHealthMonitor covers core death.
                    if (!(pingApplicableActive)) {
                        return@__lam26
                    }
                    if (!((st)!!.getBool("autoReconnect", true))) {
                        return@__lam26
                    }
                    // Two failed probes 5s apart before any restart:
                    // a single transient failure must not tear down TUN.
                    var bytesBeforeProbe: Long = totalBytesForHealth()
                    var speedBefore: Long = totalSpeedNow()
                    if ((probeThroughTunnel(sessionSocksPort, 6000, genAtEvent) >= (0).toLong())) {
                        return@__lam26
                    }
                    try {
                        Thread.sleep((5000).toLong())
                    } catch (e: InterruptedException) {
                        return@__lam26
                    }
                    if (((!(running) || (statusCode != ST_CONNECTED)) || (genAtEvent != (generation)!!.`get`()))) {
                        return@__lam26
                    }
                    if ((probeThroughTunnel(sessionSocksPort, 6000, genAtEvent) >= (0).toLong())) {
                        return@__lam26
                    }
                    // Heavy transfer in flight / stale stats:
                    // only a DEAD verdict may restart; byte
                    // advance proves alive and frozen counters
                    // prove nothing (audit v2.42/v2.44A).
                    if ((Health.healthProbeVerdict(false, (totalBytesForHealth() - bytesBeforeProbe), statsAgeMs(), Math.max(speedBefore, totalSpeedNow())) != Health.ProbeVerdict.DEAD)) {
                        return@__lam26
                    }
                    if ((genAtEvent != (generation)!!.`get`())) {
                        return@__lam26
                    }
                    if ((AetherEngine.SCAN_ACTIVE)!!.`get`()) {
                        deferDeadVerdictForScan(genAtEvent)
                        return@__lam26
                    }
                    if (!(claimAutoRestart())) {
                        return@__lam26
                    }
                    if (!(sleepFlapBackoff(genAtEvent))) {
                        autoRestartInFlight = false
                        return@__lam26
                    }
                    if ((((AetherEngine.SCAN_ACTIVE)!!.`get`() || (genAtEvent != (generation)!!.`get`())) || !(running))) {
                        autoRestartInFlight = false
                        if ((AetherEngine.SCAN_ACTIVE)!!.`get`() && running && genAtEvent == (generation)!!.`get`()) {
                            deferDeadVerdictForScan(genAtEvent)
                        }
                        return@__lam26
                    }
                    // Lookup BEFORE bumping generation
                    // (audit v2.52): a deleted profile left
                    // running/ST_CONNECTED with the health
                    // monitor generation-invalidated — a
                    // dead fake-Connected. Mirror health.
                    var cur: Profile? = findProfile(activeId)
                    if ((cur == null)) {
                        autoRestartInFlight = false
                        running = false
                        statusCode = ST_ERROR
                        statusArg = getString(R.string.log_invalid_config)
                        if (!(stopAllIfCurrent(genAtEvent))) {
                            return@__lam26
                        }
                        stopForeground(true)
                        stopSelf()
                        refreshSurfaces()
                        return@__lam26
                    }
                    log("log_network_changed")
                    var gen: Int = (generation)!!.incrementAndGet()
                    generationSnapshot = gen
                    runRecovery(cur, gen, true)
                } }).start()
            }
            }
            (cm)!!.registerDefaultNetworkCallback((netCallback)!!)
          } catch (e: Exception) {
            // batch8-conc12: register failure is visible, and
            // the callback ref is cleared so a retry can run.
            netCallback = null
            logRaw("network callback register failed: " + e.message)
          }
        }
        // Track the PHYSICAL network separately: once the VPN
        // is default, underlying Wi-Fi<->mobile switches do
        // not fire the default callback (v2.56). Item 31:
        // this watcher also drives proxy-only reconnect,
        // where there is no TUN/underlying claim.
        if ((underlyingCallback == null)) {
          try {
                underlyingCallback = object : android.net.ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: android.net.Network) {
                    var cm2: android.net.ConnectivityManager? = getSystemService(android.net.ConnectivityManager::class.java)
                    // fix2 defect 48: claim on switch too
                    // (claimed network no longer validated),
                    // not only unclaimed/already-ours.
                    // R3-20: a successful claim of a DIFFERENT
                    // physical network while Connected is a
                    // handover: reload after 1s debounce.
                    var before20 = underlyingNetwork
                    if (claimUnderlyingIfEligible(cm2, network, true) &&
                        before20 != null && !network.equals(before20) &&
                        running && statusCode == ST_CONNECTED) {
                        scheduleHandoverReload((generation)!!.`get`())
                    }
                    onPhysicalNetwork31(network, true)
                }
                override fun onLost(network: android.net.Network) {
                    onPhysicalNetwork31(network, false)
                    if (((network != null) && (network)!!.equals(underlyingNetwork))) {
                        // Probe promptly on the new physical
                        // path instead of waiting a health tick.
                        networkChanged5 = true
                        applyUnderlyingNetworks(null)
                    }
                }
                override fun onCapabilitiesChanged(network: android.net.Network,  caps: android.net.NetworkCapabilities) {
                    var cm2: android.net.ConnectivityManager? = getSystemService(android.net.ConnectivityManager::class.java)
                    // Item 31: validation gained = network
                    // returned; validation lost = loss.
                    if (isUnderlyingCandidate(cm2, network)) {
                        onPhysicalNetwork31(network, true)
                    } else if (network.equals(physicalNetwork31)) {
                        onPhysicalNetwork31(network, false)
                    }
                    if (!claimUnderlyingIfEligible(cm2, network,
                            false)
                            && network.equals(underlyingNetwork)
                            && !isUnderlyingCandidate(cm2,
                                network)) {
                        // Claimed network lost validation:
                        // clear it so the next validated
                        // network can be claimed at once.
                        networkChanged5 = true
                        applyUnderlyingNetworks(null)
                    }
                }
                override fun onLinkPropertiesChanged(network: android.net.Network,  lp: android.net.LinkProperties) {
                    // batch9-19: same-network DNS/MTU/proxy change
                    // re-evaluates the underlying network;
                    // fix2 defect 48: a switch is claimed here
                    // too when the old claim is no longer valid.
                    var cm2: android.net.ConnectivityManager? = getSystemService(android.net.ConnectivityManager::class.java)
                    claimUnderlyingIfEligible(cm2, network, true)
                    onPhysicalNetwork31(network, true)
                }
                }
                var req: android.net.NetworkRequest? = ((android.net.NetworkRequest.Builder().addCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET))!!.addCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_VPN))!!.build()
                (cm)!!.registerNetworkCallback((req)!!, (underlyingCallback)!!)
          } catch (e: Exception) {
            // batch8-conc12: register failure is visible, and
            // the callback ref is cleared so a retry can run.
            underlyingCallback = null
            logRaw("network callback register failed: " + e.message)
          }
        }
    }
    private fun findProfile(id: String?): Profile? {
        __loop27@ for (p in (Store(this).loadProfiles())!!) {
            if (((p)!!.id)!!.equals(id)) {
                return p
            }
        }
        return null
    }
    /** stopAll only if gen still owns the service. */
    private fun stopAllIfCurrent(gen: Int): Boolean {
        synchronized((lifecycleLock)!!) {
            if ((gen != (generation)!!.`get`())) {
                return false
            }
            stopAllLocked()
            return true
        }
    }
    private fun stopAll() {
        configuredProbeUrl = ""
        synchronized((lifecycleLock)!!) {
            stopAllLocked()
        }
    }
    /** Stop teardown (engine waitExit up to seconds) off the main
         *  thread (audit v2.38): publish Disconnected first, tear down
         *  in background; a newer session's core is never touched. */
    private fun stopAllAsync(stopGen: Int) {
        running = false
        // No stale session data on Home while teardown runs
        // (audit v2.48): exit IP/totals clear now, not seconds
        // later in stopAllLocked.
        exitIp = ""
        exitCountry = ""
        exitCity = ""
        activePingMs = Health.PING_UNKNOWN
        upBytes = (0).toLong()
        downBytes = (0).toLong()
        directUpBytes = (0).toLong()
        directDownBytes = (0).toLong()
        zeroSpeeds()
        if ((statusCode != ST_ERROR)) {
            statusCode = ST_DISCONNECTED
            statusArg = ""
        }
        syncFetchGate()
        try {
            stopForeground(true)
        } catch (ignored: Throwable) {
        }
        try {
            var nm: NotificationManager? = getSystemService(NotificationManager::class.java)
            if ((nm != null)) {
                (nm)!!.cancel(1)
            }
        } catch (ignored: Throwable) {
        }
        refreshSurfaces()
        Thread({ run __lam28@{
            synchronized((lifecycleLock)!!) {
                // Newer start already claimed the core: its own
                // recovery teardown handled the old engines.
                if ((coreOwnerGen > stopGen)) {
                    return@__lam28
                }
                if (((generation)!!.`get`() == stopGen)) {
                    stopAllLocked(false)
                } else if (((coreOwnerGen >= 0) && (coreOwnerGen < stopGen))) {
                    stopCoreOnlyLocked()
                }
            }
            if (((generation)!!.`get`() == stopGen)) {
                stopSelf()
            }
        } }).start()
    }
    private fun stopAllLocked() {
        stopAllLocked(true)
    }
    private fun stopAllLocked(bump: Boolean) {
        // Terminal teardown only (stop/revoke/error):
        // retries use stopCoreOnly and keep the intent.
        reconnectIntent31 = false
        networkLossConnecting31 = false
        expectedExitRegion = ""
        // Terminal error: never resurrect after update (v2.56).
        // A plain teardown while CONNECTED (update kill) keeps
        // the flag.
        if ((statusCode == ST_ERROR)) {
            persistWasConnected(false, "")
        }
        // Every stop invalidates in-flight starts/recovery loops,
        // whichever caller forgot to bump generation (audit v2.23).
        if (bump) {
            generationSnapshot = (generation)!!.incrementAndGet()
        }
        autoRestartInFlight = false
        stopCoreOnlyLocked()
        // Preserve a just-set error state for the UI instead of
        // overwriting it with plain Disconnected.
        if ((statusCode != ST_ERROR)) {
            statusCode = ST_DISCONNECTED
            statusArg = ""
        }
        activeName = ""
        activeId = ""
        activeProtocol = ""
        activePingMs = Health.PING_UNKNOWN
        exitIp = ""
        exitCountry = ""
        exitCity = ""
        upBytes = (0).toLong()
        downBytes = (0).toLong()
        directUpBytes = (0).toLong()
        directDownBytes = (0).toLong()
        zeroSpeeds()
        proxyOnlyActive = false
        log("log_disconnected")
    }
    override fun onRevoke() {
        // batch10-23: tell the user why it stopped (another VPN
        // took over / permission revoked), not plain Disconnected.
        reconnectIntent31 = false
        networkLossConnecting31 = false
        statusCode = ST_ERROR
        statusArg = getString(R.string.log_revoked)
        log("log_revoked")
        persistWasConnected(false, "")
        var gen: Int = (generation)!!.incrementAndGet()
        generationSnapshot = gen
        // Async teardown: onRevoke runs on the main thread and
        // engine stop can wait seconds (audit v2.52 ANR).
        stopAllAsync(gen)
        stopForeground(true)
        refreshSurfaces()
        super.onRevoke()
    }
    override fun onDestroy() {
        reconnectIntent31 = false
        networkLossConnecting31 = false
        var gen: Int = (generation)!!.incrementAndGet()
        generationSnapshot = gen
        stopAllAsync(gen)
        // main-thread ANR guard (v2.52)
        if ((netCallback != null)) {
            try {
                var cm: android.net.ConnectivityManager? = getSystemService(android.net.ConnectivityManager::class.java)
                if ((cm != null)) {
                    (cm)!!.unregisterNetworkCallback((netCallback)!!)
                }
            } catch (ignored: Exception) {
            }
            netCallback = null
        }
        if ((underlyingCallback != null)) {
            try {
                var cm: android.net.ConnectivityManager? = getSystemService(android.net.ConnectivityManager::class.java)
                if ((cm != null)) {
                    (cm)!!.unregisterNetworkCallback((underlyingCallback)!!)
                }
            } catch (ignored: Exception) {
            }
            underlyingCallback = null
        }
        refreshSurfaces()
        super.onDestroy()
    }
    // ---------- Notification (designed, English-only, live speed) ----------
    private fun startForegroundWith(name: String?) {
        var n: Notification? = buildNotification(name)
        if ((Build.VERSION.SDK_INT >= 34)) {
            startForeground(1, (n)!!, android.content.pm.ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(1, (n)!!)
        }
    }
    private var lastNotifKey20: String? = null
    private fun updateNotification() {
        // Unchanged notification is not rebuilt/reposted
        // every tick (batch3-20).
        // fix2 defect 37: dedupe key covers direct speeds,
        // notifSpeed and theme/language prefs that
        // buildNotification renders, so a settings change is
        // never swallowed by an unchanged proxy-speed key.
        var notifPrefs: Map<String, *> = try {
            getSharedPreferences("icyng",
                android.content.Context.MODE_PRIVATE).all
        } catch (ignored: Throwable) { emptyMap<String, Any>() }
        var key20: String = Health.notificationDedupeKey(
            statusCode, running, statusDirection,
            upSpeed, downSpeed, directUpSpeed, directDownSpeed,
            activePingMs, activeName, activeProtocol,
            (notifPrefs["notifSpeed"] as? Boolean) ?: false,
            notifPrefs["appearance"] as? String,
            notifPrefs["theme"] as? String,
            notifPrefs["themeId"] as? String,
            (notifPrefs["dynamicColor"] as? Boolean) ?: false,
            notifPrefs["language"] as? String)
        if (key20.equals(lastNotifKey20)) return
        lastNotifKey20 = key20
        // A stats/exit thread racing Stop must not resurrect the
        // ongoing notification after stopForeground (audit v2.38).
        if ((!(running) && (statusCode != ST_CONNECTING))) {
            return
        }
        var genAtBuild: Int = (generation)!!.`get`()
        try {
            var nm: NotificationManager? = getSystemService(NotificationManager::class.java)
            var n: android.app.Notification? = buildNotification(activeName)
            // Stop during build bumps generation: never resurrect.
            if (((genAtBuild != (generation)!!.`get`()) || (!(running) && (statusCode != ST_CONNECTING)))) {
                return
            }
            if ((nm != null)) {
                (nm)!!.notify(1, (n)!!)
            }
        } catch (ignored: Throwable) {
        }
    }
    private fun statusIconRes(): Int {
        // Four supplied states (traffic icons zip 4ad19c93):
        // idle / upload / download / both, white, chosen only
        // from real measured traffic direction.
        var dir: Int = if (statusCode == ST_CONNECTED) statusDirection else 0
        return when (dir) {
            1 -> R.drawable.ic_stat_icyng_up
            2 -> R.drawable.ic_stat_icyng_down
            3 -> R.drawable.ic_stat_icyng_updown
            else -> R.drawable.ic_stat_icyng_idle
        }
    }
    private fun buildNotification(name: String?): Notification? {
        // Notification always fully English (owner v3.02),
        // including buttons, in every language incl. Persian.
        var lc: android.content.Context? = L10n.wrapEnglish(this)
        var channelId: String? = "icyng-vpn"
        var nm: NotificationManager? = getSystemService(NotificationManager::class.java)
        if (((nm != null) && (Build.VERSION.SDK_INT >= 26))) {
            (nm)!!.createNotificationChannel(NotificationChannel(channelId, (lc)!!.getString(R.string.notif_channel), NotificationManager.IMPORTANCE_LOW))
        }
        var flags: Int = (PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
        var openPi: PendingIntent? = PendingIntent.getActivity(lc, 72, Intent(lc, MainActivity::class.java).setAction("com.ali.icyng.NOTIF_OPEN").addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP), flags)
        // Foreground-service PendingIntents (owner: restart button
        // did nothing): plain getService cannot start the FGS on
        // Android 12+ background restrictions.
        var stopPi: PendingIntent? = (if ((Build.VERSION.SDK_INT >= 26)) PendingIntent.getForegroundService(lc, 1, Intent(lc, IcyVpnService::class.java).setAction(ACTION_STOP), flags) else PendingIntent.getService(lc, 1, (Intent(lc, IcyVpnService::class.java).setAction(ACTION_STOP))!!, flags))
        var restartPi: PendingIntent? = (if ((Build.VERSION.SDK_INT >= 26)) PendingIntent.getForegroundService(lc, 2, Intent(lc, IcyVpnService::class.java).setAction(ACTION_RESTART), flags) else PendingIntent.getService(lc, 2, (Intent(lc, IcyVpnService::class.java).setAction(ACTION_RESTART))!!, flags))
        // Tidy notification (owner): status + speed only.
        // Light prefs read (audit v3.04), no Store per build.
        var showSpeed: Boolean = try {
            (getSharedPreferences("icyng", Context.MODE_PRIVATE)
                .all["notifSpeed"] as? Boolean) ?: false
        } catch (ignored: Throwable) { false }
        // Owner screenshot: proxy and direct UNDER each other, one
        // line each, nothing extra. Both speeds are measured from
        // core outbound stats (proxy-* and direct tags) with English
        // digits, never invented; direct is a real 0 when no direct
        // traffic flowed, not a placeholder dash.
        var proxyLine: String? = ((((java.lang.String.valueOf((lc)!!.getString(R.string.notif_proxy)) + " ↓") + L10n.speed(this, downSpeed)) + " ↑") + L10n.speed(this, upSpeed))
        var directLine: String? = ((((java.lang.String.valueOf((lc)!!.getString(R.string.notif_direct)) + " ↓") + L10n.speed(this, directDownSpeed)) + " ↑") + L10n.speed(this, directUpSpeed))
        var speedText: String? = ((proxyLine + "\n") + directLine)
        var nb: Notification.Builder? = (if ((Build.VERSION.SDK_INT >= 26)) Notification.Builder(lc, channelId) else Notification.Builder(lc))
        if (Build.VERSION.SDK_INT >= 31) {
            (nb)!!.setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE)
        }
        // Speed only while really connected (v3.04 audit):
        // connecting/error BigText showed stale speeds.
        var showSpeedNow: Boolean = notificationShowsSpeed(showSpeed, running, statusCode)
        if (showSpeedNow) {
            // BigText so both lines are really shown, not clipped
            // to the single collapsed line.
            (nb)!!.setStyle(Notification.BigTextStyle().bigText(speedText))
        }
        // Title: sanitized profile name (audit v3.02: raw
        // names carried bidi/control/newline spoofing into the
        // notification and could split a surrogate pair at the
        // 40-char cut). Status text: the REAL state, never
        // "Connecting" for disconnected/error. All strings via
        // the English-only context above.
        var stateText: String? = Health.notificationState(running, statusCode)
        var statusTitle: String? = (if ("connecting".equals(stateText)
                && "aether".equals(activeProtocol))
            "Connecting Aether\u2026"
            else (lc)!!.getString(when (stateText) {
            "connected" -> R.string.notif_connected_title
            "connecting" -> R.string.notif_connecting_title
            "error" -> R.string.widget_error
            else -> R.string.widget_disconnected
        }))
        if (!"connected".equals(stateText) &&
            !"connecting".equals(stateText)) {
            statusTitle = "IcyNG — " + statusTitle
        }
        var cleanName: String? = Health.notificationTitle(sanitizeNotificationName(name ?: ""), statusTitle)
        return ((((((((((nb)!!.setVisibility(android.app.Notification.VISIBILITY_PRIVATE).setContentTitle(cleanName))!!.setContentText((if (showSpeedNow) speedText else statusTitle)))!!.setSmallIcon(statusIconRes()))!!.setContentIntent((openPi)!!))!!.addAction(Notification.Action.Builder(null, (lc)!!.getString(R.string.notif_stop), stopPi).build()))!!.addAction(Notification.Action.Builder(null, (lc)!!.getString(R.string.notif_restart), restartPi).build()))!!.setColor(notificationAccent()))!!.setOngoing(true))!!.setOnlyAlertOnce(true))!!.build()
    }
    // PattNG: title is the config name; status is
    // only the fallback when no name is known.
    // Approved icon: yellow dot fixed on top when
    // idle; rotating around the ring only while
    // traffic is actually flowing (measured speeds).
    /** Notification accent follows the chosen theme/appearance and,
         *  when enabled, the system dynamic color (same rule as UI). */
    private fun notificationAccent(): Int {
        try {
            // Light prefs read (audit v3.04): no full Store
            // construction per notification build; palette
            // resolves theme/themeId/dynamicColor like the UI.
            var prefs304: Map<String, *> =
                getSharedPreferences("icyng", Context.MODE_PRIVATE).all
            fun prefStr304(k: String): String? =
                prefs304[k] as? String
            var night: Int = (((getResources())!!.getConfiguration())!!.uiMode and android.content.res.Configuration.UI_MODE_NIGHT_MASK)
            var dark: Boolean = Theme.isDark(
                prefStr304("appearance") ?: Theme.APPEARANCE_SYSTEM,
                (night == android.content.res.Configuration.UI_MODE_NIGHT_YES))
            var dyn304: Boolean =
                (prefs304["dynamicColor"] as? Boolean) ?: false
            if ((Theme.dynamicApplies305(Theme.resolveId307(
                    prefStr304("theme"), prefStr304("themeId")), dyn304)
                    && Theme.dynamicApplies(Theme.resolveId307(
                        prefStr304("theme"), prefStr304("themeId")),
                        true, Build.VERSION.SDK_INT))) {
                return getColor((if (dark) android.R.color.system_accent1_200 else android.R.color.system_accent1_600))
            }
            return (Theme.palette(Theme.resolveThemeId(
                prefStr304("theme"), prefStr304("themeId")),
                dark))!!.primary
        } catch (e: Throwable) {
            return (Theme.palette("blue", true))!!.primary
        }
    }
    companion object {
        /** Public IPv4 routes for Bypass LAN: complement of
         *  10/8, 100.64/10 (CGNAT), 127/8 (loopback),
         *  169.254/16 (link-local), 172.16/12, 192.168/16,
         *  224/4 (multicast) and 240/4 (reserved/broadcast),
         *  finding 60. Those ranges stay off the TUN (LAN /
         *  mDNS / discovery reachability); the chosen DNS
         *  server is re-routed in as a /32 by the builder.
         *  The FakeDNS pool 198.18/15 stays routed in. */
        @JvmField val PUBLIC_V4_ROUTES: Array<String> = arrayOf(
            "0.0.0.0/5", "8.0.0.0/7", "11.0.0.0/8", "12.0.0.0/6", "16.0.0.0/4", "32.0.0.0/3", "64.0.0.0/3", "96.0.0.0/6", "100.0.0.0/10", "100.128.0.0/9", "101.0.0.0/8", "102.0.0.0/7", "104.0.0.0/5", "112.0.0.0/5", "120.0.0.0/6", "124.0.0.0/7", "126.0.0.0/8", "128.0.0.0/3", "160.0.0.0/5", "168.0.0.0/8", "169.0.0.0/9", "169.128.0.0/10", "169.192.0.0/11", "169.224.0.0/12", "169.240.0.0/13", "169.248.0.0/14", "169.252.0.0/15", "169.255.0.0/16", "170.0.0.0/7", "172.0.0.0/12", "172.32.0.0/11", "172.64.0.0/10", "172.128.0.0/9", "173.0.0.0/8", "174.0.0.0/7", "176.0.0.0/4", "192.0.0.0/9", "192.128.0.0/11", "192.160.0.0/13", "192.169.0.0/16", "192.170.0.0/15", "192.172.0.0/14", "192.176.0.0/12", "192.192.0.0/10", "193.0.0.0/8", "194.0.0.0/7", "196.0.0.0/6", "200.0.0.0/5", "208.0.0.0/4")

        const val ACTION_START: String = "com.ali.icyng.START"
        @Volatile @JvmField var lastWasRefreshMs: Long = 0L
        const val ACTION_STOP: String = "com.ali.icyng.STOP"
        const val ACTION_TOGGLE: String = "com.ali.icyng.TOGGLE"
        const val ACTION_RESTART: String = "com.ali.icyng.RESTART"
        const val ACTION_REFRESH: String = "com.ali.icyng.REFRESH"
        @Volatile @JvmField var running: Boolean = false
        const val ST_DISCONNECTED: Int = 0
        const val ST_CONNECTING: Int = 1
        const val ST_CONNECTED: Int = 2
        const val ST_ERROR: Int = 3
        @Volatile @JvmField var statusCode: Int = ST_DISCONNECTED
        @Volatile @JvmField var statusArg: String? = ""
        @Volatile @JvmField var activeName: String? = ""
        @Volatile @JvmField var activeId: String? = ""
        @Volatile @JvmField var activeProtocol: String? = ""
        @Volatile @JvmField var activePingMs: Long = Health.PING_UNKNOWN
        @Volatile @JvmField var exitIp: String? = ""
        @Volatile @JvmField var exitCountry: String? = ""
        internal @Volatile @JvmField var expectedExitRegion: String? = ""
        /** Expected measured exit country for the active
         *  Psiphon/Aether shape; mismatch fails closed. */
        @Volatile @JvmField var exitCity: String? = ""
        @Volatile @JvmField var startedAt: Long = (0).toLong()
        @Volatile @JvmField var startedElapsedMs: Long = (0).toLong()
        /** Session seconds from the monotonic clock
         *  (batch3-7): wall-clock changes cannot make the
         *  duration negative or jump. */
        @JvmStatic fun sessionSeconds(): Long {
            if (startedElapsedMs <= 0L) return 0L
            return Math.max(0L,
                (android.os.SystemClock.elapsedRealtime() - startedElapsedMs) / 1000L)
        }
        @Volatile @JvmField var upBytes: Long = (0).toLong()
        @Volatile @JvmField var downBytes: Long = (0).toLong()
        @Volatile @JvmField var upSpeed: Long = (0).toLong()
        @Volatile @JvmField var downSpeed: Long = (0).toLong()
        @Volatile @JvmField var statusDirection: Int = 0
        @Volatile @JvmField var directUpSpeed: Long = (0).toLong()
        @Volatile @JvmField var directDownSpeed: Long = (0).toLong()
        internal @Volatile @JvmField var directUpBytes: Long = (0).toLong()
        internal @Volatile @JvmField var directDownBytes: Long = (0).toLong()
        private @Volatile var lastStatsOkAtMs: Long = (0).toLong()
        @Volatile @JvmField var sessionLoopbackUser: String? = ""
        @Volatile @JvmField var sessionLoopbackPass: String? = ""
        @Volatile @JvmField var proxyOnlyActive: Boolean = false
        @Volatile @JvmField var pingApplicableActive: Boolean = true
        @Volatile @JvmField var sessionSocksPort: Int = 10808
        @JvmField val logs: MutableList<Array<String?>?>? = ArrayList<Array<String?>?>()
        @Volatile @JvmField var aetherActive: Boolean = false
        @Volatile @JvmField var hysteria1Active: Boolean = false
        @Volatile @JvmField var currentStage: String? = ""
        private val generation: java.util.concurrent.atomic.AtomicInteger? = java.util.concurrent.atomic.AtomicInteger(0)
        /** MITM probe factory for the live episode (table 1);
         *  null = system trust. Probe-only, never user
         *  traffic. */
        @Volatile @JvmField var mitmProbeFactory:
            javax.net.ssl.SSLSocketFactory? = null
        private val lifecycleLock: Any? = Any()
        @JvmStatic fun logStamp4(): String {
            var f = java.text.SimpleDateFormat("HH:mm:ss", java.util.Locale.US)
            return f.format(java.util.Date())
        }
        @JvmStatic fun alwaysOn5(ctx: android.content.Context?): Boolean { return try { android.os.Build.VERSION.SDK_INT >= 29 && (ctx as? android.net.VpnService)?.isAlwaysOn() == true } catch (ignored: Throwable) { false } }
        @JvmStatic fun cleanupLegacyState(
                ctx: android.content.Context?) {
            // Root/Tor removed: generated-state scrub only.
            // Stored rootMode, the rootStateActive marker and
            // tor profiles are preserved and fail closed by
            // name; RemovedFeatures owns the bounded orphan
            // teardown. No activation path remains.
            if (ctx == null) return
            RemovedFeatures.scrubAsync(ctx)
        }
        @JvmStatic fun log(resName: String?, vararg args: String?) {
            synchronized((logs)!!) {
                var e: Array<String?>? = arrayOfNulls<String>(5)
                (e)!![3] = logStamp4()
                // Item 11: tag with the active profile so an
                // Aether editor shows only that config's log.
                (e)!![4] = activeId ?: ""
                (e)!![0] = resName
                (e)!![1] = capLog(if (((args)!!.size > 0)) Health.redact((args)!![0]) else "")
                (e)!![2] = capLog(if (((args)!!.size > 1)) Health.redact((args)!![1]) else "")
                (logs)!!.add(e)
                // batch8-perf18: trim in one batch, not head
                // removals under the log lock.
                if (((logs)!!.size > 1100)) {
                    (logs)!!.subList(0, (logs)!!.size - 1000).clear()
                }
            }
        }
        /** batch8-privacy-9: per-entry log cap. */
        internal @JvmStatic fun capLog(s: String?): String? {
            var t: String = s ?: ""
            return if (t.length > 2000) {
                t.substring(0, 2000) + "…"
            } else t
        }
        /** Item 11: log tagged for one profile (scan/register
         *  of an unsaved or non-active config), never activeId. */
        @JvmStatic fun logFor(profileId: String?, resName: String?, arg: String?) {
            synchronized((logs)!!) {
                var e: Array<String?>? = arrayOfNulls<String>(5)
                (e)!![3] = logStamp4()
                (e)!![4] = profileId ?: ""
                (e)!![0] = resName
                (e)!![1] = capLog(Health.redact(arg))
                (e)!![2] = ""
                (logs)!!.add(e)
                if (((logs)!!.size > 1100)) {
                    (logs)!!.subList(0, (logs)!!.size - 1000).clear()
                }
            }
        }
        @JvmStatic fun logRaw(s: String?) {
            log("raw", s)
        }
        internal @JvmStatic fun logRawRedacted(s: String?) {
            synchronized((logs)!!) {
                var e: Array<String?>? = arrayOfNulls<String>(5)
                (e)!![3] = logStamp4()
                (e)!![4] = activeId ?: ""
                (e)!![0] = "raw"
                (e)!![1] = capLog(Health.redact(s)) // vc32600: actually redact raw engine/core lines
                (e)!![2] = ""
                (logs)!!.add(e)
                if (((logs)!!.size > 1100)) {
                    (logs)!!.subList(0, (logs)!!.size - 1000).clear()
                }
            }
        }
        /** Real notification state (audit v3.02). */
        /** Speed lines only in the connected state (v3.04). */
        internal @JvmStatic fun notificationShowsSpeed(showSpeed: Boolean, running: Boolean, statusCode: Int): Boolean {
            return showSpeed && running && statusCode == ST_CONNECTED
        }
        internal @JvmStatic fun notificationState(running: Boolean, statusCode: Int): String? {
            return when {
                running && statusCode == ST_CONNECTED -> "connected"
                statusCode == ST_CONNECTING -> "connecting"
                statusCode == ST_ERROR -> "error"
                else -> "disconnected"
            }
        }
        /** Strip control/bidi/format chars (u202a-u202e,
             *  u2066-u2069 are FORMAT type), collapse
             *  whitespace, cap at 40 code points. */
        internal @JvmStatic fun sanitizeNotificationName(name: String?): String? {
            if (name == null) return ""
            var sb: StringBuilder? = StringBuilder()
            var count: Int = 0
            var i: Int = 0
            var lastSpace: Boolean = true
            while (i < (name)!!.length && count < 40) {
                var cp: Int = (name)!!.codePointAt(i)
                i += Character.charCount(cp)
                var type: Int = Character.getType(cp)
                if (cp < 0x20 || cp == 0x7f ||
                    type == Character.CONTROL.toInt() ||
                    type == Character.FORMAT.toInt()) {
                    cp = 0x20
                }
                if (Character.isWhitespace(cp)) {
                    if (lastSpace) continue
                    cp = 0x20
                    lastSpace = true
                } else {
                    lastSpace = false
                }
                (sb)!!.appendCodePoint(cp)
                count++
            }
            var out: String = ((sb)!!.toString()).trim { it <= ' ' }
            if (count >= 40 && i < (name)!!.length) out += "…"
            return out
        }
        internal @JvmStatic fun syncFetchGate() {
            Updater.fetchBlockedConnecting = (statusCode == ST_CONNECTING)
            Updater.noteFetchGateChanged()
            if (Updater.fetchBlockedConnecting) {
                Health.cancelDirectFetches()
            }
        }
        internal @JvmStatic fun zeroSpeeds() {
            statusDirection = 0
            upSpeed = (0).toLong()
            downSpeed = (0).toLong()
            directUpSpeed = (0).toLong()
            directDownSpeed = (0).toLong()
        }
        private @JvmStatic fun totalSpeedNow(): Long {
            return Health.totalSpeedBytesPerSec(upSpeed, downSpeed, directUpSpeed, directDownSpeed)
        }
        private @JvmStatic fun totalBytesForHealth(): Long {
            return downBytes
        }
        private @JvmStatic fun statsAgeMs(): Long {
            var at: Long = lastStatsOkAtMs
            return ((if ((at <= (0).toLong())) (-(1)).toLong() else (System.currentTimeMillis() - at))).toLong()
        }
        private @JvmStatic fun installLoopbackAuthenticator() {
            val user: String? = sessionLoopbackUser
            val pass: String? = sessionLoopbackPass
            val port: Int = sessionSocksPort
            if (!(Health.loopbackCredsUsable(user, pass))) {
                return
            }
            java.net.Authenticator.setDefault(object : java.net.Authenticator() {
            protected override fun getPasswordAuthentication(): java.net.PasswordAuthentication? {
                if (("127.0.0.1".equals(getRequestingHost()) && (getRequestingPort() == port))) {
                    return java.net.PasswordAuthentication(user, (pass)!!.toCharArray())
                }
                return null
            }
            })
        }
        private @JvmStatic fun clearLoopbackCreds() {
            sessionLoopbackUser = ""
            sessionLoopbackPass = ""
            try {
                java.net.Authenticator.setDefault(null)
            } catch (ignored: Throwable) {
            }
        }
        private @JvmStatic fun readSmallFile(f: java.io.File?): String? {
            try {
                if ((((f == null) || !((f)!!.isFile())) || ((f)!!.length() > 65536))) {
                    return ""
                }
                var `data`: ByteArray? = ByteArray(((f)!!.length()).toInt())
                val `in`: java.io.FileInputStream? = java.io.FileInputStream(f)
                var __ex31: Throwable? = null
                try {
                    var off: Int = 0
                    var n: Int = 0
                    __loop32@ while (((off < (data)!!.size) && ((run { n = (`in`)!!.read(`data`, off, ((data)!!.size - off)); n }) >= 0))) {
                        off = (off + n)
                    }
                    if ((off != (data)!!.size)) {
                        return ""
                    }
                } catch (__t: Throwable) { __ex31 = __t; throw __t } finally {
                    try { `in`?.close() } catch (__ce: Throwable) { if (__ex31 == null) throw __ce else __ex31!!.addSuppressed(__ce) }
                }
                return String((`data`)!!, java.nio.charset.StandardCharsets.UTF_8)
            } catch (e: Exception) {
                return ""
            }
        }
        @JvmStatic fun currentGeneration(): Int {
            return generationSnapshot
        }
        private @Volatile var generationSnapshot: Int = 0
        @JvmStatic fun extractGeoAssets(ctx: Context?): Boolean {
            synchronized((GeoUpdate::class.java)!!) {
                return extractGeoAssetsLocked(ctx)
            }
        }
        private val GEO_ASSET_SIZES: MutableMap<String?, Long?>? = java.util.concurrent.ConcurrentHashMap<String?, Long?>()
        private @JvmStatic fun extractGeoAssetsLocked(ctx: Context?): Boolean {
            var dir: File? = (ctx)!!.getFilesDir()
            GeoUpdate.recoverGeoSet(dir)
            var allOk: Boolean = true
            __loop33@ for (name in arrayOf("geoip.dat", "geosite.dat")) {
                var `out`: File? = File(dir, name)
                var userUpdated: Boolean = GeoUpdate.isGeoUpdated(dir, name)
                if ((userUpdated && Health.geoAssetUsable((`out`)!!.exists(), ((`out`)!!.length()).toLong(), (-(1)).toLong(), true))) {
                    continue@__loop33
                }
                var cachedSize: Long? = (GEO_ASSET_SIZES)!!.`get`(name)
                if (((!(userUpdated) && (cachedSize != null)) && Health.geoAssetUsable((`out`)!!.exists(), ((`out`)!!.length()).toLong(), (cachedSize)!!, false))) {
                    continue@__loop33
                }
                val `in`: InputStream? = ((ctx)!!.getAssets())!!.`open`(name)
                try {
                    var __ex34: Throwable? = null
                    try {
                        var assetSize: Long = ((`in`)!!.available()).toLong()
                        (GEO_ASSET_SIZES)!!.put(name, assetSize)
                        if ((!(userUpdated) && Health.geoAssetUsable((`out`)!!.exists(), ((`out`)!!.length()).toLong(), assetSize, false))) {
                            continue@__loop33
                        }
                        var tmp: File? = File(dir, (name + ".extract-tmp"))
                        val fos: FileOutputStream? = FileOutputStream(tmp)
                        var __ex35: Throwable? = null
                        try {
                            var buf: ByteArray? = ByteArray(65536)
                            var n: Int = 0
                            __loop36@ while (((run { n = (`in`)!!.read(buf); n }) >= 0)) {
                                (fos)!!.write((buf)!!, 0, n)
                            }
                        } catch (__t: Throwable) { __ex35 = __t; throw __t } finally {
                            try { fos?.close() } catch (__ce: Throwable) { if (__ex35 == null) throw __ce else __ex35!!.addSuppressed(__ce) }
                        }
                        if (!(Health.geoAssetUsable((tmp)!!.exists(), ((tmp)!!.length()).toLong(), assetSize, false))) {
                            (tmp)!!.delete()
                            log("log_geo_extract_failed", name)
                            allOk = false
                            continue@__loop33
                        }
                        if (!((tmp)!!.renameTo(`out`))) {
                            val in2: InputStream? = ((ctx)!!.getAssets())!!.`open`(name)
                            val fos: FileOutputStream? = FileOutputStream(`out`)
                            var __ex37: Throwable? = null
                            try {
                                var __ex38: Throwable? = null
                                try {
                                    var buf: ByteArray? = ByteArray(65536)
                                    var n: Int = 0
                                    __loop39@ while (((run { n = (in2)!!.read(buf); n }) >= 0)) {
                                        (fos)!!.write((buf)!!, 0, n)
                                    }
                                } catch (__t: Throwable) { __ex38 = __t; throw __t } finally {
                                    try { fos?.close() } catch (__ce: Throwable) { if (__ex38 == null) throw __ce else __ex38!!.addSuppressed(__ce) }
                                }
                            } catch (__t: Throwable) { __ex37 = __t; throw __t } finally {
                                try { in2?.close() } catch (__ce: Throwable) { if (__ex37 == null) throw __ce else __ex37!!.addSuppressed(__ce) }
                            }
                            (tmp)!!.delete()
                        }
                        if (!(Health.geoAssetUsable((`out`)!!.exists(), ((`out`)!!.length()).toLong(), assetSize, false))) {
                            log("log_geo_extract_failed", name)
                            allOk = false
                        }
                    } catch (__t: Throwable) { __ex34 = __t; throw __t } finally {
                        try { `in`?.close() } catch (__ce: Throwable) { if (__ex34 == null) throw __ce else __ex34!!.addSuppressed(__ce) }
                    }
                } catch (e: Throwable) {
                    if (!(Health.geoAssetUsable((`out`)!!.exists(), ((`out`)!!.length()).toLong(), (-(1)).toLong(), userUpdated))) {
                        log("log_geo_extract_failed", name)
                        allOk = false
                    }
                }
            }
            return allOk
        }
        private @Volatile var coreInited: Boolean = false
        @JvmStatic fun initCore(ctx: Context?): Boolean {
            synchronized(IcyVpnService::class.java) {
                if (!(extractGeoAssets(ctx))) {
                    log("log_core_init_failed", "geo assets unavailable")
                    return false
                }
                if (coreInited) {
                    return true
                }
                try {
                    Libv2ray.initCoreEnv(((ctx)!!.getFilesDir())!!.getAbsolutePath(), "")
                    coreInited = true
                    return true
                } catch (e: Throwable) {
                    log("log_core_init_failed", Health.redact(java.lang.String.valueOf((e)!!.message)))
                    return false
                }
            }
        }
        internal @JvmStatic fun reapplyConsent(p: Profile?, allowInsecure: Boolean): Profile? {
            return reapplyConsent(p, allowInsecure, false)
        }
        internal @JvmStatic fun reapplyConsent(p: Profile?, allowInsecure: Boolean, userChoseDnsOutside: Boolean): Profile? {
            if ((p != null)) {
                (p)!!.stripUserAllowInsecure()
                if ((allowInsecure && !((p)!!.hasValidPin()))) {
                    ((p)!!.params)!!.put("user_allow_insecure", "1")
                }
                (p)!!.stripUserDnsOutside()
                if ((userChoseDnsOutside && (p)!!.dnsOutsideRequested())) {
                    ((p)!!.params)!!.put(Profile.USER_DNS_OUTSIDE_KEY, "1")
                }
            }
            return p
        }
        // R3-18: unanswered greeting connections are kept
        // (one per port) so repeated polls do not pile dead
        // connections into the listener backlog.
        private val socksWaitLock = Any()
        private val socksWaiting = HashMap<Int, java.net.Socket>()
        /** Real SOCKS5 greeting check, not bare TCP: a bound
         *  but non-serving or foreign listener is not alive.
         *  Method 0xFF (auth required, none offered) still
         *  proves a SOCKS listener, not a connection. */
        internal @JvmStatic fun socksListening(socksPort: Int): Boolean {
            val kept = synchronized(socksWaitLock) { socksWaiting.remove(socksPort) }
            if (kept != null) {
                when (readSocksGreeting(kept)) {
                    1 -> { /* late answer; a fresh connection proves "alive now" */ }
                    0 -> { synchronized(socksWaitLock) { socksWaiting[socksPort] = kept }; return false }
                    else -> return false
                }
            }
            val s = java.net.Socket()
            try {
                s.connect(java.net.InetSocketAddress("127.0.0.1", socksPort), 400)
                if (s.localSocketAddress == s.remoteSocketAddress) { s.close(); return false }
                s.getOutputStream().write(byteArrayOf(5, 1, 0))
                s.getOutputStream().flush()
            } catch (e: Exception) { try { s.close() } catch (_: Exception) {}; return false }
            return when (readSocksGreeting(s)) {
                1 -> true
                0 -> { synchronized(socksWaitLock) { socksWaiting.put(socksPort, s)?.close() }; false }
                else -> false
            }
        }
        // 1=greeting answered, 0=still unanswered (socket
        // stays open), -1=finished/wrong (socket closed).
        private fun readSocksGreeting(s: java.net.Socket): Int {
            val v = try { s.soTimeout = 1000; s.getInputStream().read() }
                    catch (e: java.net.SocketTimeoutException) { return 0 }
                    catch (e: Exception) { -1 }
            val ok = try { v == 5 && s.getInputStream().read() in intArrayOf(0, 0xFF) }
                     catch (e: Exception) { false }
            try { s.close() } catch (_: Exception) {}
            return if (ok) 1 else -1
        }
        internal @JvmStatic fun probeThroughTunnel(socksPort: Int, timeoutMs: Int): Long {
            return probeThroughTunnel(socksPort, timeoutMs, -(1))
        }
        private @Volatile var lastProbeUrlIndex: Int = 0
        internal @Volatile @JvmField var configuredProbeUrl: String? = ""
        /** Real delay ping (v2.95): ONE target at a time through
         *  the tunnel (incl. Aether), elapsed of that single
         *  HTTPS request. The parallel race below is only the
         *  connect proof; its fastest-of-many number understated
         *  the real ping shown to the user. */
        internal @JvmStatic fun measureRealPing(socksPort: Int, timeoutMs: Int, gen: Int): Long {
            // R3-14: delay test = at most two sequential
            // attempts (configured/default URL, then the
            // second URL only on failure), exact 200/204,
            // one shared deadline, no attempt starting with
            // under 1s left. Connect-proof race stays separate.
            var urls: MutableList<String?>? = Health.probeTargets(configuredProbeUrl)
            var deadline14: Long = System.currentTimeMillis() + timeoutMs
            var i14: Int = 0
            while (i14 < 2 && i14 < (urls)!!.size) {
                if (((gen >= 0) && (gen != currentGeneration()))) return Health.PING_FAILED
                var remaining14: Long = deadline14 - System.currentTimeMillis()
                if (remaining14 < 1000L) return Health.PING_FAILED
                var t014: Long = System.nanoTime()
                try {
                    var r14: Health.HttpsResult? = Health.httpsGetViaSocks(socksPort, sessionLoopbackUser, sessionLoopbackPass, (urls)!![i14], remaining14.toInt(), mitmProbeFactory, null)
                    if (r14 != null && (r14.status == 200 || r14.status == 204)) {
                        return Health.normalizeMeasuredPing(Health.pingMsFromNanos((System.nanoTime() - t014)))
                    }
                } catch (ignored: Exception) {
                }
                i14++
            }
            return Health.PING_FAILED
        }
        internal @JvmStatic fun probeThroughTunnel(socksPort: Int, timeoutMs: Int, gen: Int): Long {
            var urls: Array<String?>? = (((Health.probeTargets(configuredProbeUrl))!!) as java.util.Collection<*>).toArray(arrayOfNulls<String>(0))
            var perTry: Int = Health.probeRacePerTryMs(timeoutMs, (urls)!!.size) // vc32600: dividing starved probe
            val winnerMs: java.util.concurrent.atomic.AtomicLong? = java.util.concurrent.atomic.AtomicLong(-(1))
            val winnerIdx: java.util.concurrent.atomic.AtomicInteger? = java.util.concurrent.atomic.AtomicInteger(-(1))
            val done: java.util.concurrent.CountDownLatch? = java.util.concurrent.CountDownLatch((urls)!!.size)
            val raceThreads17: MutableList<Thread?> = java.util.Collections.synchronizedList(ArrayList<Thread?>())
            // Table 29: every race socket is registered so
            // losers are really closed, not just interrupted.
            val raceHolders: MutableList<Health.SocketHolder> =
                java.util.Collections.synchronizedList(
                    ArrayList<Health.SocketHolder>())
            var i____loop41: Int = 0
            __loop41@ while ((i____loop41 < (urls)!!.size)) {
                val idx: Int = (lastProbeUrlIndex + i____loop41) % (urls)!!.size
                val holder29 = Health.SocketHolder()
                raceHolders.add(holder29)
                var t: Thread? = Thread({ run __lam42@{
                    var t0: Long = System.nanoTime()
                    try {
                        var r: Health.HttpsResult? = Health.httpsGetViaSocks(socksPort, sessionLoopbackUser, sessionLoopbackPass, (urls)!![idx], perTry, mitmProbeFactory, holder29)
                        if (((((r)!!.status >= 200) && ((r)!!.status < 400)) && (winnerMs)!!.compareAndSet(-(1), Health.pingMsFromNanos((System.nanoTime() - t0))))) {
                            (winnerIdx)!!.`set`(idx)
                        }
                    } catch (ignored: Exception) {
                    } finally {
                        (done)!!.countDown()
                    }
                } }, "tunnel-probe-race")
                (t)!!.setDaemon(true)
                raceThreads17.add(t)
                (t)!!.start()
                i____loop41++
            }
            var until: Long = (System.currentTimeMillis() + perTry)
            __loop43@ while (((((winnerMs)!!.`get`() < (0).toLong()) && ((done)!!.getCount() > 0)) && (System.currentTimeMillis() < until))) {
                if (((gen >= 0) && (gen != currentGeneration()))) {
                    return Health.PING_FAILED
                }
                try {
                    Thread.sleep((5).toLong())
                } catch (ie: InterruptedException) {
                    (Thread.currentThread())!!.interrupt()
                    return Health.PING_FAILED
                }
            }
            // Losers are cancelled, not left running to
            // timeout against user traffic (batch3-17).
            for (rt in raceThreads17) {
                try { (rt)!!.interrupt() } catch (ignored: Exception) {
                }
            }
            for (h29 in raceHolders) {
                try { h29.close() } catch (ignored: Exception) {
                }
            }
            if (((winnerMs)!!.`get`() >= (0).toLong())) {
                lastProbeUrlIndex = Math.max(0, (winnerIdx)!!.`get`())
                return (winnerMs)!!.`get`()
            }
            return Health.PING_FAILED
        }
    }
}
