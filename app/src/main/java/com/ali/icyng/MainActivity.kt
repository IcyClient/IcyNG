package com.ali.icyng

import android.app.Activity
import android.app.Dialog
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.VpnService
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.InputType
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.CheckBox
import android.widget.ImageView
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Switch
import android.widget.TextView
import android.widget.Toast
import libv2ray.Libv2ray
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URL
import java.util.ArrayList
import java.util.Collections

/**
 * IcyNG - original UI in the PattNG/PattN feature scope: grouped config
 * list, orbit connect ring, live status/log, tools and settings cards.
 * Original blue-black identity, fully localized fa (RTL) / en (LTR).
 * No layout/asset/code copied from any other client.
 */
open class MainActivity : Activity() {
    /** API-24-safe process wait (Process.waitFor(timeout) is API 26+). */
    /** API-24-safe atomic write (Files.write is API 26+). */
    /** API-24-safe file copy (Files.copy is API 26+; minSdk 24). */
    internal @JvmField var P: Theme.Palette? = null
    internal @JvmField var darkMode: Boolean = true
    internal @JvmField var store: Store? = null
    internal @JvmField var profiles: MutableList<Profile?>? = ArrayList<Profile?>()
    internal @JvmField var selected: Profile? = null
    internal @JvmField var content: LinearLayout? = null
    internal @JvmField var mainScroll: ScrollView? = null
    internal @JvmField var selectedRow: View? = null
    internal @JvmField var statusView: TextView? = null
    internal @JvmField var exitView: TextView? = null
    internal @JvmField var statDetail: TextView? = null
    internal @JvmField var statValues: Array<TextView?>? = null
    internal @JvmField var statPingLabel: TextView? = null
    internal @JvmField var statusPill: TextView? = null
    internal @JvmField var lastSvcStatus: Int = -(1)
    internal @JvmField var lastSvcArg: String? = null
    internal @JvmField var orbit: OrbitView? = null
    internal @JvmField var tab: Int = 0
    internal @JvmField var serverGroupMode: String? = "subscription"
    internal @JvmField val handler: Handler? = Handler(Looper.getMainLooper())
    internal @JvmField var connecting: Boolean = false
    internal @JvmField var connectProgress: Float = 0f
    internal @JvmField var serverQuery: String? = ""
    internal @JvmField var serverSearchRefocus: Boolean = false
    internal @JvmField var serverSearchOpen: Boolean = false
    internal @JvmField var selectedSubGroup: String? = null
    internal @JvmField var serverSort: String? = "ping"
    internal @JvmField var serverLimit: Int = 50
    internal @JvmField var lastAnimatedTab: Int = -(1)
    internal @JvmField var savedScrollY: Int = 0
    internal @JvmField var tickerRunning: Boolean = false
    internal @JvmField var safeStart: Boolean = false
    internal @JvmField var openSheet: Dialog? = null
    internal @JvmField val sheetStack: java.util.Deque<Dialog?>? = java.util.ArrayDeque<Dialog?>()
    internal @JvmField var favCache: MutableSet<String?>? = null
    internal @JvmField var lastPillText: String? = ""
    internal @JvmField val helpOpen: MutableSet<Int?>? = java.util.HashSet<Int?>()
    internal @Volatile @JvmField var pingBusy: Boolean = false
    internal val AETHER_PING_LOCK: Any = Any()
    internal @Volatile @JvmField var pingCancel: Boolean = false
    internal val pingGen8: java.util.concurrent.atomic.AtomicLong = java.util.concurrent.atomic.AtomicLong(0) // batch8-conc1
    /** Native real-delay probes that blew the deadline and
     *  whose daemon thread is quarantined (never reused).
     *  Capped: past the cap new native probes fail as -1
     *  instead of piling up stuck native threads. */
    internal val nativeProbeQuarantined: java.util.concurrent.atomic.AtomicInteger = java.util.concurrent.atomic.AtomicInteger(0)
    /** Permits for concurrently executing native probes. A
     *  permit is held by the probe thread itself until the
     *  native call returns, so at most
     *  Health.PROBE_QUARANTINE_CAP native calls can ever be
     *  stuck at once, however wide the batch pool is. */
    internal val nativeProbePermits: java.util.concurrent.Semaphore =
        java.util.concurrent.Semaphore(Health.PROBE_QUARANTINE_CAP)
    /** Temp Aether ping engine only (never the live session);
     *  cancelPingNow stops it so waitSocks/probeSocks abort via
     *  their generation check instead of running to budget. */
    internal @Volatile @JvmField var activeAetherPingEngine: AetherEngine? = null
    /** fix7 S3: temp Aether ping engine whose death was
     *  NOT confirmed by stop(): retained with its state
     *  dir, which no later ping may sweep/delete until a
     *  retry confirms death. */
    internal @Volatile @JvmField var retainedAetherPingEngine: AetherEngine? = null
    internal @Volatile @JvmField var retainedAetherPingStateDir: java.io.File? = null
    // Auto-delete guards (finding 20): results that were not an
    // independent core probe of that profile never count.
    internal val pingDedupedIds: MutableSet<String?> =
        java.util.concurrent.ConcurrentHashMap.newKeySet()
    internal val pingPrecheckFailedIds: MutableSet<String?> =
        java.util.concurrent.ConcurrentHashMap.newKeySet()
    internal @Volatile @JvmField var pingEpochAtStart: Long = 0L
    internal @Volatile @JvmField var freePingEpochAtStart: Long = 0L
    internal @Volatile @JvmField var activePingSocket: java.net.Socket? = null
    internal @Volatile @JvmField var subBusy: Boolean = false
    // Free-config discovery page state (separate cache, see FreeConfigs).
    internal @JvmField var freePage: Boolean = false
    internal @JvmField var subsPage: Boolean = false
    internal @JvmField var freeExpanded: Boolean = false
    internal @JvmField var mitmExpanded: Boolean = false
    internal @JvmField var serverlessExpanded: Boolean = false
    internal @Volatile @JvmField var freeBusy: Boolean = false
    internal @JvmField var freeQuery: String? = ""
    internal @JvmField var freeLimit: Int = 50
    internal @JvmField val freeSelected: MutableSet<String?>? = java.util.HashSet<String?>()
    internal @JvmField var scanBanner: TextView? = null
    internal @JvmField var scanBar: android.widget.ProgressBar? = null
    internal @JvmField var pingCancelBtn: Button? = null
    internal @JvmField var scanLabel: String? = ""
    internal @JvmField var scanDots: Int = 0
    internal @JvmField val scanAnim: Runnable? = object : Runnable {
    override fun run() {
        if ((!(pingBusy) || (scanBanner == null))) {
            return
        }
        if (!(Health.scanAnimating(true, animatorScale()))) {
            // Reduced motion: one static label, no dot/alpha
            // animation and no repeating timer while it runs.
            (scanBanner)!!.setText(scanLabel)
            (scanBanner)!!.setAlpha(1f)
            return
        }
        scanDots = (((scanDots + 1)) % 4)
        var dots: StringBuilder? = StringBuilder()
        var i____loop1: Int = 0
        __loop1@ while ((i____loop1 < scanDots)) {
            (dots)!!.append('.')
            i____loop1++
        }
        (scanBanner)!!.setText((scanLabel + dots))
        (scanBanner)!!.setAlpha(0.65f)
        ((((scanBanner)!!.animate())!!.alpha(1f))!!.setDuration(dur((280).toLong())))!!.start()
        (handler)!!.postDelayed(this, 320)
    }
    }
    /** Visible scanning state: animated banner + progress bar, only
         *  while a scan is really running; removed when it ends. */
    internal open fun setScanning(on: Boolean, label: String?) {
        scanLabel = (if ((label == null)) "" else label)
        if ((scanBanner != null)) {
            (scanBanner)!!.setVisibility((if (on) View.VISIBLE else View.GONE))
            (scanBanner)!!.setText(scanLabel)
            if (!(on)) {
                ((scanBanner)!!.animate())!!.cancel()
                (scanBanner)!!.setAlpha(1f)
            }
        }
        if ((scanBar != null)) {
            (scanBar)!!.setVisibility((if (on) View.VISIBLE else View.GONE))
        }
        // Real cancel for ping tests, visible only while one runs.
        if ((pingCancelBtn != null)) {
            (pingCancelBtn)!!.setVisibility((if (on) View.VISIBLE else View.GONE))
        }
        (handler)!!.removeCallbacks((scanAnim)!!)
        if (on) {
            (handler)!!.post((scanAnim)!!)
        }
    }
    /** Sleep in short slices so a scan cancel lands promptly
         *  instead of after the whole pause. Scan thread only. */
    internal open fun alive(): Boolean {
        return (!(isFinishing()) && !(isDestroyed()))
    }
    /** Manual join only: the platform join is API 26+; minSdk is 24 (audit v3.04). */
    protected override fun attachBaseContext(base: Context?) {
        // Never let locale wrapping (stored 2.12 prefs) kill the
        // process before onCreate even runs.
        try {
            super.attachBaseContext(L10n.wrap(base))
        } catch (e: Throwable) {
            super.attachBaseContext(base)
        }
    }
    protected override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // vc32700 orphan cleanup: removed-engine state and
        // rule-set files from older versions are deleted once;
        // user profiles/settings are never touched here.
        try {
            java.io.File(getFilesDir(), "singbox").deleteRecursively()
            // Orphan Tor/lyrebird generated state from
            // pre-removal builds: delete, never execute.
            // Root state is owned by RemovedFeatures so a
            // live orphan teardown marker is never bypassed.
            listOf("tor", "lyrebird", "pt_state").forEach { name ->
                val f = java.io.File(getFilesDir(), name)
                if (f.exists()) f.deleteRecursively()
            }
            java.io.File(getFilesDir(), "geoip-ir.srs").delete()
            java.io.File(getFilesDir(), "geosite-ir.srs").delete()
        } catch (ignored: Throwable) { }
        // Predictive back (targetSdk 36): onBackPressed is not
        // called on Android 13+/16 with the invoked callback
        // enabled, so back exited the whole app from separate
        // pages (owner). Register the real callback; it routes
        // through the same handleBack() as legacy back.
        if ((android.os.Build.VERSION.SDK_INT >= 33)) {
            (getOnBackInvokedDispatcher())!!.registerOnBackInvokedCallback(android.window.OnBackInvokedDispatcher.PRIORITY_DEFAULT, { run __lam2@{
                if (!(handleBack())) {
                    finish()
                }
            } })
        }
        // Whole startup guarded: any failure with stored data from an
        // older version shows a recovery screen with the error,
        // never an Android "app has a bug" crash on open.
        // Stale pending-export sweep on a FRESH launch only:
        // recreation after process death in the SAF picker
        // carries saved state and the result follows, so the
        // temp envelope must survive that path.
        if (savedInstanceState == null) {
            try { clearPendingBackupEnv() }
            catch (ignored: Throwable) { }
        }
        try {
            onCreateInner(savedInstanceState)
            maybeShowRootRemovedNotice()
        } catch (e: Throwable) {
            showRecovery(e)
        }
    }
    /** Stored rootMode=true: preserved, connect fails
     *  NR:root-removed; only the user's explicit tap here
     *  turns it off. */
    internal open fun maybeShowRootRemovedNotice() {
        try {
            val store = Store(this)
            if (!store.getBool("rootMode", false)) return
            android.app.AlertDialog.Builder(this)
                .setTitle(R.string.root_removed_title)
                .setMessage(R.string.root_removed_body)
                .setPositiveButton(
                    R.string.root_removed_turn_off) { _, _ ->
                    store.setBoolCommit("rootMode", false)
                }
                .setNegativeButton(android.R.string.cancel, null)
                .show()
        } catch (ignored: Throwable) {
        }
    }
    internal @Volatile @JvmField var recoveryShown: Boolean = false
    internal open fun showRecovery(e: Throwable?) {
        recoveryShown = true
        try {
            var root: LinearLayout? = LinearLayout(this)
            (root)!!.setOrientation(LinearLayout.VERTICAL)
            (root)!!.setBackgroundColor((0xFF0A1220).toInt())
            (root)!!.setPadding(dp(20), dp(48), dp(20), dp(20))
            var t: TextView? = TextView(this)
            (t)!!.setText("IcyNG")
            (t)!!.setTextColor((0xFFF2F6FF).toInt())
            (t)!!.setTextSize(24f * fontScale())
            (root)!!.addView(t)
            var err: TextView? = TextView(this)
            // Friendly message only; raw exception stays in log.
            IcyVpnService.logRaw(("startup: " + e))
            (err)!!.setText(((("برنامه با داده قبلی باز نشد. دوباره تلاش کنید؛ " + "داده‌های شما حذف نشده‌اند.\n") + "The app could not start with previous data. ") + "Please retry; your data was not deleted."))
            (err)!!.setTextColor((0xFFB9C6DE).toInt())
            (err)!!.setTextSize(13f * fontScale())
            (err)!!.setPadding(0, dp(12), 0, dp(12))
            (root)!!.addView(err)
            var retry: Button? = Button(this)
            (retry)!!.setText("Retry / تلاش مجدد")
            (retry)!!.setOnClickListener({ v -> run __lam3@{
                // Safe start: fresh activity, no saved state, no
                // background refresh/update/auto-connect, user data
                // untouched. Without safeStart this retry looped on
                // exactly the state that just failed.
                var i: Intent? = Intent(this, MainActivity::class.java)
                // One-time nonce (reaudit 68): only this in-app
                // recovery retry can mint a safe start; a bare
                // safeStart extra from another app is ignored.
                var safeNonce: String = java.util.UUID.randomUUID().toString()
                try {
                    getSharedPreferences("icyng", Context.MODE_PRIVATE)
                        .edit().putString("safeStartNonce", safeNonce)
                        .putLong("safeStartNonceAtMs",
                            System.currentTimeMillis()).commit()
                } catch (ignored: Throwable) { }
                (i)!!.putExtra("safeStart", true)
                (i)!!.putExtra("safeStartNonce", safeNonce)
                (i)!!.addFlags((Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK))
                startActivity((i)!!)
                finish()
            } })
            (root)!!.addView(retry)
            setContentView(root)
        } catch (ignored: Throwable) {
        }
    }
    /** safeStart only with the fresh one-time nonce minted by
     *  the in-app recovery screen (reaudit 68). */
    internal open fun consumeSafeStartNonce(intent: android.content.Intent?): Boolean {
        if (intent == null || !intent.getBooleanExtra("safeStart", false)) {
            return false
        }
        var nonce: String? = intent.getStringExtra("safeStartNonce")
        intent.removeExtra("safeStart")
        intent.removeExtra("safeStartNonce")
        return try {
            var prefs = getSharedPreferences("icyng", Context.MODE_PRIVATE)
            var stored: String? = prefs.getString("safeStartNonce", "")
            var atMs: Long = prefs.getLong("safeStartNonceAtMs", 0L)
            prefs.edit().remove("safeStartNonce")
                .remove("safeStartNonceAtMs").commit()
            !nonce.isNullOrEmpty() && nonce.equals(stored)
                && atMs > 0L
                && Math.abs(System.currentTimeMillis() - atMs) < 120000L
        } catch (ignored: Throwable) { false }
    }
    internal open fun onCreateInner(savedInstanceState: Bundle?) {
        safeStart = consumeSafeStartNonce(getIntent())
        if (((savedInstanceState != null) && !(safeStart))) {
            tab = Math.max(0, Math.min(5, (savedInstanceState)!!.getInt("tab", 0)))
            // Item 1: Help moved into Settings. Migrate the old
            // six-tab indices (4=Help, 5=Update) to five tabs.
            if (tab == 4) tab = 3 else if (tab == 5) tab = 4
            var q: String? = (savedInstanceState)!!.getString("serverQuery", "")
            serverQuery = (if ((q == null)) "" else (q)!!.substring(0, Math.min((q)!!.length, 200)))
            var sort: String? = (savedInstanceState)!!.getString("serverSort", "ping")
            serverSort = (if ((("ping".equals(sort) || "name".equals(sort)) || "protocol".equals(sort) || "manual".equals(sort))) sort else "ping")
            serverLimit = Math.max(10, Math.min(500, (savedInstanceState)!!.getInt("serverLimit", 50)))
            savedScrollY = Math.max(0, Math.min(100000, (savedInstanceState)!!.getInt("scrollY", 0)))
        }
        if (safeStart) {
            tab = 0
            serverQuery = ""
            serverSort = "ping"
            serverLimit = 50
            savedScrollY = 0
        }
        store = Store(this)
        initTheme()
        profiles = (store)!!.loadProfiles()
        var selId: String? = (store)!!.getSelectedId()
        __loop4@ for (p in (profiles)!!) {
            if (((p)!!.id)!!.equals(selId)) {
                selected = p
            }
        }
        // Same rule as service/widget: a set-but-missing selection
        // must not silently show/connect a different server.
        if ((((selected == null) && !((profiles)!!.isEmpty())) && (((selId == null) || (selId)!!.isEmpty())))) {
            selected = (profiles)!!.`get`(0)
        }
        if (savedInstanceState == null) {
            handleShareIntent(getIntent())
            handleInstallLink(getIntent())
        }
        // Geo extraction + core env init are disk work: never on main thread.
        // Auto-refresh due subscriptions on open + re-arm alarms.
        if (!(safeStart)) {
            Thread({ run __lam5@{
                // Startup background work must never kill the process:
                // an uncaught exception in this thread crashes the app
                // on open (seen on the 2.12 -> 2.15 update path).
                // Native core (libgojni) is NOT loaded on open: a native
                // fault there kills the process and cannot be caught.
                // initCore runs lazily on connect/ping instead.
                try {
                    SubscriptionFetcher.refreshDue(this)
                } catch (ignored: Throwable) {
                }
                try {
                    SubscriptionFetcher.scheduleAll(this)
                } catch (ignored: Throwable) {
                }
                // Free-config cache: daily auto-refresh, cache only —
                // nothing is added to the user's list automatically.
                try {
                    FreeConfigFetcher.refreshIfDue(this)
                } catch (ignored: Throwable) {
                }
                // Scheduled app-release check at the user-set interval
                // (quiet unless a newer release exists).
                try {
                    Updater.scheduleNextCheck(this)
                    if (Updater.isDue((store)!!.getLong("lastUpdateCheckMs", (0).toLong()), System.currentTimeMillis(), (store)!!.getLong("updateIntervalHours", (24).toLong()))) {
                        (handler)!!.post(({ run __lam6@{
                            try {
                                checkUpdate(true)
                            } catch (ignored2: Throwable) {
                            }
                        } })!!)
                    }
                } catch (ignored: Throwable) {
                }
                (handler)!!.post(({ run __lam7@{
                    try {
                        if (((isFinishing() || isDestroyed()) || recoveryShown)) {
                            return@__lam7
                        }
                        profiles = (store)!!.loadProfiles()
                        var sid: String? = (if ((selected != null)) (selected)!!.id else (store)!!.getSelectedId())
                        selected = null
                        __loop8@ for (pr in (profiles)!!) {
                            if (((pr)!!.id)!!.equals(sid)) {
                                selected = pr
                            }
                        }
                        // Only a never-selected install gets the first
                        // profile; a vanished selection must not silently
                        // become another server (audit v2.32).
                        if ((((selected == null) && !((profiles)!!.isEmpty())) && (((sid == null) || (sid)!!.isEmpty())))) {
                            selected = (profiles)!!.`get`(0)
                        }
                        buildShell()
                    } catch (ignored: Throwable) {
                    }
                } })!!)
            } }).start()
        }
        buildShell()
        startTicker()
        if (!(safeStart)) {
            requestNotifPermission()
            maybeShowFirstRunGuide()
        }
        // Finding 32: orphaned root state from a killed
        // previous process is cleaned on launch too.
        try { IcyVpnService.cleanupLegacyState(this) }
        catch (ignored: Throwable) {}
        publishShortcutTokens()
        handleAutoConnect(getIntent())
        handleShortcut(getIntent())
    }
    // autoConnect comes only from our own widget/tile when VPN
    // consent is still missing; ignore it otherwise so another
    // app launching this exported activity cannot trigger a
    // connection (the system consent dialog still gates it).
    internal open fun handleAutoConnect(intent: android.content.Intent?) {
        // Exported activity (audit v3.02): a bare
        // autoConnect=true extra from ANY app must not trigger
        // the connect prompt. Only our own widget can mint the
        // one-time nonce in private prefs; it is consumed here
        // and expires after 2 minutes. Tile/boot intents carry
        // no nonce and now simply open the app (user taps
        // Connect) until those callers mint one too.
        if (safeStart || intent == null ||
            !(intent)!!.getBooleanExtra("autoConnect", false)) {
            return
        }
        var nonce: String? = (intent)!!.getStringExtra("autoConnectNonce")
        var prefs: android.content.SharedPreferences? =
            getSharedPreferences("icyng", Context.MODE_PRIVATE)
        var stored: String? = (prefs)!!.getString("autoConnectNonce", "")
        var atMs: Long = (prefs)!!.getLong("autoConnectNonceAtMs", 0L)
        // Consume whatever was minted, valid or not.
        (prefs)!!.edit().remove("autoConnectNonce")
            .remove("autoConnectNonceAtMs").commit()
        // Refresh the settings snapshot after consuming the
        // nonce (audit v3.04) so it can never resurrect it.
        try { Store(this).refreshSettingsSnapshot() }
        catch (ignored: Throwable) { }
        var fresh: Boolean = atMs > 0L &&
            Math.abs(System.currentTimeMillis() - atMs) < 120000L
        if (nonce.isNullOrEmpty() || stored.isNullOrEmpty() ||
            !nonce.equals(stored) || !fresh) {
            return
        }
        if (Health.vpnConsentRequired(
                (store)!!.getBool("proxyOnly", false))
            && android.net.VpnService.prepare(this) != null) {
            (handler)!!.postDelayed(({ confirmSheet(getString(R.string.orbit_connect), getString(R.string.svc_connecting), getString(R.string.orbit_connect), this::toggleConnect) })!!, 300)
        }
    }
    /** Finding 30: launcher shortcuts are published as
     *  dynamic shortcuts carrying a per-install token from
     *  private prefs. MainActivity is exported, so a bare
     *  SHORTCUT_* action from any app must do nothing; only
     *  the launcher-delivered intent with our token acts.
     *  Static shortcuts.xml entries carry no token and are
     *  therefore inert (dynamic entries with the same ids
     *  replace them in the launcher). */
    internal open fun publishShortcutTokens() {
        try {
            var prefs = getSharedPreferences("icyng",
                Context.MODE_PRIVATE)
            var token: String? = prefs.getString(
                "shortcutToken", "")
            if (token.isNullOrEmpty()) {
                token = java.util.UUID.randomUUID().toString()
                prefs.edit().putString("shortcutToken", token)
                    .commit()
            }
            var sm = getSystemService(
                android.content.pm.ShortcutManager::class.java)
                ?: return
            fun sc(id: String, action: String, label: Int,
                    icon: Int):
                    android.content.pm.ShortcutInfo {
                var intent = Intent(this, MainActivity::class.java)
                    .setAction(action)
                    .putExtra("shortcutToken", token)
                return android.content.pm.ShortcutInfo.Builder(
                    this, id)
                    .setShortLabel(getString(label))
                    .setLongLabel(getString(label))
                    .setIcon(android.graphics.drawable.Icon
                        .createWithResource(this, icon))
                    .setIntent(intent)
                    .build()
            }
            sm.dynamicShortcuts = listOf(
                sc("switch", "com.ali.icyng.action.SHORTCUT_SWITCH",
                    R.string.shortcut_switch,
                    R.drawable.ic_shortcut_switch),
                sc("scan", "com.ali.icyng.action.SHORTCUT_SCAN",
                    R.string.shortcut_scan,
                    R.drawable.ic_shortcut_scan),
                sc("start", "com.ali.icyng.action.SHORTCUT_START",
                    R.string.shortcut_start,
                    R.drawable.ic_shortcut_start),
                sc("stop", "com.ali.icyng.action.SHORTCUT_STOP",
                    R.string.shortcut_stop,
                    R.drawable.ic_shortcut_stop),
            )
        } catch (ignored: Throwable) {
        }
    }
    /** Launcher shortcuts: switch / scan / start / stop.
     *  Token-verified (finding 30). Switch toggles the
     *  connection; start is idempotent (never toggles a
     *  connecting session off), stop is an explicit stop,
     *  scan opens the QR importer. The legacy
     *  SHORTCUT_SCANNER action stays as an alias so pinned
     *  shortcuts keep working. */
    internal open fun handleShortcut(intent: android.content.Intent?) {
        try {
            var action: String? = intent?.action
            if (intent == null || action == null ||
                    !action.startsWith(
                        "com.ali.icyng.action.SHORTCUT_")) {
                return
            }
            var stored: String? = getSharedPreferences("icyng",
                Context.MODE_PRIVATE)
                .getString("shortcutToken", "")
            var given: String? = intent!!.getStringExtra(
                "shortcutToken")
            intent!!.removeExtra("shortcutToken")
            if (stored.isNullOrEmpty() || given.isNullOrEmpty() ||
                    !java.security.MessageDigest.isEqual(
                        stored.toByteArray(Charsets.UTF_8),
                        given.toByteArray(Charsets.UTF_8))) {
                return
            }
            when (action) {
                "com.ali.icyng.action.SHORTCUT_START" -> {
                    // Idempotent: already running/connecting
                    // is a no-op, never a toggle-stop.
                    if (!IcyVpnService.running && !connecting &&
                            IcyVpnService.statusCode !=
                                IcyVpnService.ST_CONNECTING) {
                        toggleConnect()
                    }
                }
                "com.ali.icyng.action.SHORTCUT_STOP" -> {
                    if (IcyVpnService.running || connecting ||
                            IcyVpnService.statusCode ==
                                IcyVpnService.ST_CONNECTING) {
                        startService((Intent(this,
                            IcyVpnService::class.java)
                            .setAction(
                                IcyVpnService.ACTION_STOP))!!)
                        connecting = false
                        IcyVpnService.statusCode =
                            IcyVpnService.ST_DISCONNECTED
                        IcyVpnService.running = false
                        refreshHome()
                        buildShell()
                    }
                }
                "com.ali.icyng.action.SHORTCUT_SCAN",
                "com.ali.icyng.action.SHORTCUT_SCANNER" ->
                    openQrScanner()
                "com.ali.icyng.action.SHORTCUT_SWITCH" -> {
                    var list: MutableList<Profile?>? = profiles
                    if (list.isNullOrEmpty()) return
                    var idx: Int = -1
                    for (i in list.indices) {
                        if (selected != null && list[i]?.id == selected?.id) idx = i
                    }
                    var next: Profile? = null
                    for (k in 1..list.size) {
                        var cand: Profile? = list[(idx + k) % list.size]
                        if (cand != null && cand.isConnectable() &&
                            !Profile.isRemovedProtocol(cand.protocol)) { next = cand; break }
                    }
                    if (next == null) return
                    var wasBusy: Boolean = IcyVpnService.running ||
                        connecting ||
                        IcyVpnService.statusCode ==
                            IcyVpnService.ST_CONNECTING
                    selected = next
                    (store)!!.setSelectedId(next.id)
                    buildShell()
                    if (wasBusy) {
                        // Explicit stop, then start only if the
                        // generation is still the one our stop
                        // produced and the selection is still
                        // the switched profile: a manual
                        // connect/stop/switch in between wins.
                        startService((Intent(this,
                            IcyVpnService::class.java)
                            .setAction(
                                IcyVpnService.ACTION_STOP))!!)
                        connecting = false
                        IcyVpnService.statusCode =
                            IcyVpnService.ST_DISCONNECTED
                        IcyVpnService.running = false
                        var switchTargetId: String? = next.id
                        var switchGen: Int =
                            IcyVpnService.currentGeneration()
                        (handler)!!.postDelayed({
                            if (!IcyVpnService.running &&
                                    !connecting &&
                                    IcyVpnService.currentGeneration() ==
                                        switchGen &&
                                    selected?.id ==
                                        switchTargetId) {
                                toggleConnect()
                            }
                        }, 800)
                    }
                }
                else -> return
            }
            intent!!.action = android.content.Intent.ACTION_MAIN
        } catch (e: Throwable) {
            android.util.Log.e("IcyNG", "shortcut failed", e)
        }
    }
    protected override fun onNewIntent(intent: android.content.Intent) {
        super.onNewIntent(intent)
        setIntent((intent)!!)
        // singleTop: widget/tile tap while the activity already
        // lives arrived here and autoConnect was lost (v2.80).
        handleAutoConnect(intent)
        handleShortcut(intent)
        handleShareIntent(intent)
        handleInstallLink(intent)
        // batch10-29: don't keep injected extras
        (intent)!!.removeExtra("autoConnect")
        (intent)!!.removeExtra("safeStart")
        (intent)!!.removeExtra("safeStartNonce")
    }
    /** Share from other apps (item 34): ACTION_SEND text/plain
     *  lands in the same import path as paste/clipboard. */
    private var lastShareAtMs: Long = 0L
    private var lastShareHash: Int = 0
    internal open fun handleShareIntent(intent: android.content.Intent?) {
        try {
            if (intent == null
                || !android.content.Intent.ACTION_SEND.equals(intent.action)) {
                return
            }
            var shared: String? = intent.getStringExtra(
                android.content.Intent.EXTRA_TEXT)
            if (!shared.isNullOrBlank()) {
                // Reaudit 68: exported SEND must not spam import
                // sheets. Oversize is refused before parsing,
                // an identical repeat within a minute and any
                // burst under 1.5s are dropped silently; the
                // import itself still needs preview/confirm.
                if ((shared)!!.length > Profile.MAX_IMPORT_CHARS) {
                    toast(getString(R.string.import_rejected,
                        fmtNum(1L)) + " (too large)")
                    return
                }
                var nowMs: Long = System.currentTimeMillis()
                var hash: Int = (shared)!!.hashCode()
                if (nowMs - lastShareAtMs < 1500L
                    || (hash == lastShareHash
                        && nowMs - lastShareAtMs < 60000L)) {
                    return
                }
                lastShareAtMs = nowMs
                lastShareHash = hash
                importText(shared)
            }
        } catch (e: Throwable) {
            android.util.Log.e("IcyNG", "share intent failed", e)
            toast(getString(R.string.invalid_link))
        }
    }
    /** icyng://install?url=<https> (PattNG parity): validated by
     *  InstallLinkActivity; here only preview/confirm import,
     *  never auto-fetch. Extra removed after read. */
    internal open fun handleInstallLink(intent: android.content.Intent?) {
        try {
            var url: String? = intent?.getStringExtra(InstallLinkLogic.EXTRA_INSTALL_URL)
            intent?.removeExtra(InstallLinkLogic.EXTRA_INSTALL_URL)
            if (!url.isNullOrBlank() && InstallLinkLogic.validateInstallUrl(url) != null) {
                importText(url)
            }
        } catch (e: Throwable) {
            toast(getString(R.string.invalid_link))
        }
    }
    override fun onConfigurationChanged(newConfig: android.content.res.Configuration) {
        super.onConfigurationChanged((newConfig)!!)
        // uiMode/locale/fontScale/density/screenLayout/
        // smallestScreenSize are in configChanges (audit
        // v3.02), so we must re-render ourselves: palette,
        // dp/sp sizes and layout all derive from config.
        try {
            // System-language users: a locale change needs a
            // fresh wrapped base context; recreate once. The
            // isChangingConfigurations guard in onDestroy keeps
            // Warp registration / endpoint scan alive across it.
            if ("system".equals(L10n.preference(this))) {
                var effective: String? = L10n.effective(this)
                var current: String? = L10n.normalize(
                    (resources.configuration.locales.get(0)).toLanguageTag())
                if (!effective.equals(current)) {
                    recreate()
                    return
                }
            }
            initTheme()
            buildShell()
        } catch (ignored: Throwable) {
        }
    }
    /** First run: three plain steps, then straight to Servers. */
    internal open fun maybeShowFirstRunGuide() {
        if (((store)!!.getBool("firstRunGuideSeen", false) || !((profiles)!!.isEmpty()))) {
            return
        }
        var box: LinearLayout? = LinearLayout(this)
        (box)!!.setOrientation(LinearLayout.VERTICAL)
        (box)!!.setPadding(0, dp(8), 0, 0)
        (box)!!.addView(tv(getString(R.string.firstrun_body), 15, (P)!!.muted, false))
        val holder: Array<Dialog?>? = arrayOfNulls<Dialog>(1)
        var start: Button? = btn(getString(R.string.firstrun_start), (P)!!.primary, (P)!!.onPrimary)
        (start)!!.setOnClickListener({ v -> run __lam9@{
            (store)!!.setBool("firstRunGuideSeen", true)
            if (((holder)!![0] != null)) {
                ((holder)!![0])!!.dismiss()
            }
            tab = 1
            buildShell()
        } })
        (box)!!.addView(start)
        (holder)!![0] = sheet(getString(R.string.firstrun_title), box, null, false)
    }
    internal open fun requestNotifPermission() {
        // Reaudit 69: not once-ever. First ask on first open;
        // after a denial, ask again on a later launch only
        // while the system still allows a prompt (rationale)
        // and at most every 3 days, so it never nags. The
        // settings button remains for permanent denial.
        if (android.os.Build.VERSION.SDK_INT < 33
            || checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS)
                == android.content.pm.PackageManager.PERMISSION_GRANTED) {
            return
        }
        var askedBefore: Boolean =
            (store)!!.getBool("notifPermAsked", false)
        var lastAskMs: Long =
            (store)!!.getLong("notifPermAskedAtMs", 0L)
        var nowMs: Long = System.currentTimeMillis()
        if (askedBefore) {
            if (!shouldShowRequestPermissionRationale(
                    android.Manifest.permission.POST_NOTIFICATIONS)) {
                return
            }
            if (lastAskMs > 0L
                && nowMs - lastAskMs < 3L * 24L * 3600L * 1000L) {
                return
            }
        }
        (store)!!.setBool("notifPermAsked", true)
        (store)!!.setLong("notifPermAskedAtMs", nowMs)
        requestPermissions(arrayOf(android.Manifest.permission.POST_NOTIFICATIONS), 177)
    }
    override fun onRequestPermissionsResult(req: Int,  perms: Array<String>,  results: IntArray) {
        super.onRequestPermissionsResult(req, (perms)!!, (results)!!)
        if (((req == 177) && ((((results)!!.size == 0) || ((results)!![0] != android.content.pm.PackageManager.PERMISSION_GRANTED))))) {
            toast(getString(R.string.notif_perm_denied))
        }
        if ((req == 178)) {
            lanSharePermPending = false
            if (((results)!!.size > 0) && ((results)!![0] == android.content.pm.PackageManager.PERMISSION_GRANTED)) {
                if (!((store)!!.setBoolCommit("lanShare", true))) {
                    toastSaveFailed()
                } else {
                    reconnectAfterSettings()
                }
            } else {
                // ACCESS_LOCAL_NETWORK denied: LAN share stays off.
                (store)!!.setBoolCommit("lanShare", false)
                toast(getString(R.string.set_share_lan))
            }
            buildShell()
        }
        if ((req == 79)) {
            if ((((results)!!.size > 0) && ((results)!![0] == android.content.pm.PackageManager.PERMISSION_GRANTED))) {
                startActivityForResult(Intent(this, QrScanActivity::class.java), 77)
            } else {
                // Denial opens the gallery (audit v3.04 third
                // pass): QR-from-gallery needs no camera.
                toast(getString(R.string.qr_permission_denied))
                startActivityForResult(
                    Intent(this, QrScanActivity::class.java)
                        .putExtra("galleryOnly", true), 77)
            }
        }
    }
    protected override fun onSaveInstanceState(`out`: Bundle) {
        super.onSaveInstanceState((`out`)!!)
        (`out`)!!.putInt("tab", tab)
        (`out`)!!.putString("serverQuery", serverQuery)
        (`out`)!!.putString("serverSort", serverSort)
        (`out`)!!.putInt("serverLimit", serverLimit)
        (`out`)!!.putInt("scrollY", (if ((mainScroll != null)) (mainScroll)!!.getScrollY() else 0))
    }
    internal open fun initTheme() {
        var night: Int = (((android.content.res.Resources.getSystem())!!.getConfiguration())!!.uiMode and android.content.res.Configuration.UI_MODE_NIGHT_MASK)
        // Reaudit 36: AMOLED is black in both appearances, so
        // bar icons and amber-chip text must use the dark
        // variant even when appearance is light.
        darkMode = Theme.isDarkEffective((store)!!.getStr("appearance", Theme.APPEARANCE_SYSTEM), (night == android.content.res.Configuration.UI_MODE_NIGHT_YES), Theme.resolveId307((store)!!.getStr("theme", ""), (store)!!.getStr("themeId", "blue")))
        P = Theme.palette(Theme.resolveId307((store)!!.getStr("theme", ""), (store)!!.getStr("themeId", "blue")), darkMode)
        if ((Theme.dynamicApplies305(Theme.resolveId307((store)!!.getStr("theme", ""), (store)!!.getStr("themeId", "blue")), (store)!!.getBool("dynamicColor", false)) && (android.os.Build.VERSION.SDK_INT >= 31))) {
            try {
                Theme.applyDynamic(P,
                    getColor((if (darkMode) android.R.color.system_accent1_200 else android.R.color.system_accent1_600)),
                    getColor((if (darkMode) android.R.color.system_accent2_200 else android.R.color.system_accent2_600)))
            } catch (ignored: Exception) {
            }
        }
        // targetSdk 35+/36: edge-to-edge is enforced and the old
        // status/navigation bar color + SYSTEM_UI_FLAG APIs are
        // no-ops; insets padding (buildShell) keeps content clear
        // and WindowInsetsController sets light/dark bar icons.
        if ((android.os.Build.VERSION.SDK_INT >= 30)) {
            // DecorView may not exist yet before setContentView:
            // getInsetsController() NPEs inside DecorView then
            // (owner screenshot v2.17). Defer + guard.
            try {
                ((getWindow())!!.getDecorView())!!.post(({ run __lam10@{
                    try {
                        var c: android.view.WindowInsetsController? = (getWindow())!!.getInsetsController()
                        if ((c != null)) {
                            var mask: Int = (android.view.WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS or android.view.WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS)
                            (c)!!.setSystemBarsAppearance((if (darkMode) 0 else mask), mask)
                        }
                    } catch (ignored: Throwable) {
                    }
                } })!!)
            } catch (ignored: Throwable) {
            }
        } else {
            (getWindow())!!.setStatusBarColor((P)!!.bg)
            (getWindow())!!.setNavigationBarColor((P)!!.surface)
            var flags: Int = ((getWindow())!!.getDecorView())!!.getSystemUiVisibility()
            if (!(darkMode)) {
                flags = (flags or (View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR or View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR))
            } else {
                flags = (flags and ((View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR or View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR)).inv())
            }
            ((getWindow())!!.getDecorView())!!.setSystemUiVisibility(flags)
        }
    }
    internal open fun startTicker() {
        if (tickerRunning) {
            return
        }
        tickerRunning = true
        (handler)!!.post((ticker)!!)
    }
    internal open fun stopTicker() {
        tickerRunning = false
        (handler)!!.removeCallbacks((ticker)!!)
    }
    // Item 11: pending APK records from the old in-app
    // installer are cleared on resume (see onResume).
    internal open fun clearPendingUpdate() {
        if ((store != null)) {
            (store)!!.setStrCommit("pendingApkRecord", "")
            (store)!!.setStrCommit("pendingApkName", "")
            (store)!!.setStrCommit("pendingApkSha", "")
            (store)!!.setStrCommit("pendingApkVc", "")
        }
    }
    internal open fun pendingUpdateRecord(): Array<String?>? {
        if ((store == null)) {
            return null
        }
        var rec: String? = (store)!!.getStr("pendingApkRecord", "")
        if (((rec != null) && !((rec)!!.isEmpty()))) {
            var parts: Array<String?>? = java.util.regex.Pattern.compile("\\|").split((rec)!!, -(1))
            if (((parts)!!.size == 4)) {
                return parts
            }
        }
        var name: String? = (store)!!.getStr("pendingApkName", "")
        if (((name == null) || (name)!!.isEmpty())) {
            return null
        }
        return arrayOf(name, (store)!!.getStr("pendingApkSha", ""), (store)!!.getStr("pendingApkVc", ""), "0")
    }
    protected override fun onResume() {
        super.onResume()
        try {
            startTicker()
            // F9/#102: a background subscription job may have
            // merged/cleared ping while paused; reload so the
            // open UI never shows pre-refresh ping/list.
            if (store != null) profiles = (store)!!.loadProfiles()
            if (tab == 1) buildShell() else refreshHome()
        } catch (ignored: Throwable) {
        }
        // Item 11 (notify-only update): a pending APK record
        // from the old in-app installer is obsolete. Clear the
        // record and delete the downloaded file; never prompt
        // to install and never request install permission.
        try {
            val updDir = java.io.File(getFilesDir(), "update")
            val legacyApks = updDir.listFiles { f ->
                f.isFile && f.name.lowercase(java.util.Locale.ROOT)
                    .endsWith(".apk")
            }?.toList() ?: emptyList()
            if (pendingUpdateRecord() != null || legacyApks.isNotEmpty()) {
                val remaining = legacyApks.filter { f ->
                    !f.delete() && f.exists()
                }
                if (remaining.isEmpty()) {
                    clearPendingUpdate()
                }
                // else: keep the record so the next onResume retries
                // instead of orphaning the file forever.
            }
        } catch (ignored: Exception) {
        }
    }
    protected override fun onPause() {
        stopTicker()
        super.onPause()
    }
    protected override fun onDestroy() {
        // Recreation (locale/font/density change, audit v3.02)
        // is not the user leaving: cancelling Warp registration
        // or an endpoint scan here killed work the recreated
        // activity was about to show. Only a real finish cancels.
        // batch8-conc5: only cancel scan this activity owns
        // (no sheet open), and never on recreation.
        if (!isChangingConfigurations() && (sheetStack)!!.isEmpty()) {
            AetherEngine.WarpReg.cancel((AetherEngine.WarpReg.active())!!)
            AetherEngine.cancelActiveScan()
        }
        stopTicker()
        (handler)!!.removeCallbacksAndMessages(null)
        __loop13@ for (d in java.util.ArrayList(sheetStack)) {
            (d)!!.dismiss()
        }
        (sheetStack)!!.clear()
        openSheet = null
        super.onDestroy()
    }
    internal @JvmField val ticker: Runnable? = object : Runnable {
    override fun run() {
        try {
            tick()
        } catch (ignored: Throwable) {
        }
        if (tickerRunning) {
            (handler)!!.postDelayed(this, if (IcyVpnService.statusCode == IcyVpnService.ST_CONNECTING) 100L else 1000L)
        }
    }
    internal open fun tick() {
        // Progress reflects the service stage, never a fake timer.
        connectProgress = stageProgress(IcyVpnService.currentStage, IcyVpnService.statusCode)
        if ((IcyVpnService.statusCode == IcyVpnService.ST_CONNECTED)) {
            connecting = false
        }
        if ((IcyVpnService.statusCode == IcyVpnService.ST_ERROR)) {
            connecting = false
        }
        if ((IcyVpnService.statusCode == IcyVpnService.ST_DISCONNECTED)) {
            connecting = false
        }
        var argNow: String? = IcyVpnService.statusArg
        if (((tab == 0) && (((IcyVpnService.statusCode != lastSvcStatus)
                && (((IcyVpnService.statusCode == IcyVpnService.ST_ERROR)
                    || (lastSvcStatus == IcyVpnService.ST_ERROR))))
                || (argNow != lastSvcArg)))) {
            // vc32600: rebuild when the surfaced stage error
            // changes during Connecting, not only on ST_ERROR.
            lastSvcStatus = IcyVpnService.statusCode
            lastSvcArg = argNow
            buildShell()
        } else {
            lastSvcStatus = IcyVpnService.statusCode
            lastSvcArg = argNow
            refreshHome()
        }
    }
    }
    private var fontRegular: Typeface? = null
    private var fontBold: Typeface? = null
    internal open fun dp(v: Int): Int {
        return Math.round(v * ((getResources())!!.getDisplayMetrics())!!.density)
    }
    /** Normal size only (item 15) + fixed Vazirmatn (item 14). */
    internal open fun fontScale(): Float {
        var sys5: Float = try { getResources().getConfiguration().fontScale } catch (ignored: Throwable) { 1f }
        if (!(sys5 > 0f)) sys5 = 1f
        // setTextSize(float) is SP: Android multiplies by sys5
        // once, so return clamp(sys5)/sys5 for a clamped total.
        return Math.min(1.5f, Math.max(0.85f, sys5)) / sys5
    }
    internal open fun font(bold: Boolean): Typeface? {
        var cached: Typeface? = (if (bold) fontBold else fontRegular)
        if (cached != null) return cached
        var tf: Typeface? = (if (bold) Typeface.DEFAULT_BOLD else Typeface.DEFAULT)
        try { tf = (getResources())!!.getFont((if (bold) R.font.vazirmatn_bold else R.font.vazirmatn_regular)) } catch (ignored: Exception) {}
        if (bold) fontBold = tf else fontRegular = tf
        return tf
    }
    internal open fun tv(s: String?, size: Int, color: Int, bold: Boolean): TextView? {
        var t: TextView? = TextView(this)
        (t)!!.setText(s)
        (t)!!.setTextSize((size * fontScale()))
        (t)!!.setTextColor(color)
        (t)!!.setTypeface(font(bold))
        (t)!!.setTextDirection(View.TEXT_DIRECTION_FIRST_STRONG)
        return t
    }
    internal open fun rounded(bg: Int, stroke: Int): GradientDrawable? {
        return rounded(bg, stroke, 20)
    }
    internal open fun rounded(bg: Int, stroke: Int, radiusDp: Int): GradientDrawable? {
        var d: GradientDrawable? = GradientDrawable()
        (d)!!.setColor(bg)
        (d)!!.setCornerRadius((dp(radiusDp)).toFloat())
        if ((stroke != 0)) {
            (d)!!.setStroke(dp(1), stroke)
        }
        return d
    }
    /** System animator scale; 0 = reduced motion (no animation). */
    internal open fun animatorScale(): Float {
        try {
            return android.provider.Settings.Global.getFloat(getContentResolver(), android.provider.Settings.Global.ANIMATOR_DURATION_SCALE, 1f)
        } catch (e: Exception) {
            return 1f
        }
    }
    internal open fun dur(base: Long): Long {
        var scale: Float = animatorScale()
        return ((if ((scale <= 0f)) (0).toLong() else (Math.max(1, Math.round((base * scale)))).toLong())).toLong()
    }
    /** Press feedback: gentle scale dip, GPU-composited, no layout. */
    internal open fun pressFeedback(v: View?) {
        (v)!!.setOnTouchListener({ view, ev -> run __lam14@{
            if ((animatorScale() > 0f)) {
                if (((ev)!!.getAction() == android.view.MotionEvent.ACTION_DOWN)) {
                    (((((view)!!.animate())!!.scaleX(0.975f))!!.scaleY(0.975f))!!.setDuration(dur((110).toLong())))!!.start()
                } else if ((((ev)!!.getAction() == android.view.MotionEvent.ACTION_UP) || ((ev)!!.getAction() == android.view.MotionEvent.ACTION_CANCEL))) {
                    (((((view)!!.animate())!!.scaleX(1f))!!.scaleY(1f))!!.setDuration(dur((140).toLong())))!!.start()
                }
            }
            return@__lam14 false
        } })
    }
    /** Ripple foreground in the identity colour (API 23+; minSdk 24). */
    internal open fun ripple(v: View?, radiusDp: Int) {
        try {
            var tint: Int = (((P)!!.primaryLight and 0x00FFFFFF) or 0x33000000)
            var rd: android.graphics.drawable.RippleDrawable? = android.graphics.drawable.RippleDrawable(android.content.res.ColorStateList.valueOf(tint), null, rounded((0xFFFFFFFF).toInt(), 0, radiusDp))
            (v)!!.setForeground(rd)
        } catch (ignored: Exception) {
        }
    }
    /** Staggered fade+rise for the first children of a fresh page. */
    internal open fun staggerIn(parent: android.view.ViewGroup?, maxItems: Int) {
        if (((animatorScale() <= 0f) || (parent == null))) {
            return
        }
        var n: Int = Math.min((parent)!!.getChildCount(), maxItems)
        var i____loop15: Int = 0
        __loop15@ while ((i____loop15 < n)) {
            var child: View? = (parent)!!.getChildAt(i____loop15)
            (child)!!.setAlpha(0f)
            (child)!!.setTranslationY((dp(14)).toFloat())
            (((((((child)!!.animate())!!.alpha(1f))!!.translationY(0f))!!.setStartDelay(dur((i____loop15 * 34L))))!!.setDuration(dur((230).toLong())))!!.setInterpolator(android.view.animation.DecelerateInterpolator(1.6f)))!!.start()
            i____loop15++
        }
    }
    internal open fun btn(s: String?, bg: Int, fg: Int): Button? {
        var b: Button? = Button(this)
        (b)!!.setText(s)
        (b)!!.setTextColor(fg)
        var filled: Boolean = (((bg == (P)!!.primary) || (bg == (P)!!.teal)) || (bg == (P)!!.amber))
        var bgStates: android.graphics.drawable.StateListDrawable =
            android.graphics.drawable.StateListDrawable()
        var bgOff: GradientDrawable? = rounded(bg,
            (if (filled) 0 else (P)!!.border), 14)
        (bgOff)!!.setAlpha(90)
        bgStates.addState(intArrayOf(-android.R.attr.state_enabled),
            bgOff)
        bgStates.addState(intArrayOf(),
            rounded(bg, (if (filled) 0 else (P)!!.border), 14))
        (b)!!.setBackground(bgStates)
        (b)!!.setTypeface(font(true))
        (b)!!.setTextSize((14 * fontScale()))
        (b)!!.setAllCaps(false)
        (b)!!.setMinWidth(0)
        (b)!!.setMinHeight(dp(46))
        (b)!!.setPadding(dp(14), dp(9), dp(14), dp(9))
        var lp: LinearLayout.LayoutParams? = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT)
        (lp)!!.setMargins(0, dp(4), 0, dp(4))
        (b)!!.setLayoutParams(lp)
        ripple(b, 14)
        pressFeedback(b)
        return b
    }
    internal open fun card(): LinearLayout? {
        var c: LinearLayout? = LinearLayout(this)
        (c)!!.setOrientation(LinearLayout.VERTICAL)
        (c)!!.setBackground(rounded((P)!!.surface, (P)!!.border, 20))
        (c)!!.setPadding(dp(10), dp(7), dp(10), dp(7))
        // compact tidy (owner)
        (c)!!.setElevation((dp(2)).toFloat())
        var lp: LinearLayout.LayoutParams? = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT)
        (lp)!!.setMargins(0, dp(3), 0, dp(3))
        (c)!!.setLayoutParams(lp)
        return c
    }
    /** Small pill chip (type = orange, ping = status colour). */
    /** Row button that never wraps its label onto a second line. */
    internal open fun compactBtn(b: Button?, textSize: Int): Button? {
        (b)!!.setTextSize((textSize * fontScale()))
        (b)!!.setSingleLine(true)
        (b)!!.setEllipsize(android.text.TextUtils.TruncateAt.END)
        (b)!!.setMinWidth(0)
        (b)!!.setMinHeight(dp(44))
        (b)!!.setPadding(dp(8), dp(6), dp(8), dp(6))
        return b
    }
    internal open fun iconBtn(res: Int, tint: Int, desc: String?): android.widget.ImageView? {
        var iv: android.widget.ImageView? = android.widget.ImageView(this)
        (iv)!!.setImageResource(res)
        (iv)!!.setColorFilter(tint)
        (iv)!!.setContentDescription(desc)
        (iv)!!.setPadding(dp(10), dp(10), dp(10), dp(10))
        (iv)!!.setLayoutParams(LinearLayout.LayoutParams(dp(44), dp(44)))
        (iv)!!.setBackground(rounded((P)!!.surface2, (P)!!.border, 14))
        (iv)!!.setClickable(true)
        (iv)!!.setFocusable(true)
        return iv
    }
    /** setText only on a real change, so a 1s tick causes no relayout. */
    internal open fun setTextIfChanged(t: TextView?, s: String?) {
        if (((t != null) && !((s)!!.equals(((t)!!.getText())!!.toString())))) {
            (t)!!.setText(s)
        }
    }
    internal open fun chip(text: String?, bg: Int, fg: Int): TextView? {
        var t: TextView? = tv(text, 12, fg, true)
        (t)!!.setSingleLine(true)
        (t)!!.setEllipsize(android.text.TextUtils.TruncateAt.END)
        (t)!!.setBackground(rounded(bg, 0, 999))
        (t)!!.setPadding(dp(8), dp(2), dp(8), dp(2))
        (t)!!.setGravity(Gravity.CENTER)
        var lp: LinearLayout.LayoutParams? = LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT)
        (lp)!!.setMargins(0, dp(2), 0, dp(2))
        (lp)!!.setMarginEnd(dp(6))
        (t)!!.setLayoutParams(lp)
        return t
    }
    internal open fun pingColor(pingMs: Long): Int {
        // Failed (-1 / legacy 0) is red; only untested
        // (-2) is grey (audit v3.04 third pass).
        if ((pingMs == (-(1)).toLong())
            || (pingMs == (0).toLong())) {
            return (P)!!.red
        }
        if ((pingMs < (0).toLong())) {
            return (P)!!.muted
        }
        if ((pingMs < (300).toLong())) {
            return (P)!!.green
        }
        if ((pingMs < (800).toLong())) {
            return (P)!!.amber
        }
        return (P)!!.red
    }
    internal open fun pingText(pingMs: Long): String? {
        if ((pingMs > (0).toLong())) {
            return getString(R.string.ping_value, fmtNum(pingMs))
        }
        // Failed (or a legacy stored 0, which measured nothing):
        // exactly -1 ms, never a display 0.
        if (((pingMs == (-(1)).toLong()) || (pingMs == (0).toLong()))) {
            return getString(R.string.ping_failed)
        }
        return "—"
    }
    // untested
    internal open fun pingChip(pingMs: Long): TextView? {
        return chip(pingText(pingMs), (P)!!.surface2, pingColor(pingMs))
    }
    /** Only the last test type stays on the card (Ali): after TCPing
         *  the earlier real-delay result is no longer shown, and the
         *  reverse. No answer shows exactly -1 ms. */
    internal open fun lastPingChip(pr: Profile?): TextView? {
        var v: Long = (pr)!!.displayedPingMs()
        // Owner: no "TCP —" badge; show only after a real/TCP ping
        // was actually taken (-1 ms after a failed test stays).
        var c: TextView? = chip("", (P)!!.surface2, pingColor(v))
        if ((v == (-(2)).toLong())) {
            (c)!!.setVisibility(View.GONE)
            return c
        }
        var label: Int = (if ("tcp".equals((pr)!!.displayedPingKind())) R.string.ping_tcp else R.string.ping_real)
        (c)!!.setText(getString(label, pingText(v)))
        return c
    }
    /** Styled text input matching the app cards (no default grey field). */
    internal open fun styledInput(e: EditText?): EditText? {
        (e)!!.setTextColor((P)!!.text)
        (e)!!.setHintTextColor((P)!!.muted)
        (e)!!.setTypeface(font(false))
        (e)!!.setTextSize((14 * fontScale()))
        (e)!!.setBackground(rounded((P)!!.surface2, (P)!!.border, 14))
        (e)!!.setPadding(dp(14), dp(12), dp(14), dp(12))
        (e)!!.setMinHeight(dp(46))
        // No autocorrect/autocapitalize mangling hosts,
        // UUIDs and secrets (batch4-17).
        (e)!!.setInputType(android.text.InputType.TYPE_CLASS_TEXT
            or android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS)
        var lp: LinearLayout.LayoutParams? = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT)
        (lp)!!.setMargins(0, dp(4), 0, dp(8))
        (e)!!.setLayoutParams(lp)
        return e
    }
    internal open fun fieldLabel(label: String?): TextView? {
        var t: TextView? = tv(label, 14, (P)!!.text, true)
        (t)!!.setPadding(0, dp(10), 0, 0)
        return t
    }
    /**
         * App-styled sheet dialog: blue-black card, title row with close and
         * an optional check-save button. Replaces every default grey dialog
         * (add menu, subscription, paste, manual/Aether editors, prompts).
         * onSave returns true to dismiss.
         */
    internal open fun sheet(title: String?, body: View?, onSave: java.util.function.BooleanSupplier?, tall: Boolean): Dialog? {
        return sheet(title, body, onSave, tall, null)
    }
    /** Sheet with a dismiss hook (audit v3.02): work started
         *  from a sheet (speed test, downloads) must cancel on
         *  EVERY close path — ✕, back, outside tap — not only
         *  via the ✓ save button. */
    internal open fun sheet(title: String?, body: View?, onSave: java.util.function.BooleanSupplier?, tall: Boolean, onDismiss: Runnable?): Dialog? {
        // Async completions can post after destroy (backup
        // decrypt): showing then crashes BadToken (audit v2.50).
        if (!(alive())) {
            return null
        }
        var dialog: Dialog? = Dialog(this)
        (dialog)!!.requestWindowFeature(android.view.Window.FEATURE_NO_TITLE)
        var root: LinearLayout? = LinearLayout(this)
        (root)!!.setOrientation(LinearLayout.VERTICAL)
        (root)!!.setBackground(rounded((P)!!.surface, (P)!!.border, 24))
        (root)!!.setPadding(dp(18), dp(14), dp(18), dp(16))
        (root)!!.setLayoutDirection((if (L10n.isRtl(this)) View.LAYOUT_DIRECTION_RTL else View.LAYOUT_DIRECTION_LTR))
        // batch10-13: TalkBack pane title so the sheet announces
        // itself instead of an unlabeled dialog.
        if ((android.os.Build.VERSION.SDK_INT >= 28) && (title != null)) {
            (root)!!.setAccessibilityPaneTitle(title)
        }
        (dialog)!!.setTitle(title)
        var head: LinearLayout? = LinearLayout(this)
        (head)!!.setOrientation(LinearLayout.HORIZONTAL)
        (head)!!.setGravity(Gravity.CENTER_VERTICAL)
        var t: TextView? = tv(title, 19, (P)!!.text, true)
        (head)!!.addView(t, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        if ((onSave != null)) {
            var save: Button? = btn("✓", (P)!!.primary, (P)!!.onPrimary)
            (save)!!.setMinHeight(dp(44))
            (save)!!.setMinWidth(dp(52))
            (save)!!.setTextSize(18f * fontScale())
            (save)!!.setContentDescription(getString(R.string.ae_save))
            var slp: LinearLayout.LayoutParams? = LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, dp(44))
            (slp)!!.setMargins(dp(6), 0, dp(6), 0)
            (save)!!.setLayoutParams(slp)
            (save)!!.setOnClickListener({ v -> run __lam16@{
                if ((onSave)!!.getAsBoolean()) {
                    (dialog)!!.dismiss()
                }
            } })
            (head)!!.addView(save)
        }
        var close: Button? = btn("✕", (P)!!.surface2, (P)!!.muted)
        (close)!!.setMinHeight(dp(44))
        (close)!!.setMinWidth(dp(52))
        (close)!!.setContentDescription(getString(R.string.cancel))
        var clp: LinearLayout.LayoutParams? = LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, dp(44))
        (clp)!!.setMargins(0, 0, 0, 0)
        (close)!!.setLayoutParams(clp)
        (close)!!.setOnClickListener({ v -> (dialog)!!.dismiss() })
        (head)!!.addView(close)
        (root)!!.addView(head)
        var scroll: ScrollView? = ScrollView(this)
        (scroll)!!.addView(body)
        if (tall) {
            var winH: Int = (if (((getWindow() != null) && (((getWindow())!!.getDecorView())!!.getHeight() > 0))) ((getWindow())!!.getDecorView())!!.getHeight() else ((getResources())!!.getDisplayMetrics())!!.heightPixels)
            var h: Int = Health.sheetScrollHeight(winH, dp(90))
            (root)!!.addView(scroll, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, h))
        } else {
            (root)!!.addView(scroll)
        }
        (dialog)!!.setContentView(root)
        if (((dialog)!!.getWindow() != null)) {
            ((dialog)!!.getWindow())!!.setBackgroundDrawable(android.graphics.drawable.ColorDrawable(Color.TRANSPARENT))
            var w: Int = (((getResources())!!.getDisplayMetrics())!!.widthPixels - dp(24))
            ((dialog)!!.getWindow())!!.setLayout(w, android.view.WindowManager.LayoutParams.WRAP_CONTENT)
        }
        if (((dialog)!!.getWindow() != null)) {
            ((dialog)!!.getWindow())!!.setSoftInputMode(android.view.WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE)
            ((dialog)!!.getWindow())!!.setDimAmount(0.55f)
        }
        (dialog)!!.setOnDismissListener({ d -> run __lam17@{
            (sheetStack)!!.remove(dialog)
            openSheet = (sheetStack)!!.peekLast()
            // Only closing the LAST sheet (the editor itself)
            // cancels a scan; closing a nested chooser/log over
            // the editor must not kill it silently (audit v2.58).
            // With no time cap an orphaned scan would lock
            // connect forever with no cancel button (v2.45).
            if (((sheetStack)!!.isEmpty() && (AetherEngine.SCAN_ACTIVE)!!.`get`())) {
                AetherEngine.cancelActiveScan()
            }
            if (onDismiss != null) {
                try { (onDismiss)!!.run() } catch (ignored: Throwable) { }
            }
        } })
        (sheetStack)!!.addLast(dialog)
        openSheet = dialog
        (dialog)!!.show()
        if ((animatorScale() > 0f)) {
            (root)!!.setAlpha(0f)
            (root)!!.setTranslationY((dp(28)).toFloat())
            (root)!!.setScaleX(0.98f)
            (root)!!.setScaleY(0.98f)
            ((((((((root)!!.animate())!!.alpha(1f))!!.translationY(0f))!!.scaleX(1f))!!.scaleY(1f))!!.setDuration(dur((210).toLong())))!!.setInterpolator(android.view.animation.DecelerateInterpolator(1.6f)))!!.start()
            // Menu/editor rows rise in sequence inside the sheet.
            if ((body is android.view.ViewGroup)) {
                staggerIn(((body) as android.view.ViewGroup?), 10)
            }
        }
        return dialog
    }
    /** One tappable menu row: icon circle + short label + chevron. */
    internal open fun menuRow(iconRes: Int, monogram: String?, label: String?, action: Runnable?): LinearLayout? {
        var row: LinearLayout? = LinearLayout(this)
        (row)!!.setOrientation(LinearLayout.HORIZONTAL)
        (row)!!.setGravity(Gravity.CENTER_VERTICAL)
        (row)!!.setBackground(rounded((P)!!.surface2, (P)!!.border, 16))
        (row)!!.setPadding(dp(10), dp(8), dp(10), dp(8))
        var lp: LinearLayout.LayoutParams? = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT)
        (lp)!!.setMargins(0, dp(4), 0, dp(4))
        (row)!!.setLayoutParams(lp)
        var circle: LinearLayout? = LinearLayout(this)
        (circle)!!.setGravity(Gravity.CENTER)
        (circle)!!.setBackground(rounded((P)!!.surface, (P)!!.border, 999))
        if ((iconRes != 0)) {
            var icon: ImageView? = ImageView(this)
            (icon)!!.setImageResource(iconRes)
            (icon)!!.setColorFilter((P)!!.primaryLight)
            (circle)!!.addView(icon, LinearLayout.LayoutParams(dp(22), dp(22)))
        } else {
            var m: TextView? = tv(monogram, 13, (P)!!.amber, true)
            (m)!!.setGravity(Gravity.CENTER)
            (circle)!!.addView(m)
        }
        var clp: LinearLayout.LayoutParams? = LinearLayout.LayoutParams(dp(36), dp(36))
        (clp)!!.setMargins(0, 0, 0, 0)
        (clp)!!.setMarginEnd(dp(12))
        (circle)!!.setLayoutParams(clp)
        (row)!!.addView(circle)
        var t: TextView? = tv(label, 15, (P)!!.text, true)
        (t)!!.setSingleLine(true)
        (t)!!.setEllipsize(android.text.TextUtils.TruncateAt.END)
        (row)!!.addView(t, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        (row)!!.addView(tv((if (L10n.isRtl(this)) "‹" else "›"), 22, (P)!!.muted, false))
        (row)!!.setContentDescription(label)
        // batch10-3: keyboard/D-pad reachable
        (row)!!.setFocusable(true)
        (row)!!.setClickable(true)
        (row)!!.setMinimumHeight(dp(48))
        ripple(row, 16)
        pressFeedback(row)
        (row)!!.setOnClickListener({ v -> (action)!!.run() })
        return row
    }
    /** Option picker sheet (dropdown behaviour, app graphics). */
    internal open fun optionSheet(title: String?, labels: Array<String?>?, selectedIdx: Int, pick: java.util.function.IntConsumer?) {
        var box: LinearLayout? = LinearLayout(this)
        (box)!!.setOrientation(LinearLayout.VERTICAL)
        (box)!!.setPadding(0, dp(8), 0, 0)
        val holder: Array<Dialog?>? = arrayOfNulls<Dialog>(1)
        var i____loop18: Int = 0
        __loop18@ while ((i____loop18 < (labels)!!.size)) {
            val idx: Int = i____loop18
            var row: LinearLayout? = menuRow(0, (if ((i____loop18 == selectedIdx)) "✓" else ""), (labels)!![i____loop18], object : Runnable { override fun run() { run __lam19@{
                (pick)!!.accept(idx)
                if (((holder)!![0] != null)) {
                    ((holder)!![0])!!.dismiss()
                }
            } } })
            if ((i____loop18 == selectedIdx)) {
                (row)!!.setBackground(rounded((P)!!.surface2, (P)!!.primary, 16))
            }
            (box)!!.addView(row)
            i____loop18++
        }
        (holder)!![0] = sheet(title, box, null, ((labels)!!.size > 7))
    }
    /** Confirm sheet with a short message and one action button. */
    internal open fun confirmSheet(title: String?, message: String?, actionLabel: String?, action: Runnable?) {
        var box: LinearLayout? = LinearLayout(this)
        (box)!!.setOrientation(LinearLayout.VERTICAL)
        (box)!!.setPadding(0, dp(8), 0, 0)
        var m: TextView? = tv(message, 15, (P)!!.muted, false)
        (m)!!.setPadding(0, 0, 0, dp(10))
        (box)!!.addView(m)
        val holder: Array<Dialog?>? = arrayOfNulls<Dialog>(1)
        var b: Button? = btn(actionLabel, (P)!!.primary, (P)!!.onPrimary)
        (b)!!.setOnClickListener({ v -> run __lam20@{
            if (((holder)!![0] != null)) {
                ((holder)!![0])!!.dismiss()
            }
            (action)!!.run()
        } })
        (box)!!.addView(b)
        (holder)!![0] = sheet(title, box, null, false)
    }
    /** Empty state: icon circle + title + description + optional action. */
    internal open fun emptyState(iconRes: Int, titleRes: Int, descRes: Int, actionRes: Int, action: Runnable?): LinearLayout? {
        var c: LinearLayout? = card()
        (c)!!.setGravity(Gravity.CENTER_HORIZONTAL)
        var circle: LinearLayout? = LinearLayout(this)
        (circle)!!.setGravity(Gravity.CENTER)
        (circle)!!.setBackground(rounded((P)!!.surface2, (P)!!.border, 999))
        var icon: ImageView? = ImageView(this)
        (icon)!!.setImageResource(iconRes)
        (icon)!!.setColorFilter((P)!!.primaryLight)
        (circle)!!.addView(icon, LinearLayout.LayoutParams(dp(26), dp(26)))
        var clp: LinearLayout.LayoutParams? = LinearLayout.LayoutParams(dp(64), dp(64))
        (clp)!!.gravity = Gravity.CENTER_HORIZONTAL
        (clp)!!.setMargins(0, dp(8), 0, dp(8))
        (circle)!!.setLayoutParams(clp)
        (c)!!.addView(circle)
        var title: TextView? = tv(getString(titleRes), 17, (P)!!.text, true)
        (title)!!.setGravity(Gravity.CENTER)
        (c)!!.addView(title)
        var desc: TextView? = tv(getString(descRes), 14, (P)!!.muted, false)
        (desc)!!.setGravity(Gravity.CENTER)
        (desc)!!.setPadding(0, dp(4), 0, dp(8))
        (c)!!.addView(desc)
        if ((action != null)) {
            var b: Button? = btn(getString(actionRes), (P)!!.primary, (P)!!.onPrimary)
            (b)!!.setOnClickListener({ v -> (action)!!.run() })
            (c)!!.addView(b)
        }
        return c
    }
    /** Back leaves only the current inner section, never the app
         *  from inside one (owner): free configs -> servers, expanded
         *  expanded Help in Settings -> Settings list, any other
         *  tab -> home. Only home exits.
         *  Editor sheets are dialogs and QR is its own activity; the
         *  system back already closes just those. */
    internal open fun handleBack(): Boolean {
        when (Health.backAction(((openSheet != null) && (openSheet)!!.isShowing()), freePage, subsPage, !((helpOpen)!!.isEmpty()), tab)) {
            1 -> {
                (openSheet)!!.dismiss()
                return true
            }
            2 -> {
                freePage = false
                buildShell()
                return true
            }
            3 -> {
                subsPage = false
                buildShell()
                return true
            }
            4 -> {
                (helpOpen)!!.clear()
                buildShell()
                return true
            }
            5 -> {
                tab = 0
                savedScrollY = 0
                buildShell()
                return true
            }
            else -> {
                return false
            }
        }
    }
    override fun onBackPressed() {
        if (!(handleBack())) {
            super.onBackPressed()
        }
    }
    internal open fun buildShell() {
        favCache = null
        try {
            buildShellInner()
        } catch (e: Throwable) {
            // Never crash on open: a stored profile/setting from an
            // older version must not brick the app. Show a minimal
            // recovery screen; user data is left untouched.
            try {
                var root: LinearLayout? = LinearLayout(this)
                (root)!!.setOrientation(LinearLayout.VERTICAL)
                (root)!!.setBackgroundColor((if ((P != null)) (P)!!.bg else (0xFF0A1220).toInt()))
                (root)!!.setPadding(dp(20), dp(40), dp(20), dp(20))
                IcyVpnService.logRaw(("startup: " + e))
                var t: TextView? = TextView(this)
                (t)!!.setText(getString(R.string.app_name))
                // batch2-3: recovery title follows theme text color,
                // not near-white on a light background.
                (t)!!.setTextColor((if ((P != null)) (P)!!.text else (0xFFF2F6FF).toInt()))
                (t)!!.setTextSize(22f * fontScale())
                (root)!!.addView(t)
                var retry: Button? = Button(this)
                (retry)!!.setText(getString(R.string.home_retry))
                (retry)!!.setOnClickListener({ v -> run __lam21@{
                    // Reset to a known-safe state instead of
                    // rebuilding the exact page that just failed.
                    safeStart = true
                    tab = 0
                    selected = null
                    serverQuery = ""
                    serverSort = "ping"
                    serverLimit = 50
                    savedScrollY = 0
                    try {
                        profiles = (store)!!.loadProfiles()
                        if (!((profiles)!!.isEmpty())) {
                            selected = (profiles)!!.`get`(0)
                        }
                    } catch (ignored: Throwable) {
                    }
                    buildShell()
                } })
                (root)!!.addView(retry)
                setContentView(root)
            } catch (ignored: Throwable) {
            }
        }
    }
    internal open fun buildShellInner() {
        val keepScroll: Int = (if ((mainScroll != null)) (mainScroll)!!.getScrollY() else savedScrollY)
        val tabChanged: Boolean = (tab != lastAnimatedTab)
        var root: LinearLayout? = LinearLayout(this)
        (root)!!.setOrientation(LinearLayout.VERTICAL)
        (root)!!.setBackgroundColor((P)!!.bg)
        (root)!!.setLayoutDirection((if (L10n.isRtl(this)) View.LAYOUT_DIRECTION_RTL else View.LAYOUT_DIRECTION_LTR))
        // targetSdk 36: edge-to-edge is enforced on Android 15+; keep
        // header/nav clear of the status and navigation bars.
        (root)!!.setOnApplyWindowInsetsListener({ v, insets -> run __lam22@{
            // batch9-4: cutout + IME insets included
            var l4: Int = (insets)!!.getSystemWindowInsetLeft()
            var t4: Int = (insets)!!.getSystemWindowInsetTop()
            var r4: Int = (insets)!!.getSystemWindowInsetRight()
            var b4: Int = (insets)!!.getSystemWindowInsetBottom()
            try {
                if (android.os.Build.VERSION.SDK_INT >= 30) {
                    var cut4 = (insets)!!.getInsets(android.view.WindowInsets.Type.displayCutout())
                    l4 = Math.max(l4, cut4.left); t4 = Math.max(t4, cut4.top)
                    r4 = Math.max(r4, cut4.right); b4 = Math.max(b4, cut4.bottom)
                    var ime4 = (insets)!!.getInsets(android.view.WindowInsets.Type.ime())
                    b4 = Math.max(b4, ime4.bottom)
                }
            } catch (ignored: Throwable) {}
            (v)!!.setPadding(l4, t4, r4, b4)
            return@__lam22 insets
        } })
        // Top bar: original logo mark + name + slogan.
        var header: LinearLayout? = LinearLayout(this)
        (header)!!.setOrientation(LinearLayout.HORIZONTAL)
        (header)!!.setGravity(Gravity.CENTER_VERTICAL)
        (header)!!.setPadding(dp(16), dp(14), dp(16), dp(8))
        var logo: ImageView? = ImageView(this)
        (logo)!!.setImageResource(R.drawable.ic_launcher_circle)
        (logo)!!.setScaleType(ImageView.ScaleType.CENTER_CROP)
        (logo)!!.setClipToOutline(true)
        (logo)!!.setOutlineProvider(object : android.view.ViewOutlineProvider() {
            override fun getOutline(view: android.view.View?, outline: android.graphics.Outline?) {
                (outline)!!.setOval(0, 0, (view)!!.getWidth(), (view)!!.getHeight())
            }
        })
        (logo)!!.setContentDescription(getString(R.string.app_name))
        var logoLp: LinearLayout.LayoutParams? = LinearLayout.LayoutParams(dp(42), dp(42))
        (logoLp)!!.setMargins(0, 0, 0, 0)
        (logoLp)!!.setMarginEnd(dp(10))
        (logo)!!.setLayoutParams(logoLp)
        (header)!!.addView(logo)
        (header)!!.addView(tv(getString(R.string.app_name), 24, (P)!!.text, true))
        var spacer: View? = View(this)
        (header)!!.addView(spacer, LinearLayout.LayoutParams(0, 1, 1f))
        // Speed-test icon beside Telegram (owner): opens the
        // dedicated real speed-test page.
        var speedIcon: ImageView? = ImageView(this)
        (speedIcon)!!.setImageResource(R.drawable.ic_speed)
        (speedIcon)!!.setContentDescription(getString(R.string.speed_title))
        (speedIcon)!!.setPadding(dp(6), dp(6), dp(6), dp(6))
        (speedIcon)!!.setOnClickListener({ v -> speedTestSheet() })
        (header)!!.addView(speedIcon, LinearLayout.LayoutParams(dp(40), dp(40)))
        // Owner-supplied Telegram logo, opposite the app name.
        var tg: ImageView? = ImageView(this)
        (tg)!!.setImageResource(R.drawable.ic_telegram)
        (tg)!!.setContentDescription(getString(R.string.telegram_channel))
        (tg)!!.setOnClickListener({ v -> openTelegram() })
        (header)!!.addView(tg, LinearLayout.LayoutParams(dp(40), dp(40)))
        (root)!!.addView(header)
        content = LinearLayout(this)
        (content)!!.setOrientation(LinearLayout.VERTICAL)
        (content)!!.setPadding(dp(12), dp(2), dp(12), dp(10))
        // tidy: no wasted space
        // Scrollable home (owner): the whole page, traffic card
        // included, scrolls vertically so every value is fully
        // reachable on any phone size / font scale. fillViewport
        // keeps short content filling the page when it fits.
        var scroll: ScrollView? = ScrollView(this)
        (scroll)!!.setFillViewport(true)
        mainScroll = scroll
        (scroll)!!.addView(content)
        (root)!!.addView(scroll, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f))
        // Bottom navigation: floating rounded pill bar (modern
        // Android / One UI / iOS style), icon + label per tab,
        // selected tab on a filled coloured pill. The bar sits in
        // the layout flow with side/bottom margins, so it floats
        // visually without ever covering page content.
        var tabs: LinearLayout? = LinearLayout(this)
        (tabs)!!.setOrientation(LinearLayout.HORIZONTAL)
        (tabs)!!.setBackground(rounded((P)!!.surface, (P)!!.border, 999))
        (tabs)!!.setElevation((dp(6)).toFloat())
        (tabs)!!.setPadding(dp(6), dp(6), dp(6), dp(6))
        var icons: IntArray? = intArrayOf((R.drawable.ic_nav_home)!!, (R.drawable.ic_nav_servers)!!, (R.drawable.ic_nav_apps)!!, (R.drawable.ic_nav_settings)!!, (R.drawable.ic_nav_tools)!!)
        var labels: IntArray? = intArrayOf((R.string.tab_home)!!, (R.string.tab_servers)!!, (R.string.tab_perapp)!!, (R.string.tab_settings)!!, (R.string.tab_update)!!)
        var i____loop23: Int = 0
        __loop23@ while ((i____loop23 < (labels)!!.size)) {
            val idx: Int = i____loop23
            var active: Boolean = (i____loop23 == tab)
            var item: LinearLayout? = LinearLayout(this)
            (item)!!.setOrientation(LinearLayout.VERTICAL)
            (item)!!.setGravity(Gravity.CENTER)
            (item)!!.setPadding(dp(4), dp(7), dp(4), dp(7))
            if (active) {
                (item)!!.setBackground(rounded((P)!!.primary, 0, 999))
            }
            (item)!!.setContentDescription(getString((labels)!![i____loop23]))
            // batch10-10: tab touch target at least 48dp tall and
            // keyboard/D-pad focusable even in narrow split windows.
            (item)!!.setMinimumHeight(dp(48))
            (item)!!.setFocusable(true)
            (item)!!.setClickable(true)
            var icon: ImageView? = ImageView(this)
            (icon)!!.setImageResource((icons)!![i____loop23])
            (icon)!!.setColorFilter((if (active) (P)!!.onPrimary else (P)!!.muted))
            (item)!!.addView(icon, LinearLayout.LayoutParams(dp(24), dp(24)))
            var label: TextView? = tv(getString((labels)!![i____loop23]), 12, (if (active) (P)!!.onPrimary else (P)!!.muted), active)
            (label)!!.setGravity(Gravity.CENTER)
            // Graphic scale intact (owner): equal-weight tabs,
            // one line, autoshrink long labels (Apps & Routing)
            // instead of wrapping/clipping or resizing the bar.
            (label)!!.setSingleLine(true)
            (label)!!.setEllipsize(android.text.TextUtils.TruncateAt.END)
            (label)!!.setLayoutParams(LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT))
            if ((android.os.Build.VERSION.SDK_INT >= 26)) {
                (label)!!.setAutoSizeTextTypeUniformWithConfiguration(Math.max(6, (8 * fontScale()).toInt()), Math.max(8, (12 * fontScale()).toInt()), 1, android.util.TypedValue.COMPLEX_UNIT_SP)
            }
            (item)!!.addView(label)
            ripple(item, 999)
            pressFeedback(item)
            if (((active && tabChanged) && (animatorScale() > 0f))) {
                (icon)!!.setScaleX(0.7f)
                (icon)!!.setScaleY(0.7f)
                ((((((icon)!!.animate())!!.scaleX(1f))!!.scaleY(1f))!!.setDuration(dur((220).toLong())))!!.setInterpolator(android.view.animation.OvershootInterpolator(2.2f)))!!.start()
            }
            (item)!!.setOnClickListener({ v -> run __lam24@{
                if ((tab == idx)) {
                    if ((mainScroll != null)) {
                        (mainScroll)!!.smoothScrollTo(0, 0)
                    }
                    return@__lam24
                }
                savedScrollY = 0
                tab = idx
                buildShell()
            } })
            var ilp: LinearLayout.LayoutParams? = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            (ilp)!!.setMargins(dp(2), 0, dp(2), 0)
            (tabs)!!.addView(item, ilp)
            i____loop23++
        }
        var tabsLp: LinearLayout.LayoutParams? = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT)
        (tabsLp)!!.setMargins(dp(16), dp(4), dp(16), dp(12))
        (root)!!.addView(tabs, tabsLp)
        setContentView(root)
        // batch10-1: TalkBack announce on rebuild
        try { (root)!!.announceForAccessibility(getString(R.string.app_name)) } catch (ignored: Throwable) {}
        // batch10-2: linear navigation important
        try { (root)!!.setImportantForAccessibility(android.view.View.IMPORTANT_FOR_ACCESSIBILITY_YES) } catch (ignored: Throwable) {}
        if (((tab < 0) || (tab > 4))) {
            tab = 0
        }
        if ((tab == 0)) {
            showHome()
        } else if ((tab == 1)) {
            showServers()
        } else if ((tab == 2)) {
            showPerApp()
        } else if ((tab == 3)) {
            showSettings()
        } else {
            showUpdate()
        }
        if (tabChanged) {
            lastAnimatedTab = tab
            // Home scrolls (owner) but keeps no page-in/stagger
            // entry animation; only the user's scroll moves it.
            if ((tab != 0)) {
                animatePageIn()
                staggerIn(content, 9)
            }
            if (((savedScrollY > 0) && (scroll != null))) {
                val y: Int = savedScrollY
                savedScrollY = 0
                val sc: ScrollView? = scroll
                (sc)!!.post(({ (sc)!!.scrollTo(0, y) })!!)
            }
        } else if (((keepScroll > 0) && (scroll != null))) {
            val sc: ScrollView? = scroll
            (sc)!!.post(({ (sc)!!.scrollTo(0, keepScroll) })!!)
        }
    }
    // ---------- Page / section headers (clear categorization) ----------
    internal open fun animationsEnabled(): Boolean {
        return (animatorScale() > 0f)
    }
    internal open fun animatePageIn() {
        if ((!(animationsEnabled()) || (content == null))) {
            return
        }
        (content)!!.setAlpha(0f)
        (content)!!.setTranslationY((dp(10)).toFloat())
        ((((((content)!!.animate())!!.alpha(1f))!!.translationY(0f))!!.setDuration(dur((190).toLong())))!!.setInterpolator(android.view.animation.DecelerateInterpolator(1.6f)))!!.start()
    }
    internal open fun pageHeader(title: Int) {
        var t: TextView? = tv(getString(title), 22, (P)!!.text, true)
        (t)!!.setPadding(0, dp(8), 0, dp(10))
        (content)!!.addView(t)
    }
    /** Section header: accent bar + title only. */
    internal open fun sectionHeader(title: Int) {
        var row: LinearLayout? = LinearLayout(this)
        (row)!!.setOrientation(LinearLayout.HORIZONTAL)
        (row)!!.setGravity(Gravity.CENTER_VERTICAL)
        var bar: View? = View(this)
        (bar)!!.setBackground(rounded((P)!!.primary, 0, 999))
        var blp: LinearLayout.LayoutParams? = LinearLayout.LayoutParams(dp(4), dp(22))
        (blp)!!.setMargins(0, 0, 0, 0)
        (blp)!!.setMarginEnd(dp(8))
        (bar)!!.setLayoutParams(blp)
        (row)!!.addView(bar)
        (row)!!.addView(tv(getString(title), 18, (P)!!.text, true))
        var rlp: LinearLayout.LayoutParams? = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT)
        (rlp)!!.setMargins(0, dp(16), 0, 0)
        (row)!!.setLayoutParams(rlp)
        (content)!!.addView(row)
    }
    // ---------- Home: one power ring, status pill, server, stats ----------
    internal open fun showHome() {
        statValues = null
        exitView = null
        statDetail = null
        statusPill = null
        orbit = null
        lastPillText = ""
        var storageStatus: String? = (store)!!.encryptionStatus()
        if ((!("keystore".equals(storageStatus)) && !("unknown".equals(storageStatus)))) {
            var warn: LinearLayout? = card()
            (warn)!!.setBackground(rounded((P)!!.surface, (P)!!.amber, 20))
            (warn)!!.addView(tv(storageStatusText(), 14, (P)!!.text, false))
            (content)!!.addView(warn)
        }
        if ((((IcyVpnService.statusCode == IcyVpnService.ST_ERROR)
                || (IcyVpnService.statusCode
                    == IcyVpnService.ST_CONNECTING))
                && !((IcyVpnService.statusArg)!!.isEmpty()))) {
            var err: LinearLayout? = card()
            (err)!!.setBackground(rounded((P)!!.surface, (P)!!.red, 20))
            (err)!!.addView(tv(getString(R.string.home_error_title), 16, (P)!!.red, true))
            var arg: TextView? = tv(IcyVpnService.statusArg, 14, (P)!!.text, false)
            (arg)!!.setPadding(0, dp(4), 0, dp(4))
            (err)!!.addView(arg)
            var row: LinearLayout? = LinearLayout(this)
            (row)!!.setOrientation(LinearLayout.HORIZONTAL)
            var retry: Button? = btn(getString(R.string.home_retry), (P)!!.primary, (P)!!.onPrimary)
            (retry)!!.setOnClickListener({ v -> toggleConnect() })
            var rlp: LinearLayout.LayoutParams? = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            (rlp)!!.setMargins(0, 0, dp(6), 0)
            (retry)!!.setLayoutParams(rlp)
            (row)!!.addView(retry)
            (err)!!.addView(row)
            (content)!!.addView(err)
        }
        // Selected server: small tidy two-row card, no empty space:
        // [name ping chevron] / [badge address].
        var serverCard: LinearLayout? = card()
        (serverCard)!!.setPadding(dp(12), dp(8), dp(12), dp(8))
        if ((selected == null)) {
            (serverCard)!!.addView(tv(getString(R.string.home_no_server), 15, (P)!!.text, true))
        } else {
            var top: LinearLayout? = LinearLayout(this)
            (top)!!.setOrientation(LinearLayout.HORIZONTAL)
            (top)!!.setGravity(Gravity.CENTER_VERTICAL)
            var name: TextView? = tv((selected)!!.name, 15, (P)!!.text, true)
            (name)!!.setSingleLine(true)
            (name)!!.setEllipsize(android.text.TextUtils.TruncateAt.END)
            (top)!!.addView(name, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
            (top)!!.addView(pingChip((selected)!!.displayedPingMs()))
            (top)!!.addView(tv((if (L10n.isRtl(this)) "‹" else "›"), 22, (P)!!.muted, false))
            (serverCard)!!.addView(top)
        var second: LinearLayout? = LinearLayout(this)
            (second)!!.setOrientation(LinearLayout.HORIZONTAL)
            (second)!!.setGravity(Gravity.CENTER_VERTICAL)
            (second)!!.setPadding(0, dp(2), 0, 0)
            var addr: TextView? = tv(((((selected)!!.address ?: "").replace(Regex("\\.[^.]+$"), ".***") + " : ") + (selected)!!.port), 12, (P)!!.muted, false)
            (addr)!!.setSingleLine(true)
            (addr)!!.setEllipsize(android.text.TextUtils.TruncateAt.MIDDLE)
            (addr)!!.setTextDirection(View.TEXT_DIRECTION_LTR)
            (addr)!!.setGravity(Gravity.START)
            (addr)!!.setTypeface(Typeface.MONOSPACE)
            (second)!!.addView(addr, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
            (serverCard)!!.addView(second)
            var routeHome: String = connectionRouteText(selected)
            var typeHome: String = (selected)!!.typeLine()
            var routeLineHome: String = when {
                routeHome.isNotEmpty() && typeHome.isNotEmpty()
                    && !routeHome.equals(typeHome) ->
                    typeHome + "  ·  " + routeHome
                routeHome.isNotEmpty() -> routeHome
                else -> typeHome
            }
            if (routeLineHome.isNotEmpty()) {
                var routeTv: TextView? = tv(routeLineHome, 12,
                    (P)!!.amber, false)
                (routeTv)!!.setMaxLines(2)
                (routeTv)!!.setEllipsize(
                    android.text.TextUtils.TruncateAt.END)
                (routeTv)!!.setPadding(0, dp(2), 0, 0)
                (serverCard)!!.addView(routeTv)
            }
        }
        (serverCard)!!.setContentDescription(getString(R.string.home_change_server))
        (serverCard)!!.setOnClickListener({ v -> run __lam25@{
            tab = 1
            buildShell()
        } })
        // Hero card: the one connection display (ring + single status).
        var hero: LinearLayout? = card()
        (hero)!!.setBackground(rounded((P)!!.surface2, (P)!!.primary, 28))
        (hero)!!.setPadding(dp(12), dp(2), dp(12), dp(6))
        // The power ring IS the connect/disconnect control.
        orbit = OrbitView(this, P)
        (orbit)!!.animate = animationsEnabled()
        var olp: LinearLayout.LayoutParams? = LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT)
        (olp)!!.gravity = Gravity.CENTER_HORIZONTAL
        (olp)!!.setMargins(0, dp(6), 0, dp(2))
        (orbit)!!.setLayoutParams(olp)
        pressFeedback(orbit)
        (orbit)!!.setOnClickListener({ v -> toggleConnect() })
        (hero)!!.addView(orbit)
        statusPill = chip("", (P)!!.surface2, (P)!!.muted)
        (statusPill)!!.setTextSize(14f * fontScale())
        (statusPill)!!.setPadding(dp(16), dp(5), dp(16), dp(5))
        var plp: LinearLayout.LayoutParams? = LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT)
        (plp)!!.gravity = Gravity.CENTER_HORIZONTAL
        (plp)!!.setMargins(0, dp(2), 0, dp(4))
        (statusPill)!!.setLayoutParams(plp)
        (hero)!!.addView(statusPill)
        (content)!!.addView(hero)
        (content)!!.addView(serverCard)
        statusView = statusPill
        // Update banner leads to the update tab (owner).
        var pendingUpdate: String? = validPendingUpdateTag()
        if (!((pendingUpdate)!!.isEmpty())) {
            var banner: Button? = btn(getString(R.string.update_available, pendingUpdate), (P)!!.teal, Color.WHITE)
            (banner)!!.setOnClickListener({ v -> run __lam26@{
                tab = 4
                buildShell()
            } })
            (content)!!.addView(banner)
        }
        // All configs on Home (owner): horizontal chip row, tap
        // selects; tap while connected switches (disconnect old,
        // connect new) exactly like the Servers list.
        if (!((profiles)!!.isEmpty())) {
            var hs: android.widget.HorizontalScrollView? = android.widget.HorizontalScrollView(this)
            (hs)!!.setHorizontalScrollBarEnabled(false)
            var row: LinearLayout? = LinearLayout(this)
            (row)!!.setOrientation(LinearLayout.HORIZONTAL)
            (row)!!.setPadding(dp(2), dp(4), dp(2), dp(4))
            // Cap home chips (audit v2.53): thousands of views
            // janked Home; selected always included, rest in Servers.
            // Dedupe by id (audit v2.54): duplicate ids showed
            // twin chips and inflated the +N count.
            var uniqueProfiles: MutableList<Profile?>? = ArrayList<Profile?>()
            var seenChipIds: MutableSet<String?>? = java.util.HashSet<String?>()
            __loop27@ for (pr in (profiles)!!) {
                if ((seenChipIds)!!.add((pr)!!.id)) {
                    (uniqueProfiles)!!.add(pr)
                }
            }
            // Chips follow sort/favorite/ping (batch4-1),
            // selected pinned first so it is always in view.
            var favChip4: MutableSet<String?> = favoriteIds() ?: mutableSetOf()
            var orderedChips4: MutableList<Profile?> = ArrayList(
                Organize.sortProfiles(uniqueProfiles, serverSort) ?: emptyList())
            orderedChips4.sortByDescending { pr ->
                (if (selected != null && pr != null
                    && (selected)!!.id.equals(pr.id)) 2 else 0) +
                (if (pr != null && favChip4.contains(pr.id)) 1 else 0)
            }
            var chipProfiles: MutableList<Profile?>? = ArrayList<Profile?>()
            __loop28@ for (pr in orderedChips4) {
                if (((chipProfiles)!!.size < 50)) {
                    (chipProfiles)!!.add(pr)
                } else if (((selected != null) && ((selected)!!.id)!!.equals((pr)!!.id))) {
                    (chipProfiles)!!.add(pr)
                }
            }
            __loop29@ for (pr in (chipProfiles)!!) {
                var sel: Boolean = ((selected != null) && ((selected)!!.id)!!.equals((pr)!!.id))
                var chipLabel4: String = ((pr)!!.name ?: "").ifBlank { (pr)!!.badge() } +
                    " · " + (pr)!!.badge() +
                    (if ((pr)!!.displayedPingMs() >= 0)
                        " · " + (pr)!!.displayedPingMs() + "ms" else "")
                var chipBtn: Button? = compactBtn(btn(chipLabel4, (if (sel) (P)!!.primary else (P)!!.surface2), (if (sel) (P)!!.onPrimary else (P)!!.primaryLight)), 13)
                (chipBtn)!!.setSingleLine(true)
                (chipBtn)!!.setMaxWidth(dp(180))
                (chipBtn)!!.setEllipsize(android.text.TextUtils.TruncateAt.END)
                var clp: LinearLayout.LayoutParams? = LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, dp(40))
                (clp)!!.setMargins(dp(3), 0, dp(3), 0)
                (chipBtn)!!.setLayoutParams(clp)
                (chipBtn)!!.setOnClickListener({ v -> run __lam30@{
                    var wasSelected: Boolean = ((selected != null) && ((selected)!!.id)!!.equals((pr)!!.id))
                    selected = pr
                    (store)!!.setSelectedId((pr)!!.id)
                    if ((!(wasSelected) && Health.switchOnTap(IcyVpnService.running, (connecting || (IcyVpnService.statusCode == IcyVpnService.ST_CONNECTING)), IcyVpnService.activeId, (pr)!!.id))) {
                        connecting = true
                        doConnect()
                    }
                    buildShell()
                } })
                (row)!!.addView(chipBtn)
            }
            if (((uniqueProfiles)!!.size > (chipProfiles)!!.size)) {
                var more: Button? = compactBtn(btn(("+" + fmtNum((((uniqueProfiles)!!.size - (chipProfiles)!!.size)).toLong())), (P)!!.surface2, (P)!!.teal), 13)
                (more)!!.setLayoutParams(LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, dp(40)))
                (more)!!.setOnClickListener({ v -> run __lam31@{
                    tab = 1
                    buildShell()
                } })
                (row)!!.addView(more)
            }
            (hs)!!.addView(row)
            // Item 21/29: home chips collapsed by default;
            // the server card above is the primary selector.
            var chipsBox: LinearLayout? = aeCollapsible(content, getString(R.string.page_servers_title), false)
            (chipsBox)!!.addView(hs)
        }
        if ((profiles)!!.isEmpty()) {
            (content)!!.addView(emptyState(R.drawable.ic_nav_servers, R.string.no_station_title, R.string.no_station_body, R.string.add_sub_config, object : Runnable { override fun run() { run __lam32@{
                tab = 1
                buildShell()
            } } }))
            refreshHome()
            return
        }
        // Stats: compact 3x2 grid, exit-IP check as a small header action.
        var stats: LinearLayout? = card()
        var head: LinearLayout? = LinearLayout(this)
        (head)!!.setOrientation(LinearLayout.HORIZONTAL)
        (head)!!.setGravity(Gravity.CENTER_VERTICAL)
        var trafficIcon: android.widget.ImageView? = android.widget.ImageView(this)
        (trafficIcon)!!.setImageResource(R.drawable.ic_stat_icyng_idle)
        (trafficIcon)!!.setBackground(rounded((P)!!.surface2, (P)!!.primary, 10))
        (trafficIcon)!!.setPadding(dp(5), dp(5), dp(5), dp(5))
        var tilp: LinearLayout.LayoutParams? = LinearLayout.LayoutParams(dp(30), dp(30))
        (tilp)!!.setMarginEnd(dp(8))
        (head)!!.addView(trafficIcon, tilp)
        (head)!!.addView(tv(getString(R.string.stat_traffic), 16, (P)!!.text, true), LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        // Exit-IP button removed (owner); exit line below stays.
        (stats)!!.addView(head)
        statDetail = tv((getString(R.string.notif_proxy) + " ↓— ↑—  •  " + getString(R.string.notif_direct) + " ↓— ↑—"), 12, (P)!!.muted, false)
        (statDetail)!!.setTextDirection(View.TEXT_DIRECTION_LTR)
        (statDetail)!!.setSingleLine(true)
        (statDetail)!!.setEllipsize(android.text.TextUtils.TruncateAt.END)
        (statDetail)!!.setPadding(dp(3), dp(2), dp(3), dp(4))
        (stats)!!.addView(statDetail)
        var statLabels: IntArray? = intArrayOf((R.string.stat_duration)!!, (R.string.stat_ping)!!, (R.string.stat_download)!!, (R.string.stat_upload)!!, (R.string.stat_traffic)!!)
        statValues = arrayOfNulls<TextView>((statLabels)!!.size)
        // Like before (owner): duration|ping|download,
        // upload|traffic (traffic wider, weight 1.4), then the
        // full-width exit-IP row below. All six values complete
        // and readable (autosize shrink, never ellipsize); the
        // home page scrolls so the whole card stays reachable.
        var statRows: Array<IntArray>? = arrayOf(intArrayOf(0, 1), intArrayOf(2, 3), intArrayOf(4))
        __loop33@ for (statRow in (statRows)!!) {
            var r: LinearLayout? = LinearLayout(this)
            (r)!!.setOrientation(LinearLayout.HORIZONTAL)
            __loop34@ for (i in (statRow)!!) {
                var cell: LinearLayout? = LinearLayout(this)
                (cell)!!.setOrientation(LinearLayout.VERTICAL)
                (cell)!!.setBackground(rounded((P)!!.surface2, (if (((i == 2) || (i == 3))) (P)!!.primary else (P)!!.border), 16))
                (cell)!!.setPadding(dp(10), dp(8), dp(10), dp(8))
                var statLabel: TextView? = tv(getString((statLabels)!![i]), 11, (P)!!.muted, true)
                if ((i == 1)) {
                    statPingLabel = statLabel
                }
                (statLabel)!!.setGravity(Gravity.CENTER)
                (statLabel)!!.setSingleLine(true)
                (statLabel)!!.setEllipsize(android.text.TextUtils.TruncateAt.END)
                (cell)!!.addView(statLabel)
                (statValues)!![i] = tv("—", (if (((i == 2) || (i == 3))) 17 else 15), (P)!!.text, true)
                ((statValues)!![i])!!.setTextDirection(View.TEXT_DIRECTION_LTR)
                ((statValues)!![i])!!.setSingleLine(true)
                ((statValues)!![i])!!.setGravity(Gravity.CENTER)
                // Shrink to fit instead of cutting the value
                // (autosize is API 26+; minSdk is 24).
                if ((android.os.Build.VERSION.SDK_INT >= 26)) {
                    ((statValues)!![i])!!.setAutoSizeTextTypeUniformWithConfiguration(Math.max(8, (10 * fontScale()).toInt()), Math.max(10, ((if (((i == 2) || (i == 3))) 17 else 15) * fontScale()).toInt()), 1, android.util.TypedValue.COMPLEX_UNIT_SP)
                } else {
                    ((statValues)!![i])!!.setTextSize(13f * fontScale())
                }
                (cell)!!.addView((statValues)!![i])
                if ((i == 1)) {
                    // Tap the ping stat: measure a fresh real delay now.
                    (cell)!!.setContentDescription(getString(R.string.stat_ping))
                    ripple(cell, 14)
                    (cell)!!.setOnClickListener({ v -> measureHomePing() })
                }
                var clp: LinearLayout.LayoutParams? = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                (clp)!!.setMargins(dp(3), dp(3), dp(3), dp(3))
                (r)!!.addView(cell, clp)
            }
            (stats)!!.addView(r)
        }
        // Exit IP + country: one full-width line, never broken mid-IP.
        var exitRow: LinearLayout? = LinearLayout(this)
        (exitRow)!!.setOrientation(LinearLayout.HORIZONTAL)
        (exitRow)!!.setGravity(Gravity.CENTER_VERTICAL)
        (exitRow)!!.setBackground(rounded((P)!!.surface2, (P)!!.border, 14))
        (exitRow)!!.setPadding(dp(10), dp(7), dp(10), dp(7))
        var erlp: LinearLayout.LayoutParams? = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT)
        (erlp)!!.setMargins(dp(3), dp(3), dp(3), dp(3))
        (exitRow)!!.setLayoutParams(erlp)
        (exitRow)!!.addView(tv(getString(R.string.stat_exit), 12, (P)!!.muted, true))
        exitView = tv("—", 15, (P)!!.text, true)
        // Complete exit info (owner v2.56): full IP plus city
        // and country, variable size, wrapping to a second line
        // instead of shrinking/clipping.
        (exitView)!!.setSingleLine(false)
        (exitView)!!.setMaxLines(2)
        // Full IP always visible (owner): shrink, never ellipsize.
        if ((android.os.Build.VERSION.SDK_INT >= 26)) {
            (exitView)!!.setAutoSizeTextTypeUniformWithConfiguration(Math.max(7, (9 * fontScale()).toInt()), Math.max(9, (15 * fontScale()).toInt()), 1, android.util.TypedValue.COMPLEX_UNIT_SP)
        } else {
            (exitView)!!.setTextSize(12f * fontScale())
        }
        (exitView)!!.setTextDirection(View.TEXT_DIRECTION_LTR)
        (exitView)!!.setTypeface(Typeface.MONOSPACE)
        (exitView)!!.setGravity(Gravity.END)
        (exitRow)!!.addView(exitView, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        // Manual exit-IP check on tap (v2.56: checkExitIp had
        // no caller; explicit tap works even with auto off).
        (exitRow)!!.setOnClickListener({ v -> checkExitIp() })
        (stats)!!.addView(exitRow)
        (content)!!.addView(stats)
        refreshHome()
    }
    internal open fun refreshHome() {
        if (((tab != 0) || (statusView == null))) {
            return
        }
        var running: Boolean = (IcyVpnService.running && (IcyVpnService.statusCode == IcyVpnService.ST_CONNECTED))
        var busy: Boolean = (connecting || (IcyVpnService.statusCode == IcyVpnService.ST_CONNECTING))
        var error: Boolean = ((!(running) && !(busy)) && (IcyVpnService.statusCode == IcyVpnService.ST_ERROR))
        if ((orbit != null)) {
            var newState: Int = (if (running) 2 else (if (busy) 1 else (if (error) 3 else 0)))
            // Redraw only on a real change; the 1s ticker must not
            // repaint a settled ring forever (battery). While
            // connecting, OrbitView drives its own vsync frames.
            var trafficDir: Int = (if (running) Health.trafficDirection((IcyVpnService.upSpeed + IcyVpnService.directUpSpeed), (IcyVpnService.downSpeed + IcyVpnService.directDownSpeed)) else 0)
            var transferring: Boolean = (trafficDir != 0)
            var changed: Boolean = (((((orbit)!!.state != newState) || ((orbit)!!.progress != connectProgress)) || ((orbit)!!.transferring != transferring)) || ((orbit)!!.trafficDir != trafficDir))
            (orbit)!!.state = newState
            (orbit)!!.progress = connectProgress
            (orbit)!!.transferring = transferring
            (orbit)!!.trafficDir = trafficDir
            (orbit)!!.setContentDescription(getString((if (running) R.string.orbit_disconnect else (if (busy) R.string.orbit_connecting else R.string.orbit_connect))))
            if (changed) {
                (orbit)!!.invalidate()
            }
        }
        if ((statusPill != null)) {
            // Ping progress/result + Aether connecting text
            // on the home status (audit #7/#23).
            var pill: String? = when {
                pingBusy && !scanLabel.isNullOrEmpty() ->
                    "● " + scanLabel
                homePingBusy ->
                    "● " + getString(R.string.hc_001)
                running && IcyVpnService.activePingMs >= 0 ->
                    "● " + getString(R.string.svc_connected) +
                        " · " + IcyVpnService.activePingMs + " ms"
                running -> "● " + getString(R.string.svc_connected)
                busy && (("aether".equals(
                        IcyVpnService.activeProtocol))
                    || (selected != null && "aether".equals(
                        (selected)!!.protocol))) ->
                    "● " + getString(R.string.hc_002)
                busy -> "● " + getString(R.string.svc_connecting)
                error -> "● " + getString(R.string.home_error_title)
                else -> "○ " + getString(R.string.svc_disconnected)
            }
            if (!((pill)!!.equals(lastPillText))) {
                var first: Boolean = (lastPillText)!!.isEmpty()
                lastPillText = pill
                (statusPill)!!.setText(pill)
                (statusPill)!!.setTextColor((if (running) (P)!!.teal else (if (busy) (P)!!.amber else (if (error) (P)!!.red else (P)!!.muted))))
                (statusPill)!!.setBackground(rounded((P)!!.surface2, (if (running) (P)!!.teal else (if (busy) (P)!!.amber else (if (error) (P)!!.red else (P)!!.border))), 999))
                if ((!(first) && (animatorScale() > 0f))) {
                    (statusPill)!!.setAlpha(0.25f)
                    (statusPill)!!.setScaleX(0.94f)
                    (statusPill)!!.setScaleY(0.94f)
                    ((((((statusPill)!!.animate())!!.alpha(1f))!!.scaleX(1f))!!.scaleY(1f))!!.setDuration(dur((220).toLong())))!!.start()
                }
            }
        }
        if ((statValues != null)) {
            var dur: Long = (if (running) IcyVpnService.sessionSeconds() else (0).toLong())
            setTextIfChanged((statValues)!![0], fmtDur(dur))
            var ping: Long = (if ((running || busy)) IcyVpnService.activePingMs else ((if ((selected == null)) (-(2)).toLong() else (selected)!!.displayedPingMs())).toLong())
            setTextIfChanged((statValues)!![1], pingText(ping))
            // Label the measurement kind honestly: live/real delay
            // vs a stored TCPing result are never conflated.
            if ((statPingLabel != null)) {
                var kind: String? = (if ((running || busy)) "real" else (if ((selected == null)) "" else (selected)!!.displayedPingKind()))
                var lbl: String? = (java.lang.String.valueOf(getString(R.string.stat_ping)) + ((if ("tcp".equals(kind)) " (TCP)" else (if (("real".equals(kind) && (ping != (-(2)).toLong()))) " (Real)" else ""))))
                if (!((lbl)!!.equals(((statPingLabel)!!.getText())!!.toString()))) {
                    (statPingLabel)!!.setText(lbl)
                }
            }
            if ((((statValues)!![1])!!.getCurrentTextColor() != pingColor(ping))) {
                ((statValues)!![1])!!.setTextColor(pingColor(ping))
            }
            setTextIfChanged((statValues)!![2], (if (running) L10n.speed(this, Health.displaySpeed(IcyVpnService.downSpeed, IcyVpnService.directDownSpeed)) else "—"))
            setTextIfChanged((statValues)!![3], (if (running) L10n.speed(this, Health.displaySpeed(IcyVpnService.upSpeed, IcyVpnService.directUpSpeed)) else "—"))
            // Traffic is the total of the download/upload cells
            // above it (proxy + direct, same basis as the speeds).
            if ((statDetail != null)) {
                setTextIfChanged(statDetail, if (running) getString(R.string.notif_proxy) + " ↓" + L10n.speed(this, IcyVpnService.downSpeed) + " ↑" + L10n.speed(this, IcyVpnService.upSpeed) + "  •  " + getString(R.string.notif_direct) + " ↓" + L10n.speed(this, IcyVpnService.directDownSpeed) + " ↑" + L10n.speed(this, IcyVpnService.directUpSpeed) else getString(R.string.notif_proxy) + " ↓— ↑—  •  " + getString(R.string.notif_direct) + " ↓— ↑—")
            }
            setTextIfChanged((statValues)!![4], ((("↓" + fmtBytes((IcyVpnService.downBytes + IcyVpnService.directDownBytes))) + " ↑") + fmtBytes((IcyVpnService.upBytes + IcyVpnService.directUpBytes))))
            if ((exitView != null)) {
                // Real measured exit only: when the check service
                // gave an IP but no place, say unknown honestly
                // instead of implying the chosen country (v2.47).
                setTextIfChanged(exitView, (if ((IcyVpnService.exitIp)!!.isEmpty()) "—" else (if (((IcyVpnService.exitCity)!!.isEmpty() && (IcyVpnService.exitCountry)!!.isEmpty())) (((IcyVpnService.exitIp + " (") + getString(R.string.unknown)) + ")") else ExitInfo.display(IcyVpnService.exitIp, IcyVpnService.exitCity, IcyVpnService.exitCountry))))
            }
        }
    }
    internal @Volatile @JvmField var homePingBusy: Boolean = false
    /** Fresh real-delay measurement from the home ping stat. */
    internal open fun measureHomePing() {
        if (homePingBusy) {
            return
        }
        var connected: Boolean = (IcyVpnService.running && (IcyVpnService.statusCode == IcyVpnService.ST_CONNECTED))
        if (!(connected)) {
            if ((selected != null)) {
                testRealDelay(selected)
            }
            return
        }
        if (!(IcyVpnService.pingApplicableActive)) {
            return
        }
        // MITM/Serverless N/A
        homePingBusy = true
        val pv: TextView? = (if ((statValues != null)) (statValues)!![1] else null)
        var dotsAnim: Array<Runnable?>? = arrayOfNulls<Runnable>(1)
        var dots: IntArray? = intArrayOf(0)
        (dotsAnim)!![0] = object : Runnable { override fun run() { run __lam35@{
            if (!(homePingBusy)) {
                return@__lam35
            }
            if (!(Health.scanAnimating(true, animatorScale()))) {
                // Reduced motion: static ellipsis, no timer loop.
                if ((pv != null)) {
                    (pv)!!.setText("…")
                    (pv)!!.setAlpha(1f)
                }
                return@__lam35
            }
            (dots)!![0] = ((((dots)!![0] + 1)) % 4)
            if ((pv != null)) {
                var sb: StringBuilder? = StringBuilder("…")
                var i____loop36: Int = 0
                __loop36@ while ((i____loop36 < (dots)!![0])) {
                    (sb)!!.append('.')
                    i____loop36++
                }
                (pv)!!.setText((sb)!!.toString())
                (pv)!!.setAlpha(0.55f)
                ((((pv)!!.animate())!!.alpha(1f))!!.setDuration(dur((280).toLong())))!!.start()
            }
            (handler)!!.postDelayed(((dotsAnim)!![0])!!, 320)
        } } }
        (handler)!!.post(((dotsAnim)!![0])!!)
        val pingGen: Int = IcyVpnService.currentGeneration()
        Thread({ run __lam37@{
            var ms: Long = IcyVpnService.measureRealPing(IcyVpnService.sessionSocksPort, 12000, pingGen) // R3-14
            // Stale result / failed probe must not overwrite the
            // live session ping (audit v2.45).
            if ((((ms > (0).toLong()) && (pingGen == IcyVpnService.currentGeneration())) && IcyVpnService.running)) {
                IcyVpnService.activePingMs = Health.normalizeMeasuredPing(ms)
            }
            homePingBusy = false
            (handler)!!.post(({ run __lam38@{
                if (alive()) {
                    refreshHome()
                }
            } })!!)
        } }, "home-ping").start()
    }
    internal open fun toggleConnect() {
        if (Health.connectBusy(IcyVpnService.running, connecting, (IcyVpnService.statusCode == IcyVpnService.ST_CONNECTING))) {
            startService((Intent(this, IcyVpnService::class.java).setAction(IcyVpnService.ACTION_STOP))!!)
            connecting = false
            // Owner: disconnect shows the same moment, connected
            // or still connecting; never wait for the 1s ticker.
            IcyVpnService.statusCode = IcyVpnService.ST_DISCONNECTED
            IcyVpnService.running = false
            refreshHome()
            buildShell()
            toast(getString(R.string.disconnecting))
            return
        }
        if ((selected == null)) {
            toast(getString(R.string.select_station_first))
            tab = 1
            buildShell()
            return
        }
        if (((selected)!!.isCustomKind("mitm")
                || Profile.profileIsMitm306(selected))) {
            // Real CA gate (qa v3.05): expired/mismatched/
            // non-CA pair fails here with its status.
            if (!recoverCertPairBak305()) {
                toast(getString(
                    R.string.mitm_cert_plaintext_delete_failed))
                tab = 3
                buildShell()
                return
            }
            var certStatus305: String =
                MitmCertStore.status(
                    getFilesDir(), System.currentTimeMillis())
            if (!"ok".equals(certStatus305)) {
                toast(
                    if ("legacy-key-migration-required"
                            .equals(certStatus305)) {
                        getString(
                            R.string.mitm_cert_migrate_required)
                    } else if ("mitm-keystore-unavailable"
                            .equals(certStatus305)) {
                        getString(
                            R.string.mitm_cert_keystore_unavailable)
                    } else {
                        getString(R.string.mitm_cert_missing) +
                            " (" + certStatus305 + ")"
                    })
                tab = 3
                buildShell()
                return
            }
        }
        if ((selected)!!.isCustomKind("serverless")) {
            // Service overrides socksPort=10808 per-session (v2.84);
            // never rewrite the user's stored setting.
            if (!((store)!!.getBool("ipv6", true))) {
                toast(getString(R.string.serverless_ipv6_note))
            }
        }
        // Proxy-only: no TUN, so no VPN consent prompt at all.
        var prep: Intent? = (if (Health.vpnConsentRequired(
                (store)!!.getBool("proxyOnly", false)))
            VpnService.prepare(this) else null)
        if ((prep != null)) {
            startActivityForResult(prep, 42)
        } else {
            doConnect()
        }
    }
    /** SAF write that does not destroy the destination on
     *  failure (audit v3.02): openOutputStream truncates the
     *  existing document before any byte lands, so the old
     *  content is read first (bounded) and restored if the
     *  write/close fails. Returns true only after close. */
    internal open fun writeSafRestore(uri: android.net.Uri?,
                                      bytes: ByteArray?): Boolean {
        if (uri == null || bytes == null) return false
        var old: ByteArray? = null
        try {
            var `in`: java.io.InputStream? =
                (getContentResolver())!!.openInputStream(uri)
                // Unreadable existing document (audit v3.04):
                // fail BEFORE truncate, never destroy content
                // we could not read back for restore.
                ?: return false
            var bos: java.io.ByteArrayOutputStream? =
                java.io.ByteArrayOutputStream()
            var buf: ByteArray? = ByteArray(8192)
            var n: Int = 0
            var total: Long = 0L
            while (((run { n = (`in`)!!.read(buf); n }) > 0)) {
                total += n.toLong()
                if (total > 64L * 1024 * 1024) {
                    (`in`)!!.close()
                    // >64MB existing: fail before truncate.
                    return false
                }
                (bos)!!.write((buf)!!, 0, n)
            }
            (`in`)!!.close()
            old = (bos)!!.toByteArray()
        } catch (ignored: Exception) {
            return false
        }
        try {
            var out: java.io.OutputStream? =
                (getContentResolver())!!.openOutputStream(uri, "wt")
                ?: return false
            (out)!!.write(bytes)
            (out)!!.flush()
            (out)!!.close()
            return true
        } catch (e: Exception) {
            if (old != null) {
                try {
                    var out2: java.io.OutputStream? =
                        (getContentResolver())!!.openOutputStream(uri, "wt")
                    if (out2 != null) {
                        (out2)!!.write(old)
                        (out2)!!.flush()
                        (out2)!!.close()
                    }
                } catch (ignored: Exception) {
                }
            }
            return false
        }
    }
    protected override fun onActivityResult(req: Int,  res: Int,  `data`: Intent?) {
        // Whole dispatch guarded (qa v3.05): a result must
        // never crash the app or lose data.
        try { onActivityResultInner305(req, res, `data`) }
        catch (e: Throwable) {
            android.util.Log.e("IcyNG", "activity result failed req=" + req, e)
            try { toast(getString(R.string.qr_not_found)) }
            catch (ignored: Throwable) { }
        }
    }
    private fun onActivityResultInner305(req: Int, res: Int, `data`: Intent?) {
        super.onActivityResult(req, res, `data`)
        if (req == 83) {
            if (res == RESULT_OK && pendingCertFp305 != null) {
                (store)!!.setStrCommit("mitmCertConfirmedFp", pendingCertFp305)
            }
            pendingCertFp305 = null
            buildShell()
            return
        }
        if (((req == 42) && (res == RESULT_OK))) {
            doConnect()
        } else if ((req == 42)) {
            toast(getString(R.string.vpn_permission_denied))
        } else if (((req == 77) && (res == RESULT_OK))) {
            // Empty scan result is an explicit QR error, not the
            // misleading clipboard-empty message importText would
            // show, and never a silent no-op (audit f95122aa).
            var scanned: String? = (if ((`data` == null)) null else (`data`)!!.getStringExtra("SCAN_RESULT"))
            if ((scanned.isNullOrBlank())) {
                android.util.Log.e("IcyNG-QR", "QR scan returned OK with empty result")
                toast(getString(R.string.qr_not_found))
            } else {
                importText(scanned)
            }
        } else if ((req == 77)) {
            // Cancelled scan / camera failure: QrScanActivity has
            // already toasted the camera failure; a user cancel
            // needs no second toast, but it is logged.
            android.util.Log.w("IcyNG-QR", "QR scan cancelled, result=" + res)
        } else if (((((req == 80) && (res == RESULT_OK)) && (`data` != null)) && ((`data`)!!.getData() != null))) {
            // Export ONLY the public .crt for CA installation; the
            // private key is never exported or shared.
            val uri: android.net.Uri? = (`data`)!!.getData()
            Thread({ run __lam39@{
                // fix7 M-c: recheck pair status at write
                // time (it may have been deleted/regenerated
                // while the picker was open) and surface any
                // failure: never a silent empty document.
                var exportOk: Boolean = false
                var exportStatus: String = ""
                try {
                    exportStatus = MitmCertStore.status(
                        getFilesDir(),
                        System.currentTimeMillis())
                    if ("ok".equals(exportStatus)) {
                        var certBytes: ByteArray? =
                            java.io.File(
                                getFilesDir(), "mycert.crt")
                                .readBytes()
                        exportOk = certBytes != null &&
                            certBytes.isNotEmpty() &&
                            writeSafRestore(uri, certBytes)
                    }
                } catch (ignored: Exception) {
                    exportOk = false
                }
                if (!exportOk) {
                    val shownStatus: String = exportStatus
                    (handler)!!.post(({ run __lam39b@{
                        if (alive()) {
                            toast(
                                if (shownStatus.isEmpty() ||
                                        "ok".equals(shownStatus)) {
                                    getString(
                                        R.string.backup_failed,
                                        "mycert.crt")
                                } else {
                                    getString(
                                        R.string.mitm_cert_missing) +
                                        " (" + shownStatus + ")"
                                })
                        }
                    } })!!)
                }
            } }).start()
        } else if (((((req == 79) && (res == RESULT_OK)) && (`data` != null)) && ((`data`)!!.getData() != null))) {
            if (serviceBusy()) {
                toast(getString(R.string.asset_busy_disconnect))
                return
            }
            val uri: android.net.Uri? = (`data`)!!.getData()
            Thread({ run __lam43@{
                var name: String? = "asset.bin"
                val cur: android.database.Cursor? = (getContentResolver())!!.query((uri)!!, null, null, null, null)
                try {
                    var __ex44: Throwable? = null
                    try {
                        if (((cur != null) && (cur)!!.moveToFirst())) {
                            var idx: Int = (cur)!!.getColumnIndex(android.provider.OpenableColumns.DISPLAY_NAME)
                            if (((idx >= 0) && ((cur)!!.getString(idx) != null))) {
                                name = (cur)!!.getString(idx)
                            }
                        }
                    } catch (__t: Throwable) { __ex44 = __t; throw __t } finally {
                        try { cur?.close() } catch (__ce: Throwable) { if (__ex44 == null) throw __ce else __ex44!!.addSuppressed(__ce) }
                    }
                } catch (ignored: Exception) {
                }
                name = (name)!!.replace(Regex("[^A-Za-z0-9._-]"), "_")
                if (((name)!!.isEmpty() || (name)!!.startsWith("."))) {
                    name = "asset.bin"
                }
                // Internal geo state files are not importable
                // assets (audit v2.76).
                if (GeoUpdate.isInternalAssetName(name) || MitmCertStore.isProtectedAssetName(name)) {
                    (handler)!!.post(({ toast(getString(R.string.asset_import_failed)) })!!)
                    return@__lam43
                }
                var dest: java.io.File? = java.io.File(getFilesDir(), name)
                // Atomic replace: write temp, rename over dest only
                // on full success; failure keeps the previous file.
                var tmpDest: java.io.File? = java.io.File(getFilesDir(), (name + ".import-tmp"))
                var ok: Boolean = false
                val `in`: java.io.InputStream? = (getContentResolver())!!.openInputStream((uri)!!)
                val `out`: java.io.OutputStream? = java.io.FileOutputStream(tmpDest)
                try {
                    var __ex45: Throwable? = null
                    try {
                        var __ex46: Throwable? = null
                        try {
                            var buf: ByteArray? = ByteArray(8192)
                            var n: Int = 0
                            var total: Long = (0).toLong()
                            __loop47@ while (((run { n = (`in`)!!.read(buf); n }) > 0)) {
                                total = (total + (n).toLong())
                                if ((total > ((50L * 1024) * 1024))) {
                                    throw java.io.IOException("too large")
                                }
                                (`out`)!!.write((buf)!!, 0, n)
                            }
                            var valid: Boolean = ((total > (0).toLong()) && ((!((java.util.Arrays.asList(*(GeoUpdate.GEO_FILES)!!))!!.contains((name)!!)) || GeoUpdate.hasRequiredGeoCategories(tmpDest, name))))
                            // Rename+mark atomically under the geo lock
                            // (v2.82): extract/update must never see the new
                            // file with a stale marker and overwrite it.
                            synchronized((GeoUpdate::class.java)!!) {
                                ok = (valid && (tmpDest)!!.renameTo(dest))
                                if ((ok && (java.util.Arrays.asList(*(GeoUpdate.GEO_FILES)!!))!!.contains((name)!!))) {
                                    GeoUpdate.markImportedGeo(getFilesDir(), name)
                                }
                            }
                            if (!(ok)) {
                                (tmpDest)!!.delete()
                            }
                        } catch (__t: Throwable) { __ex46 = __t; throw __t } finally {
                            try { `out`?.close() } catch (__ce: Throwable) { if (__ex46 == null) throw __ce else __ex46!!.addSuppressed(__ce) }
                        }
                    } catch (__t: Throwable) { __ex45 = __t; throw __t } finally {
                        try { `in`?.close() } catch (__ce: Throwable) { if (__ex45 == null) throw __ce else __ex45!!.addSuppressed(__ce) }
                    }
                } catch (e: Exception) {
                    //noinspection ResultOfMethodCallIgnored
                    (tmpDest)!!.delete()
                }
                val done: Boolean = ok
                val shown: String? = name
                (handler)!!.post(({ run __lam48@{
                    if (((isFinishing() || isDestroyed()) || recoveryShown)) {
                        return@__lam48
                    }
                    toast((if (done) getString(R.string.asset_imported, shown) else getString(R.string.asset_import_failed)))
                    buildShell()
                } })!!)
            } }).start()
        } else if (((((req == 81) && (res == RESULT_OK)) && (`data` != null)) && ((`data`)!!.getData() != null))) {
            val uri: android.net.Uri? = (`data`)!!.getData()
            // Process may have died in the picker: the temp
            // file is the source of truth.
            val env: String? = readPendingBackupEnv()
            // F7: guard stays held until the write+close below
            // finishes; a second export cannot race this file.
            Thread({ run __lam49@{
                var ok: Boolean = false
                try {
                    // ok only after close succeeds (F7); a failed
                    // write restores the previous document
                    // instead of leaving it truncated (v3.02).
                    ok = env != null && writeSafRestore(uri,
                        (env)!!.toByteArray(
                            java.nio.charset.StandardCharsets.UTF_8))
                } catch (ignored: Exception) {
                    ok = false
                } finally {
                    clearPendingBackupEnv()
                    (backupExportInFlight)!!.`set`(false)
                }
                val done: Boolean = ok
                (handler)!!.post(({ toast((if (done) getString(R.string.backup_exported) else getString(R.string.backup_failed, "write"))) })!!)
            } }).start()
        } else if ((req == 81)) {
            // User cancelled the file picker: cancel means
            // cancel. The sensitive envelope is dropped, never
            // copied to the clipboard (audit v2.56).
            clearPendingBackupEnv()
            try {
                java.io.File(getFilesDir(), "backup-pending.txt").delete()
            } catch (ignored: Exception) {
            }
            (backupExportInFlight)!!.`set`(false)
            toast(getString(R.string.backup_cancelled))
        } else if (((((req == 82) && (res == RESULT_OK)) && (`data` != null)) && ((`data`)!!.getData() != null))) {
            val uri: android.net.Uri? = (`data`)!!.getData()
            Thread({ run __lam51@{
                // Refuse oversized backups before allocating
                // the whole file in memory (item 71).
                try {
                    var cur71: android.database.Cursor? = (getContentResolver())!!.query((uri)!!, arrayOf(android.provider.OpenableColumns.SIZE), null, null, null)
                    if (cur71 != null && (cur71)!!.moveToFirst()) {
                        var sz71: Long = (cur71)!!.getLong(0)
                        (cur71)!!.close()
                        if (sz71 > Backup.MAX_ENVELOPE_CHARS) {
                            throw java.io.IOException("too large")
                        }
                    } else if (cur71 != null) {
                        (cur71)!!.close()
                    }
                } catch (e: java.io.IOException) {
                    (handler)!!.post(({ toast(getString(R.string.backup_failed, "too large")) })!!)
                    return@__lam51
                } catch (ignored: Exception) {
                }
                val `in`: java.io.InputStream? = (getContentResolver())!!.openInputStream((uri)!!)
                try {
                    var __ex52: Throwable? = null
                    try {
                        var bos: java.io.ByteArrayOutputStream? = java.io.ByteArrayOutputStream()
                        var buf: ByteArray? = ByteArray(8192)
                        var n: Int = 0
                        __loop53@ while (((run { n = (`in`)!!.read(buf); n }) > 0)) {
                            (bos)!!.write((buf)!!, 0, n)
                            // Own backup envelope can reach ~30M
                            // chars; an 8MiB file cap made the app
                            // refuse its own backup (audit v2.80).
                            if (((bos)!!.size() > Backup.MAX_ENVELOPE_CHARS)) {
                                throw java.io.IOException("too large")
                            }
                        }
                        var text: String = String(((bos)!!.toByteArray())!!, java.nio.charset.StandardCharsets.UTF_8).trim { it <= ' ' }
                        if ((text)!!.isEmpty()) {
                            throw java.io.IOException("empty backup file")
                        }
                        (handler)!!.post(({ promptText(R.string.backup_import, R.string.backup_password_hint, "", true, object : java.util.function.Consumer<String?> { override fun accept(pass: String?) { Thread({ run __lam54@{
                            try {
                                var payload: String? = Backup.decrypt(pass, text, System.currentTimeMillis())
                                if (StoreData.isCorrupt(payload)) {
                                    throw Exception("corrupt backup")
                                }
                                var incoming: StoreData.Data? = StoreData.decode(payload)
                                StoreData.sanitizeBackupImport(incoming)
                                if (StoreData.isEmptyBackup(incoming)) {
                                    throw Exception("empty backup")
                                }
                                val incomingF: StoreData.Data? = incoming
                                (handler)!!.post(({ confirmSheet(getString(R.string.backup_import), (getString(R.string.backup_note) + backupEnvelopeMeta(text)), getString(R.string.backup_import), object : Runnable { override fun run() { Thread({ run __lam55@{
                                    try {
                                        applyBackupImport(incomingF)
                                    } catch (e: Exception) {
                                        (handler)!!.post(({ toast(getString(R.string.backup_failed, java.lang.String.valueOf((e)!!.message))) })!!)
                                    }
                                } }).start() } }) })!!)
                            } catch (e: Exception) {
                                (handler)!!.post(({ toast(getString(R.string.backup_failed, java.lang.String.valueOf((e)!!.message))) })!!)
                            }
                        } }).start() } }) })!!)
                    } catch (__t: Throwable) { __ex52 = __t; throw __t } finally {
                        try { `in`?.close() } catch (__ce: Throwable) { if (__ex52 == null) throw __ce else __ex52!!.addSuppressed(__ce) }
                    }
                } catch (e: Exception) {
                    (handler)!!.post(({ toast(getString(R.string.backup_failed, java.lang.String.valueOf((e)!!.message))) })!!)
                }
            } }).start()
        } else if (((((req == 78) && (res == RESULT_OK)) && (`data` != null)) && ((`data`)!!.getData() != null))) {
            val uri: android.net.Uri? = (`data`)!!.getData()
            Thread({ run __lam56@{
                val `in`: java.io.InputStream? = (getContentResolver())!!.openInputStream((uri)!!)
                try {
                    var __ex57: Throwable? = null
                    try {
                        var bos: java.io.ByteArrayOutputStream? = java.io.ByteArrayOutputStream()
                        var buf: ByteArray? = ByteArray(8192)
                        var n: Int = 0
                        __loop58@ while (((run { n = (`in`)!!.read(buf); n }) > 0)) {
                            (bos)!!.write((buf)!!, 0, n)
                            if (((bos)!!.size() > ((8 * 1024) * 1024))) {
                                throw java.io.IOException("file too large")
                            }
                        }
                        var text: String? = Profile.decodeImportBytes((bos)!!.toByteArray())
                        (handler)!!.post(({ run __lam59@{
                            if ((!(isFinishing()) && !(isDestroyed()))) {
                                importText(text)
                            }
                        } })!!)
                    } catch (__t: Throwable) { __ex57 = __t; throw __t } finally {
                        try { `in`?.close() } catch (__ce: Throwable) { if (__ex57 == null) throw __ce else __ex57!!.addSuppressed(__ce) }
                    }
                } catch (e: Exception) {
                    // Precise file error (item 40), not a generic
                    // invalid-link for too-large/unreadable files.
                    (handler)!!.post(({ run __lam60@{
                        if ((!(isFinishing()) && !(isDestroyed()))) {
                            toast(getString(R.string.invalid_link) + " (" + (if ((e)!!.message.isNullOrBlank()) e.javaClass.simpleName else (e)!!.message) + ")")
                        }
                    } })!!)
                }
            } }).start()
        }
    }
    internal open fun doConnect() {
        if ((selected == null)) {
            connecting = false
            toast(getString(R.string.select_station_first))
            return
        }
        connecting = true
        connectProgress = 0.1f
        var i: Intent? = ((Intent(this, IcyVpnService::class.java).setAction(IcyVpnService.ACTION_START))!!.putExtra("profileId", ((selected)!!.id)!!))!!.putExtra("link", ((selected)!!.rawLink)!!)
        if ((android.os.Build.VERSION.SDK_INT >= 26)) {
            startForegroundService(i)
        } else {
            startService((i)!!)
        }
        refreshHome()
    }
    /** Aether real ping, fully serialized across batch workers
     *  (AetherEngine.PING_LOCK): parallel workers must never run
     *  temp engines against each other. The live session is
     *  probed ONLY when it provably belongs to this profile
     *  (same stored id + effective-config key); otherwise a
     *  short-lived non-claiming engine instance (own random
     *  ports, per-profile state dir, SOCKS only, no TUN) is
     *  started and always stopped, and its stop() cannot touch
     *  a live session. Never fakes a value, never records
     *  another profile's session value. */
    /** Delete a temp aether-ping state dir. Guarded: only a
     *  direct child of filesDir whose name carries the
     *  aether-ping- prefix is ever removed, so the live
     *  "aether" session state can never be swept by mistake. */
    internal open fun deletePingStateDir(dir: java.io.File?) {
        if (dir == null) return
        try {
            var parent: java.io.File? =
                dir.canonicalFile.parentFile
            if (parent == null
                    || parent != getFilesDir().canonicalFile
                    || !dir.name.startsWith("aether-ping-")) {
                return
            }
            dir.walkBottomUp().forEach { f ->
                try { f.delete() } catch (ignored: Throwable) { }
            }
        } catch (ignored: Throwable) {
        }
    }
    internal open fun measureAether(profile: Profile?): Long {
        return measureAether(profile, Health.REAL_DELAY_BUDGET_MS)
    }
    internal open fun measureAether(profile: Profile?,
            budgetMs: Long): Long {
        synchronized(AetherEngine.PING_LOCK) {
            // fix7 S3: a retained temp engine (stop()
            // unconfirmed last time) still owns its state
            // dir. Retry its teardown first; only on
            // confirmed death may the dir be deleted and a
            // new temp engine start. While death stays
            // unconfirmed this ping is an honest -1: no
            // sweep of the retained dir, no second temp
            // engine beside the live one.
            var retained: AetherEngine? =
                retainedAetherPingEngine
            if (retained != null) {
                var retainedStopped: Boolean = try {
                    retained.stop()
                } catch (ignored: Throwable) { false }
                if (!retainedStopped) {
                    return (-(1)).toLong()
                }
                var retainedDir: java.io.File? =
                    retainedAetherPingStateDir
                retainedAetherPingEngine = null
                retainedAetherPingStateDir = null
                if (activeAetherPingEngine == retained) {
                    activeAetherPingEngine = null
                }
                if (retainedDir != null) {
                    deletePingStateDir(retainedDir)
                }
            }
            // Sweep crash leftovers from earlier temp engines;
            // safe under PING_LOCK (temp engines are serial and
            // the live session dir is "aether", never swept).
            // fix7 S3: never sweep a retained live ping
            // engine's dir (defense in depth; the retained
            // retry above already returned -1 if one lives).
            try {
                getFilesDir().listFiles()?.forEach { f ->
                    if (f.isDirectory
                            && f.name.startsWith("aether-ping-")
                            && f.name !=
                                retainedAetherPingStateDir?.name) {
                        deletePingStateDir(f)
                    }
                }
            } catch (ignored: Throwable) {
            }
            var deadlineNs: Long = System.nanoTime() +
                budgetMs * 1000000L
            fun remainingMs(): Long =
                (deadlineNs - System.nanoTime()) / 1000000L
            var livePort: Int = AetherEngine.liveSessionPortFor(profile)
            if (livePort > 0) {
                var liveBudget: Long = Math.min(4000L, remainingMs())
                if (liveBudget <= 0L || pingCancel) {
                    return (-(1)).toLong()
                }
                var ms: Long = Health.normalizeMeasuredPing(
                    AetherEngine.probeExternalSocks(
                        livePort, liveBudget.toInt()))
                if (AetherEngine.liveSessionPortFor(profile) != livePort) {
                    return (-(1)).toLong()
                }
                return ms
            }
            var engine: AetherEngine? = AetherEngine()
            var stateDir: java.io.File? = null
            var pingStartNs: Long = System.nanoTime()
            try {
                stateDir = java.io.File(getFilesDir(), "aether")
                // Sweep temp state from crashed runs; safe here
                // because PING_LOCK serializes temp engines and
                // the live session uses the "aether" dir.
                var siblings: Array<java.io.File>? =
                    getFilesDir().listFiles()
                if (siblings != null) {
                    for (sib in siblings) {
                        // fix7 S3: retained live ping dir
                        // is never swept by a later ping.
                        if (sib.name.startsWith("aether-ping-")
                                && sib.name !=
                                    retainedAetherPingStateDir
                                        ?.name) {
                            deletePingStateDir(sib)
                        }
                    }
                }
                activeAetherPingEngine = engine
                (engine)!!.start(this, profile,
                    (getApplicationInfo())!!.nativeLibraryDir,
                    stateDir,
                    object : AetherEngine.LogSink {
                        override fun log(line: String?) { }
                    }, false)
                var waitBudget: Long = Math.min(8000L,
                    remainingMs() - 1500L)
                if (waitBudget <= 0L || pingCancel) {
                    return (-(1)).toLong()
                }
                if (!((engine)!!.waitSocks(waitBudget))) {
                    return (-(1)).toLong()
                }
                var port: Int = (engine)!!.exitPortFor(profile)
                if (port <= 0 || pingCancel) return (-(1)).toLong()
                // Temp engine also sits behind the authenticated
                // gateway (random pair, this measurement only);
                // the probe dials the gateway, not the engine
                // listener. Retried inside the same budget
                // because SOCKS accept precedes real traffic.
                // v3.04 wiring: probe engine loopback TCP directly.
                try {
                    var gwPort: Int = port; var gwUser: String = ""; var gwPass: String = ""
                    // R3-14: at most two attempts inside the
                    // shared budget: configured/default URL
                    // first, the second URL only on failure,
                    // each with the remaining budget and never
                    // starting with under 1s left.
                    var delayUrls14: Array<String?> = arrayOf(
                        Health.realDelayUrl((store)!!.getStr(
                            "realDelayUrl",
                            Health.REAL_DELAY_URL_DEFAULT))
                            ?: Health.REAL_DELAY_URL_DEFAULT,
                        Health.REAL_DELAY_URL_SECOND)
                    for (delayUrl14 in delayUrls14) {
                        var probeBudget: Long = remainingMs()
                        if (probeBudget < 1000L || pingCancel) {
                            return (-(1)).toLong()
                        }
                        var ms: Long =
                            AetherEngine.probeExternalSocksAuth(
                                gwPort, gwUser, gwPass,
                                Math.min(probeBudget,
                                    Int.MAX_VALUE.toLong()).toInt(),
                                delayUrl14)
                        if (ms > 0L) {
                            return Health.normalizeMeasuredPing(ms)
                        }
                    }
                    return (-(1)).toLong()
                } finally {
                }
            } catch (e: Throwable) {
                return (-(1)).toLong()
            } finally {
                // fix7 S3 (like the Hy1 path): delete the
                // temp state dir only after CONFIRMED
                // engine death. Unconfirmed: retain engine
                // + dir (activeAetherPingEngine stays set so
                // cancel can retry the stop) and the next
                // ping retries teardown before any sweep.
                var aetherStopped: Boolean = try {
                    (engine)!!.stop()
                } catch (ignored: Throwable) { false }
                if (aetherStopped) {
                    if (activeAetherPingEngine == engine) {
                        activeAetherPingEngine = null
                    }
                    if (retainedAetherPingEngine == engine) {
                        retainedAetherPingEngine = null
                        retainedAetherPingStateDir = null
                    }
                    if (stateDir != null) {
                        deletePingStateDir(stateDir)
                    }
                } else {
                    retainedAetherPingEngine = engine
                    retainedAetherPingStateDir = stateDir
                    activeAetherPingEngine = engine
                }
            }
        }
    }
    /** Hysteria v1 real ping: temp engine serialized under
     *  Hysteria1Engine.PING_LOCK (parallel workers must never
     *  run temp engines against each other), behind the
     *  authenticated gateway with the engine listener's own
     *  per-session credentials as upstream auth. Binary
     *  absence or any failure is an honest -1, never a faked
     *  value; the temp engine/state are always stopped and
     *  removed and cannot touch a live session. */
    internal open fun measureHysteria1(profile: Profile?,
            budgetMs: Long): Long {
        synchronized(Hysteria1Engine.PING_LOCK) {
            var deadlineNs: Long = System.nanoTime() +
                budgetMs * 1000000L
            fun remainingMs(): Long =
                (deadlineNs - System.nanoTime()) / 1000000L
            var p: Profile? = (profile)!!.copy()
            (p)!!.stripUserAllowInsecure()
            if ((store)!!.getBool(
                    StoreData.allowInsecureKey((p)!!.id), false)) {
                ((p)!!.params)!!.put("user_allow_insecure", "1")
            }
            if (!((p)!!.isConnectable()) || pingCancel) {
                return (-(1)).toLong()
            }
            var nativeDir: String? =
                (getApplicationInfo())!!.nativeLibraryDir
            if (!Hysteria1Engine.available(nativeDir)) {
                return (-(1)).toLong()
            }
            var engine: Hysteria1Engine = Hysteria1Engine()
            var stateDir: java.io.File = java.io.File(
                getFilesDir(), "hysteria1-ping")
            var gw: EngineSocksGateway? = null
            try {
                // Sweep crash leftovers; safe under PING_LOCK
                // and the live session dir is "hysteria1".
                if (stateDir.isDirectory) {
                    stateDir.walkBottomUp().forEach { f ->
                        try { f.delete() } catch (ignored: Throwable) { }
                    }
                }
                engine.start(p, nativeDir, stateDir,
                    java.util.Collections.emptySet(),
                    object : Hysteria1Engine.LogSink {
                        override fun log(line: String?) { }
                    })
                var waitBudget: Long = Math.min(8000L,
                    remainingMs() - 1500L)
                if (waitBudget <= 0L || pingCancel) {
                    return (-(1)).toLong()
                }
                if (!engine.waitReady(waitBudget)) {
                    return (-(1)).toLong()
                }
                var gwUser: String = Health.ephemeralLoopbackUser()
                var gwPass: String = Health.ephemeralLoopbackPass()
                gw = EngineSocksGateway(engine.socksSocketPath,
                    gwUser, gwPass, engine.unixDirPath,
                    engine.upstreamUser, engine.upstreamPass)
                var gwPort: Int = gw.start()
                // R3-14: at most two attempts inside the shared
                // budget (configured/default, then second URL
                // only on failure; remaining budget each, no
                // start under 1s left).
                var delayUrls14: Array<String?> = arrayOf(
                    Health.realDelayUrl((store)!!.getStr(
                        "realDelayUrl",
                        Health.REAL_DELAY_URL_DEFAULT))
                        ?: Health.REAL_DELAY_URL_DEFAULT,
                    Health.REAL_DELAY_URL_SECOND)
                for (delayUrl14 in delayUrls14) {
                    var probeBudget: Long = remainingMs()
                    if (probeBudget < 1000L || pingCancel) {
                        return (-(1)).toLong()
                    }
                    var ms: Long =
                        AetherEngine.probeExternalSocksAuth(
                            gwPort, gwUser, gwPass,
                            Math.min(probeBudget,
                                Int.MAX_VALUE.toLong()).toInt(),
                            delayUrl14)
                    if (ms > 0L) {
                        return Health.normalizeMeasuredPing(ms)
                    }
                }
                return (-(1)).toLong()
            } catch (e: Throwable) {
                return (-(1)).toLong()
            } finally {
                try { gw?.stop() } catch (ignored: Throwable) { }
                try { engine.stop() } catch (ignored: Throwable) { }
                try {
                    if (stateDir.isDirectory) {
                        stateDir.walkBottomUp().forEach { f ->
                            try { f.delete() }
                            catch (ignored: Throwable) { }
                        }
                    }
                } catch (ignored: Throwable) { }
            }
        }
    }
    internal open fun measure(profile: Profile?): Long {
        return measure(profile, Health.REAL_DELAY_BUDGET_MS)
    }
    internal open fun measure(profile: Profile?,
            budgetMs: Long): Long {
        if (budgetMs <= 0L) return (-(1)).toLong()
        if ("aether".equals((profile)!!.protocol)) {
            return measureAether(profile, budgetMs)
        }
        if ("hysteria".equals((profile)!!.protocol)) {
            return measureHysteria1(profile, budgetMs)
        }
        var measureStartNs14: Long = System.nanoTime()
        var p: Profile? = (profile)!!.copy()
        (p)!!.stripUserAllowInsecure()
        var allowInsecure: Boolean = (store)!!.getBool(StoreData.allowInsecureKey((p)!!.id), false)
        if (allowInsecure) {
            ((p)!!.params)!!.put("user_allow_insecure", "1")
            var storedPin: String? = (store)!!.getStr(StoreData.allowInsecurePinKey((p)!!.id), "")
            if (CertPinCapture.isHexPin(storedPin) && ((p)!!.certPin())!!.isEmpty()) {
                ((p)!!.params)!!.put("pcs", (storedPin)!!.lowercase())
            }
        }
        if (!((p)!!.isConnectable())) {
            return (-(1)).toLong()
        }
        try {
            var probeOpts: XrayConfig.Options? = (store)!!.options()
            var cfg: String? = null
            if ("proxychain".equals((p)!!.protocol)) {
                // Resolve chainMemberIds against stored
                // profiles here (selected or not):
                // Store.options() only resolves the SELECTED
                // chain, so an unselected proxychain real-delay
                // probe must fill chainMembers itself. A
                // missing member is an explicit -1, never a
                // crash and never a silently shortened chain.
                var wantedIds295: MutableList<String?> =
                    (p)!!.chainMemberIds()
                var missParam295: String = ((p)!!.param(
                    "chainMembersMissing") ?: "")
                    .trim { it <= ' ' }
                if (wantedIds295.size < 2
                        || (missParam295.isNotEmpty()
                            && !"0".equals(missParam295)
                            && !"false".equals(missParam295, true))) {
                    return (-(1)).toLong()
                }
                var byId295: MutableMap<String?, Profile?> =
                    java.util.LinkedHashMap<String?, Profile?>()
                for (cand295 in ((store)!!.loadProfiles()
                        ?: ArrayList<Profile?>())!!) {
                    if (cand295 != null
                            && !byId295.containsKey((cand295)!!.id)) {
                        byId295.put((cand295)!!.id, cand295)
                    }
                }
                var resolved295: MutableList<Profile?> =
                    ArrayList<Profile?>()
                for (mid295 in wantedIds295) {
                    var mp295: Profile? = byId295.get(mid295)
                    if (mp295 == null) {
                        (probeOpts)!!.chainMembers = resolved295
                        (probeOpts)!!.chainMembersMissing = true
                        return (-(1)).toLong()
                    }
                    var mc295: Profile? = (mp295)!!.copy()
                    (mc295)!!.stripUserAllowInsecure()
                    if ((store)!!.getBool(StoreData.allowInsecureKey((mc295)!!.id), false)) {
                        if (!((mc295)!!.hasValidPin())) {
                            ((mc295)!!.params)!!.put(
                                "user_allow_insecure", "1")
                        }
                        var memberPin295: String? = (store)!!.getStr(StoreData.allowInsecurePinKey((mc295)!!.id), "")
                        if (CertPinCapture.isHexPin(memberPin295) && ((mc295)!!.certPin())!!.isEmpty()) {
                            ((mc295)!!.params)!!.put("pcs",
                                (memberPin295)!!.lowercase())
                        }
                    }
                    resolved295.add(mc295)
                }
                (probeOpts)!!.chainMembers = resolved295
                (probeOpts)!!.chainMembersMissing = false
                cfg = XrayConfig.buildProbe(p, probeOpts,
                    allowInsecure)
            } else if ("policygroup".equals((p)!!.protocol)) {
                // Pool is already filled by Store.options()
                // (all stored profiles whenever a policy group
                // exists, selected or not), but buildProbe
                // clears Options.pool, which would make every
                // group probe fail policy-group-empty. Build
                // the probe config directly with the same
                // minimal/no-inbound shaping buildProbe uses,
                // preserving the pool. Per-member consent is
                // applied to pool copies first so a consented
                // insecure member is not filtered out by
                // policyGroupMembers before its consent is seen.
                var poolCopies295: MutableList<Profile?> =
                    ArrayList<Profile?>()
                for (cand295 in ((probeOpts)!!.pool
                        ?: ArrayList<Profile?>())!!) {
                    if (cand295 == null) continue
                    var cc295: Profile? = (cand295)!!.copy()
                    (cc295)!!.stripUserAllowInsecure()
                    if ((store)!!.getBool(StoreData.allowInsecureKey((cc295)!!.id), false)) {
                        if (!((cc295)!!.hasValidPin())) {
                            ((cc295)!!.params)!!.put(
                                "user_allow_insecure", "1")
                        }
                        var poolPin295: String? = (store)!!.getStr(StoreData.allowInsecurePinKey((cc295)!!.id), "")
                        if (CertPinCapture.isHexPin(poolPin295) && ((cc295)!!.certPin())!!.isEmpty()) {
                            ((cc295)!!.params)!!.put("pcs",
                                (poolPin295)!!.lowercase())
                        }
                    }
                    poolCopies295.add(cc295)
                }
                (probeOpts)!!.pool = poolCopies295
                (probeOpts)!!.noInbounds = true
                (probeOpts)!!.lanShare = false
                (probeOpts)!!.localProxy = false
                (probeOpts)!!.httpProxyVpn = false
                (probeOpts)!!.fakeDns = false
                (probeOpts)!!.iranBypass = false
                (probeOpts)!!.blockAds = false
                (probeOpts)!!.blockAdult = false
                (probeOpts)!!.customRules =
                    ArrayList<Routing.Rule?>()
                (probeOpts)!!.sniffingEnabled = false
                (probeOpts)!!.splitDns = ArrayList<String?>()
                (probeOpts)!!.localDns = false
                (probeOpts)!!.directDns = ""
                (probeOpts)!!.dnsValidateRegion = false
                (probeOpts)!!.domainStrategy = "AsIs"
                (probeOpts)!!.lanBypass = false
                (probeOpts)!!.blockQuic = false
                cfg = XrayConfig.build(p, probeOpts, false)
            } else {
                cfg = XrayConfig.buildProbe(p, probeOpts,
                    allowInsecure)
            }
            if (!(IcyVpnService.initCore(this))) {
                return (-(1)).toLong()
            }
            // Real delay through the outbound to the internet. A
            // core result of 0/negative measured nothing: exactly
            // -1, never a display 0 ms. The 12s PattNG budget is
            // enforced with a bounded wait (the AAR call itself
            // has no timeout parameter); a late answer is -1.
            var probeUrl: String = Health.realDelayUrl((store)!!.getStr("realDelayUrl", Health.REAL_DELAY_URL_DEFAULT)) ?: Health.REAL_DELAY_URL_DEFAULT
            // Live path goes through the quarantine helper
            // (finding 17): hung native probes are capped.
            if (pingCancel) return (-(1)).toLong()
            // R3-14: one shared budget; on a -1 first result,
            // exactly one retry with the second URL on the
            // remaining budget (never starting under 1s).
            fun remaining14(): Long = budgetMs -
                (System.nanoTime() - measureStartNs14) / 1000000L
            var firstMs14: Long = measureNativeWithDeadline(
                cfg, probeUrl, remaining14())
            if (Health.normalizeMeasuredPing(firstMs14) > 0L) {
                return Health.normalizeMeasuredPing(firstMs14)
            }
            var retryBudget14: Long = remaining14()
            if (retryBudget14 < 1000L || pingCancel) {
                return (-(1)).toLong()
            }
            return Health.normalizeMeasuredPing(
                measureNativeWithDeadline(cfg,
                    Health.REAL_DELAY_URL_SECOND, retryBudget14))
        } catch (e: Throwable) {
            IcyVpnService.log("log_ping_failed", (p)!!.name, java.lang.String.valueOf((e)!!.message))
            return (-(1)).toLong()
        }
    }
    internal open fun checkExitIp() {
        if (!(IcyVpnService.running)) {
            toast(getString(R.string.exit_ip_first_connect))
            return
        }
        if ((exitView != null)) {
            (exitView)!!.setText(getString(R.string.exit_ip_checking))
        }
        val exitGen: Int = IcyVpnService.currentGeneration()
        val exitId: String? = IcyVpnService.activeId
        Thread({ run __lam61@{
            var result: String? = null
            try {
                var exitPort: Int = (if ((IcyVpnService.sessionSocksPort > 0)) IcyVpnService.sessionSocksPort else (store)!!.getInt("socksPort", 10808))
                // Domain-form SOCKS + ephemeral pair (audit
                // v2.49): no local DNS for the exit-IP host.
                // batch8-priv3 + exitmanual: manual exit-IP check
                // is https-only; a stored http connInfoUrl falls
                // back to the https default. A custom connInfoUrl
                // is the user's chosen source (no extra third
                // party, same rule as the service path).
                // Manual tap is the user's explicit action.
                var infoUrl: String = ExitInfo.resolveInfoUrl(
                    (store)!!.getStr("connInfoUrl", ""), true)
                var customInfoUrl: Boolean =
                    !ExitInfo.isDefaultInfoUrl(infoUrl)
                var er: Health.SocksHttpResponse? = Health.fetchViaSocks(exitPort, IcyVpnService.sessionLoopbackUser, IcyVpnService.sessionLoopbackPass, infoUrl, null, 10000, 65536)
                if ((((er)!!.status < 200) || ((er)!!.status >= 300))) {
                    throw Exception(("HTTP " + (er)!!.status))
                }
                var body: StringBuilder? = StringBuilder(String(((er)!!.body)!!, charset("UTF-8")))
                var info: ExitInfo.Result? = ExitInfo.parse((body)!!.toString())
                if (!((info)!!.hasIp())) {
                    throw Exception("no exit IP in response")
                }
                // Second third party only for the default URL and
                // only when the first answer lacks country/city;
                // it merges for the same measured IP via
                // ExitInfo.mergeSameIp, never replaces it, and
                // only a 2xx response is parsed.
                if (!(customInfoUrl)) {
                    try {
                        if (((info)!!.country)!!.isNotEmpty() && ((info)!!.city)!!.isNotEmpty()) throw Exception("complete")
                        var er2: Health.SocksHttpResponse? = Health.fetchViaSocks(exitPort, IcyVpnService.sessionLoopbackUser, IcyVpnService.sessionLoopbackPass, "https://ipapi.co/json/", null, 10000, 65536)
                        if ((((er2)!!.status >= 200) && ((er2)!!.status < 300))) {
                            var b2: StringBuilder? = StringBuilder(String(((er2)!!.body)!!, charset("UTF-8")))
                            var second: ExitInfo.Result? = ExitInfo.parse((b2)!!.toString())
                            info = ExitInfo.mergeSameIp(info, second)
                        }
                    } catch (ignored: Exception) {
                    }
                }
                /* trace result stands */
                // Stale check must not stamp the previous
                // session's exit onto a new session (v2.33).
                if (((IcyVpnService.running && (exitGen == IcyVpnService.currentGeneration())) && (exitId)!!.equals(IcyVpnService.activeId))) {
                    IcyVpnService.exitIp = (info)!!.ip
                    IcyVpnService.exitCountry = (info)!!.country
                    IcyVpnService.exitCity = (info)!!.city
                }
                result = (info)!!.display()
            } catch (e: Exception) {
                result = getString(R.string.exit_ip_failed, java.lang.String.valueOf((e)!!.message))
            }
            val res: String? = result
            (handler)!!.post(({ run __lam62@{
                if ((!(isDestroyed()) && (exitView != null))) {
                    (exitView)!!.setText(res)
                }
            } })!!)
        } }).start()
    }

    // FINDING 68 / DEPENDENCY resolved in integration: the
    // finding-17 fix wires the live ping path (measure())
    // through measureNativeWithDeadline below, so the
    // semaphore quarantine cap IS active in production pinging;
    // do not add a second cap.
    // Guard: tests/QuarantineWiringGuardTest.kt.
    /** Native real-delay probe with a hard 12s deadline
     *  (vc32800): Libv2ray.measureOutboundDelay cannot be
     *  interrupted, so it runs on a fresh daemon thread; on
     *  timeout the result is -1, that thread/executor is
     *  quarantined (shutdown, never reused) and counted.
     *  Past 8 quarantined threads new native probes return
     *  -1 at once rather than piling up stuck threads.
     *  Callers keep the generation guard before merging, so
     *  a late/quarantined result can never be recorded, and
     *  pingBusy is released when the batch logically ends
     *  instead of waiting on a hung native call. The Aether
     *  serial identity-bound path is unchanged. */
    internal open fun measureNativeWithDeadline(cfg: String?,
            url: String?): Long {
        return measureNativeWithDeadline(cfg, url,
            Health.REAL_DELAY_BUDGET_MS)
    }
    internal open fun measureNativeWithDeadline(cfg: String?,
            url: String?, deadlineMs: Long): Long {
        if (deadlineMs <= 0L || pingCancel) {
            return (-(1)).toLong()
        }
        var deadlineNs: Long = System.nanoTime() +
            deadlineMs * 1000000L
        // Wait for a permit inside the same budget: queued
        // probes never extend the caller's deadline, and a
        // permit held by a stuck native call is only released
        // when that call actually returns.
        var acquired: Boolean = try {
            nativeProbePermits.tryAcquire(deadlineMs,
                java.util.concurrent.TimeUnit.MILLISECONDS)
        } catch (ie: InterruptedException) {
            Thread.currentThread().interrupt()
            false
        }
        if (!acquired) return (-(1)).toLong()
        // Exactly one side wins the CAS: the caller abandoning
        // (timeout/cancel) counts the thread quarantined, the
        // thread finishing afterwards un-counts it.
        var state: java.util.concurrent.atomic.AtomicReference<String> =
            java.util.concurrent.atomic.AtomicReference<String>("running")
        var exec: java.util.concurrent.ExecutorService? =
            java.util.concurrent.Executors.newSingleThreadExecutor(
                object : java.util.concurrent.ThreadFactory {
                    override fun newThread(r: Runnable?): Thread {
                        var t: Thread = Thread(r, "native-probe")
                        t.setDaemon(true)
                        return t
                    }
                })
        try {
            var fut: java.util.concurrent.Future<Long?>? =
                (exec)!!.submit(object : java.util.concurrent.Callable<Long?> {
                    override fun call(): Long? {
                        try {
                            return Libv2ray.measureOutboundDelay(cfg, url)
                        } finally {
                            if (!state.compareAndSet("running", "finished")) {
                                nativeProbeQuarantined.decrementAndGet()
                            }
                            nativeProbePermits.release()
                        }
                    }
                })
            while (true) {
                var remainingMs: Long =
                    (deadlineNs - System.nanoTime()) / 1000000L
                if (remainingMs <= 0L || pingCancel) {
                    if (state.compareAndSet("running", "abandoned")) {
                        nativeProbeQuarantined.incrementAndGet()
                    }
                    return (-(1)).toLong()
                }
                try {
                    return (fut)!!.get(
                        Math.min(100L, remainingMs),
                        java.util.concurrent.TimeUnit.MILLISECONDS)
                        ?: (-(1)).toLong()
                } catch (slice: java.util.concurrent.TimeoutException) {
                    // Re-check deadline/cancel in the loop head.
                }
            }
        } catch (e: Throwable) {
            if (state.compareAndSet("running", "abandoned")) {
                nativeProbeQuarantined.incrementAndGet()
            }
            return (-(1)).toLong()
        } finally {
            try { (exec)!!.shutdown() } catch (ignored: Throwable) { }
        }
    }
    /** Proxy-chain member ids of a profile: the
     *  chainMemberIds param (CSV), or a same-named field if
     *  the model grows one. Order is the chain order. */
    internal open fun chainMemberIdsOf(p: Profile?): MutableList<String> {
        var out: MutableList<String> = ArrayList()
        if (p == null) return out
        var raw: String? = (p)!!.`param`("chainMemberIds")
        if (raw.isNullOrEmpty()) {
            try {
                var v: Any? = (p)!!.javaClass
                    .getField("chainMemberIds").get(p)
                raw = when (v) {
                    is String -> v
                    is Iterable<*> -> v.joinToString(",") {
                        java.lang.String.valueOf(it) }
                    else -> null
                }
            } catch (ignored: Throwable) { }
        }
        for (part in (raw ?: "").split(",")) {
            var id: String = part.trim { it <= ' ' }
            if (id.isNotEmpty() && !out.contains(id)) out.add(id)
        }
        return out
    }
    /** "A -> B -> C" member names for a proxychain card /
     *  route line; "" when no member resolves. Unresolved
     *  members show as ? so a broken chain is visible. */
    internal open fun chainMemberNamesText(p: Profile?): String {
        var ids: MutableList<String> = chainMemberIdsOf(p)
        if (ids.isEmpty()) return ""
        var names: MutableList<String> = ArrayList()
        var resolved: Int = 0
        for (id in ids) {
            var found: Profile? = null
            for (pr in (profiles ?: ArrayList<Profile?>())!!) {
                if (pr != null && id.equals((pr)!!.id)) found = pr
            }
            if (found != null) {
                resolved++
                names.add((found)!!.name ?: "?")
            } else {
                names.add("?")
            }
        }
        return if (resolved == 0) "" else names.joinToString(" \u2192 ")
    }
    /** Long-press drag handle (vc32800 drag reorder): starts
     *  a system drag carrying the row id; parent ScrollView
     *  intercept is disabled for the drag's duration. */
    internal open fun dragHandle(kind: String?, dragId: String?): TextView? {
        var h: TextView? = tv("\u283f", 18, (P)!!.muted, true)
        (h)!!.setPadding(dp(8), dp(6), dp(8), dp(6))
        (h)!!.setContentDescription(
            getString(R.string.drag_reorder))
        // Finding 65: an empty id can never be a drag source;
        // the handle stays visible but inert instead of
        // starting a drag that silently does nothing.
        if (dragId.isNullOrEmpty()) return h
        (h)!!.setOnLongClickListener({ v -> run __lamDrag@{
            try {
                (v)!!.getParent()?.requestDisallowInterceptTouchEvent(true)
            } catch (ignored: Throwable) { }
            if (mainScroll != null) {
                (mainScroll)!!.requestDisallowInterceptTouchEvent(true)
            }
            var clip: ClipData? = ClipData.newPlainText(kind, dragId)
            var started: Boolean = (v)!!.startDragAndDrop(clip,
                View.DragShadowBuilder(v), dragId, 0)
            if (!started && mainScroll != null) {
                (mainScroll)!!.requestDisallowInterceptTouchEvent(false)
            }
            return@__lamDrag started
        } })
        return h
    }
    /** Drop target for drag reorder: drop = this row's id.
     *  Only drags of the same kind are accepted. */
    /** Finding 65: edge auto-scroll while dragging, so a row
     *  can be moved across a long list in one drag. Pointer
     *  near the top/bottom edge of the main ScrollView scrolls
     *  it; ACTION_DRAG_LOCATION fires continuously, giving a
     *  steady scroll while the finger is held at the edge. */
    internal open fun dragAutoScroll(v: View?,
            event: android.view.DragEvent?) {
        var sc: ScrollView? = mainScroll
        if (sc == null || v == null || event == null) return
        try {
            var viewLoc65: IntArray = IntArray(2)
            var scrollLoc65: IntArray = IntArray(2)
            (v)!!.getLocationOnScreen(viewLoc65)
            (sc)!!.getLocationOnScreen(scrollLoc65)
            var pointerY65: Float = viewLoc65[1] + (event)!!.getY()
            var edge65: Int = dp(72)
            var step65: Int = dp(28)
            if (pointerY65 < scrollLoc65[1] + edge65) {
                (sc)!!.smoothScrollBy(0, -step65)
            } else if (pointerY65 >
                    scrollLoc65[1] + (sc)!!.getHeight() - edge65) {
                (sc)!!.smoothScrollBy(0, step65)
            }
        } catch (ignored: Throwable) { }
    }
    internal open fun installDropTarget(view: View?, kind: String?,
            targetId: String?,
            onDrop: java.util.function.Consumer<String?>?,
            lockedTarget: Boolean = false) {
        (view)!!.setOnDragListener(object : View.OnDragListener {
            override fun onDrag(v: View?,
                    event: android.view.DragEvent?): Boolean {
                when ((event)!!.getAction()) {
                    android.view.DragEvent.ACTION_DRAG_STARTED -> {
                        var label: CharSequence? =
                            (event)!!.getClipDescription()?.getLabel()
                        return kind.equals(label?.toString())
                    }
                    android.view.DragEvent.ACTION_DRAG_ENTERED -> {
                        // Finding 65: locked rows do not light up
                        // as if they accepted the drop.
                        if (!lockedTarget) (v)!!.setAlpha(0.65f)
                        return true
                    }
                    android.view.DragEvent.ACTION_DRAG_LOCATION -> {
                        dragAutoScroll(v, event)
                        return true
                    }
                    android.view.DragEvent.ACTION_DRAG_EXITED -> {
                        (v)!!.setAlpha(1f)
                        return true
                    }
                    android.view.DragEvent.ACTION_DROP -> {
                        (v)!!.setAlpha(1f)
                        if (lockedTarget) {
                            // Finding 65: visible refusal, never
                            // a silent no-op drop.
                            toast(getString(
                                R.string.drag_locked_refused))
                            return true
                        }
                        if (targetId.isNullOrEmpty()) return true
                        var dragged: String? =
                            (event)!!.getLocalState() as? String
                        if (dragged.isNullOrEmpty()) {
                            try {
                                dragged = (event)!!.getClipData()
                                    ?.getItemAt(0)?.getText()?.toString()
                            } catch (ignored: Throwable) { }
                        }
                        if (!dragged.isNullOrEmpty()
                                && !dragged.equals(targetId)) {
                            (onDrop)!!.accept(dragged)
                        }
                        return true
                    }
                    android.view.DragEvent.ACTION_DRAG_ENDED -> {
                        (v)!!.setAlpha(1f)
                        if (mainScroll != null) {
                            (mainScroll)!!
                                .requestDisallowInterceptTouchEvent(false)
                        }
                        return true
                    }
                    else -> return true
                }
            }
        })
    }
    /** Persist a profile drag: dragged row ends at the
     *  target row's stored index via
     *  Organize.moveProfileToIndex. Forces manual sort like
     *  moveProfileBy so the new order is what is shown. */
    internal open fun moveProfileToTarget(draggedId: String?,
            targetId: String?) {
        if (draggedId.isNullOrEmpty() || targetId.isNullOrEmpty()) {
            return
        }
        var moved: BooleanArray? = booleanArrayOf(false)
        var refused65: BooleanArray? = booleanArrayOf(false)
        // Finding 65: order (encrypted blob) and serverSort
        // (plain pref) are two stores; write the sort first
        // with a checked commit and roll it back if the order
        // save fails, so the pair never half-applies. The
        // previous sort value is restored on any failure.
        var prevSort65: String? = (store)!!.getStr("serverSort", "ping")
        if (!(store)!!.setStrCommit("serverSort", "manual")) {
            toastSaveFailed()
            return
        }
        var ok: Boolean = (store)!!.updateData(
            object : java.util.function.Function<StoreData.Data?, Boolean?> {
                override fun apply(d: StoreData.Data?): Boolean? {
                    var list: MutableList<Profile?>? = (d)!!.profiles
                    var from: Int = -1
                    var to: Int = -1
                    var fromCount65: Int = 0
                    var toCount65: Int = 0
                    for (i in (list)!!.indices) {
                        var pr: Profile? = (list)!!.get(i)
                        if (pr != null && (draggedId ?: "")
                                .equals((pr)!!.id)) {
                            from = i
                            fromCount65++
                        }
                        if (pr != null && (targetId ?: "")
                                .equals((pr)!!.id)) {
                            to = i
                            toCount65++
                        }
                    }
                    // Finding 65: duplicated/empty ids refuse
                    // the move instead of last-match guessing.
                    if (fromCount65 != 1 || toCount65 != 1) {
                        (refused65)!![0] = true
                        return false
                    }
                    if (from == to) return true
                    (moved)!![0] = Organize.moveProfileToIndex(
                        list, draggedId, to)
                    return true
                }
            })
        if (!ok) {
            (store)!!.setStrCommit("serverSort", prevSort65)
            if ((refused65)!![0]) {
                toast(getString(R.string.drag_duplicate_id))
            } else {
                toastSaveFailed()
            }
            buildShell()
            return
        }
        if ((moved)!![0]) {
            serverSort = "manual"
            reloadProfilesKeepingSelection()
        } else {
            // No move happened: the sort pref must not claim
            // manual order the user did not create.
            (store)!!.setStrCommit("serverSort", prevSort65)
        }
        buildShell()
    }
    /** Persist a rule drag like moveProfileToTarget; locked
     *  rules are neither dragged nor drop targets, and
     *  Routing.moveRuleToIndex refuses any move crossing a
     *  locked rule whole, never partially. */
    internal open fun moveRuleToTarget(draggedId: String?,
            targetId: String?) {
        if (draggedId.isNullOrEmpty() || targetId.isNullOrEmpty()) {
            return
        }
        var cur: MutableList<Routing.Rule?>? = (store)!!.loadRules()
        var from: Int = -1
        var to: Int = -1
        var fromCount65: Int = 0
        var toCount65: Int = 0
        for (i in (cur)!!.indices) {
            var r: Routing.Rule? = (cur)!!.get(i)
            if (r != null && (draggedId ?: "").equals((r)!!.id)) {
                from = i
                fromCount65++
            }
            if (r != null && (targetId ?: "").equals((r)!!.id)) {
                to = i
                toCount65++
            }
        }
        if (fromCount65 != 1 || toCount65 != 1) {
            toast(getString(R.string.drag_duplicate_id))
            return
        }
        if (from == to) return
        if (((cur)!!.get(from))!!.locked
                || ((cur)!!.get(to))!!.locked) {
            toast(getString(R.string.drag_locked_refused))
            return
        }
        var moved: Boolean = Routing.moveRuleToIndex(
            cur, draggedId, to)
        if (moved) {
            if (!((store)!!.saveRules(cur))) {
                toastSaveFailed()
                return
            }
            reconnectAfterSettings()
        } else {
            // Crossing a locked rule (or any other refusal)
            // is told to the user, never silent (finding 65).
            toast(getString(R.string.drag_locked_refused))
        }
        buildShell()
    }
    /** Own-app logcat snapshot (vc32800): logcat -d -t 500.
     *  Unprivileged apps can only read their own logs on
     *  modern Android; output is still redacted before it
     *  is shown/copied/shared, never raw. Bounded read +
     *  bounded wait on a background thread. */
    internal open fun fetchLogcatSnapshot(
            done: java.util.function.Consumer<String?>?) {
        Thread({ run __lamLogcat@{
            var text: String = ""
            try {
                var proc: Process? = ProcessBuilder(
                    "logcat", "-d", "-t", "500")
                    .redirectErrorStream(true).start()
                var reader: BufferedReader? = BufferedReader(
                    InputStreamReader((proc)!!.getInputStream(),
                        Charsets.UTF_8))
                var sb: StringBuilder? = StringBuilder()
                var line: String? = (reader)!!.readLine()
                while (line != null && (sb)!!.length < 512 * 1024) {
                    (sb)!!.append(line).append("\n")
                    line = (reader)!!.readLine()
                }
                try { (reader)!!.close() } catch (ignored: Throwable) { }
                try { (proc)!!.destroy() } catch (ignored: Throwable) { }
                text = (sb)!!.toString()
            } catch (e: Throwable) {
                text = ""
            }
            var clean: String = Health.redact(text) ?: ""
            (handler)!!.post(({ run __lamLogcatDone@{
                if (alive()) {
                    (done)!!.accept(
                        if (clean.isEmpty()) "\u2014" else clean)
                }
            } })!!)
        } }, "logcat-snapshot").start()
    }
    /** Generic proxy chain picker: first hop under my config.
         *  Real profiles only; "none" clears the chain. */
    internal open fun chainPicker() {
        var options: MutableList<Profile?>? = java.util.ArrayList<Profile?>()
        __loop63@ for (pr in (profiles)!!) {
            if ((pr)!!.isConnectable()) {
                (options)!!.add(pr)
            }
        }
        var labels: Array<String?>? = arrayOfNulls<String>(((options)!!.size + 1))
        (labels)!![0] = getString(R.string.chain_none)
        var current: Int = 0
        var curId: String? = (store)!!.getStr("chainProfileId", "")
        var i____loop64: Int = 0
        __loop64@ while ((i____loop64 < (options)!!.size)) {
            (labels)!![(i____loop64 + 1)] = (((((options)!!.`get`(i____loop64))!!.name + " (") + ((options)!!.`get`(i____loop64))!!.badge()) + ")")
            if ((((options)!!.`get`(i____loop64))!!.id)!!.equals(curId)) {
                current = (i____loop64 + 1)
            }
            i____loop64++
        }
        optionSheet(getString(R.string.chain_first_hop, chainName()), labels, current, object : java.util.function.IntConsumer { override fun accept(which: Int) { run __lam65@{
            (store)!!.setStr("chainProfileId", (if ((which == 0)) "" else ((options)!!.`get`((which - 1)))!!.id))
            buildShell()
        } } })
    }
    internal open fun chainName(): String? {
        var id: String? = (store)!!.getStr("chainProfileId", "")
        __loop66@ for (pr in (profiles)!!) {
            if (((pr)!!.id)!!.equals(id)) {
                return (pr)!!.name
            }
        }
        return getString(R.string.chain_none)
    }
    /** Chain/balancer display for the selected profile card
     *  and Home (audit #13): "" when neither applies. A
     *  policy-group/custom-outbound profile shows its own
     *  type line instead (Profile.typeLine). */
    internal open fun connectionRouteText(p: Profile?): String {
        if (p == null) return ""
        if ("proxychain".equals((p)!!.protocol)) {
            var chainText: String = chainMemberNamesText(p)
            return if (chainText.isNotEmpty()) chainText
                else (getString(R.string.hc_003) ?: "")
        }
        if ("policygroup".equals((p)!!.protocol)
                || "customoutbound".equals((p)!!.protocol)) {
            return (p)!!.typeLine()
        }
        var parts: MutableList<String> = ArrayList()
        var chainId: String? = (store)!!.getStr("chainProfileId", "")
        if (!chainId.isNullOrEmpty()
                && !chainId.equals((p)!!.id)) {
            parts.add(getString(R.string.hc_004)
                + chainName() + " \u2192 " + ((p)!!.name ?: ""))
        }
        var strat: String? = (store)!!.getStr("balancerStrategy", "")
        if (!strat.isNullOrEmpty()) {
            parts.add(getString(R.string.hc_005) + strat)
        }
        return parts.joinToString("  ·  ")
    }
    // ---------- Servers overflow menu (PattNG items, IcyNG graphics) ----------
    internal open fun showServersMenu() {
        var box: LinearLayout? = LinearLayout(this)
        (box)!!.setOrientation(LinearLayout.VERTICAL)
        (box)!!.setPadding(0, dp(6), 0, 0)
        val holder: Array<Dialog?>? = arrayOfNulls<Dialog>(1)
        var close: Runnable? = object : Runnable { override fun run() { run __lam67@{
            if (((holder)!![0] != null)) {
                ((holder)!![0])!!.dismiss()
            }
        } } }
        (box)!!.addView(menuRow(R.drawable.ic_add_sub, null, getString(R.string.servers_show_subscriptions, fmtNum((((store)!!.loadSubscriptions())!!.size).toLong())), object : Runnable { override fun run() { run __lamSubMenu@{ (close)!!.run(); subsPage = true; buildShell() } } }))
        (box)!!.addView(menuRow(0, "↻", getString(R.string.restart_service), object : Runnable { override fun run() { run __lam68@{
            (close)!!.run()
            restartService()
        } } }))
        (box)!!.addView(menuRow(0, "✕", getString(R.string.delete_configs), object : Runnable { override fun run() { run __lam69@{
            (close)!!.run()
            deleteAllConfigs()
        } } }))
        (box)!!.addView(menuRow(0, "⧉", getString(R.string.delete_duplicates), object : Runnable { override fun run() { run __lam70@{
            (close)!!.run()
            deletePlanned(true)
        } } }))
        (box)!!.addView(menuRow(0, "!", getString(R.string.delete_invalid), object : Runnable { override fun run() { run __lam71@{
            (close)!!.run()
            deletePlanned(false)
        } } }))
        (box)!!.addView(menuRow(R.drawable.ic_add_clipboard, null, getString(R.string.export_clipboard), object : Runnable { override fun run() { run __lam72@{
            (close)!!.run()
            var sb: StringBuilder? = StringBuilder()
            var exported: Int = 0
            __loop73@ for (pr in (profiles)!!) {
                var link: String? = shareLink(pr)
                if (!((link)!!.isEmpty())) {
                    ((sb)!!.append(link))!!.append('\n')
                    exported++
                }
            }
            if (((sb)!!.length == 0)) {
                toast(getString(R.string.no_station_title))
            } else {
                // Success only when the clip really landed
                // (item 73); copy() toasts its own failure.
                if (copy(((sb)!!.toString())!!.trim { it <= ' ' })) {
                    toast(getString(R.string.export_done, fmtNum((exported).toLong())))
                }
            }
        } } }))
        (box)!!.addView(menuRow(0, "◎", getString(R.string.find_selected), object : Runnable { override fun run() { run __lam74@{
            (close)!!.run()
            findSelected()
        } } }))
        (box)!!.addView(menuRow(0, "⇅", getString(R.string.sort_by_results), object : Runnable { override fun run() { run __lam75@{
            (close)!!.run()
            // Persisted reorder (audit #30), not just a
            // display sort: stored order follows results.
            var okSort: Boolean = (store)!!.updateData(
                object : java.util.function.Function<StoreData.Data?, Boolean?> {
                    override fun apply(d: StoreData.Data?): Boolean? {
                        var ordered: MutableList<Profile?> =
                            Organize.sortByTestOrder((d)!!.profiles)
                        ((d)!!.profiles)!!.clear()
                        ((d)!!.profiles)!!.addAll(ordered)
                        return true
                    }
                })
            if (!okSort) {
                toastSaveFailed()
                return@__lam75
            }
            serverSort = "manual"
            (store)!!.setStr("serverSort", serverSort)
            reloadProfilesKeepingSelection()
            buildShell()
        } } }))
        (box)!!.addView(menuRow(0, "TCP", getString(R.string.test_tcping), object : Runnable { override fun run() { run __lam76@{
            (close)!!.run()
            testTcping()
        } } }))
        (box)!!.addView(menuRow(0, "◉", getString(R.string.test_real_delay), object : Runnable { override fun run() { run __lam77@{
            (close)!!.run()
            testAll()
        } } }))
        (box)!!.addView(menuRow(R.drawable.ic_add_sub, null, getString(R.string.update_sub), object : Runnable { override fun run() { run __lam78@{
            (close)!!.run()
            updateAllSubscriptions()
        } } }))
        (box)!!.addView(menuRow(0, "⋯", getString(R.string.update_sub_more), object : Runnable { override fun run() { run __lam79@{
            (close)!!.run()
            updateSubscriptionMore()
        } } }))
        (holder)!![0] = sheet(getString(R.string.menu_more), box, null, true)
    }
    private var pendingReconnectProfileId: String? = ""
    private val reconnectRunnable: Runnable? = object : Runnable { override fun run() { run __lam80@{
        if (!(alive())) {
            return@__lam80
        }
        if (((IcyVpnService.running || connecting) || (IcyVpnService.statusCode == IcyVpnService.ST_CONNECTING))) {
            var restart: Intent? = Intent(this@MainActivity, IcyVpnService::class.java).setAction(IcyVpnService.ACTION_RESTART)
            // Edited config: its id changed, so carry it or the
            // service cannot find lastProfileId and silently
            // keeps the old config (audit v2.46).
            if (!((pendingReconnectProfileId)!!.isEmpty())) {
                (restart)!!.putExtra("profileId", (pendingReconnectProfileId)!!)
            }
            pendingReconnectProfileId = ""
            if ((android.os.Build.VERSION.SDK_INT >= 26)) {
                startForegroundService(restart)
            } else {
                startService((restart)!!)
            }
        }
    } } }
    /** Owner: after applying general or config settings the
         *  connected config reconnects (same config, debounced so a
         *  burst of setting changes restarts once). */
    internal open fun reconnectAfterSettings(profileId: String?) {
        if (((profileId != null) && !((profileId)!!.isEmpty()))) {
            pendingReconnectProfileId = profileId
        }
        reconnectAfterSettings()
    }
    internal open fun reconnectAfterSettings() {
        if (((!(IcyVpnService.running) && !(connecting)) && (IcyVpnService.statusCode != IcyVpnService.ST_CONNECTING))) {
            return
        }
        (handler)!!.removeCallbacks((reconnectRunnable)!!)
        // batch8-perf12: longer settings debounce.
        (handler)!!.postDelayed((reconnectRunnable)!!, 800)
    }
    // instant reconnect (v2.85), still debounces bursts
    internal open fun restartService() {
        // Restart the ACTIVE session through the service (audit
        // v2.46): stop + fixed 900ms + connect-selected restarted
        // the wrong server when selection != active, raced
        // teardown, and killed a healthy session during scan.
        if (Health.connectBusy(IcyVpnService.running, connecting, (IcyVpnService.statusCode == IcyVpnService.ST_CONNECTING))) {
            var restart: Intent? = Intent(this, IcyVpnService::class.java).setAction(IcyVpnService.ACTION_RESTART)
            if ((android.os.Build.VERSION.SDK_INT >= 26)) {
                startForegroundService(restart)
            } else {
                startService((restart)!!)
            }
            toast(getString(R.string.restart_service))
        } else {
            toggleConnect()
        }
    }
    /** Reload profiles after an atomic edit and rebind the
         *  selection by stored id (never by stale instance). */
    internal open fun reloadProfilesKeepingSelection() {
        profiles = (store)!!.loadProfiles()
        var sid: String? = (store)!!.getSelectedId()
        selected = null
        __loop81@ for (pr in (profiles)!!) {
            if (((pr)!!.id)!!.equals(sid)) {
                selected = pr
                break@__loop81
            }
        }
        if ((((selected == null) && !((profiles)!!.isEmpty())) && (((sid == null) || (sid)!!.isEmpty())))) {
            selected = (profiles)!!.`get`(0)
        }
        if (((selected == null) && !(sid.isNullOrEmpty()))) {
            // Deleted selected must not linger in UI/store
            // (item 48); clear it instead of showing a ghost.
            (store)!!.setSelectedId("")
        }
    }
    internal fun clearConsent309(ids: Collection<String?>?) {
        if (ids == null) return
        // Table 31/33: keys are removed (consent + pin +
        // endpoint binding), never left as dead false.
        try { (store)!!.clearAllowInsecureConsent(ids) } catch (ignored: Throwable) {}
    }
    internal open fun deleteAllConfigs() {
        if ((profiles)!!.isEmpty()) {
            toast(getString(R.string.cleanup_none))
            return
        }
        // Capture the confirmed ids: a profile added while the
        // confirm sheet was open is not part of "delete all".
        var confirmedIds: MutableSet<String?>? = java.util.HashSet<String?>()
        __loop82@ for (pr in (profiles)!!) {
            (confirmedIds)!!.add((pr)!!.id)
        }
        confirmSheet(getString(R.string.delete_configs), getString(R.string.cleanup_confirm, fmtNum(((profiles)!!.size).toLong())), getString(R.string.delete), object : Runnable { override fun run() { run __lam83@{
            var ok: Boolean = (store)!!.updateData(object : java.util.function.Function<StoreData.Data?, Boolean?> { override fun apply(d: StoreData.Data?): Boolean? { return run __lam84@{
                var beforeIds309: MutableSet<String?>? = java.util.HashSet<String?>()
                for (pr in ((d)!!.profiles)!!) { (beforeIds309)!!.add((pr)!!.id) }
                Organize.removeByIds((d)!!.profiles, confirmedIds)
                if ((confirmedIds)!!.contains(((store)!!.getSelectedId())!!)) {
                    (d)!!.selectedId = (if (((d)!!.profiles)!!.isEmpty()) "" else (((d)!!.profiles)!!.`get`(0))!!.id)
                    (store)!!.setSelectedId((d)!!.selectedId)
                }
                var aliveIds309: MutableSet<String?>? = java.util.HashSet<String?>()
                for (pr in ((d)!!.profiles)!!) { (aliveIds309)!!.add((pr)!!.id) }
                // Consent clears only for ids really present before
                // and absent after this delete, never for a stale
                // confirmed id that was already gone.
                (confirmedIds)!!.retainAll((beforeIds309)!!)
                (confirmedIds)!!.removeAll((aliveIds309)!!)
                return@__lam84 true
            } } })
            if (!(ok)) {
                toastSaveFailed()
                return@__lam83
            }
            // Consent is per profile: deleting must not let a
            // later re-import silently regain allow-insecure.
            clearConsent309(confirmedIds)
            reloadProfilesKeepingSelection()
            buildShell()
        } } })
    }
    /** Delete only duplicates or only invalid configs (real plan). */
    internal open fun deletePlanned(duplicates: Boolean) {
        var plan: Organize.CleanupPlan? = Organize.planCleanup(profiles)
        var targets: MutableList<Profile?>? = (if (duplicates) (plan)!!.duplicates else (plan)!!.invalid)
        if ((targets)!!.isEmpty()) {
            toast(getString(R.string.cleanup_none))
            return
        }
        var title: String? = getString((if (duplicates) R.string.delete_duplicates else R.string.delete_invalid))
        // Only the confirmed subset (duplicates OR invalid),
        // applied to fresh data inside the store lock.
        var subset: Organize.CleanupPlan? = Organize.CleanupPlan()
        __loop85@ for (e in ((plan)!!.entries)!!) {
            var isDup: Boolean = ((e)!!.reason)!!.contains("duplicate")
            var isInv: Boolean = ((e)!!.reason)!!.contains("invalid")
            if ((if (duplicates) isDup else isInv)) {
                ((subset)!!.entries)!!.add(e)
            }
        }
        confirmSheet(title, getString(R.string.cleanup_confirm, fmtNum(((targets)!!.size).toLong())), getString(R.string.delete), object : Runnable { override fun run() { run __lam86@{
            var removed: IntArray? = intArrayOf(0)
            var removedConsentIds: MutableSet<String?>? = java.util.HashSet<String?>()
            var ok: Boolean = (store)!!.updateData(object : java.util.function.Function<StoreData.Data?, Boolean?> { override fun apply(d: StoreData.Data?): Boolean? { return run __lam87@{
                var beforeIds: MutableSet<String?>? = java.util.HashSet<String?>()
                for (pr in ((d)!!.profiles)!!) { (beforeIds)!!.add((pr)!!.id) }
                (removed)!![0] = Organize.applyCleanupFresh((d)!!.profiles, subset)
                var aliveIds: MutableSet<String?>? = java.util.HashSet<String?>()
                for (pr in ((d)!!.profiles)!!) { (aliveIds)!!.add((pr)!!.id) }
                for (id in (beforeIds)!!) {
                    if (!((aliveIds)!!.contains(id))) { (removedConsentIds)!!.add(id) }
                }
                var selAlive: Boolean = false
                __loop88@ for (pr in ((d)!!.profiles)!!) {
                    if (((pr)!!.id)!!.equals((store)!!.getSelectedId())) {
                        selAlive = true
                    }
                }
                if (!(selAlive)) {
                    (d)!!.selectedId = (if (((d)!!.profiles)!!.isEmpty()) "" else (((d)!!.profiles)!!.`get`(0))!!.id)
                    (store)!!.setSelectedId((d)!!.selectedId)
                }
                return@__lam87 true
            } } })
            if (!(ok)) {
                toastSaveFailed()
                return@__lam86
            }
            // qa vc30700/vc31100: consent of really-removed ids
            // (fresh data) must not revive on re-import; keeper
            // duplicates keep theirs.
            clearConsent309(removedConsentIds)
            reloadProfilesKeepingSelection()
            toast(getString(R.string.cleanup_done, fmtNum(((removed)!![0]).toLong())))
            buildShell()
        } } })
    }
    internal open fun findSelected() {
        if ((selected == null)) {
            toast(getString(R.string.select_station_first))
            return
        }
        serverQuery = ""
        var sortedSel4 = Organize.sortProfiles(profiles, serverSort)
        var selIdx: Int = (sortedSel4 ?: emptyList()).indexOfFirst {
            it != null && (selected)!!.id.equals(it.id)
        }
        serverLimit = Math.max(serverLimit, Math.min((profiles)!!.size, (if ((selIdx < 0)) 50 else (selIdx + 50))))
        // Expand the selected profile's group (batch4-2).
        try {
            var collapsed4: MutableSet<String?> = java.util.HashSet<String?>(
                java.util.Arrays.asList(*(java.util.regex.Pattern.compile("\n")
                    .split(((store)!!.getStr("collapsedGroups", ""))!!))!!))
            collapsed4.removeIf { k ->
                k != null && (k.endsWith(":" + ((selected)!!.subscriptionId ?: ""))
                    || k.endsWith(":" + ((selected)!!.protocol ?: "").uppercase()))
            }
            (store)!!.setStr("collapsedGroups", joinStr("\n", collapsed4))
        } catch (ignored: Throwable) {
        }
        tab = 1
        buildShell()
        (handler)!!.postDelayed(({ run __lam89@{
            if (!(alive())) {
                return@__lam89
            }
            if (((mainScroll != null) && (selectedRow != null))) {
                var rowLoc4 = IntArray(2); var scrollLoc4 = IntArray(2)
                (selectedRow)!!.getLocationOnScreen(rowLoc4)
                (mainScroll)!!.getLocationOnScreen(scrollLoc4)
                (mainScroll)!!.smoothScrollTo(0, Math.max(0,
                    (mainScroll)!!.getScrollY() + rowLoc4[1] - scrollLoc4[1] - dp(80)))
            }
            if ((selected != null)) {
                toast(getString(R.string.selected_station, (selected)!!.name))
            }
        } })!!, 120)
    }
    /** Merge fresh ping results by profile id into the current store,
         *  touching only the tested field (TCP vs real stay separate) and
         *  never overwriting configs added/edited during the test. */
    /** Item 8: one summary notification after a ping batch.
     *  Counts/best come only from measured results; a cancelled
     *  or stale batch never reaches this helper. */
    internal open fun notifyPingFinished(
        results: MutableMap<String?, Long?>?, tcp: Boolean) {
        try {
            if (android.os.Build.VERSION.SDK_INT >= 33 &&
                checkSelfPermission(
                    android.Manifest.permission.POST_NOTIFICATIONS) !=
                    android.content.pm.PackageManager.PERMISSION_GRANTED) {
                return
            }
            var tested = 0
            var answered = 0
            var best = Long.MAX_VALUE
            if (results != null) {
                for (v in results.values) {
                    if (v == null) continue
                    tested++
                    if (v >= 0) {
                        answered++
                        if (v < best) best = v
                    }
                }
            }
            if (tested == 0) return
            var nm = getSystemService(NotificationManager::class.java)
                ?: return
            var channelId = "icyng-ping"
            if (android.os.Build.VERSION.SDK_INT >= 26) {
                nm.createNotificationChannel(NotificationChannel(
                    channelId,
                    getString(R.string.ping_notif_channel),
                    NotificationManager.IMPORTANCE_DEFAULT))
            }
            var openPi = PendingIntent.getActivity(
                this, 73,
                Intent(this, MainActivity::class.java)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or
                        Intent.FLAG_ACTIVITY_CLEAR_TOP or
                        Intent.FLAG_ACTIVITY_SINGLE_TOP),
                PendingIntent.FLAG_UPDATE_CURRENT or
                    PendingIntent.FLAG_IMMUTABLE)
            var kind = getString(
                if (tcp) R.string.test_tcping
                else R.string.test_real_delay)
            var bestText = if (best == Long.MAX_VALUE) "—"
                else best.toString() + " ms"
            var builder = if (android.os.Build.VERSION.SDK_INT >= 26)
                Notification.Builder(this, channelId)
                else Notification.Builder(this)
            var notification = builder
                .setSmallIcon(R.drawable.ic_stat_icyng_idle)
                .setContentTitle(getString(
                    R.string.ping_notif_title, kind))
                .setContentText(getString(
                    R.string.ping_notif_body,
                    tested, answered, bestText))
                .setContentIntent(openPi)
                .setAutoCancel(true)
                .setVisibility(Notification.VISIBILITY_PRIVATE)
                .build()
            nm.notify(7301, notification)
        } catch (ignored: Throwable) {
            // The in-app result remains authoritative if the
            // platform refuses the notification.
        }
    }
    internal open fun mergePingResults(results: MutableMap<String?, Long?>?, tcp: Boolean) {
        mergePingResults(results, tcp, pingEpochAtStart)
    }
    internal open fun mergePingResults(results: MutableMap<String?, Long?>?, tcp: Boolean, epochAtStart: Long) {
        // Atomic with the refresh merge (audit v2.70): the epoch
        // check and the write run inside updateData's lock, the
        // same lock Subscription.merge bumps PING_EPOCH under.
        // Checking first and saving later let a refresh that
        // landed in between be overwritten by late ping results
        // over the just-cleared values.
        var stale: BooleanArray? = booleanArrayOf(false)
        var autoRemovedIds: MutableSet<String?>? = java.util.HashSet<String?>()
        var saved: Boolean = (store)!!.updateData(object : java.util.function.Function<StoreData.Data?, Boolean?> { override fun apply(d: StoreData.Data?): Boolean? { return run __lam90@{
            if (Health.pingResultStale(epochAtStart)) {
                (stale)!![0] = true
                return@__lam90 false
            }
            __loop91@ for (pr in ((d)!!.profiles)!!) {
                var v: Long? = (results)!!.`get`((pr)!!.id)
                if ((v == null)) {
                    continue@__loop91
                }
                if (tcp) {
                    (pr)!!.tcpPingMs = ((v)!!)!!
                    (pr)!!.lastPingKind = "tcp"
                } else {
                    (pr)!!.pingMs = ((v)!!)!!
                    (pr)!!.lastPingKind = "real"
                }
            }
            // Consecutive-failure counters (finding 20): one
            // failed batch never deletes; success resets.
            for (pr in ((d)!!.profiles)!!) {
                var rv: Long? = (results)!!.get((pr)!!.id)
                if (rv == null) continue
                var failKey: String = "autoDeleteFails:" + (pr)!!.id
                if ((rv)!! >= 0) {
                    (store)!!.setInt(failKey, 0)
                } else if (!((pingDedupedIds)!!.contains((pr)!!.id)) &&
                        !((pingPrecheckFailedIds)!!.contains((pr)!!.id))) {
                    (store)!!.setInt(failKey,
                        (store)!!.getInt(failKey, 0) + 1)
                }
            }
            if ((store)!!.getBool("autoDeleteInvalid", false)) {
                var keepId: String? = (store)!!.getSelectedId()
                var beforeAutoIds: MutableSet<String?>? = java.util.HashSet<String?>()
                for (pr in ((d)!!.profiles)!!) { (beforeAutoIds)!!.add((pr)!!.id) }
                ((d)!!.profiles)!!.removeIf({ pr -> run __lam92@{
                    var v: Long? = (results)!!.`get`((pr)!!.id)
                    // Never auto-delete the selected or a manual
                    // config on one failed ping (audit v2.24).
                    // qa-fixed3 + v2.95: deletion requires BOTH
                    // pingApplicable and tcpPingApplicable (the
                    // broader qa-fixed3 exemption covers all custom
                    // configs incl. Serverless/MITM, for TCP and
                    // real-delay failures alike).
                    return@__lam92 (v != null && v < 0 &&
                        !(pr)!!.manual && (pr)!!.pingApplicable() &&
                        (pr)!!.tcpPingApplicable() &&
                        !XrayConfig.needsEngine(pr) &&
                        !"aether".equals((pr)!!.protocol) &&
                        !"masque".equals((pr)!!.protocol) &&
                        !((pr)!!.id ?: "").equals(keepId) &&
                        (store)!!.getInt(
                            "autoDeleteFails:" + (pr)!!.id, 0) >= 2 &&
                        !((pingDedupedIds)!!.contains((pr)!!.id)) &&
                        !((pingPrecheckFailedIds)!!.contains((pr)!!.id)))
                } })
                var aliveAutoIds: MutableSet<String?>? = java.util.HashSet<String?>()
                for (pr in ((d)!!.profiles)!!) { (aliveAutoIds)!!.add((pr)!!.id) }
                for (id in (beforeAutoIds)!!) {
                    if (!((aliveAutoIds)!!.contains(id))) { (autoRemovedIds)!!.add(id) }
                }
            }
            (d)!!.selectedId = (store)!!.getSelectedId()
            return@__lam90 true
        } } })
        if ((stale)!![0]) {
            // Refresh cleared ping mid-test: late results dropped.
            (handler)!!.post(({ run __lam93@{
                setScanning(false, "")
                if (alive()) {
                    buildShell()
                }
            } })!!)
            return
        }
        if (!(saved)) {
            (handler)!!.post((this::toastSaveFailed)!!)
        } else {
            for (id in (autoRemovedIds)!!) {
                (store)!!.clearAllowInsecureConsent(listOf(id))
            }
        }
        // Item 8: a cancelled batch never notifies.
        if (!(pingCancel)) notifyPingFinished(results, tcp)
        if ((store)!!.getBool("autoSort", false)) {
            (store)!!.setStr("serverSort", "ping")
            serverSort = "ping"
        }
        (handler)!!.post(({ run __lam94@{
            setScanning(false, "")
            if (!(alive())) {
                return@__lam94
            }
            profiles = (store)!!.loadProfiles()
            var sid: String? = (if ((selected != null)) (selected)!!.id else "")
            __loop95@ for (pr in (profiles)!!) {
                if (((pr)!!.id)!!.equals(sid)) {
                    selected = pr
                }
            }
            toast(getString(R.string.test_done))
            buildShell()
        } })!!)
    }
    /** Test TCP delays (TCPing) only: timed TCP connect per config,
         *  result beside that same config, -1 when it does not answer.
         *  Real-delay results are not touched. */
    internal open fun testTcping() {
        testTcping(null)
    }
    /** Ping only one subscription's configs (owner: subscriptions
         *  are separate sections, each pingable on its own). */
    internal open fun testTcpingSubscription(sub: Subscription?) {
        var mine: MutableList<Profile?>? = ArrayList<Profile?>()
        __loop96@ for (pr in (profiles)!!) {
            if (((sub)!!.id)!!.equals((pr)!!.subscriptionId)) {
                (mine)!!.add(pr)
            }
        }
        testTcpingList(mine)
    }
    internal open fun testTcping(only: Profile?) {
        testTcpingList((if ((only != null)) ArrayList<Profile?>(java.util.Collections.singletonList(only)) else ArrayList<Profile?>((profiles)!!.filter { pr -> selectedSubGroup == null || "all".equals(selectedSubGroup) || selectedSubGroup.equals((pr)!!.subscriptionId ?: "") })), (only != null))
    }
    internal open fun testTcpingList(list: MutableList<Profile?>?) {
        testTcpingList(list, false)
    }
    internal open fun testTcpingList(list: MutableList<Profile?>?, single: Boolean) {
        if (pingBusy) {
            toast(getString(R.string.testing_ping))
            return
        }
        var snapshot: MutableList<Profile?>? = ArrayList<Profile?>(list)
        // Engine profiles need the engine running: N/A, not -1.
        // Both gates (qa-fixed3 tcpPingApplicable, broader all-custom
        // exemption, + v2.95 pingApplicable): Serverless/MITM and any
        // other custom config are never TCPing-tested.
        (snapshot)!!.removeIf({ pr ->
            var aetherTcp: Boolean = "aether".equals((pr)!!.protocol) &&
                AetherEngine.tcpProbeHost(pr) != null
            (!((pr)!!.pingApplicable()) ||
                (!((pr)!!.tcpPingApplicable()) && !aetherTcp) ||
                (XrayConfig.needsEngine(pr) && !aetherTcp))
        })
        if ((snapshot)!!.isEmpty()) {
            toast(getString((if (single) R.string.ping_not_applicable else R.string.no_station_title)))
            return
        }
        pingBusy = true
        pingCancel = false
        (pingDedupedIds)!!.clear(); (pingPrecheckFailedIds)!!.clear()
        var myGen8: Long = (pingGen8)!!.incrementAndGet()
        pingEpochAtStart = (Health.PING_EPOCH)!!.`get`()
        toast(getString(R.string.testing_ping))
        setScanning(true, getString(R.string.test_tcping))
        Thread({ run __lam97@{
            var results: MutableMap<String?, Long?>? = java.util.concurrent.ConcurrentHashMap<String?, Long?>()
            var pingDedupe16: MutableMap<String?, Long?>? = java.util.concurrent.ConcurrentHashMap<String?, Long?>()
            var pool: java.util.concurrent.ExecutorService? = java.util.concurrent.Executors.newFixedThreadPool(Health.pingConcurrency((store)!!.getInt("concurrentTests", 16), true))
            var futures: MutableList<java.util.concurrent.Future<*>?>? = ArrayList<java.util.concurrent.Future<*>?>()
            __loop98@ for (pr in (snapshot)!!) {
                (futures)!!.add((pool)!!.submit(object : java.util.concurrent.Callable<String?> { override fun call(): String? { return run __lam99@{
                    // A result measured across a cancel (socket
                    // closed under it -> fake -1) is never recorded:
                    // it used to merge and auto-delete configs
                    // (audit v2.32).
                    if (!(pingCancel)) {
                        // batch8-perf16: dedupe same host:port
                        var key16: String? = if ("aether".equals((pr)!!.protocol))
                            (AetherEngine.tcpProbeHost(pr) ?: "") + ":" +
                                AetherEngine.EDGE_TCP_PORT
                            else ((pr)!!.address)!!.lowercase(java.util.Locale.ROOT) + ":" + (pr)!!.port
                        var cached16: Long? = (pingDedupe16)!!.get(key16)
                        if (cached16 != null) (pingDedupedIds)!!.add((pr)!!.id)
                        var v: Long = if (cached16 != null) cached16 else tcpPing(pr)
                        if (cached16 == null) (pingDedupe16)!!.putIfAbsent(key16, v)
                        if (!(pingCancel)) {
                            (results)!!.put((pr)!!.id, v)
                            (handler)!!.post({
                                if (pingCancel || (pingGen8)!!.`get`() != myGen8) return@post
                                for (lp in (profiles)!!) {
                                    if (lp != null && ((lp)!!.id ?: "").equals((pr)!!.id)) {
                                        (lp)!!.tcpPingMs = v
                                        (lp)!!.lastPingKind = "tcp"
                                    }
                                }
                                if (alive()) buildShell()
                            })
                        }
                    }
                    return@__lam99 null
                } } }))
            }
            __loop100@ for (f in (futures)!!) {
                if (pingCancel) {
                    (pool)!!.shutdownNow()
                    break@__loop100
                }
                try {
                    (f)!!.`get`()
                } catch (ignored: Exception) {
                }
            }
            (pool)!!.shutdownNow()
            if (!(pingCancel)) {
                // Every tested config gets a fresh value, -1 included.
                __loop101@ for (pr in (snapshot)!!) {
                    (results)!!.putIfAbsent((pr)!!.id, -(1L))
                }
            }
            // Cancelled: only really-measured configs are merged;
            // untested ones keep their old value, never a fake -1.
            if ((pingGen8)!!.`get`() == myGen8) {
                mergePingResults(results, true)
                pingBusy = false
                pingCancel = false
            }
        } }).start()
    }
    /** TCPing only: the real TCP connect time to the server on the
         *  internet. DNS is resolved first, untimed, so the number is
         *  the connect RTT itself (real delay, measured separately
         *  through the outbound, includes TLS/HTTP). Rounded up to
         *  whole ms, never below the elapsed time; any failure is
         *  exactly -1. */
    internal @JvmField val activeTcpPingSockets: MutableSet<java.net.Socket?>? = java.util.concurrent.ConcurrentHashMap.newKeySet()
    /** Resolve and refuse private/loopback results: TCPing is
         *  direct (own package bypasses TUN) and must never probe the
         *  LAN, incl. via DNS rebinding (audit v2.38). */
    internal open fun tcpPing(pr: Profile?): Long {
        return tcpPingMode(pr, false)
    }
    /** Precheck variant: -2 means public-only resolution refused
     *  (private/LAN/rebinding) so the caller must fall back to the
     *  core probe instead of recording a fake -1. */
    internal open fun tcpPingMode(pr: Profile?, precheck: Boolean): Long {
        // Aether edge TCPing: timed TCP connect to the pinned
        // endpoint host on the edge port 443 (public-only,
        // 1000ms), measuring edge reachability, not the tunnel.
        // No pinned host = honest -1/N/A, never a fake value.
        var pingHost: String? = (pr)!!.address
        var pingPort: Int = (pr)!!.port
        if ("aether".equals((pr)!!.protocol)) {
            pingHost = AetherEngine.tcpProbeHost(pr)
            if (pingHost == null) return (-(1)).toLong()
            pingPort = AetherEngine.EDGE_TCP_PORT
        }
        if (((((pingHost == null) || (pingHost)!!.isEmpty()) || (pingPort < 1)) || (pingPort > 65535))) {
            return (-(1)).toLong()
        }
        try {
            // Whole TCPing budget is 1000ms: DNS at most 700ms
            // of it, connect only the remainder (all validated
            // addresses still tried inside that remainder).
            var deadline: Long = System.nanoTime() +
                Health.TCP_PING_TIMEOUT_MS * 1000000L
            var dnsBudget: Long = Math.min(
                Health.TCP_PING_TIMEOUT_MS - 300L,
                (deadline - System.nanoTime()) / 1000000L)
            var ips: MutableList<java.net.InetAddress?>? =
                resolvePublicAllTimed(pingHost, dnsBudget)
            if (ips == null || (ips)!!.isEmpty()) {
                return (if (precheck) (-(2)).toLong() else (-(1)).toLong())
            }
            for (ip in (ips)!!) {
                if (pingCancel) return (-(1)).toLong()
                var remainMs: Long = (deadline - System.nanoTime()) / 1000000L
                if (remainMs <= 0) break
                var socket: java.net.Socket? = java.net.Socket()
                (activeTcpPingSockets)!!.add(socket)
                try {
                    var start: Long = System.nanoTime()
                    (socket)!!.connect(InetSocketAddress(ip, pingPort),
                        remainMs.toInt())
                    return Health.pingMsFromNanos((System.nanoTime() - start))
                } catch (e: Exception) {
                    // try next validated address/family
                } finally {
                    (activeTcpPingSockets)!!.remove(socket)
                    try { (socket)!!.close() } catch (ignored: Exception) { }
                }
            }
            return (-(1)).toLong()
        } catch (e: Exception) {
            return (-(1)).toLong()
        }
    }
    internal open fun updateAllSubscriptions() {
        if (subBusy) {
            toast(getString(R.string.fetching_sub))
            return
        }
        var subs: MutableList<Subscription?>? = (store)!!.loadSubscriptions()
        if ((subs)!!.isEmpty()) {
            promptSubscription()
            return
        }
        subBusy = true
        toast(getString(R.string.fetching_sub))
        Thread({ run __lam102@{
            var ok: Int = 0
            var failed47: Int = 0
            __loop103@ for (sub in (subs)!!) {
                try {
                    SubscriptionFetcher.refresh(this, sub)
                    ok++
                } catch (ignored: Exception) {
                    failed47++
                }
            }
            val done: Int = ok
            val failedCount47: Int = failed47
            val total47: Int = (subs)!!.size
            subBusy = false
            (handler)!!.post(({ run __lam104@{
                if (!(alive())) {
                    return@__lam104
                }
                profiles = (store)!!.loadProfiles()
                selected = null
                __loop105@ for (pr in (profiles)!!) {
                    if (((pr)!!.id)!!.equals((store)!!.getSelectedId())) {
                        selected = pr
                    }
                }
                if ((((selected == null) && !((profiles)!!.isEmpty())) && ((store)!!.getSelectedId())!!.isEmpty())) {
                    selected = (profiles)!!.`get`(0)
                }
                // Partial failure is announced with counts
                // (item 47), never folded into plain success.
                toast((if ((failedCount47 == 0)) getString(R.string.test_done)
                    else getString(R.string.sub_fetch_failed,
                        (done.toString() + "/" + total47.toString()))))
                buildShell()
                if (((done > 0) && (store)!!.getBool("autoTestAfterUpdate", false))) {
                    testAll()
                }
            } })!!)
        } }).start()
    }
    internal open fun updateSubscriptionMore() {
        optionSheet(getString(R.string.update_sub_more), arrayOf(getString(R.string.update_sub), getString(R.string.sub_auto_all_on), getString(R.string.sub_auto_all_off)), -(1), object : java.util.function.IntConsumer { override fun accept(w: Int) { run __lam106@{
            if ((w == 0)) {
                updateAllSubscriptions()
                return@__lam106
            }
            // One atomic batch (audit v2.53), off the UI
            // thread (audit v2.54): updateData rewrites
            // the whole blob and scheduleAll touches
            // alarms; empty list is honest, not "done".
            if (((store)!!.loadSubscriptions())!!.isEmpty()) {
                toast(getString(R.string.servers_no_subscriptions))
                return@__lam106
            }
            Thread({ run __lam107@{
                var okBatch: Boolean = (store)!!.updateData(object : java.util.function.Function<StoreData.Data?, Boolean?> { override fun apply(d: StoreData.Data?): Boolean? { return run __lam108@{
                    __loop109@ for (sub in ((d)!!.subscriptions)!!) {
                        (sub)!!.autoUpdate = (w == 1)
                    }
                    return@__lam108 true
                } } })
                if (okBatch) {
                    try {
                        SubscriptionFetcher.scheduleAll(this@MainActivity)
                    } catch (ignored: Throwable) {
                    }
                }
                (handler)!!.post(({ run __lam110@{
                    if (!(alive())) {
                        return@__lam110
                    }
                    if (!(okBatch)) {
                        toastSaveFailed()
                        return@__lam110
                    }
                    toast(getString(R.string.test_done))
                    buildShell()
                } })!!)
            } }).start()
        } } })
    }
    // ---------- Servers ----------
    internal open fun showServers() {
        if (freePage) {
            showFreeConfigs()
            return
        }
        if (subsPage) {
            showSubscriptionsPage()
            return
        }
        selectedRow = null
        serverGroupMode = (store)!!.getStr("serverGroupMode", "subscription")
        if (serverGroupMode !in listOf("subscription", "protocol", "favorites", "all")
            || ("all".equals(serverGroupMode)
                && !(store)!!.getBool("allGroupTab", false))) {
            serverGroupMode = "subscription"
        }
        serverSort = (store)!!.getStr("serverSort", serverSort)
        if (serverSort !in listOf("ping", "name", "protocol", "manual")) {
            serverSort = "ping"
        }
        var titleRow: LinearLayout? = LinearLayout(this)
        (titleRow)!!.setOrientation(LinearLayout.HORIZONTAL)
        (titleRow)!!.setGravity(Gravity.CENTER_VERTICAL)
        var pageTitle: TextView? = tv(getString(R.string.page_servers_title), 22, (P)!!.text, true)
        (pageTitle)!!.setSingleLine(true)
        (pageTitle)!!.setEllipsize(android.text.TextUtils.TruncateAt.END)
        (pageTitle)!!.setPadding(0, dp(6), 0, dp(6))
        (titleRow)!!.addView(pageTitle, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        var searchBtn: android.widget.ImageView? = iconBtn(R.drawable.ic_search, (P)!!.primaryLight, getString(R.string.servers_search_hint))
        (searchBtn)!!.setContentDescription(getString(R.string.servers_search_hint))
        (searchBtn)!!.setLayoutParams(LinearLayout.LayoutParams(dp(44), dp(44)))
        (searchBtn)!!.setOnClickListener({ v -> serverSearchOpen = !serverSearchOpen; if (!serverSearchOpen) serverQuery = ""; serverSearchRefocus = serverSearchOpen; buildShell() })
        (titleRow)!!.addView(searchBtn)
        var plusBtn: android.widget.ImageView? = iconBtn(R.drawable.ic_plus, (P)!!.primaryLight, getString(R.string.add_menu))
        (plusBtn)!!.setContentDescription(getString(R.string.add_menu))
        (plusBtn)!!.setLayoutParams(LinearLayout.LayoutParams(dp(44), dp(44)))
        (plusBtn)!!.setOnClickListener({ v -> showAddMenu() })
        (titleRow)!!.addView(plusBtn)
        var moreBtn: android.widget.ImageView? = iconBtn(R.drawable.ic_more, (P)!!.primaryLight, getString(R.string.menu_more))
        (moreBtn)!!.setPadding(0, 0, 0, 0)
        (moreBtn)!!.setContentDescription(getString(R.string.menu_more))
        var mlp0: LinearLayout.LayoutParams? = LinearLayout.LayoutParams(dp(44), dp(44))
        (moreBtn)!!.setLayoutParams(mlp0)
        (moreBtn)!!.setOnClickListener({ v -> showServersMenu() })
        (titleRow)!!.addView(moreBtn)
        (content)!!.addView(titleRow)
        var search: EditText? = styledInput(EditText(this))
        (search)!!.setHint(R.string.servers_search_hint)
        (search)!!.setText(serverQuery)
        if (serverSearchRefocus) {
            serverSearchRefocus = false
            (search)!!.post({
                (search)!!.requestFocus()
                (search)!!.setSelection(((search)!!.getText())!!.length)
                val imm = getSystemService(
                    android.content.Context.INPUT_METHOD_SERVICE)
                    as android.view.inputmethod.InputMethodManager?
                imm?.showSoftInput(search,
                    android.view.inputmethod.InputMethodManager.SHOW_IMPLICIT)
            })
        }
        (search)!!.setImeOptions(android.view.inputmethod.EditorInfo.IME_ACTION_SEARCH)
        (search)!!.setOnEditorActionListener({ v, actionId, event -> run __lam111@{
            serverQuery = ((search)!!.getText())!!.toString()
            serverLimit = 50
            buildShell()
            return@__lam111 true
        } })
        // Live search + clear (batch4-3/6).
        var searchRow4 = LinearLayout(this)
        (searchRow4).setOrientation(LinearLayout.HORIZONTAL)
        (searchRow4).addView(search, LinearLayout.LayoutParams(0,
            LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        var clearSearch4 = compactBtn(btn("✕", (P)!!.surface2, (P)!!.primaryLight), 13)
        (clearSearch4)!!.setOnClickListener({ v ->
            serverQuery = ""
            serverLimit = 50
            buildShell()
        })
        (searchRow4).addView(clearSearch4)
        (searchRow4).setVisibility(if (serverSearchOpen || !serverQuery.isNullOrBlank()) View.VISIBLE else View.GONE)
        (content)!!.addView(searchRow4)
        (search)!!.addTextChangedListener(object : android.text.TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
            override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
            override fun afterTextChanged(s: android.text.Editable?) {
                var q4: String = s?.toString() ?: ""
                if (q4.equals(serverQuery)) return
                (handler)!!.postDelayed({
                    if (q4.equals(((search)!!.getText())!!.toString())
                        && !q4.equals(serverQuery)) {
                        serverQuery = q4
                        serverLimit = 50
                        serverSearchRefocus = true
                        buildShell()
                    }
                }, 350L)
            }
        })
        scanBanner = tv("", 14, (P)!!.amber, true)
        (scanBanner)!!.setGravity(Gravity.CENTER)
        (scanBanner)!!.setPadding(0, dp(8), 0, dp(2))
        (scanBanner)!!.setVisibility((if (pingBusy) View.VISIBLE else View.GONE))
        (content)!!.addView(scanBanner)
        scanBar = android.widget.ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal)
        // batch10-12: labelled progress
        (scanBar)!!.setContentDescription(
            getString(R.string.ae_scan_endpoint))
        (scanBar)!!.setIndeterminate(true)
        (scanBar)!!.setVisibility((if (pingBusy) View.VISIBLE else View.GONE))
        (content)!!.addView(scanBar)
        pingCancelBtn = compactBtn(btn(getString(R.string.cancel), (P)!!.surface2, (P)!!.red), 14)
        (pingCancelBtn)!!.setVisibility((if (pingBusy) View.VISIBLE else View.GONE))
        (pingCancelBtn)!!.setOnClickListener({ v -> cancelPingNow() })
        (content)!!.addView(pingCancelBtn)
        if (pingBusy) {
            setScanning(true, scanLabel)
        }
        if ((profiles)!!.isEmpty()) {
            (content)!!.addView(emptyState(R.drawable.ic_nav_servers, R.string.no_station_title, R.string.no_station_body, R.string.add_sub_config, this::promptSubscription))
            return
        }
        var subsEarly4: MutableList<Subscription?>? = (store)!!.loadSubscriptions()
        var titlesEarly4: MutableMap<String?, String?> = HashMap()
        for (s4 in subsEarly4 ?: emptyList()) {
            if (s4 != null) titlesEarly4[s4.id] = s4.displayTitle()
        }
        var sorted: MutableList<Profile?>? = Organize.sortProfiles(
            Organize.searchProfiles(profiles, serverQuery, titlesEarly4), serverSort)
        if ((sorted)!!.isEmpty()) {
            (content)!!.addView(emptyState(R.drawable.ic_nav_servers, R.string.servers_no_match, R.string.servers_list_desc, 0, null))
            return
        }
        // Grouped config list (PattNG pattern): one group per
        // subscription, then Default for manual configs, each with a
        // counter; sort order is kept inside each group.
        var subs: MutableList<Subscription?>? = subsEarly4
        var subTitles: MutableMap<String?, String?>? = java.util.HashMap<String?, String?>()
        __loop122@ for (subItem in (subs)!!) {
            (subTitles)!!.put((subItem)!!.id, (subItem)!!.displayTitle())
        }
        var favIds: MutableSet<String?>? = favoriteIds()
        var subIds: MutableList<String?>? = ArrayList<String?>()
        __loop123@ for (subItem in (subs)!!) {
            (subIds)!!.add((subItem)!!.id)
        }
        var groups: MutableMap<String?, MutableList<Profile?>?>? = (if ("all".equals(serverGroupMode)) java.util.Collections.singletonMap("", sorted) else Organize.groupProfiles(sorted, serverGroupMode, favIds, subIds))
        var tabsScroll = android.widget.HorizontalScrollView(this)
        (tabsScroll).setHorizontalScrollBarEnabled(false)
        var tabsRow: LinearLayout? = LinearLayout(this)
        (tabsRow)!!.setOrientation(LinearLayout.HORIZONTAL)
        if (("all".equals(selectedSubGroup) && !(store)!!.getBool("allGroupTab", false))
                || (selectedSubGroup != null && !"all".equals(selectedSubGroup) && !(groups)!!.containsKey(selectedSubGroup))) {
            selectedSubGroup = null
        }
        if (selectedSubGroup == null && (groups)!!.isNotEmpty()) {
            selectedSubGroup = ((groups)!!.keys)!!.first()
        }
        var allActive: Boolean = "all".equals(selectedSubGroup)
        var allBtn: Button? = compactBtn(btn(getString(R.string.group_all) + "  " + fmtNum(((sorted)!!.size).toLong()), if (allActive) (P)!!.primary else (P)!!.surface2, if (allActive) (P)!!.onPrimary else (P)!!.primaryLight), 13)
        (allBtn)!!.setOnClickListener({ v -> selectedSubGroup = "all"; serverLimit = 50; buildShell() })
        var allLp: LinearLayout.LayoutParams? = LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, dp(40))
        (allLp)!!.setMargins(dp(3), dp(6), dp(3), dp(6))
        (allBtn)!!.setLayoutParams(allLp)
        if ((store)!!.getBool("allGroupTab", false)) (tabsRow)!!.addView(allBtn)
        for (ge in (groups)!!.entries) {
            var gtitle: String? = if (((ge)!!.key)!!.isEmpty()) getString(R.string.group_default) else (subTitles)!!.getOrDefault((ge)!!.key, getString(R.string.group_subscription))
            var gkey: String? = (ge)!!.key
            var gactive: Boolean = selectedSubGroup != null && selectedSubGroup.equals(gkey)
            var gbtn: Button? = compactBtn(btn(gtitle + "  " + fmtNum((((ge)!!.value)!!.size).toLong()), if (gactive) (P)!!.primary else (P)!!.surface2, if (gactive) (P)!!.onPrimary else (P)!!.primaryLight), 13)
            (gbtn)!!.setOnClickListener({ v -> selectedSubGroup = gkey; serverLimit = 50; buildShell() })
            var glp2: LinearLayout.LayoutParams? = LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, dp(40))
            (glp2)!!.setMargins(dp(3), dp(6), dp(3), dp(6))
            (gbtn)!!.setLayoutParams(glp2)
            (tabsRow)!!.addView(gbtn)
        }
        (tabsScroll).addView(tabsRow)
        (content)!!.addView(tabsScroll)
        if (selectedSubGroup != null && !"all".equals(selectedSubGroup) && (groups)!!.containsKey(selectedSubGroup)) {
            groups = java.util.Collections.singletonMap(selectedSubGroup, (groups)!![selectedSubGroup])
        }
        var shown: Int = 0
        // Hoisted once per render (batch4-12), pruned to
        // groups that still exist (batch4-9).
        var collapsedSet4: MutableSet<String?> = java.util.HashSet<String?>(
            java.util.Arrays.asList(*(java.util.regex.Pattern.compile("\n")
                .split(((store)!!.getStr("collapsedGroups", ""))!!))!!))
        var liveKeys4: MutableSet<String?> = HashSet()
        for (e4 in (groups)!!.entries) {
            liveKeys4.add(serverGroupMode + ":"
                + ((e4)!!.key ?: "").replace("\n", " "))
        }
        var pruned4 = collapsedSet4.filter {
            it.isNullOrEmpty() || liveKeys4.contains(it)
                || !(it)!!.startsWith(serverGroupMode + ":")
        }.toMutableSet()
        if (pruned4.size != collapsedSet4.size) {
            collapsedSet4 = pruned4
            (store)!!.setStr("collapsedGroups", joinStr("\n", collapsedSet4))
        }
        // batch9-3: large/foldable auto two-column
        var twoCol4: Boolean = (store)!!.getBool("twoColumn", false) || (try { getResources().getConfiguration().smallestScreenWidthDp >= 600 } catch (ignored: Throwable) { false })
        __loop124@ for (e in ((groups)!!.entries)!!) {
            if ((((e)!!.value)!!.isEmpty() || (shown >= serverLimit))) {
                continue@__loop124
            }
            var title: String? = (if ("__fav".equals((e)!!.key)) getString(R.string.group_favorites) else (if ("protocol".equals(serverGroupMode)) (e)!!.key else (if (((e)!!.key)!!.isEmpty()) getString(R.string.group_default) else (subTitles)!!.getOrDefault((e)!!.key, getString(R.string.group_subscription)))))
            var headerRow: LinearLayout? = LinearLayout(this)
            (headerRow)!!.setOrientation(LinearLayout.HORIZONTAL)
            (headerRow)!!.setGravity(Gravity.CENTER_VERTICAL)
            (headerRow)!!.setBackground(rounded((P)!!.surface2, (P)!!.border, 14))
            (headerRow)!!.setPadding(dp(14), dp(8), dp(14), dp(8))
            var hlp: LinearLayout.LayoutParams? = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT)
            (hlp)!!.setMargins(0, dp(14), 0, dp(4))
            (headerRow)!!.setLayoutParams(hlp)
            var groupTitle: TextView? = tv(title, 15, (P)!!.primaryLight, true)
            (groupTitle)!!.setSingleLine(true)
            (groupTitle)!!.setEllipsize(android.text.TextUtils.TruncateAt.END)
            (headerRow)!!.addView(groupTitle, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
            (headerRow)!!.addView(chip(fmtNum((((e)!!.value)!!.size).toLong()), (P)!!.primary, (P)!!.onPrimary))
            // Collapsible group: header tap opens/closes, state is
            // persisted per group mode + key, counter always stays.
            var collapseKey: String? = ((serverGroupMode + ":")
                + ((e)!!.key ?: "").replace("\n", " "))
            var collapsed: MutableSet<String?>? = collapsedSet4
            // Search results are never hidden by collapse
            // (batch4-5).
            var isCollapsed: Boolean = serverQuery.isNullOrBlank()
                && (collapsed)!!.contains((collapseKey)!!)
            var chevron: TextView? = tv((if (isCollapsed) "⌄" else "⌃"), 16, (P)!!.muted, true)
            (chevron)!!.setPadding(dp(8), 0, 0, 0)
            (headerRow)!!.addView(chevron)
            (content)!!.addView(headerRow)
            var groupBody: LinearLayout? = LinearLayout(this)
            (groupBody)!!.setOrientation(LinearLayout.VERTICAL)
            (groupBody)!!.setVisibility((if (isCollapsed) View.GONE else View.VISIBLE))
            (content)!!.addView(groupBody)
            (headerRow)!!.setOnClickListener({ v -> run __lam125@{
                if (isCollapsed) {
                    // Rows were never built (audit v2.58 ANR):
                    // expanding rebuilds the page with them.
                    var now2: MutableSet<String?>? = java.util.HashSet<String?>(java.util.Arrays.asList(*(java.util.regex.Pattern.compile("\n").split(((store)!!.getStr("collapsedGroups", ""))!!))!!))
                    (now2)!!.remove(collapseKey)
                    (store)!!.setStr("collapsedGroups", joinStr("\n", now2))
                    buildShell()
                    return@__lam125
                }
                var show: Boolean = ((groupBody)!!.getVisibility() != View.VISIBLE)
                (groupBody)!!.setVisibility((if (show) View.VISIBLE else View.GONE))
                (chevron)!!.setText((if (show) "⌃" else "⌄"))
                if ((show && (animatorScale() > 0f))) {
                    (groupBody)!!.setAlpha(0f)
                    (groupBody)!!.setTranslationY((-(dp(6))).toFloat())
                    (((((groupBody)!!.animate())!!.alpha(1f))!!.translationY(0f))!!.setDuration(dur((180).toLong())))!!.start()
                }
                var now: MutableSet<String?>? = java.util.HashSet<String?>(java.util.Arrays.asList(*(java.util.regex.Pattern.compile("\n").split(((store)!!.getStr("collapsedGroups", ""))!!))!!))
                (now)!!.remove("")
                if (show) {
                    (now)!!.remove(collapseKey)
                } else {
                    (now)!!.add(collapseKey)
                }
                (store)!!.setStr("collapsedGroups", joinStr("\n", now))
            } })
            var twoCol: Boolean = twoCol4
            var pairRow: LinearLayout? = null
            __loop126@ for (p in ((e)!!.value)!!) {
                // Collapsed: build no rows at all (audit v2.58:
                // thousands of invisible Views froze Servers).
                if (isCollapsed) {
                    break@__loop126
                }
                if ((shown >= serverLimit)) {
                    break@__loop126
                }
                shown++
                var rowView: View? = configRow(p)
                if (!(twoCol)) {
                    (groupBody)!!.addView(rowView)
                    continue@__loop126
                }
                if ((pairRow == null)) {
                    pairRow = LinearLayout(this)
                    (pairRow)!!.setOrientation(LinearLayout.HORIZONTAL)
                    (groupBody)!!.addView(pairRow)
                }
                var pairLp: LinearLayout.LayoutParams? = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                (pairLp)!!.setMargins(dp(3), dp(3), dp(3), dp(3))
                (rowView)!!.setLayoutParams(pairLp)
                (pairRow)!!.addView(rowView)
                if (((pairRow)!!.getChildCount() == 2)) {
                    pairRow = null
                }
            }
            if (((pairRow != null) && ((pairRow)!!.getChildCount() == 1))) {
                // Odd last config keeps half width (true two-column).
                var spacer: View? = View(this)
                (spacer)!!.setLayoutParams(LinearLayout.LayoutParams(0, 1, 1f))
                (pairRow)!!.addView(spacer)
            }
        }
        if (((sorted)!!.size > serverLimit)) {
            var more: Button? = btn(getString(R.string.servers_show_more, fmtNum((Math.min(serverLimit, (sorted)!!.size)).toLong()), fmtNum(((sorted)!!.size).toLong())), (P)!!.surface2, (P)!!.primaryLight)
            (more)!!.setOnClickListener({ v -> run __lam127@{
                serverLimit = Math.min(500, serverLimit + 50)
                buildShell()
            } })
            (content)!!.addView(more)
        }
    }
    // ---------- Free configs + MITM/Serverless (Servers) ----------
    /** Long card text: one line by default, tap to expand/collapse. */
    internal open fun collapsibleText(t: TextView?): TextView? {
        // batch10-9: 48dp touch target
        (t)!!.setMinimumHeight(dp(48))
        (t)!!.setGravity(Gravity.CENTER_VERTICAL)
        (t)!!.setMaxLines(1)
        (t)!!.setEllipsize(android.text.TextUtils.TruncateAt.END)
        (t)!!.setOnClickListener({ v -> (t)!!.setMaxLines((if (((t)!!.getMaxLines() == 1)) 10 else 1)) })
        return t
    }
    internal open fun smallCardBtn(b: Button?): Button? {
        compactBtn(b, 12)
        (b)!!.setMinHeight(dp(48)) // batch2-7: 48dp touch target
        (b)!!.setPadding(dp(6), dp(4), dp(6), dp(4))
        return b
    }
    /** Collapsible section card (owner): normally only the name
         *  with an info mark; tapping opens description + options. */
    internal open fun collapsibleCard(title: String?, expanded: Boolean, onToggle: java.util.function.Consumer<Boolean?>?, body: LinearLayout?): LinearLayout? {
        var c: LinearLayout? = card()
        (c)!!.setPadding(dp(12), dp(8), dp(12), dp(8))
        var clp: LinearLayout.LayoutParams? = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT)
        (clp)!!.setMargins(0, dp(3), 0, dp(3))
        (c)!!.setLayoutParams(clp)
        var head: LinearLayout? = LinearLayout(this)
        (head)!!.setOrientation(LinearLayout.HORIZONTAL)
        (head)!!.setGravity(Gravity.CENTER_VERTICAL)
        (head)!!.setMinimumHeight(dp(44))
        // One accessible control (qa v3.04): children are
        // decorative for accessibility, header announces title.
        (head)!!.setContentDescription(title + (if (expanded) ", expanded" else ", collapsed")) // batch2-6c: TalkBack state follows toggle
        (head)!!.setImportantForAccessibility(
            View.IMPORTANT_FOR_ACCESSIBILITY_YES)
        var name: TextView? = tv(title, 15, (P)!!.text, true)
        (name)!!.setSingleLine(true)
        (name)!!.setEllipsize(android.text.TextUtils.TruncateAt.END)
        (head)!!.addView(name, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        var chevron: TextView? = tv((if (expanded) "⌃" else "⌄"), 16, (P)!!.muted, true)
        (chevron)!!.setPadding(dp(4), 0, 0, 0)
        (name)!!.setImportantForAccessibility(
            View.IMPORTANT_FOR_ACCESSIBILITY_NO)
        (chevron)!!.setImportantForAccessibility(
            View.IMPORTANT_FOR_ACCESSIBILITY_NO)
        (head)!!.addView(chevron)
        (body)!!.setVisibility((if (expanded) View.VISIBLE else View.GONE))
        (head)!!.setOnClickListener({ v -> run __lam128@{
            var show: Boolean = ((body)!!.getVisibility() != View.VISIBLE)
            (body)!!.setVisibility((if (show) View.VISIBLE else View.GONE))
            (chevron)!!.setText((if (show) "⌃" else "⌄"))
            (head)!!.setContentDescription(title + (if (show) ", expanded" else ", collapsed")) // batch2-6c: TalkBack state follows toggle
            (onToggle)!!.accept(show)
            if ((show && (animatorScale() > 0f))) {
                (body)!!.setAlpha(0f)
                ((((body)!!.animate())!!.alpha(1f))!!.setDuration(dur((180).toLong())))!!.start()
            }
        } })
        (c)!!.addView(head)
        (c)!!.addView(body)
        return c
    }
    internal open fun addFreeSectionCard() {
        var c: LinearLayout? = LinearLayout(this)
        (c)!!.setOrientation(LinearLayout.VERTICAL)
        var d: StoreData.Data? = (store)!!.loadData()
        (c)!!.addView(tv(getString(R.string.free_warning), 12, (P)!!.amber, false))
        var count: TextView? = tv((if (((d)!!.freeProfiles)!!.isEmpty()) getString(R.string.free_never) else ((java.lang.String.valueOf(getString(R.string.free_count, fmtNum((((d)!!.freeProfiles)!!.size).toLong()))) + " · ") + ((if (((d)!!.freeUpdatedAt > (0).toLong())) getString(R.string.free_updated, fmtDate((d)!!.freeUpdatedAt)) else getString(R.string.free_never))))), 12, (P)!!.teal, false)
        (count)!!.setSingleLine(true)
        (count)!!.setEllipsize(android.text.TextUtils.TruncateAt.END)
        (c)!!.addView(count)
        if (!(((d)!!.freeLastError)!!.isEmpty())) {
            (c)!!.addView(collapsibleText(tv((d)!!.freeLastError, 11, (P)!!.red, false)))
        }
        var row: LinearLayout? = LinearLayout(this)
        (row)!!.setOrientation(LinearLayout.HORIZONTAL)
        var `open`: Button? = smallCardBtn(btn(getString(R.string.free_open), (P)!!.primary, (P)!!.onPrimary))
        (`open`)!!.setOnClickListener({ v -> run __lam129@{
            freePage = true
            buildShell()
        } })
        var lp1: LinearLayout.LayoutParams? = LinearLayout.LayoutParams(0, dp(38), 1f)
        (lp1)!!.setMargins(dp(2), dp(5), dp(2), dp(1))
        (`open`)!!.setLayoutParams(lp1)
        (row)!!.addView(`open`)
        var refresh: Button? = smallCardBtn(btn(getString(R.string.free_refresh), (P)!!.surface2, (P)!!.primaryLight))
        (refresh)!!.setOnClickListener({ v -> refreshFree() })
        var lp2: LinearLayout.LayoutParams? = LinearLayout.LayoutParams(0, dp(38), 1f)
        (lp2)!!.setMargins(dp(2), dp(5), dp(2), dp(1))
        (refresh)!!.setLayoutParams(lp2)
        (row)!!.addView(refresh)
        (c)!!.addView(row)
        (content)!!.addView(collapsibleCard(getString(R.string.free_section), freeExpanded, object : java.util.function.Consumer<Boolean?> { override fun accept(show: Boolean?) { (run { freeExpanded = ((show)!!)!!; freeExpanded }) } }, c))
    }
    /** Official patterniha MITM / Serverless subscription card. */
    internal open fun officialSubCard(mitm: Boolean): LinearLayout? {
        var c: LinearLayout? = LinearLayout(this)
        (c)!!.setOrientation(LinearLayout.VERTICAL)
        (c)!!.addView(tv(getString((if (mitm) R.string.mitm_desc else R.string.serverless_desc)), 12, (P)!!.muted, false))
        if (mitm) {
            var pairStatus: String = MitmCertStore.status(getFilesDir(), System.currentTimeMillis())
            var hasCert: Boolean = "ok".equals(pairStatus)
            var cert: TextView? = tv(getString((if (hasCert) R.string.mitm_cert_exists else if ("legacy-key-migration-required".equals(pairStatus)) R.string.mitm_cert_migrate_required else R.string.mitm_cert_missing)), 12, (if (hasCert) (P)!!.teal else (P)!!.amber), false)
            (cert)!!.setSingleLine(true)
            (cert)!!.setEllipsize(android.text.TextUtils.TruncateAt.END)
            (c)!!.addView(cert)
        }
        var add: Button? = smallCardBtn(btn(getString((if (mitm) R.string.mitm_add else R.string.serverless_add)), (P)!!.surface2, (P)!!.primaryLight))
        (add)!!.setOnClickListener({ v -> addOfficialSubscription(mitm) })
        var alp: LinearLayout.LayoutParams? = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(44))
        (alp)!!.setMargins(0, dp(5), 0, dp(1))
        (add)!!.setLayoutParams(alp)
        (c)!!.addView(add)
        return collapsibleCard(getString((if (mitm) R.string.mitm_title else R.string.serverless_title)), (if (mitm) mitmExpanded else serverlessExpanded), object : java.util.function.Consumer<Boolean?> { override fun accept(show: Boolean?) { run __lam130@{
            if (mitm) {
                mitmExpanded = ((show)!!)!!
            } else {
                serverlessExpanded = ((show)!!)!!
            }
        } } }, c)
    }
    internal open fun addOfficialSubscription(mitm: Boolean) {
        if (subBusy) {
            toast(getString(R.string.fetching_sub))
            return
        }
        var url: String? = (if (mitm) "https://raw.githubusercontent.com/patterniha/MITM-DomainFronting/refs/heads/main/Subscription/MITM-DomainFronting.json#Patterniha-M" else "https://raw.githubusercontent.com/patterniha/Serverless-for-Iran/refs/heads/main/Subscription/Serverless-for-Iran.json#Patterniha-S")
        subBusy = true
        toast(getString(R.string.fetching_sub))
        Thread({ run __lam131@{
            try {
                var sub: Subscription? = Subscription.resolveForAdd((store)!!.loadSubscriptions(), url)
                if ((((sub)!!.title == null) || ((sub)!!.title)!!.isEmpty())) {
                    (sub)!!.title = (if (mitm) "MITM-DomainFronting" else "Serverless-for-Iran")
                }
                // Refresh merge requires the record to exist;
                // a brand-new subscription must be stored first
                // or it always fails as "deleted" (v2.35).
                var known: Boolean = false
                __loop132@ for (e in ((store)!!.loadSubscriptions())!!) {
                    if (((e)!!.id)!!.equals((sub)!!.id)) {
                        known = true
                    }
                }
                if ((!(known) && !((store)!!.upsertSubscription(sub)))) {
                    throw Exception("subscription save failed")
                }
                var merged: Subscription.MergeResult? = SubscriptionFetcher.refresh(this, sub)
                subBusy = false
                (handler)!!.post(({ run __lam133@{
                    if (!(alive())) {
                        return@__lam133
                    }
                    profiles = (store)!!.loadProfiles()
                    __loop134@ for (pr in (profiles)!!) {
                        if (((pr)!!.id)!!.equals((store)!!.getSelectedId())) {
                            selected = pr
                        }
                    }
                    toast(getString(R.string.official_sub_added, fmtNum((((merged)!!.added + (merged)!!.kept)).toLong())))
                    buildShell()
                } })!!)
            } catch (e: Exception) {
                subBusy = false
                (handler)!!.post(({ run __lam135@{
                    if (alive()) {
                        toast(getString(R.string.sub_fetch_failed, java.lang.String.valueOf((e)!!.message)))
                    }
                } })!!)
            }
        } }).start()
    }
    internal open fun refreshFree() {
        if (freeBusy) {
            toast(getString(R.string.free_refreshing))
            return
        }
        freeBusy = true
        toast(getString(R.string.free_refreshing))
        Thread({ run __lam136@{
            try {
                FreeConfigFetcher.refresh(this)
                freePingCache = null
                // pings cleared by refresh
                freeBusy = false
                (handler)!!.post(({ run __lam137@{
                    if (alive()) {
                        buildShell()
                    }
                } })!!)
            } catch (e: Exception) {
                freeBusy = false
                (handler)!!.post(({ run __lam138@{
                    if (!(alive())) {
                        return@__lam138
                    }
                    toast(getString(R.string.free_refresh_failed, java.lang.String.valueOf((e)!!.message)))
                    buildShell()
                } })!!)
            }
        } }).start()
    }
    internal open fun showSubscriptionsPage() {
        pageHeader(R.string.servers_subscriptions_section)
        var back: Button? = compactBtn(btn(getString(R.string.free_back), (P)!!.surface2, (P)!!.primaryLight), 13)
        (back)!!.setOnClickListener({ v -> run __lam139@{
            subsPage = false
            buildShell()
        } })
        (content)!!.addView(back)
        var add: Button? = compactBtn(btn(getString(R.string.add_update_sub), (P)!!.primary, (P)!!.onPrimary), 14)
        (add)!!.setOnClickListener({ v -> promptSubscription() })
        (content)!!.addView(add)
        var subs: MutableList<Subscription?>? = (store)!!.loadSubscriptions()
        if ((subs)!!.isEmpty()) {
            (content)!!.addView(tv(getString(R.string.servers_no_subscriptions), 14, (P)!!.muted, false))
        }
        __loop140@ for (subItem in (subs)!!) {
            (content)!!.addView(subscriptionCard(subItem))
        }
    }
    // MITM/Serverless cards sit beside Free on the Servers
    // tab (owner), not duplicated here.
    internal open fun showFreeConfigs() {
        pageHeader(R.string.free_title)
        var back: Button? = compactBtn(btn(getString(R.string.free_back), (P)!!.surface2, (P)!!.primaryLight), 13)
        (back)!!.setOnClickListener({ v -> run __lam141@{
            freePage = false
            buildShell()
        } })
        (content)!!.addView(back)
        var warn: LinearLayout? = card()
        (warn)!!.setBackground(rounded((P)!!.surface, (P)!!.amber, 20))
        (warn)!!.addView(tv(getString(R.string.free_warning), 13, (P)!!.amber, false))
        (warn)!!.addView(tv(getString(R.string.free_auto_note), 13, (P)!!.muted, false))
        var d: StoreData.Data? = (store)!!.loadData()
        (warn)!!.addView(tv((if (((d)!!.freeUpdatedAt > (0).toLong())) getString(R.string.free_updated, fmtDate((d)!!.freeUpdatedAt)) else getString(R.string.free_never)), 13, (P)!!.teal, false))
        if (!(((d)!!.freeLastError)!!.isEmpty())) {
            (warn)!!.addView(tv((d)!!.freeLastError, 12, (P)!!.red, false))
        }
        (content)!!.addView(warn)
        // Source picker: verified sources only, user enables/disables.
        sectionHeader(R.string.free_sources)
        var enabled: MutableList<FreeConfigs.Source?>? = FreeConfigs.enabledSources((store)!!.getStr("freeSources", ""))
        __loop142@ for (src in (FreeConfigs.SOURCES)!!) {
            var row: LinearLayout? = LinearLayout(this)
            (row)!!.setOrientation(LinearLayout.HORIZONTAL)
            (row)!!.setGravity(Gravity.CENTER_VERTICAL)
            (row)!!.setPadding(dp(6), dp(4), dp(6), dp(4))
            var label: TextView? = tv(getString(R.string.free_source_line, (src)!!.name, (src)!!.license, (src)!!.updateNote), 13, (P)!!.text, false)
            (label)!!.setTextDirection(View.TEXT_DIRECTION_FIRST_STRONG)
            (row)!!.addView(label, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
            var sw: Switch? = Switch(this)
            tintSwitch(sw)
            (sw)!!.setChecked((enabled)!!.contains((src)!!))
            (sw)!!.setContentDescription((src)!!.name)
            (sw)!!.setOnCheckedChangeListener({ b, checked -> run __lam143@{
                var now: MutableList<FreeConfigs.Source?>? = ArrayList<FreeConfigs.Source?>(FreeConfigs.enabledSources((store)!!.getStr("freeSources", "")))
                if ((checked && !((now)!!.contains((src)!!)))) {
                    (now)!!.add(src)
                }
                if (!(checked)) {
                    (now)!!.remove(src)
                }
                (store)!!.setStr("freeSources", FreeConfigs.enabledCsv(now))
                refreshFree()
            } })
            (row)!!.addView(sw)
            (content)!!.addView(row)
        }
        var search: EditText? = styledInput(EditText(this))
        (search)!!.setHint(R.string.free_search_hint)
        (search)!!.setText(freeQuery)
        (search)!!.setImeOptions(android.view.inputmethod.EditorInfo.IME_ACTION_SEARCH)
        (search)!!.setOnEditorActionListener({ v, actionId, event -> run __lam144@{
            freeQuery = ((search)!!.getText())!!.toString()
            freeLimit = 50
            buildShell()
            return@__lam144 true
        } })
        (content)!!.addView(search)
        (content)!!.addView(tv(getString(R.string.free_select_hint), 12, (P)!!.muted, false))
        var actions: LinearLayout? = LinearLayout(this)
        (actions)!!.setOrientation(LinearLayout.VERTICAL)
        var btns: Array<Button?>? = arrayOfNulls<Button>(4)
        (btns)!![0] = compactBtn(btn(getString(R.string.free_refresh), (P)!!.surface2, (P)!!.primaryLight), 13)
        ((btns)!![0])!!.setOnClickListener({ v -> refreshFree() })
        (btns)!![1] = compactBtn(btn(getString(R.string.test_tcping), (P)!!.surface2, (P)!!.teal), 13)
        ((btns)!![1])!!.setOnClickListener({ v -> testFree(true) })
        (btns)!![2] = compactBtn(btn(getString(R.string.test_real_delay), (P)!!.surface2, (P)!!.teal), 13)
        ((btns)!![2])!!.setOnClickListener({ v -> testFree(false) })
        (btns)!![3] = compactBtn(btn(getString(R.string.free_add_all), (P)!!.surface2, (P)!!.primaryLight), 13)
        ((btns)!![3])!!.setOnClickListener({ v -> run __lam145@{
            var all: MutableList<Profile?>? = (store)!!.loadFreeProfiles()
            var safe: MutableList<Profile?>? = ArrayList<Profile?>()
            var skipped: Int = 0
            __loop146@ for (p in (all)!!) {
                if (((p)!!.isConnectable() && !((p)!!.isUnsafe()))) {
                    (safe)!!.add(p)
                } else {
                    skipped++
                }
            }
            confirmSheet(getString(R.string.free_add_all), getString(R.string.free_add_all_confirm, fmtNum(((safe)!!.size).toLong()), fmtNum((skipped).toLong())), getString(R.string.free_add_all), object : Runnable { override fun run() { addFree(safe) } })
        } })
        var r____loop147: Int = 0
        __loop147@ while ((r____loop147 < 2)) {
            var row: LinearLayout? = LinearLayout(this)
            (row)!!.setOrientation(LinearLayout.HORIZONTAL)
            var col____loop148: Int = 0
            __loop148@ while ((col____loop148 < 2)) {
                var b: Button? = (btns)!![((r____loop147 * 2) + col____loop148)]
                var lp: LinearLayout.LayoutParams? = LinearLayout.LayoutParams(0, dp(44), 1f)
                (lp)!!.setMargins(dp(3), dp(3), dp(3), dp(3))
                (b)!!.setLayoutParams(lp)
                (row)!!.addView(b)
                col____loop148++
            }
            (actions)!!.addView(row)
            r____loop147++
        }
        (content)!!.addView(actions)
        if (pingBusy) {
            var cancelPing: Button? = btn(getString(R.string.cancel), (P)!!.surface2, (P)!!.red)
            (cancelPing)!!.setOnClickListener({ v -> cancelPingNow() })
            (content)!!.addView(cancelPing)
        }
        var addSel: Button? = btn(getString(R.string.free_add_selected, fmtNum(((freeSelected)!!.size).toLong())), (P)!!.primary, (P)!!.onPrimary)
        (addSel)!!.setOnClickListener({ v -> run __lam149@{
            var chosen: MutableList<Profile?>? = ArrayList<Profile?>()
            __loop150@ for (p in ((store)!!.loadFreeProfiles())!!) {
                if ((freeSelected)!!.contains(((p)!!.id)!!)) {
                    (chosen)!!.add(p)
                }
            }
            if ((chosen)!!.isEmpty()) {
                toast(getString(R.string.free_none_selected))
                return@__lam149
            }
            addFree(chosen)
        } })
        (content)!!.addView(addSel)
        scanBanner = tv("", 14, (P)!!.amber, true)
        (scanBanner)!!.setGravity(Gravity.CENTER)
        (scanBanner)!!.setVisibility((if (pingBusy) View.VISIBLE else View.GONE))
        (content)!!.addView(scanBanner)
        scanBar = android.widget.ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal)
        // batch10-12: labelled progress
        (scanBar)!!.setContentDescription(
            getString(R.string.ae_scan_endpoint))
        (scanBar)!!.setIndeterminate(true)
        (scanBar)!!.setVisibility((if (pingBusy) View.VISIBLE else View.GONE))
        (content)!!.addView(scanBar)
        if (pingBusy) {
            setScanning(true, scanLabel)
        }
        var free: MutableList<Profile?>? = Organize.sortProfiles(Organize.searchProfiles((store)!!.loadFreeProfiles(), freeQuery), "ping")
        if ((free)!!.isEmpty()) {
            (content)!!.addView(emptyState(R.drawable.ic_nav_servers, R.string.free_empty, R.string.free_auto_note, R.string.free_refresh, this::refreshFree))
            return
        }
        var already: MutableSet<String?>? = FreeConfigs.alreadyAddedIds(profiles)
        var shown: Int = 0
        __loop151@ for (p in (free)!!) {
            if ((shown++ >= freeLimit)) {
                break@__loop151
            }
            (content)!!.addView(freeRow(p, (already)!!.contains(((p)!!.id)!!)))
        }
        if (((free)!!.size > freeLimit)) {
            var more: Button? = btn(getString(R.string.servers_show_more, fmtNum((Math.min(freeLimit, (free)!!.size)).toLong()), fmtNum(((free)!!.size).toLong())), (P)!!.surface2, (P)!!.primaryLight)
            (more)!!.setOnClickListener({ v -> run __lam152@{
                freeLimit = (freeLimit + 50)
                buildShell()
            } })
            (content)!!.addView(more)
        }
    }
    internal open fun freeRow(p: Profile?, alreadyAdded: Boolean): LinearLayout? {
        var c: LinearLayout? = card()
        (c)!!.setPadding(dp(12), dp(9), dp(12), dp(9))
        var clp: LinearLayout.LayoutParams? = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT)
        (clp)!!.setMargins(0, dp(4), 0, dp(4))
        (c)!!.setLayoutParams(clp)
        var sel: Boolean = (freeSelected)!!.contains(((p)!!.id)!!)
        (c)!!.setBackground(rounded((if (sel) (P)!!.surface2 else (P)!!.surface), (if (sel) (P)!!.primary else (P)!!.border), 20))
        var top: LinearLayout? = LinearLayout(this)
        (top)!!.setOrientation(LinearLayout.HORIZONTAL)
        (top)!!.setGravity(Gravity.CENTER_VERTICAL)
        var check: CheckBox? = CheckBox(this)
        (check)!!.setChecked(sel)
        (check)!!.setContentDescription((p)!!.name)
        (check)!!.setOnCheckedChangeListener({ b, checked -> run __lam153@{
            if (checked) {
                (freeSelected)!!.add((p)!!.id)
            } else {
                (freeSelected)!!.remove((p)!!.id)
            }
            buildShell()
        } })
        (top)!!.addView(check)
        var name: TextView? = tv((p)!!.name, 15, (P)!!.text, true)
        (name)!!.setSingleLine(true)
        (name)!!.setEllipsize(android.text.TextUtils.TruncateAt.END)
        (top)!!.addView(name, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        (c)!!.addView(top)
        var chips: LinearLayout? = LinearLayout(this)
        (chips)!!.setOrientation(LinearLayout.HORIZONTAL)
        (chips)!!.setGravity(Gravity.CENTER_VERTICAL)
        (chips)!!.setPadding(0, dp(4), 0, 0)
        (chips)!!.addView(chip((p)!!.badge(), (P)!!.amber, (if (darkMode) Color.BLACK else Color.WHITE)))
        (chips)!!.addView(lastPingChip(p))
        (chips)!!.addView(chip(FreeConfigs.sourceNameForLabel((p)!!.subscription), (P)!!.surface2, (P)!!.primaryLight))
        (c)!!.addView(chips)
        var also: String? = (p)!!.`param`("freeAlsoIn")
        if (!((also)!!.isEmpty())) {
            (c)!!.addView(tv(getString(R.string.free_also_in, also), 12, (P)!!.muted, false))
        }
        var addr: TextView? = tv((((p)!!.address + ":") + (p)!!.port), 12, (P)!!.muted, false)
        (addr)!!.setSingleLine(true)
        (addr)!!.setEllipsize(android.text.TextUtils.TruncateAt.MIDDLE)
        (addr)!!.setTextDirection(View.TEXT_DIRECTION_LTR)
        (addr)!!.setGravity(Gravity.START)
        (addr)!!.setTypeface(Typeface.MONOSPACE)
        (c)!!.addView(addr)
        if (alreadyAdded) {
            (c)!!.addView(tv(getString(R.string.free_already), 12, (P)!!.teal, false))
        }
        if ((p)!!.isUnsafe()) {
            (c)!!.addView(tv(getString(R.string.unsafe_badge, joinStr(",", (p)!!.unsafeReasons())), 12, (P)!!.amber, false))
        }
        ripple(c, 20)
        pressFeedback(c)
        (c)!!.setOnClickListener({ v -> run __lam154@{
            if (!((freeSelected)!!.remove((p)!!.id))) {
                (freeSelected)!!.add((p)!!.id)
            }
            buildShell()
        } })
        return c
    }
    /** Add user-chosen free configs to the main list (dedupe). */
    internal open fun addFree(chosen: MutableList<Profile?>?) {
        if ((chosen)!!.isEmpty()) {
            toast(getString(R.string.free_none_selected))
            return
        }
        // Atomic on fresh data: a delete/refresh/edit landing
        // between load and save is never overwritten.
        var box: Array<FreeConfigs.AddResult?>? = arrayOfNulls<FreeConfigs.AddResult>(1)
        var ok: Boolean = (store)!!.updateData(object : java.util.function.Function<StoreData.Data?, Boolean?> { override fun apply(d: StoreData.Data?): Boolean? { return run __lam155@{
            (box)!![0] = FreeConfigs.addChosen((d)!!.profiles, chosen)
            if ((((store)!!.getSelectedId())!!.isEmpty() && !(((d)!!.profiles)!!.isEmpty()))) {
                (d)!!.selectedId = (((d)!!.profiles)!!.`get`(0))!!.id
                (store)!!.setSelectedId((d)!!.selectedId)
            }
            return@__lam155 true
        } } })
        if ((!(ok) || ((box)!![0] == null))) {
            toastSaveFailed()
            return
        }
        var r: FreeConfigs.AddResult? = (box)!![0]
        reloadProfilesKeepingSelection()
        (freeSelected)!!.clear()
        toast(getString(R.string.free_added_done, fmtNum(((r)!!.added).toLong()), fmtNum(((r)!!.duplicates).toLong())))
        buildShell()
    }
    /** Ping tests for the free cache only: TCPing and real delay stay
         *  separate, only the last result shows, no answer is -1 ms.
         *  Results are saved into the cache, never the main list. */
    private var lastFreeSortUiMs: Long = (0).toLong()
    private var freePingCache: MutableList<Profile?>? = null
    /** Immediate cancel: flag + close the in-flight TCP socket so
         *  the current TCPing aborts now, scanning UI stops now, and no
         *  next profile starts. A native real-delay call cannot be
         *  interrupted safely; its result is discarded on return and
         *  pingBusy stays set until then so nothing runs in parallel. */
    internal open fun cancelPingNow() {
        pingCancel = true
        var sock: java.net.Socket? = activePingSocket
        if ((sock != null)) {
            try {
                (sock)!!.close()
            } catch (ignored: Exception) {
            }
        }
        __loop156@ for (s2 in (activeTcpPingSockets)!!) {
            try {
                (s2)!!.close()
            } catch (ignored: Exception) {
            }
        }
        // Temp Aether ping engine only; stopping it aborts
        // waitSocks/probeSocks via their generation check.
        // The live session engine is never registered here.
        var tempEngine: AetherEngine? = activeAetherPingEngine
        if (tempEngine != null) {
            try {
                tempEngine.stop()
            } catch (ignored: Exception) {
            }
        }
        setScanning(false, "")
        toast(getString(R.string.cancel))
        if ((freePage && alive())) {
            buildShell()
        }
    }
    /** TCPing that cancelPingNow can abort by closing the socket. */
    internal open fun tcpPingCancellable(pr: Profile?): Long {
        // Same socket set cancelPingNow closes; no second
        // uncapped-DNS copy of the TCPing path.
        return tcpPingMode(pr, false)
    }
    /** Live sort with batched persistence: each result updates the
         *  in-memory cache at once; the encrypted store is written at
         *  most every 700ms (and once at the end), then the free list
         *  rebuilds sorted lowest-ping first, -1 last. */
    internal open fun saveFreeResult(id: String?, v: Long, tcp: Boolean) {
        synchronized(this) {
            if (FreeConfigs.freePingStale(freePingEpochAtStart)) {
                return
            }
            if ((freePingCache == null)) {
                freePingCache = (store)!!.loadFreeProfiles()
            }
            __loop157@ for (pr in (freePingCache)!!) {
                if (!(((pr)!!.id)!!.equals(id))) {
                    continue@__loop157
                }
                if (tcp) {
                    (pr)!!.tcpPingMs = v
                    (pr)!!.lastPingKind = "tcp"
                } else {
                    (pr)!!.pingMs = v
                    (pr)!!.lastPingKind = "real"
                }
            }
            flushFreeResults(false)
        }
    }
    internal open fun flushFreeResults(force: Boolean) {
        synchronized(this) {
            if ((freePingCache == null)) {
                return
            }
            if (FreeConfigs.freePingStale(freePingEpochAtStart)) {
                return
            }
            var now: Long = System.currentTimeMillis()
            if ((!(force) && ((now - lastFreeSortUiMs) < (700).toLong()))) {
                return
            }
            lastFreeSortUiMs = now
            // Merge ping fields by id into the CURRENT cache inside
            // updateData's lock with the epoch rechecked there
            // (audit v2.70): a free refresh landing between the
            // check above and a separate save was overwritten by
            // late results over the cleared values. No match means
            // no write at all, never a wholesale cache restore.
            var byId: MutableMap<String?, Profile?>? = java.util.HashMap<String?, Profile?>()
            __loop158@ for (pr in (freePingCache)!!) {
                (byId)!!.put((pr)!!.id, pr)
            }
            (store)!!.updateData(object : java.util.function.Function<StoreData.Data?, Boolean?> { override fun apply(d: StoreData.Data?): Boolean? { return run __lam159@{
                if (FreeConfigs.freePingStale(freePingEpochAtStart)) {
                    return@__lam159 false
                }
                var any: Boolean = false
                __loop160@ for (pr in ((d)!!.freeProfiles)!!) {
                    var src: Profile? = (byId)!!.`get`((pr)!!.id)
                    if ((src == null)) {
                        continue@__loop160
                    }
                    (pr)!!.pingMs = (src)!!.pingMs
                    (pr)!!.tcpPingMs = (src)!!.tcpPingMs
                    (pr)!!.lastPingKind = (src)!!.lastPingKind
                    any = true
                }
                return@__lam159 any
            } } })
            (handler)!!.post(({ run __lam161@{
                if ((alive() && freePage)) {
                    buildShell()
                }
            } })!!)
        }
    }
    internal open fun testFree(tcp: Boolean) {
        if (pingBusy) {
            toast(getString(R.string.testing_ping))
            return
        }
        var snapshot: MutableList<Profile?>? = ArrayList<Profile?>((store)!!.loadFreeProfiles())
        if ((snapshot)!!.isEmpty()) {
            toast(getString(R.string.free_empty))
            return
        }
        pingBusy = true
        pingCancel = false
        freePingEpochAtStart = (FreeConfigs.FREE_PING_EPOCH)!!.`get`()
        freePingCache = snapshot
        lastFreeSortUiMs = (0).toLong()
        toast(getString(R.string.testing_ping))
        setScanning(true, getString((if (tcp) R.string.test_tcping else R.string.test_real_delay)))
        Thread({ run __lam162@{
            // Owner: real ping, one by one, never all at once.
            // TCPing and real delay stay separate; only the last
            // result shows; no answer is -1; untested profiles keep
            // their old value (cancel never writes a fake -1).
            FreeConfigs.testSequentially(snapshot, object : FreeConfigs.PingFn { override fun ping(pr: Profile?): Long { return (if (tcp) tcpPingCancellable(pr) else measure(pr)) } }, { pingCancel }, object : FreeConfigs.PingResult { override fun onResult(pr: Profile?, v: Long) { saveFreeResult((pr)!!.id, v, tcp) } })
            var cancelled: Boolean = pingCancel
            flushFreeResults(true)
            freePingCache = null
            pingBusy = false
            pingCancel = false
            (handler)!!.post(({ run __lam163@{
                setScanning(false, "")
                if (!(alive())) {
                    return@__lam163
                }
                if (!(cancelled)) {
                    toast(getString(R.string.test_done))
                }
                buildShell()
            } })!!)
        } }).start()
    }
    internal open fun favoriteIds(): MutableSet<String?>? {
        var `out`: MutableSet<String?>? = java.util.HashSet<String?>()
        __loop164@ for (id in (java.util.regex.Pattern.compile(",").split(((store)!!.getStr("favoriteIds", ""))!!))!!) {
            if (!(((id)!!.trim { it <= ' ' })!!.isEmpty())) {
                (`out`)!!.add((id)!!.trim { it <= ' ' })
            }
        }
        return `out`
    }
    internal open fun toggleFavorite(p: Profile?) {
        var ids: MutableSet<String?>? = favoriteIds()
        if (!((ids)!!.remove((p)!!.id))) {
            (ids)!!.add((p)!!.id)
        }
        (store)!!.setStr("favoriteIds", joinStr(",", ids))
    }
    /** One config row: name, orange type chip, ping chip, address. */
    internal open fun configRow(p: Profile?): LinearLayout? {
        var c: LinearLayout? = card()
        // Owner: config card small and tidy, no empty space.
        // Two rows only: [avatar name ping star] / [badge address].
        (c)!!.setPadding(dp(10), dp(5), dp(10), dp(5))
        var clp: LinearLayout.LayoutParams? = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT)
        (clp)!!.setMargins(0, dp(3), 0, dp(3))
        (c)!!.setLayoutParams(clp)
        var isSel: Boolean = ((selected != null) && ((p)!!.id)!!.equals((selected)!!.id))
        if (isSel) {
            selectedRow = c
        }
        (c)!!.setBackground(rounded((if (isSel) (P)!!.surface2 else (P)!!.surface), (if (isSel) (P)!!.primary else (P)!!.border), 16))
        var top: LinearLayout? = LinearLayout(this)
        (top)!!.setOrientation(LinearLayout.HORIZONTAL)
        (top)!!.setGravity(Gravity.CENTER_VERTICAL)
        var name: TextView? = tv((p)!!.name, 15, (P)!!.text, true)
        (name)!!.setSingleLine(false)
        (name)!!.setMaxLines(2)
        (name)!!.setEllipsize(android.text.TextUtils.TruncateAt.END)
        (top)!!.addView(name, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        (c)!!.addView(top)
        var second: LinearLayout? = LinearLayout(this)
        (second)!!.setOrientation(LinearLayout.HORIZONTAL)
        (second)!!.setGravity(Gravity.CENTER_VERTICAL)
        (second)!!.setPaddingRelative(0, dp(1), 0, 0)
        var addrText: String = if ("proxychain".equals((p)!!.protocol)) {
            var chainNames: String = chainMemberNamesText(p)
            if (chainNames.isNotEmpty()) chainNames
            else (getString(R.string.hc_003) ?: "") ?: "Proxy chain"
        } else {
            (((p)!!.address ?: "").replace(Regex("\\.[^.]+$"), ".***") + " : ") + (p)!!.port
        }
        var addr: TextView? = tv(addrText, 11, (P)!!.muted, false)
        (addr)!!.setSingleLine(true)
        (addr)!!.setEllipsize(android.text.TextUtils.TruncateAt.MIDDLE)
        (addr)!!.setTextDirection(View.TEXT_DIRECTION_LTR)
        (addr)!!.setGravity(Gravity.START)
        (addr)!!.setTypeface(Typeface.MONOSPACE)
        (second)!!.addView(addr, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        (c)!!.addView(second)
        // Full type line (audit #34/#56): Aether route,
        // network/security/insecure, policy-group detail.
        var typeTv: TextView? = tv((p)!!.typeLine(), 11,
            (P)!!.amber, false)
        (typeTv)!!.setMaxLines(2)
        (typeTv)!!.setEllipsize(
            android.text.TextUtils.TruncateAt.END)
        (typeTv)!!.setPaddingRelative(0, dp(1), 0, 0)
        var typeRow: LinearLayout? = LinearLayout(this)
        (typeRow)!!.setOrientation(LinearLayout.HORIZONTAL)
        (typeRow)!!.setGravity(Gravity.CENTER_VERTICAL)
        (typeRow)!!.addView(typeTv, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        (typeRow)!!.addView(lastPingChip(p))
        (c)!!.addView(typeRow)
        if (isSel) {
            var routeCard: String = connectionRouteText(p)
            if (routeCard.isNotEmpty()
                    && !routeCard.equals((p)!!.typeLine())) {
                var routeTv2: TextView? = tv(routeCard, 11,
                    (P)!!.teal, false)
                (routeTv2)!!.setMaxLines(2)
                (routeTv2)!!.setEllipsize(
                    android.text.TextUtils.TruncateAt.END)
                (routeTv2)!!.setPaddingRelative(dp(38), dp(1), 0, 0)
                (c)!!.addView(routeTv2)
            }
        }
        // Share/edit/delete on the card itself (audit #34),
        // not only behind long-press.
        var actRow: LinearLayout? = LinearLayout(this)
        (actRow)!!.setOrientation(LinearLayout.HORIZONTAL)
        (actRow)!!.setGravity(Gravity.END)
        var shareBtn: android.widget.ImageView? = iconBtn(R.drawable.ic_share, (P)!!.text, getString(R.string.share_config))
        (shareBtn)!!.setOnClickListener({ v ->
            shareText((p)!!.name, shareLink(p)) })
        (actRow)!!.addView(shareBtn,
            LinearLayout.LayoutParams(dp(44), dp(40)))
        var editBtn: android.widget.ImageView? = iconBtn(R.drawable.ic_edit, (P)!!.text, getString(R.string.profile_edit))
        (editBtn)!!.setOnClickListener({ v ->
            if ("aether".equals((p)!!.protocol)) {
                showAetherEditor(p)
            } else {
                showManualEditor((p)!!.protocol, p)
            }
        })
        (actRow)!!.addView(editBtn,
            LinearLayout.LayoutParams(dp(44), dp(40)))
        var delBtn: android.widget.ImageView? = iconBtn(R.drawable.ic_delete, (P)!!.text, getString(R.string.delete))
        (delBtn)!!.setOnClickListener({ v -> deleteProfile(p) })
        (actRow)!!.addView(delBtn,
            LinearLayout.LayoutParams(dp(44), dp(40)))
        (top)!!.addView(actRow)
        if (!((p)!!.isConnectable())) {
            var warn: TextView? = tv(getString(R.string.unsupported_badge, (p)!!.connectability()), 12, (P)!!.red, false)
            (warn)!!.setPaddingRelative(dp(38), dp(2), 0, 0)
            (c)!!.addView(warn)
        }
        if ((p)!!.isUnsafe()) {
            var warn: TextView? = tv(getString(R.string.unsafe_badge, joinStr(",", (p)!!.unsafeReasons())), 12, (P)!!.amber, false)
            (warn)!!.setPaddingRelative(dp(38), dp(2), 0, 0)
            (c)!!.addView(warn)
        }
        ripple(c, 16)
        pressFeedback(c)
        (c)!!.setOnClickListener({ v -> run __lam166@{
            var wasSelected: Boolean = ((selected != null) && ((selected)!!.id)!!.equals((p)!!.id))
            selected = p
            (store)!!.setSelectedId((p)!!.id)
            IcyWidgetProvider.refreshAll(this)
            if ((!(wasSelected) && Health.switchOnTap(IcyVpnService.running, (connecting || (IcyVpnService.statusCode == IcyVpnService.ST_CONNECTING)), IcyVpnService.activeId, (p)!!.id))) {
                // Owner: disconnect old, connect new right now.
                connecting = true
                doConnect()
            }
            buildShell()
        } })
        (c)!!.setOnLongClickListener({ v -> run __lam167@{
            profileMenu(p)
            return@__lam167 true
        } })
        installDropTarget(c, "profile", (p)!!.id,
            object : java.util.function.Consumer<String?> {
                override fun accept(draggedId: String?) {
                    moveProfileToTarget(draggedId, (p)!!.id)
                }
            })
        return c
    }
    /** Subscription quota/expiry/announce card (real header data only;
         *  unknown fields are labelled, never invented). */
    internal open fun subscriptionCard(sub: Subscription?): LinearLayout? {
        var c: LinearLayout? = card()
        (c)!!.setPadding(dp(12), dp(7), dp(12), dp(7))
        var sclp: LinearLayout.LayoutParams? = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT)
        (sclp)!!.setMargins(0, dp(3), 0, dp(3))
        (c)!!.setLayoutParams(sclp)
        var subTitle: TextView? = tv((sub)!!.displayTitle(), 14, (P)!!.text, true)
        (subTitle)!!.setSingleLine(true)
        (subTitle)!!.setEllipsize(android.text.TextUtils.TruncateAt.END)
        (c)!!.addView(subTitle)
        var subUrlTv: TextView? = tv((sub)!!.url, 11,
            (P)!!.muted, false)
        (subUrlTv)!!.setMaxLines(2)
        (subUrlTv)!!.setEllipsize(
            android.text.TextUtils.TruncateAt.MIDDLE)
        (subUrlTv)!!.setTextDirection(View.TEXT_DIRECTION_LTR)
        (subUrlTv)!!.setGravity(Gravity.START)
        (subUrlTv)!!.setTypeface(Typeface.MONOSPACE)
        (c)!!.addView(subUrlTv)
        var count: Int = 0
        __loop168@ for (pr in (profiles)!!) {
            if (((sub)!!.id)!!.equals((pr)!!.subscriptionId)) {
                count++
            }
        }
        (c)!!.addView(tv(getString(R.string.sub_stations_count, fmtNum((count).toLong())), 12, (P)!!.muted, false))
        // Item 19/29: quota/expiry/announce details collapsed.
        var subDetails: LinearLayout? = aeCollapsible(c, getString(R.string.ae_other_settings), false)
        if (((sub)!!.quotaPercent() >= 0)) {
            (subDetails)!!.addView(tv(getString(R.string.sub_quota_used, fmtBytes((sub)!!.usedBytes()), fmtBytes((sub)!!.totalBytes), fmtNum(((sub)!!.quotaPercent()).toLong())), 12, (if ((sub)!!.isQuotaLow()) (P)!!.amber else (P)!!.teal), false))
            (subDetails)!!.addView(tv(getString(R.string.sub_remaining, fmtBytes((sub)!!.remainingBytes())), 12, (P)!!.muted, false))
        }
        var nowSec: Long = (System.currentTimeMillis() / 1000)
        if ((((sub)!!.expireAtSec > (0).toLong()) && (sub)!!.isExpired(nowSec))) {
            (subDetails)!!.addView(tv(getString(R.string.sub_expired, fmtDate((sub)!!.expireAtMs())), 12, (P)!!.red, false))
        } else if (((sub)!!.expireAtSec > (0).toLong())) {
            (subDetails)!!.addView(tv(getString(R.string.sub_expires, fmtDate((sub)!!.expireAtMs()), fmtNum((sub)!!.daysLeft(nowSec))), 12, (if ((sub)!!.isExpiringSoon(nowSec)) (P)!!.amber else (P)!!.muted), false))
        }
        if (!(((sub)!!.quotaPeriod)!!.isEmpty())) {
            (subDetails)!!.addView(tv(getString(R.string.sub_quota_period, (sub)!!.quotaPeriod), 12, (P)!!.muted, false))
        }
        if (((sub)!!.deviceLimit > 0)) {
            (subDetails)!!.addView(tv(getString(R.string.sub_device_limit, fmtNum(((sub)!!.deviceLimit).toLong())), 12, (P)!!.muted, false))
        }
        if (!(((sub)!!.announce)!!.isEmpty())) {
            (subDetails)!!.addView(collapsibleText(tv(getString(R.string.sub_announce, (sub)!!.announce), 12, (P)!!.primaryLight, false)))
        }
        if (!(((sub)!!.supportUrl)!!.isEmpty()) || !(((sub)!!.webPageUrl)!!.isEmpty())) {
            var portal: String? = providerUrl(
                if (!(((sub)!!.supportUrl)!!.isEmpty())) (sub)!!.supportUrl else (sub)!!.webPageUrl)
            if (!((portal)!!.isEmpty())) {
                var support: Button? = compactBtn(btn(getString(R.string.sub_support_open), (P)!!.surface2, (P)!!.primaryLight), 13)
                (support)!!.setOnClickListener({ v -> confirmOpenProvider(portal) })
                (subDetails)!!.addView(support)
            } else {
                (subDetails)!!.addView(tv(getString(R.string.sub_support_invalid), 12, (P)!!.amber, false))
            }
        }
        var lastTxt4: String = if ((sub)!!.lastUpdatedAt > 0)
            (fmtDate((sub)!!.lastUpdatedAt) ?: "—") else "—"
        var nextTxt4: String = if ((sub)!!.autoUpdate)
            (fmtDate(Math.max(System.currentTimeMillis(),
                (sub)!!.nextDueAt(System.currentTimeMillis()))) ?: "—") else "—"
        (subDetails)!!.addView(tv(getString(R.string.sub_last_update,
            lastTxt4, nextTxt4,
            if ((sub)!!.totalBytes <= 0)
                getString(R.string.sub_quota_unlimited_suffix) else ""),
            12, (P)!!.muted, false))
        if (!(((sub)!!.lastError)!!.isEmpty())) {
            (subDetails)!!.addView(tv(getString(R.string.sub_last_error,
                lastTxt4, (sub)!!.lastError),
                12, (P)!!.red, false))
        }
        // Enable switch (audit #41): disabled subscription
        // leaves the update cycle; profiles stay listed.
        var enableRow: LinearLayout? = LinearLayout(this)
        (enableRow)!!.setOrientation(LinearLayout.HORIZONTAL)
        (enableRow)!!.setGravity(Gravity.CENTER_VERTICAL)
        var enableLabel: TextView? = tv(getString(R.string.hc_008), 12, (P)!!.text, false)
        (enableRow)!!.addView(enableLabel,
            LinearLayout.LayoutParams(0,
                LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        var enableSw: Switch? = Switch(this)
        (enableSw)!!.setChecked((sub)!!.enabled)
        tintSwitch(enableSw)
        val enableGuard = booleanArrayOf(false)
        (enableSw)!!.setOnCheckedChangeListener({ b, checked ->
            run __lamEnableSub@{
            if (enableGuard[0]) return@__lamEnableSub
            var okEn: Boolean = (store)!!.updateData(
                object : java.util.function.Function<StoreData.Data?, Boolean?> {
                    override fun apply(d: StoreData.Data?): Boolean? {
                        for (s2 in (d)!!.subscriptions!!) {
                            if (((s2)!!.id)!!.equals((sub)!!.id)) {
                                (s2)!!.enabled = checked
                                return true
                            }
                        }
                        return false
                    }
                })
            if (!okEn) {
                enableGuard[0] = true
                (enableSw)!!.setChecked(!checked)
                enableGuard[0] = false
                toastSaveFailed()
                return@__lamEnableSub
            }
            (sub)!!.enabled = checked
            if (checked) {
                SubscriptionFetcher.scheduleAll(this@MainActivity)
            } else {
                SubscriptionFetcher.cancel(this@MainActivity, sub)
            }
            buildShell()
        } })
        (enableRow)!!.addView(enableSw)
        (c)!!.addView(enableRow)
        var autoRow: LinearLayout? = LinearLayout(this)
        (autoRow)!!.setOrientation(LinearLayout.HORIZONTAL)
        (autoRow)!!.setGravity(Gravity.CENTER_VERTICAL)
        var autoLabel: TextView? = tv(getString(R.string.sub_auto_update), 12, (P)!!.text, false)
        (autoRow)!!.addView(autoLabel, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        var autoSw: Switch? = Switch(this)
        tintSwitch(autoSw)
        (autoSw)!!.setChecked((sub)!!.autoUpdate)
        val autoGuard = booleanArrayOf(false)
        (autoSw)!!.setOnCheckedChangeListener({ b, checked -> run __lam169@{
            if (autoGuard[0]) return@__lam169
            // Only this field on the FRESHEST record (audit
            // v3.04 third pass): upserting the stale card
            // object rewrote every field over newer edits.
            var ok304: Boolean = (store)!!.updateData(
                object : java.util.function.Function<StoreData.Data?, Boolean?> {
                    override fun apply(d: StoreData.Data?): Boolean? {
                        for (s2 in (d)!!.subscriptions!!) {
                            if (((s2)!!.id)!!.equals((sub)!!.id)) {
                                (s2)!!.autoUpdate = checked
                                return true
                            }
                        }
                        return false
                    }
                })
            if (!ok304) {
                autoGuard[0] = true
                (autoSw)!!.setChecked(!checked)
                autoGuard[0] = false
                toastSaveFailed()
                return@__lam169
            }
            (sub)!!.autoUpdate = checked
            SubscriptionFetcher.scheduleAll(this)
        } })
        (autoRow)!!.addView(autoSw)
        (c)!!.addView(autoRow)
        var btnRow: LinearLayout? = LinearLayout(this)
        (btnRow)!!.setOrientation(LinearLayout.HORIZONTAL)
        var refresh: Button? = compactBtn(btn(getString(R.string.sub_refresh), (P)!!.surface2, (P)!!.primaryLight), 13)
        (refresh)!!.setOnClickListener({ v -> fetchSubscription((sub)!!.url) })
        var rlp: LinearLayout.LayoutParams? = LinearLayout.LayoutParams(0, dp(36), 1f)
        (rlp)!!.setMargins(dp(3), dp(3), dp(3), dp(1))
        (refresh)!!.setLayoutParams(rlp)
        (btnRow)!!.addView(refresh)
        var pingSub: Button? = compactBtn(btn(getString(R.string.sub_ping), (P)!!.surface2, (P)!!.teal), 13)
        (pingSub)!!.setOnClickListener({ v -> testTcpingSubscription(sub) })
        var plp: LinearLayout.LayoutParams? = LinearLayout.LayoutParams(0, dp(36), 1f)
        (plp)!!.setMargins(dp(3), dp(3), dp(3), dp(1))
        (pingSub)!!.setLayoutParams(plp)
        (btnRow)!!.addView(pingSub)
        var editSub: Button? = compactBtn(btn(getString(R.string.sub_edit), (P)!!.surface2, (P)!!.primaryLight), 13)
        (editSub)!!.setOnClickListener({ v -> promptEditSubscription(sub) })
        var elp: LinearLayout.LayoutParams? = LinearLayout.LayoutParams(0, dp(36), 1f)
        (elp)!!.setMargins(dp(3), dp(3), dp(3), dp(1))
        (editSub)!!.setLayoutParams(elp)
        (btnRow)!!.addView(editSub)
        // Share subscription: explicit tap only — system share
        // sheet for the link or show its real QR.
        var shareSub: Button? = compactBtn(btn(getString(R.string.sub_share), (P)!!.surface2, (P)!!.primaryLight), 13)
        (shareSub)!!.setOnClickListener({ v -> run __lam170@{
            var opts: Array<String?>? = arrayOf(getString(R.string.share_link), getString(R.string.share_qr))
            optionSheet(getString(R.string.sub_share), opts, -(1), object : java.util.function.IntConsumer { override fun accept(pick: Int) { run __lam171@{
                if ((pick == 0)) {
                    // Headers travel with the shared link
                    // (item 77); plain URL when there are none.
                    var headers77: MutableMap<String?, String?>? = (sub)!!.customHeaders
                    if (headers77.isNullOrEmpty()) {
                        shareText((sub)!!.displayTitle(), (sub)!!.url)
                    } else {
                        var sb77 = StringBuilder()
                        sb77.append((sub)!!.url).append("\n# headers:")
                        for ((k77, v77) in headers77) {
                            sb77.append("\n").append(k77).append(": ").append(v77)
                        }
                        shareText((sub)!!.displayTitle(), sb77.toString())
                    }
                } else {
                    shareQrContent((sub)!!.url)
                }
            } } })
        } })
        var slp2: LinearLayout.LayoutParams? = LinearLayout.LayoutParams(0, dp(36), 1f)
        (slp2)!!.setMargins(dp(3), dp(3), dp(3), dp(1))
        (shareSub)!!.setLayoutParams(slp2)
        (btnRow)!!.addView(shareSub)
        var delete: Button? = compactBtn(btn(getString(R.string.sub_delete), (P)!!.surface2, (P)!!.red), 13)
        // Respect deleteConfirm like profile delete (audit
        // v2.54); the confirm text still shows name + count.
        var doDeleteSub: Runnable? = object : Runnable { override fun run() { run __lam172@{
            // One atomic update on fresh data (audit v2.40): the
            // old two saves on a stale snapshot could orphan the
            // subscription's profiles or lose a background merge.
            // The selected profile is kept, detached as manual so
            // it no longer points at a deleted subscription.
            val selId: String? = (store)!!.getSelectedId()
            var removedConsentIds: MutableSet<String?>? = java.util.HashSet<String?>()
            // qa vc31100: filled from FRESH data inside updateData
            // below (really-removed ids), not the stale UI snapshot.
            val ownedIds309 = removedConsentIds
            var delOk: Boolean = (store)!!.updateData(object : java.util.function.Function<StoreData.Data?, Boolean?> { override fun apply(d: StoreData.Data?): Boolean? { return run __lam173@{
                var beforeIds304: MutableSet<String?> = java.util.HashSet<String?>()
                for (pr0 in ((d)!!.profiles)!!) if (pr0 != null) beforeIds304.add((pr0)!!.id)
                var beforeIds: MutableSet<String?>? = java.util.HashSet<String?>()
                for (pr in ((d)!!.profiles)!!) { (beforeIds)!!.add((pr)!!.id) }
                ((d)!!.subscriptions)!!.removeIf({ x -> ((x)!!.id)!!.equals((sub)!!.id) })
                // Manual profiles survive subscription delete,
                // detached (audit v2.80), like refresh survival;
                // only subscription-owned profiles are removed.
                ((d)!!.profiles)!!.removeIf({ pr -> ((((sub)!!.id)!!.equals((pr)!!.subscriptionId) && !(((pr)!!.id)!!.equals(selId))) && !((pr)!!.manual)) })
                __loop174@ for (pr in ((d)!!.profiles)!!) {
                    if ((((((pr)!!.id)!!.equals(selId) || (pr)!!.manual)) && ((sub)!!.id)!!.equals((pr)!!.subscriptionId))) {
                        (pr)!!.manual = true
                        (pr)!!.subscriptionId = ""
                        (pr)!!.subscription = ""
                    }
                }
                var aliveIds: MutableSet<String?>? = java.util.HashSet<String?>()
                for (pr in ((d)!!.profiles)!!) { (aliveIds)!!.add((pr)!!.id) }
                for (id in (beforeIds)!!) {
                    if (!((aliveIds)!!.contains(id))) { (removedConsentIds)!!.add(id) }
                }
                var afterIds304: MutableSet<String?> = java.util.HashSet<String?>()
                for (pr1 in ((d)!!.profiles)!!) if (pr1 != null) afterIds304.add((pr1)!!.id)
                return@__lam173 true
            } } })
            if (!(delOk)) {
                toastSaveFailed()
                return@__lam172
            }
            // Selected/manual survivors keep consent; removed do not.
            clearConsent309(ownedIds309)
            SubscriptionFetcher.cancel(this@MainActivity, sub)
            profiles = (store)!!.loadProfiles()
            // Prune dangling favorite/chain refs (audit v2.53).
            run {
                var aliveIds: MutableSet<String?>? = java.util.HashSet<String?>()
                __loop175@ for (pr in (profiles)!!) {
                    (aliveIds)!!.add((pr)!!.id)
                }
                var favs: MutableSet<String?>? = favoriteIds()
                if ((favs)!!.retainAll((aliveIds)!!)) {
                    (store)!!.setStr("favoriteIds", joinStr(",", favs))
                }
                var chain: String? = (store)!!.getStr("chainProfileId", "")
                if ((!((chain)!!.isEmpty()) && !((aliveIds)!!.contains((chain)!!)))) {
                    (store)!!.setStr("chainProfileId", "")
                }
            }
            selected = null
            __loop176@ for (pr in (profiles)!!) {
                if (((pr)!!.id)!!.equals(selId)) {
                    selected = pr
                }
            }
            if ((selected == null)) {
                selected = (if ((profiles)!!.isEmpty()) null else (profiles)!!.`get`(0))
                (store)!!.setSelectedId((if ((selected == null)) "" else (selected)!!.id))
            }
            toast(getString(R.string.sub_deleted))
            buildShell()
        } } }
        (delete)!!.setOnClickListener({ v -> run __lam177@{
            if ((store)!!.getBool("deleteConfirm", false)) {
                confirmSheet(getString(R.string.sub_delete), getString(R.string.sub_delete_confirm, (sub)!!.displayTitle(), fmtNum((countSubProfiles((sub)!!.id)).toLong())), getString(R.string.sub_delete), doDeleteSub)
            } else {
                (doDeleteSub)!!.run()
            }
        } })
        var dlp: LinearLayout.LayoutParams? = LinearLayout.LayoutParams(0, dp(36), 1f)
        (dlp)!!.setMargins(dp(3), dp(3), dp(3), dp(1))
        (delete)!!.setLayoutParams(dlp)
        (btnRow)!!.addView(delete)
        (c)!!.addView(btnRow)
        return c
    }
    internal open fun countSubProfiles(subId: String?): Int {
        var n: Int = 0
        __loop178@ for (pr in (profiles)!!) {
            if (((subId != null) && (subId)!!.equals((pr)!!.subscriptionId))) {
                n++
            }
        }
        return n
    }
    /**
         * Normalizes a provider support URL, or "" when it must not be
         * offered. Only https with a real host is accepted; embedded
         * credentials, other schemes and whitespace/control characters are
         * rejected. The fragment is dropped.
         */
    /** Host shown to the user before opening a provider URL, or "". */
    internal open fun profileMenu(p: Profile?) {
        if ("aether".equals((p)!!.protocol)) {
            optionSheet((p)!!.name, arrayOf(getString(R.string.aether_edit), getString(R.string.test_tcp_one), getString(R.string.test_real_one), getString((if ((favoriteIds())!!.contains(((p)!!.id)!!)) R.string.favorite_remove else R.string.favorite_add)), getString(R.string.copy_config_link), getString(R.string.share_qr), getString(R.string.share_link), getString(R.string.share_json), getString(R.string.delete), getString(R.string.hc_009), getString(R.string.hc_010)), -(1), object : java.util.function.IntConsumer { override fun accept(w: Int) { run __lam179@{
                if ((w == 0)) {
                    showAetherEditor(p)
                } else if ((w == 1)) {
                    testTcping(p)
                } else if ((w == 2)) {
                    testRealDelay(p)
                } else if ((w == 3)) {
                    toggleFavorite(p)
                    buildShell()
                } else if ((w == 4)) {
                    copy(shareLink(p))
                } else if ((w == 5)) {
                    shareQr(p)
                } else if ((w == 6)) {
                    shareText((p)!!.name, shareLink(p))
                } else if ((w == 7)) {
                    shareText((p)!!.name, StoreData.profileJson(p))
                } else if ((w == 8)) {
                    deleteProfile(p)
                } else if ((w == 9)) {
                    moveProfileBy(p, -1)
                } else {
                    moveProfileBy(p, 1)
                }
            } } })
            return
        }
        optionSheet((p)!!.name, arrayOf(getString(R.string.profile_edit), getString(R.string.test_tcp_one), getString(R.string.test_real_one), getString((if ((favoriteIds())!!.contains(((p)!!.id)!!)) R.string.favorite_remove else R.string.favorite_add)), getString(R.string.copy_config_link), getString(R.string.copy_details), getString(R.string.profile_rename), getString(R.string.share_qr), getString(R.string.share_link), getString(R.string.share_json), getString(R.string.delete), getString(R.string.hc_009), getString(R.string.hc_010)), -(1), object : java.util.function.IntConsumer { override fun accept(w: Int) { run __lam180@{
            if ((w == 0)) {
                showManualEditor((p)!!.protocol, p)
            } else if ((w == 1)) {
                testTcping(p)
            } else if ((w == 2)) {
                testRealDelay(p)
            } else if ((w == 3)) {
                toggleFavorite(p)
                buildShell()
            } else if ((w == 4)) {
                copy(shareLink(p))
            } else if ((w == 5)) {
                copy((((((((((p)!!.name + "\n") + (p)!!.badge()) + "\n") + (p)!!.address) + ":") + (p)!!.port) + "\n") + getString(R.string.ping_label, pingText((p)!!.pingMs))))
            } else if ((w == 6)) {
                promptText(R.string.profile_rename, R.string.profile_rename_hint, (p)!!.name, false, object : java.util.function.Consumer<String?> { override fun accept(v: String?) { run __lam181@{
                    var clean: String? = Profile.sanitizeName(v)
                    if (!((clean)!!.isEmpty())) {
                        // Id-based rename on fresh data: a background
                        // merge since this list loaded is not lost,
                        // and the rename survives subscription
                        // refresh (audit v2.40).
                        (store)!!.updateData(object : java.util.function.Function<StoreData.Data?, Boolean?> { override fun apply(d: StoreData.Data?): Boolean? { return run __lam182@{
                            __loop183@ for (x in ((d)!!.profiles)!!) {
                                if (((x)!!.id)!!.equals((p)!!.id)) {
                                    (x)!!.name = clean
                                    ((x)!!.params)!!.put("userName", "1")
                                    // Share/copy/QR use rawLink:
                                    // rewrite its fragment too
                                    // (v2.77).
                                    if ((((x)!!.rawLink != null) && ((x)!!.rawLink)!!.contains("://"))) {
                                        var h: Int = ((x)!!.rawLink)!!.indexOf('#')
                                        var base: String? = (if ((h >= 0)) ((x)!!.rawLink)!!.substring(0, h) else (x)!!.rawLink)
                                        (x)!!.rawLink = ((base + "#") + encodeFragment(clean))
                                    }
                                }
                            }
                            return@__lam182 true
                        } } })
                        (p)!!.name = clean
                        profiles = (store)!!.loadProfiles()
                        buildShell()
                    }
                } } })
            } else if ((w == 7)) {
                shareQr(p)
            } else if ((w == 8)) {
                shareText((p)!!.name, shareLink(p))
            } else if ((w == 9)) {
                shareText((p)!!.name, StoreData.profileJson(p))
            } else if ((w == 10)) {
                deleteProfile(p)
            } else if ((w == 11)) {
                moveProfileBy(p, -1)
            } else {
                moveProfileBy(p, 1)
            }
        } } })
    }
    /** Manual reorder (audit #37): swap with the neighbour
     *  in stored order and show manual order. */
    internal open fun moveProfileBy(p: Profile?, delta: Int) {
        var moved: BooleanArray? = booleanArrayOf(false)
        var ok: Boolean = (store)!!.updateData(
            object : java.util.function.Function<StoreData.Data?, Boolean?> {
                override fun apply(d: StoreData.Data?): Boolean? {
                    (moved)!![0] = Organize.moveProfile(
                        (d)!!.profiles, (p)!!.id, delta)
                    return true
                }
            })
        if (!ok) {
            toastSaveFailed()
            return
        }
        if ((moved)!![0]) {
            serverSort = "manual"
            (store)!!.setStr("serverSort", serverSort)
            reloadProfilesKeepingSelection()
        }
        buildShell()
    }
    internal open fun deleteProfile(p: Profile?) {
        if ((store)!!.getBool("deleteConfirm", false)) {
            confirmSheet(getString(R.string.delete), (p)!!.name, getString(R.string.delete), object : Runnable { override fun run() { doDeleteProfile(p) } })
            return
        }
        doDeleteProfile(p)
    }
    internal open fun doDeleteProfile(p: Profile?) {
        // ID-based delete on fresh data: a background refresh
        // merged since this list loaded is not overwritten
        // (audit v2.38 load-to-save race).
        var deleted304: BooleanArray? = booleanArrayOf(false)
        var ok304: Boolean = (store)!!.updateData(object : java.util.function.Function<StoreData.Data?, Boolean?> { override fun apply(d: StoreData.Data?): Boolean? { return run __lam184@{
            (deleted304)!![0] = ((d)!!.profiles)!!.removeIf({ x -> ((x)!!.id)!!.equals((p)!!.id) })
            return@__lam184 true
        } } })
        if (!(ok304)) {
            toastSaveFailed()
            return
        }
        if (ok304 && (deleted304)!![0]) {
            (store)!!.clearAllowInsecureConsent(listOf((p)!!.id))
        }
        profiles = (store)!!.loadProfiles()
        if (((selected != null) && ((selected)!!.id)!!.equals((p)!!.id))) {
            selected = (if ((profiles)!!.isEmpty()) null else (profiles)!!.`get`(0))
            (store)!!.setSelectedId((if ((selected == null)) "" else (selected)!!.id))
        }
        buildShell()
    }
    // ---------- Aether manual editor (PattNG/PattN field pattern,
    // original IcyNG identity; explanation under every field) ----------
    /**
         * Editor field in app graphics: short label + styled input.
         * Explanations are kept only where PattNG itself shows one under
         * the field (SNI, ECH, opener, Psiphon handshake); every other
         * description text was removed at Ali's request.
         */
    /** Clear subsection heading inside the long Aether form. */
    private fun aeSection(box: LinearLayout?, label: Int): LinearLayout? {
        // Container so callers can hide an orphan header when
        // every field under it is gone (audit v2.54).
        var wrap: LinearLayout? = LinearLayout(this)
        (wrap)!!.setOrientation(LinearLayout.VERTICAL)
        var head: TextView? = tv(getString(label), 18, (P)!!.primaryLight, true)
        (head)!!.setSingleLine(true)
        (head)!!.setEllipsize(android.text.TextUtils.TruncateAt.END)
        (head)!!.setPadding(0, dp(18), 0, dp(2))
        (wrap)!!.addView(head)
        var line: View? = View(this)
        (line)!!.setBackgroundColor((P)!!.border)
        var llp: LinearLayout.LayoutParams? = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(1))
        (llp)!!.setMargins(0, 0, 0, dp(4))
        (line)!!.setLayoutParams(llp)
        (wrap)!!.addView(line)
        (box)!!.addView(wrap)
        return wrap
    }
    /** Vertical subgroup container inside the Aether form. */
    private fun aeGroup(box: LinearLayout?): LinearLayout? {
        var g: LinearLayout? = LinearLayout(this)
        (g)!!.setOrientation(LinearLayout.VERTICAL)
        (box)!!.addView(g)
        return g
    }
    /**
         * Collapsible subsection: header row toggles the content,
         * closed by default unless open=true. Values inside are kept
         * whether shown or hidden.
         */
    private fun aeCollapsible(box: LinearLayout?, label: String?, `open`: Boolean): LinearLayout? {
        var head: Button? = compactBtn(btn((label + ((if (`open`) "  ⌃" else "  ⌄"))), (P)!!.surface2, (P)!!.primaryLight), 14)
        (head)!!.setGravity((Gravity.START or Gravity.CENTER_VERTICAL))
        (box)!!.addView(head)
        var content: LinearLayout? = aeGroup(box)
        (content)!!.setVisibility((if (`open`) View.VISIBLE else View.GONE))
        (head)!!.setOnClickListener({ v -> run __lam185@{
            var show: Boolean = ((content)!!.getVisibility() != View.VISIBLE)
            (content)!!.setVisibility((if (show) View.VISIBLE else View.GONE))
            (head)!!.setText((label + ((if (show) "  ⌃" else "  ⌄"))))
        } })
        return content
    }
    private fun aeInput(box: LinearLayout?, label: Int, desc: Int, `value`: String?, ltr: Boolean): EditText? {
        // batch10-4: label linked to field
        var lab: TextView? = fieldLabel(getString(label))
        (box)!!.addView(lab)
        if (desc != 0) {
            (box)!!.addView(tv(getString(desc), 12, (P)!!.muted, false))
        }
        var e: EditText? = styledInput(EditText(this))
        if (label == R.string.manual_password
            || label == R.string.manual_private_key
            || label == R.string.ae_private_key
            || label == R.string.manual_obfs_password
            // batch10-5: UUID/credential masked too
            || label == R.string.manual_uuid
            || label == R.string.manual_credential) {
            (e)!!.setInputType(android.text.InputType.TYPE_CLASS_TEXT
                or android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD)
        }
        (e)!!.setText((if ((`value` == null)) "" else `value`))
        if (ltr) {
            (e)!!.setTextDirection(View.TEXT_DIRECTION_LTR)
        }
        (e)!!.setId(View.generateViewId())
        (lab)!!.setLabelFor((e)!!.getId())
        (e)!!.setHint(getString(label))
        (box)!!.addView(e)
        return e
    }
    /**
         * SNI field with selectable presets + manual entry. Picking a
         * preset writes it into the same editable field, so save/apply
         * and round-trip use exactly what is shown.
         */
    private fun aeSniInput(box: LinearLayout?, label: Int, desc: Int, `value`: String?, presets: Array<String?>?): EditText? {
        (box)!!.addView(fieldLabel(getString(label)))
        // batch12-5: every editor description is shown, desc=0 guarded.
        if (desc != 0) {
            (box)!!.addView(tv(getString(desc), 12, (P)!!.muted, false))
        }
        // One merged control: the editable value and its preset
        // picker live in the same row/subsection, not two boxes.
        var row: LinearLayout? = LinearLayout(this)
        (row)!!.setOrientation(LinearLayout.HORIZONTAL)
        (row)!!.setGravity(Gravity.CENTER_VERTICAL)
        var e: EditText? = styledInput(EditText(this))
        (e)!!.setText((if ((`value` == null)) "" else `value`))
        (e)!!.setTextDirection(View.TEXT_DIRECTION_LTR)
        (e)!!.setHint((if (((presets)!!.size > 0)) (presets)!![0] else ""))
        (row)!!.addView(e, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        var labels: Array<String?>? = arrayOfNulls<String>(((presets)!!.size + 1))
        System.arraycopy(presets, 0, labels, 0, (presets)!!.size)
        (labels)!![(presets)!!.size] = getString(R.string.ae_sni_manual)
        var pick: Button? = compactBtn(btn("⌄", (P)!!.surface2, (P)!!.primaryLight), 16)
        (pick)!!.setContentDescription(getString(R.string.ae_sni_presets))
        (pick)!!.setOnClickListener({ v -> optionSheet(getString(label), labels, -(1), object : java.util.function.IntConsumer { override fun accept(chosen: Int) { run __lam186@{
            if ((chosen < (presets)!!.size)) {
                (e)!!.setText((presets)!![chosen])
                (e)!!.setSelection(((e)!!.getText())!!.length)
            } else {
                (e)!!.requestFocus()
                (e)!!.setSelection(((e)!!.getText())!!.length)
            }
        } } }) })
        var plp: LinearLayout.LayoutParams? = LinearLayout.LayoutParams(dp(52), LinearLayout.LayoutParams.WRAP_CONTENT)
        (plp)!!.setMarginStart(dp(6))
        (pick)!!.setLayoutParams(plp)
        (row)!!.addView(pick)
        (box)!!.addView(row)
        return e
    }
    /** Clear, actionable editor error text (never a bare code). */
    private fun aeErrorText(errors: MutableList<String?>?): String? {
        var msgs: MutableList<String?>? = ArrayList<String?>()
        __loop187@ for (code in (errors)!!) {
            if ((code)!!.equals("decoy-sni")) {
                (msgs)!!.add(getString(R.string.ae_err_decoy_sni))
            } else if (((code)!!.equals("dialmode") || (code)!!.equals("dialmode-incomplete"))) {
                (msgs)!!.add(getString(R.string.ae_err_dialmode))
            } else if ((code)!!.equals("ech")) {
                (msgs)!!.add(getString(R.string.ae_err_ech))
            } else if ((code)!!.equals("sni")) {
                (msgs)!!.add(getString(R.string.ae_err_sni))
            } else if ((code)!!.equals("api-sni")) {
                (msgs)!!.add(getString(R.string.ae_err_api_sni))
            } else if ((code)!!.equals("psiphon-cdn-sni")) {
                (msgs)!!.add(getString(R.string.ae_err_cdn_sni))
            } else if ((code)!!.equals("dialmode-fragment")) {
                (msgs)!!.add(getString(R.string.ae_err_fragment_dialmode))
            } else if ((code)!!.startsWith("handshake-")) {
                (msgs)!!.add(getString(R.string.ae_err_handshake))
            } else if ((code)!!.equals("nat64")) {
                (msgs)!!.add(getString(R.string.ae_err_nat64))
            } else if ((code)!!.contains("hop")) {
                (msgs)!!.add(getString(R.string.ae_err_hop))
            } else if ((code)!!.startsWith("warp-")) {
                (msgs)!!.add(getString(R.string.ae_err_warp_key))
            } else if ((code)!!.equals("psiphon-bundled-off-unsupported")) {
                (msgs)!!.add(getString(R.string.ae_err_bundled))
            } else {
                (msgs)!!.add((((java.lang.String.valueOf(getString(R.string.ae_err_generic)) + " (") + code) + ")"))
            }
        }
        return joinStr("\n", msgs)
    }
    private fun aeChooser(box: LinearLayout?, label: Int, desc: Int, values: Array<String?>?, labels: Array<String?>?, idx: IntArray?): Button? {
        return aeChooser(box, label, desc, values, labels, idx, null)
    }
    private fun aeChooser(box: LinearLayout?, label: Int, desc: Int, values: Array<String?>?, labels: Array<String?>?, idx: IntArray?, onPick: Runnable?): Button? {
        var idx = idx
        if (label != R.string.ae_finalmask_preset && label != R.string.ae_dialmode_preset) {
            (box)!!.addView(fieldLabel(getString(label)))
        }
        if ((desc == R.string.ae_opener_desc)) {
            (box)!!.addView(tv(getString(desc), 12, (P)!!.muted, false))
        }
        var b: Button? = compactBtn(btn(((labels)!![(idx)!![0]] + "  ⌄"), (P)!!.surface2, (P)!!.primaryLight), 14)
        (b)!!.setGravity(Gravity.CENTER)
        (b)!!.setOnClickListener({ v -> optionSheet(getString(label), labels, (idx)!![0], object : java.util.function.IntConsumer { override fun accept(pick: Int) { run __lam188@{
            (idx)!![0] = pick
            (b)!!.setText(((labels)!![(idx)!![0]] + "  ⌄"))
            if ((onPick != null)) {
                (onPick)!!.run()
            }
        } } }) })
        (box)!!.addView(b)
        return b
    }
    /** aeChooser with a literal label (proper-noun field with
     *  no localized string resource yet, e.g. Tor PT names). */
    private fun aeChooserText(box: LinearLayout?, label: String, values: Array<String?>?, idx: IntArray?): Button? {
        (box)!!.addView(fieldLabel(label))
        var b: Button? = compactBtn(btn(((values)!![(idx)!![0]] + "  ⌄"), (P)!!.surface2, (P)!!.primaryLight), 14)
        (b)!!.setGravity(Gravity.CENTER)
        (b)!!.setOnClickListener({ v -> optionSheet(label, values, (idx)!![0], object : java.util.function.IntConsumer { override fun accept(pick: Int) { run __lamTorPt@{
            (idx)!![0] = pick
            (b)!!.setText(((values)!![(idx)!![0]] + "  ⌄"))
        } } }) })
        (box)!!.addView(b)
        return b
    }
    private fun aeSwitch(box: LinearLayout?, label: Int, desc: Int, on: Boolean): Switch? {
        var row: LinearLayout? = LinearLayout(this)
        (row)!!.setOrientation(LinearLayout.HORIZONTAL)
        (row)!!.setGravity(Gravity.CENTER_VERTICAL)
        (row)!!.setBackground(rounded((P)!!.surface2, (P)!!.border, 14))
        (row)!!.setPadding(dp(14), dp(8), dp(14), dp(8))
        var lp: LinearLayout.LayoutParams? = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT)
        (lp)!!.setMargins(0, dp(10), 0, dp(4))
        (row)!!.setLayoutParams(lp)
        var texts: LinearLayout? = LinearLayout(this)
        (texts)!!.setOrientation(LinearLayout.VERTICAL)
        (texts)!!.addView(tv(getString(label), 15, (P)!!.text, true))
        if (((desc == R.string.ae_ech_desc) || (desc == R.string.ae_handshake_psiphon_desc))) {
            (texts)!!.addView(tv(getString(desc), 12, (P)!!.muted, false))
        }
        (row)!!.addView(texts, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        var sw: Switch? = Switch(this)
        (sw)!!.setContentDescription(getString(label)) // batch12-17
        (sw)!!.setChecked(on)
        tintSwitch(sw)
        (row)!!.addView(sw)
        ripple(row, 14)
        (row)!!.setOnClickListener({ v -> (sw)!!.setChecked(!((sw)!!.isChecked())) })
        (box)!!.addView(row)
        return sw
    }
    /** Country chooser: first entry (Any/Off) + country list, localized. */
    private fun aeCountry(box: LinearLayout?, label: Int, current: String?): Array<String?>? {
        return aeCountry(box, label, current, R.string.country_auto, null)
    }
    private fun aeCountry(box: LinearLayout?, label: Int, current: String?, firstLabel: Int, onPick: java.util.function.Consumer<String?>?): Array<String?>? {
        // Owner country list only (Off/Any first + 28 countries).
        // fix7 S4: a stored country outside the 28-list is
        // prepended to the country list (right after
        // Off/Any, like chooserValues/exitNodeOptions
        // prepend unknown stored values), selected as-is,
        // so open+save preserves exitCountry /
        // handshakeRegion / psiphonRegion instead of
        // silently clearing it to Any.
        var iso: Array<String?>? = (AetherEditor.COUNTRIES)!!.clone()
        var unknownStored: Boolean =
            !current.isNullOrEmpty() &&
                (iso)!!.none {
                    it != null && it.equals(current, true)
                }
        var codes: Array<String?>? = arrayOfNulls<String>(
            ((iso)!!.size + 1 + if (unknownStored) 1 else 0))
        (codes)!![0] = ""
        if (unknownStored) {
            (codes)!![1] = current
        }
        System.arraycopy(iso, 0, codes,
            if (unknownStored) 2 else 1, (iso)!!.size)
        var loc: java.util.Locale? = java.util.Locale(L10n.effective(this))
        var labels: Array<String?>? = arrayOfNulls<String>((codes)!!.size)
        (labels)!![0] = getString(firstLabel)
        var idx: Int = 0
        var i____loop189: Int = 1
        __loop189@ while ((i____loop189 < (codes)!!.size)) {
            (labels)!![i____loop189] = (((java.lang.String.valueOf(java.util.Locale("", (codes)!![i____loop189]).getDisplayCountry(loc)) + " (") + (codes)!![i____loop189]) + ")")
            if (((codes)!![i____loop189])!!.equals(current, true)) {
                idx = i____loop189
            }
            i____loop189++
        }
        var holder: Array<String?>? = arrayOf((codes)!![idx])
        var sel: IntArray? = intArrayOf(idx)
        (box)!!.addView(fieldLabel(getString(label)))
        var b: Button? = compactBtn(btn(((labels)!![idx] + "  ⌄"), (P)!!.surface2, (P)!!.primaryLight), 14)
        (b)!!.setOnClickListener({ v -> optionSheet(getString(label), labels, (sel)!![0], object : java.util.function.IntConsumer { override fun accept(pick: Int) { run __lam190@{
            (sel)!![0] = pick
            (holder)!![0] = (codes)!![pick]
            (b)!!.setText(((labels)!![pick] + "  ⌄"))
            if ((onPick != null)) {
                (onPick)!!.accept((codes)!![pick])
            }
        } } }) })
        (box)!!.addView(b)
        return holder
    }
    /** Chooser values with an unknown stored value prepended,
         *  so opening the editor never silently resets it to the
         *  first option on save (audit v2.76). */
    /** Aether WARP keys on their own sheet (vc32800):
     *  Get WARP keys (kind/mode picker is the existing
     *  register flow's), private/public key fields and a
     *  status line. The SAME EditText instances live in
     *  keysInner and move between the detached holder and
     *  this sheet, so values sync back to the editor on
     *  dismiss with no copying and the save flow is
     *  unchanged. */
    internal open fun showAetherKeysSheet(keysInner: LinearLayout?,
            getAction: Runnable?,
            statusRef: Array<TextView?>?,
            getBtnRef: Array<Button?>?,
            lastStatus: Array<String?>?) {
        var box: LinearLayout? = LinearLayout(this)
        (box)!!.setOrientation(LinearLayout.VERTICAL)
        (box)!!.setPadding(dp(8), dp(2), dp(8), dp(8))
        var status: TextView? = tv(
            if ((lastStatus)!![0].isNullOrEmpty()) {
                getString(R.string.ae_keys_desc)
            } else {
                (lastStatus)!![0]
            }, 13, (P)!!.muted, false)
        (box)!!.addView(status)
        (statusRef)!![0] = status
        var parent: android.view.ViewParent? =
            (keysInner)!!.getParent()
        if (parent is android.view.ViewGroup) {
            (parent)!!.removeView(keysInner)
        }
        (box)!!.addView(keysInner)
        var getBtn: Button? = compactBtn(btn(
            getString(R.string.ae_get_warp_keys),
            (P)!!.primary, (P)!!.onPrimary), 14)
        var activeReg: Int = AetherEngine.WarpReg.active()
        if (activeReg > 0) {
            (getBtn)!!.setText(getString(R.string.cancel))
            (getBtn)!!.setOnClickListener({ v ->
                AetherEngine.WarpReg.cancel(activeReg)
                (getBtn)!!.setEnabled(false)
            })
        } else {
            (getBtn)!!.setOnClickListener({ v ->
                if (getAction != null) (getAction)!!.run()
            })
        }
        (getBtnRef)!![0] = getBtn
        (box)!!.addView(getBtn)
        sheet(getString(R.string.ae_section_keys), box, java.util.function.BooleanSupplier { true }, true,
            object : Runnable {
                override fun run() {
                    // Detach the shared fields; their values
                    // stay in the EditTexts for editor save.
                    var p2: android.view.ViewParent? =
                        (keysInner)!!.getParent()
                    if (p2 is android.view.ViewGroup) {
                        (p2)!!.removeView(keysInner)
                    }
                    if ((statusRef)!![0] == status) {
                        (statusRef)!![0] = null
                    }
                    if ((getBtnRef)!![0] == getBtn) {
                        (getBtnRef)!![0] = null
                    }
                }
            })
    }
    internal open fun showAetherEditor(existing: Profile?) {
        var f: AetherEditor.Fields? = (if ((existing != null)) AetherEditor.fromProfile(existing) else AetherEditor.Fields())
        var box: LinearLayout? = LinearLayout(this)
        (box)!!.setOrientation(LinearLayout.VERTICAL)
        // Bottom padding so the form end is reachable in the sheet scroll.
        (box)!!.setPadding(dp(14), dp(2), dp(14), dp(12))
        // editor tidy
        // Get new WARP keys at the very top (PattNG order).
        var warpKeys: Button? = compactBtn(btn(getString(R.string.ae_get_warp_keys), (P)!!.primary, (P)!!.onPrimary), 14)
        (box)!!.addView(warpKeys)
        var updateVis: Array<Runnable?>? = arrayOf(null)
        var remarks: EditText? = aeInput(box, R.string.ae_remarks, R.string.ae_remarks_desc, (f)!!.remarks, false)
        // Table 17: an unknown stored protocol stays visible
        // as its own chooser entry; saving without touching
        // it preserves it instead of rewriting to MASQUE.
        var protoValues: Array<String?>? =
            if ((AetherEditor.PROTOCOLS)!!.contains((f)!!.protocol))
                AetherEditor.PROTOCOLS
            else (arrayOf((f)!!.protocol)
                + (AetherEditor.PROTOCOLS)!!)
        var proto: IntArray? = intArrayOf(aeIdx(protoValues, (f)!!.protocol))
        var protoLabels: Array<String?>? =
            (protoValues)!!.map {
                AetherEditor.protocolDisplayLabel(it)
            }.toTypedArray()
        var protoBtn: Button? = aeChooser(box, R.string.ae_protocol, R.string.ae_protocol_desc, protoValues, protoLabels, proto, object : Runnable { override fun run() { run __lam191@{
            if (((updateVis)!![0] != null)) {
                ((updateVis)!![0])!!.run()
            }
        } } })
        // MASQUE-only groups, shown/hidden live per protocol+transport.
        var gTransport: LinearLayout? = aeGroup(box)
        var transport: IntArray? = intArrayOf(aeIdx(AetherEditor.TRANSPORTS, (f)!!.transport))
        var transportBtn: Button? = aeChooser(gTransport, R.string.ae_transport, R.string.ae_transport_desc, AetherEditor.TRANSPORTS, arrayOf("HTTP/3", "HTTP/2"), transport, object : Runnable { override fun run() { run __lam192@{
            if (((updateVis)!![0] != null)) {
                ((updateVis)!![0])!!.run()
            }
        } } })
        var gSni: LinearLayout? = aeGroup(box)
        (gSni)!!.setVisibility(View.GONE)
        var sni: EditText? = EditText(this)
        (sni)!!.setText(((f)!!.sni ?: "").ifBlank { "auto" })
        var gEch: LinearLayout? = aeGroup(box)
        // ECH only in WARP-keys section (PattNG), not config.
        var ech: Switch? = aeSwitch(gEch, R.string.ae_ech, R.string.ae_ech_desc, (f)!!.ech)
        var gFragment: LinearLayout? = aeGroup(box)
        var fragment: Switch? = aeSwitch(gFragment, R.string.ae_fragment, R.string.ae_fragment_desc, (f)!!.fragment)
        var scan: IntArray? = intArrayOf(aeIdx(AetherEditor.SCAN_MODES, (f)!!.scan))
        aeChooser(box, R.string.ae_scan, R.string.ae_scan_desc, AetherEditor.SCAN_MODES, arrayOf("Turbo", "Balanced", "Thorough", "Verified", "Ironclad"), scan)
        var obf: IntArray? = intArrayOf(aeIdx(AetherEditor.OBFUSCATIONS, (f)!!.obfuscation))
        // obfuscation deleted (PattNG-only)
        var gFp: LinearLayout? = aeGroup(box)
        var fp: IntArray? = intArrayOf(aeIdx(AetherEditor.FINGERPRINTS, (f)!!.fingerprint))
        aeChooser(gFp, R.string.ae_fingerprint, R.string.ae_fingerprint_desc, AetherEditor.FINGERPRINTS, arrayOf("Chrome", "Chrome120", "Firefox", "Semi-Python", "Go", "Chrome shuffle", "Firefox shuffle", "Safari", "Edge", "Random", "Unsafe", "None"), fp)
        var gOpener: LinearLayout? = aeGroup(box)
        var opener: IntArray? = intArrayOf(aeIdx(AetherEditor.OPENERS, (f)!!.opener))
        aeChooser(gOpener, R.string.ae_opener, R.string.ae_opener_desc, AetherEditor.OPENERS, arrayOf("Automatic", "STUN", "QUIC v2", "Off"), opener)
        // One handshake section only (in Psiphon group below).
        // Exit node (screenshot): freedom is the default, or a
        // usable user config as the exit hop. A stored id that no
        // longer resolves stays visible so it can be changed.
        aeSection(box, R.string.ae_section_exit)
        var exitOptions: MutableList<String?>? =
            AetherEditor.exitNodeOptions(profiles, existing?.id, (f)!!.exitNode)
        var exitValueArr: Array<String?>? = (exitOptions)!!.toTypedArray()
        var exitLabels: Array<String?>? = (exitValueArr)!!.map { v ->
            if ("freedom".equals(v)) "freedom"
            else {
                var pr: Profile? = (profiles)!!.firstOrNull {
                    it != null && (v)!!.equals((it)!!.id)
                }
                if (pr == null) ((v)!! + " (missing)")
                else (((pr)!!.name ?: "").ifBlank { (pr)!!.protocol ?: (v)!! } +
                    " (" + ((pr)!!.protocol ?: "") + ")")
            }
        }.toTypedArray()
        var exitIdx: IntArray? = intArrayOf(Math.max(0,
            (exitValueArr)!!.indexOf(((f)!!.exitNode ?: "").ifBlank { "freedom" })))
        aeChooser(box, R.string.ae_exit_node, R.string.ae_exit_node_desc,
            exitValueArr, exitLabels, exitIdx)
        var exitFm: EditText? = styledInput(EditText(this))
        (exitFm)!!.setText((f)!!.exitFinalMask)
        (exitFm)!!.setHint(R.string.ae_exit_finalmask)
        (box)!!.addView(fieldLabel(getString(R.string.ae_exit_finalmask)))
        (box)!!.addView(tv(getString(R.string.ae_exit_finalmask_desc), 12, (P)!!.muted, false))
        var fmCurrent: String? = AetherEditor.finalMaskPresetOf((f)!!.exitFinalMask)
        var fmCustom: Boolean = (fmCurrent)!!.equals("custom")
        var fmLabels: Array<String?>? = (if (fmCustom) arrayOf("default", "tlshello-0-len", "tlshello", "udp-noise", "merge", "empty", "custom") else AetherEditor.FINALMASK_PRESETS)
        var fmValues: Array<String?>? = (if (fmCustom) arrayOf("default", "tlshello-0-len", "tlshello", "udp-noise", "merge", "empty", "custom") else AetherEditor.FINALMASK_PRESETS)
        var fmPreset: IntArray? = intArrayOf(aeIdx(fmValues, fmCurrent))
        if (((exitFm)!!.getText())!!.toString().isBlank()) (exitFm)!!.setHint(fmCurrent)
        (exitFm)!!.setCompoundDrawablesRelativeWithIntrinsicBounds(0, 0, R.drawable.ic_dropdown, 0)
        (exitFm)!!.setCompoundDrawableTintList(android.content.res.ColorStateList.valueOf((P)!!.primaryLight))
        (box)!!.addView(exitFm)
        (exitFm)!!.setOnClickListener({ v -> optionSheet(getString(R.string.ae_exit_finalmask), AetherEditor.FINALMASK_PRESETS, Math.min((fmPreset)!![0], ((AetherEditor.FINALMASK_PRESETS)!!.size - 1)), object : java.util.function.IntConsumer { override fun accept(pick: Int) { run __lam193@{
            (fmPreset)!![0] = pick
            (exitFm)!!.setText(AetherEditor.finalMaskPresetJson((AetherEditor.FINALMASK_PRESETS)!![pick]))
            if (((exitFm)!!.getText())!!.toString().isBlank()) (exitFm)!!.setHint((AetherEditor.FINALMASK_PRESETS)!![pick])
        } } }) })
        var decoySni: EditText? = EditText(this)
        var exitDm: EditText? = styledInput(EditText(this))
        (exitDm)!!.setText((f)!!.dialMode)
        (exitDm)!!.setHint(R.string.ae_exit_dialmode)
        (box)!!.addView(fieldLabel(getString(R.string.ae_exit_dialmode)))
        (box)!!.addView(tv(getString(R.string.ae_exit_dialmode_desc), 12, (P)!!.muted, false))
        var dmPreset: IntArray? = intArrayOf(aeIdx(AetherEditor.DIALMODE_PRESETS, (if ((((f)!!.dialMode)!!.trim { it <= ' ' })!!.isEmpty()) "default" else ((f)!!.dialMode)!!.trim { it <= ' ' })))
        if (((exitDm)!!.getText())!!.toString().isBlank()) (exitDm)!!.setHint("default")
        (exitDm)!!.setCompoundDrawablesRelativeWithIntrinsicBounds(0, 0, R.drawable.ic_dropdown, 0)
        (exitDm)!!.setCompoundDrawableTintList(android.content.res.ColorStateList.valueOf((P)!!.primaryLight))
        (box)!!.addView(exitDm)
        // Item 9: manual entry and preset choice are ONE
        // control: long-press the dial-mode field for presets.
        (exitDm)!!.setOnClickListener({ v -> optionSheet(getString(R.string.ae_dialmode_preset), arrayOf("default", "oob.0", "oob.0,0", "ttl.10", "Decoy222"), (dmPreset)!![0], object : java.util.function.IntConsumer { override fun accept(pick: Int) { run __lam194@{
            (dmPreset)!![0] = pick
            if ((pick == 0)) {
                (exitDm)!!.setText("")
            } else if (((AetherEditor.DIALMODE_PRESETS)!![pick])!!.equals("Decoy222")) {
                // Fill a valid decoy automatically: never
                // dead-end on save with an empty Decoy SNI.
                var decoy: String = (((decoySni)!!.getText())!!.toString())!!.trim { it <= ' ' }
                if ((decoy)!!.isEmpty()) {
                    decoy = AetherEditor.DEFAULT_DECOY_SNI
                    (decoySni)!!.setText(decoy)
                }
                (exitDm)!!.setText(("Decoy222.auto." + decoy))
            } else {
                (exitDm)!!.setText((AetherEditor.DIALMODE_PRESETS)!![pick])
            }
        } } }) })
        // Psiphon: visible section (PattNG), never buried in Other.
        aeSection(box, R.string.ae_psiphon)
        var psiOn: Switch? = aeSwitch(box, R.string.ae_psiphon_enable, R.string.ae_psiphon_desc, !("off".equals((f)!!.psiphon)))
        var psi: IntArray? = intArrayOf(aeIdx(AetherEditor.SHAPES, (f)!!.psiphon))
        var shapeLabels: Array<String?>? = arrayOf(getString(R.string.shape_off), getString(R.string.shape_warp_psiphon), getString(R.string.shape_psiphon_warp), getString(R.string.shape_psiphon_only))
        var psiShapeBtn: Button? = aeChooser(box, R.string.ae_psiphon, R.string.ae_psiphon_desc, AetherEditor.SHAPES, shapeLabels, psi, object : Runnable { override fun run() { run __lam195@{
            // Reverse runs MASQUE over HTTP/2: show that
            // visibly instead of a stale HTTP/3 (v2.47).
            if ("reverse".equals((AetherEditor.SHAPES)!![(psi)!![0]])) {
                (transport)!![0] = 1
                (transportBtn)!!.setText("HTTP/2  ⌄")
            }
            if (((updateVis)!![0] != null)) {
                ((updateVis)!![0])!!.run()
            }
        } } })
        (psiOn)!!.setOnCheckedChangeListener({ b, checked -> run __lam196@{
            if ((checked && ((psi)!![0] == 0))) {
                (psi)!![0] = 1
                (psiShapeBtn)!!.setText(((shapeLabels)!![1] + "  ⌄"))
            } else if (!(checked)) {
                (psi)!![0] = 0
                (psiShapeBtn)!!.setText(((shapeLabels)!![0] + "  ⌄"))
            }
            (psiShapeBtn)!!.setAlpha((if (checked) 1f else 0.45f))
            (psiShapeBtn)!!.setEnabled(checked)
            if (((updateVis)!![0] != null)) {
                ((updateVis)!![0])!!.run()
            }
        } })
        (psiShapeBtn)!!.setAlpha((if ((psiOn)!!.isChecked()) 1f else 0.45f))
        (psiShapeBtn)!!.setEnabled((psiOn)!!.isChecked())
        // Psiphon exit country: its own control, independent of the
        // handshake switch/country below.
        var gPsiRegion: LinearLayout? = aeGroup(box)
        var psiphonRegion: Array<String?>? = aeCountry(gPsiRegion, R.string.ae_psiphon_region, (f)!!.psiphonRegion, R.string.country_any, null)
        // Handshake through Psiphon: separate subsection with its own
        // switch and country. It works with Psiphon off (handshake
        // US + Psiphon off), with Psiphon on, or off while Psiphon
        // is on; none of the three touches the others.
        var gHandshake: LinearLayout? = aeGroup(box)
        var hsPsi: Switch? = aeSwitch(gHandshake, R.string.ae_handshake_psiphon, R.string.ae_handshake_psiphon_desc, (f)!!.handshakePsiphon)
        var gHsCountry: LinearLayout? = aeGroup(gHandshake)
        var handshakeRegion: Array<String?>? = aeCountry(gHsCountry, R.string.ae_handshake_region, (f)!!.handshakeRegion, R.string.country_any, null)
        // Country only when handshake switch is on (owner).
        (gHsCountry)!!.setVisibility((if ((f)!!.handshakePsiphon) View.VISIBLE else View.GONE))
        var gPsiDetails: LinearLayout? = aeGroup(box)
        var psiMode: IntArray? = intArrayOf(aeIdx(AetherEditor.PSIPHON_MODES, (f)!!.psiphonMode))
        aeChooser(gPsiDetails, R.string.ae_psiphon_mode, 0, AetherEditor.PSIPHON_MODES, arrayOf("Automatic", "CDN fronting only", "Direct only"), psiMode)
        var tacticsMode: IntArray? = intArrayOf(aeIdx(AetherEditor.TACTICS_MODES, (f)!!.psiphonTacticsMode))
        aeChooser(gPsiDetails, R.string.ae_psiphon_tactics_mode, 0, AetherEditor.TACTICS_MODES, arrayOf("Automatic", "Off", "On"), tacticsMode)
        var psiTactics: EditText? = aeInput(gPsiDetails, R.string.ae_psiphon_tactics, 0, (f)!!.psiphonTactics, true)
        var psiCdnIps: EditText? = aeInput(gPsiDetails, R.string.ae_psiphon_cdn_ips, 0, (f)!!.psiphonCdnIps, true)
        var psiCdnSni: EditText? = aeSniInput(gPsiDetails, R.string.ae_psiphon_cdn_sni, 0, (f)!!.psiphonCdnSni, AetherEditor.CDN_SNI_PRESETS)
        // CDN edge lists: collapsible, one toggle per official set.
        var cdnBox: LinearLayout? = aeCollapsible(gPsiDetails, getString(R.string.ae_psiphon_cdn_sets), false)
        var cdnLabels: Array<String?>? = arrayOf("Cloudflare", "Fastly", "CloudFront", "Akamai", "Bunny", "Vercel", "GitHub", "Curated", "Legacy")
        var cdnOn: MutableSet<String?>? = java.util.HashSet<String?>()
        __loop197@ for (part in (java.util.regex.Pattern.compile("[,\\s]+").split(((f)!!.psiphonCdnSets)!!))!!) {
            if (!((part)!!.isEmpty())) {
                (cdnOn)!!.add(((part)!!.trim { it <= ' ' })!!.lowercase(java.util.Locale.ROOT))
            }
        }
        var cdnSwitches: Array<Switch?>? = arrayOfNulls<Switch>((AetherEditor.CDN_SETS)!!.size)
        var i____loop198: Int = 0
        __loop198@ while ((i____loop198 < (AetherEditor.CDN_SETS)!!.size)) {
            var row: LinearLayout? = LinearLayout(this)
            (row)!!.setOrientation(LinearLayout.HORIZONTAL)
            (row)!!.setGravity(Gravity.CENTER_VERTICAL)
            (row)!!.setPadding(dp(14), dp(4), dp(14), dp(4))
            var lab: TextView? = tv(((((cdnLabels)!![i____loop198] + " (") + (AetherEditor.CDN_SETS)!![i____loop198]) + ")"), 14, (P)!!.text, false)
            (lab)!!.setSingleLine(true)
            (lab)!!.setEllipsize(android.text.TextUtils.TruncateAt.END)
            (row)!!.addView(lab, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
            var sw: Switch? = Switch(this)
            (sw)!!.setChecked((cdnOn)!!.contains(((AetherEditor.CDN_SETS)!![i____loop198])!!))
            tintSwitch(sw)
            (cdnSwitches)!![i____loop198] = sw
            (row)!!.addView(sw)
            (row)!!.setOnClickListener({ v -> (sw)!!.setChecked(!((sw)!!.isChecked())) })
            (cdnBox)!!.addView(row)
            i____loop198++
        }
        // No dead switch (audit v2.58): bundled list is the
        // only supported source; show it as fixed text.
        var psiBundled: Switch? = Switch(this)
        (psiBundled)!!.setChecked(true)
        (psiBundled)!!.setEnabled(false)
        var clearPsi: Button? = compactBtn(btn(getString(R.string.ae_clear_psiphon), (P)!!.surface2, (P)!!.teal), 14)
        (gPsiDetails)!!.addView(clearPsi)
        (gPsiDetails)!!.addView(tv(getString(R.string.ae_clear_psiphon_desc), 12, (P)!!.muted, false))
        (clearPsi)!!.setOnClickListener({ v -> run __lam199@{
            if (serviceBusy()) {
                toast(getString(R.string.asset_busy_disconnect))
                return@__lam199
            }
            Thread({ run __lam200@{
                var claim5: Any? = Any()
                var claimed5: Boolean = AetherEngine.claimScan(claim5)
                var gone5: Boolean = false
                try {
                    var dir5 = java.io.File(getFilesDir(), "aether/psiphon")
                    deleteRecursive(dir5)
                    deleteRecursive(java.io.File(getFilesDir(),
                        "aether/psiphon-tactics.json"))
                    gone5 = !dir5.exists()
                } finally {
                    if (claimed5) AetherEngine.releaseScanClaim(claim5)
                }
                (handler)!!.post(({ run __lam201@{
                    if (alive()) {
                        toast(getString(if (gone5)
                            R.string.ae_psiphon_cleared
                            else R.string.manual_invalid))
                    }
                } })!!)
            } }).start()
        } })
        // WARP keys + API: each in its own collapsible subsection,
        // closed by default; values preserved while hidden.
        aeSection(box, R.string.ae_section_keys)
        // Keys live on their own sheet (showAetherKeysSheet);
        // priv/pub are the same instances the editor save
        // reads, held detached until the sheet opens.
        var keysInner: LinearLayout? = LinearLayout(this)
        (keysInner)!!.setOrientation(LinearLayout.VERTICAL)
        var priv: EditText? = aeInput(keysInner, R.string.ae_private_key, R.string.ae_keys_desc, (f)!!.privateKey, true)
        var pub: EditText? = aeInput(keysInner, R.string.ae_public_key, R.string.ae_keys_desc, (f)!!.publicKey, true)
        var warpStatusRef: Array<TextView?>? = arrayOfNulls<TextView>(1)
        var warpGetBtnRef: Array<Button?>? = arrayOfNulls<Button>(1)
        var warpLastStatus: Array<String?>? = arrayOfNulls<String>(1)
        var warpGetActionRef: Array<Runnable?>? = arrayOfNulls<Runnable>(1)
        var openAetherKeys: Runnable? = object : Runnable {
            override fun run() {
                showAetherKeysSheet(keysInner,
                    (warpGetActionRef)!![0], warpStatusRef,
                    warpGetBtnRef, warpLastStatus)
            }
        }
        var keysOpenBtn: Button? = compactBtn(btn(
            getString(R.string.ae_keys_collapsible),
            (P)!!.surface2, (P)!!.primaryLight), 14)
        (keysOpenBtn)!!.setOnClickListener({ v ->
            (openAetherKeys)!!.run() })
        (box)!!.addView(keysOpenBtn)
        var apiAddrBox: LinearLayout? = aeCollapsible(keysInner, getString(R.string.ae_api_address), false)
        var apiAddress: EditText? = aeInput(apiAddrBox, R.string.ae_api_address, 0, (f)!!.apiAddress, true)
        (apiAddress)!!.setHint(getString(R.string.ae_api_default_hint, (AetherEditor.API_HOST_DEFAULT + ":443")))
        var apiSniBox: LinearLayout? = aeCollapsible(keysInner, getString(R.string.ae_api_sni), false)
        var apiSni: EditText? = aeSniInput(apiSniBox, R.string.ae_api_sni, 0, (f)!!.apiSni, AetherEditor.API_SNI_PRESETS)
        (apiSni)!!.setHint(getString(R.string.ae_api_default_hint, AetherEditor.API_HOST_DEFAULT))
        var apiHostBox: LinearLayout? = aeCollapsible(keysInner, getString(R.string.ae_api_host), false)
        var apiHost: EditText? = aeInput(apiHostBox, R.string.ae_api_host, 0, (f)!!.apiHost, true)
        (apiHost)!!.setHint(getString(R.string.ae_api_default_hint, AetherEditor.API_HOST_DEFAULT))
        var apiDomains: LinearLayout? = LinearLayout(this)
        (apiDomains)!!.setOrientation(LinearLayout.HORIZONTAL)
        __loop202@ for (domain in arrayOf((AetherEditor.API_HOST_DEFAULT)!!, (AetherEditor.API_HOST_FALLBACK)!!)) {
            var db: Button? = compactBtn(btn(domain, (P)!!.surface2, (P)!!.primaryLight), 12)
            (db)!!.setOnClickListener({ v -> run __lam203@{
                (apiHost)!!.setText(domain)
                (apiSni)!!.setText(domain)
            } })
            var dlp: LinearLayout.LayoutParams? = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            (dlp)!!.setMargins(dp(3), dp(2), dp(3), dp(2))
            (db)!!.setLayoutParams(dlp)
            (apiDomains)!!.addView(db)
        }
        (apiHostBox)!!.addView(apiDomains)
        aeSection(box, R.string.ae_section_network)
        var gAddr: LinearLayout? = aeGroup(box)
        var address: EditText? = aeInput(gAddr, R.string.ae_address, R.string.ae_address_desc, (f)!!.address, true)
        // Empty port = scan; show it empty, never as 0 or 443.
        var port: EditText? = aeInput(gAddr, R.string.ae_port, 0, (if (((f)!!.port > 0)) java.lang.String.valueOf((f)!!.port) else ""), true)
        (port)!!.setInputType(InputType.TYPE_CLASS_NUMBER)
        var gHops: LinearLayout? = aeGroup(box)
        var outerHop: EditText? = aeInput(gHops, R.string.ae_outer_hop, 0, (f)!!.outerHop, true)
        var innerHop: EditText? = aeInput(gHops, R.string.ae_inner_hop, 0, (f)!!.innerHop, true)
        var gNat64: LinearLayout? = aeGroup(box)
        var nat64: EditText? = aeSniInput(gNat64, R.string.ae_nat64, R.string.ae_nat64_desc, (f)!!.nat64, arrayOf("off", "NL", "GB", "FI", "US"))
        (gNat64)!!.addView(tv(getString(R.string.ae_nat64_desc), 12, (P)!!.muted, false))
        var ip: IntArray? = intArrayOf(aeIdx(AetherEditor.IP_VERSIONS, (f)!!.ipVersion))
        var ipBtn: Button? = aeChooser(box, R.string.ae_ip_version, R.string.ae_ip_version_desc, AetherEditor.IP_VERSIONS, arrayOf("IPv4+IPv6", "IPv4", "IPv6"), ip)
        // Other settings: collapsible, closed by default.
        var otherBox: LinearLayout? = aeCollapsible(box, getString(R.string.ae_other_settings), false)
        var dnsInside: Switch? = Switch(this)
        (dnsInside)!!.setChecked(true)
        var targetStrategy: IntArray? = intArrayOf(aeIdx(AetherEditor.TARGET_STRATEGIES, (f)!!.targetStrategy))
        aeChooser(otherBox, R.string.ae_target_strategy, 0, AetherEditor.TARGET_STRATEGIES, arrayOf("Default", "ForceIPv4", "ForceIPv6", "ForceIPv4v6", "ForceIPv6v4"), targetStrategy)
        // Live field matrix: protocol/transport/psiphon/handshake
        // decide which groups exist on screen; hidden values are
        // kept but never applied (model + engine gate them too).
        var lastProto: IntArray? = intArrayOf((proto)!![0])
        (updateVis)!![0] = object : Runnable { override fun run() { run __lam204@{
            var pr: String? = (protoValues)!![(proto)!![0]]
            if (((proto)!![0] != (lastProto)!![0])) {
                // Owner: scanned address/port belongs to the old
                // protocol; clear it so the endpoint is re-scanned
                // for the newly chosen protocol.
                (lastProto)!![0] = (proto)!![0]
                (address)!!.setText("")
                (port)!!.setText("")
                (outerHop)!!.setText("")
                (innerHop)!!.setText("")
            }
            var tr: String? = (AetherEditor.TRANSPORTS)!![(transport)!![0]]
            var vis: MutableSet<String?>? = AetherEditor.visibleGroups(pr, tr, (if ((psiOn)!!.isChecked()) (AetherEditor.SHAPES)!![(psi)!![0]] else "off"), (hsPsi)!!.isChecked())
            (gTransport)!!.setVisibility((if ((vis)!!.contains("transport")) View.VISIBLE else View.GONE))
            (gSni)!!.setVisibility(View.GONE)
            (gEch)!!.setVisibility((if ((vis)!!.contains("ech")) View.VISIBLE else View.GONE))
            (gFragment)!!.setVisibility((if ((vis)!!.contains("fragment")) View.VISIBLE else View.GONE))
            (gFp)!!.setVisibility((if ((vis)!!.contains("fingerprint")) View.VISIBLE else View.GONE))
            (gOpener)!!.setVisibility((if ((vis)!!.contains("opener")) View.VISIBLE else View.GONE))
            (gHandshake)!!.setVisibility((if ((vis)!!.contains("handshake")) View.VISIBLE else View.GONE))
            (gPsiRegion)!!.setVisibility((if ((psiOn)!!.isChecked()) View.VISIBLE else View.GONE))
            (gPsiDetails)!!.setVisibility((if ((vis)!!.contains("psiphonDetails")) View.VISIBLE else View.GONE))
            (gAddr)!!.setVisibility((if ((vis)!!.contains("addressPort")) View.VISIBLE else View.GONE))
            (gHops)!!.setVisibility((if ((vis)!!.contains("hops")) View.VISIBLE else View.GONE))
            (gNat64)!!.setVisibility((if ((vis)!!.contains("nat64")) View.VISIBLE else View.GONE))
        } } }
        (hsPsi)!!.setOnCheckedChangeListener({ b, checked -> run __lam205@{
            (gHsCountry)!!.setVisibility((if (checked) View.VISIBLE else View.GONE))
            if (((updateVis)!![0] != null)) {
                ((updateVis)!![0])!!.run()
            }
        } })
        ((updateVis)!![0])!!.run()
        var collectRef: Array<java.util.function.Supplier<AetherEditor.Fields?>?>? = arrayOfNulls<java.util.function.Supplier<AetherEditor.Fields?>>(1)
        var scanBtn: Button? = compactBtn(btn(getString(R.string.ae_scan_endpoint), (P)!!.surface2, (P)!!.teal), 14)
        (box)!!.addView(scanBtn)
        // Round-by-round endpoint scan with a real cancel: the same
        // button becomes Cancel while the scan is really running
        // (animated dots/alpha only then, static under reduced
        // motion), and rounds keep starting fresh until the engine
        // really connects through an endpoint or the user cancels.
        var scanSession: Array<AetherEngine.ScanSession?>? = arrayOf(null)
        var scanEngine: Array<AetherEngine?>? = arrayOf(null)
        var scanning: BooleanArray? = booleanArrayOf(false)
        var scanBtnAnim: Array<Runnable?>? = arrayOfNulls<Runnable>(1)
        var scanBtnDots: IntArray? = intArrayOf(0)
        var scanStartMs26: LongArray? = longArrayOf(0L)
        var scanAttempts26: IntArray? = intArrayOf(0)
        var scanCancelling27: BooleanArray? = booleanArrayOf(false)
        (scanBtnAnim)!![0] = object : Runnable { override fun run() { run __lam206@{
            // Animate only while really scanning and on screen.
            if ((!((scanning)!![0]) || !((scanBtn)!!.isAttachedToWindow()))) {
                return@__lam206
            }
            (scanBtn)!!.setTextColor((P)!!.red)
            (scanBtn)!!.setContentDescription("\u2715 " +
                getString(R.string.cancel))
            var round: Int = (if (((scanSession)!![0] != null)) ((scanSession)!![0])!!.round() else 0)
            // Elapsed + attempts visible (batch3-26): stuck
            // vs progressing is readable at a glance.
            var elapsed26: Long = if ((scanStartMs26)!![0] > 0L)
                (System.currentTimeMillis() - (scanStartMs26)!![0]) / 1000L else 0L
            var label: String? = "\u2715 " + getString(R.string.cancel) +
                " \u2022 " + (elapsed26 / 60) + ":" +
                java.lang.String.format(java.util.Locale.ROOT, "%02d", (elapsed26 % 60)) +
                (if (((scanSession)!![0] != null) && ((scanSession)!![0])!!.hasResult()) " \u2022 " + ((scanSession)!![0])!!.bestPingMs() + " ms" else "")
            if (!(Health.scanAnimating(true, animatorScale()))) {
                // Reduced motion: static cancel label (round still
                // updates), no dot/alpha animation, slow tick only.
                if (!((label)!!.equals(((scanBtn)!!.getText())!!.toString()))) {
                    (scanBtn)!!.setText(label)
                }
                (scanBtn)!!.setAlpha(1f)
                (handler)!!.postDelayed(((scanBtnAnim)!![0])!!, 1000)
                return@__lam206
            }
            (scanBtnDots)!![0] = ((((scanBtnDots)!![0] + 1)) % 4)
            var sb: StringBuilder? = StringBuilder(label)
            var i____loop207: Int = 0
            __loop207@ while ((i____loop207 < (scanBtnDots)!![0])) {
                (sb)!!.append('.')
                i____loop207++
            }
            (scanBtn)!!.setText((sb)!!.toString())
            (scanBtn)!!.setAlpha(1f) // opaque cancel (qa v3.04)
            ((((scanBtn)!!.animate())!!.alpha(1f))!!.setDuration(dur((280).toLong())))!!.start()
            (handler)!!.postDelayed(((scanBtnAnim)!![0])!!, 320)
        } } }
        (scanBtn)!!.setOnClickListener({ v -> run __lam208@{
            if ((scanning)!![0]) {
                // Real cancel: flag the session and stop the engine
                // process off the UI thread (stop can wait seconds);
                // the scan thread then cleans up and resets the
                // button. Nothing is written to the editor.
                val cancelledSession: AetherEngine.ScanSession? = (scanSession)!![0]
                if ((cancelledSession != null)) {
                    (cancelledSession)!!.cancel()
                }
                var eng: AetherEngine? = (scanEngine)!![0]
                if ((eng != null)) {
                    // Claim released ONLY by the scan thread's
                    // finally (audit v2.62): early release let a
                    // new scan/connect race the old thread on
                    // the same ports/state-dir.
                    Thread({ run __lam209@{
                        try {
                            (eng)!!.stop()
                        } catch (ignored: Exception) {
                        }
                    } }, "aether-scan-cancel").start()
                }
                // Cancelling state until the claim is really
                // released (batch3-27): the button must not
                // look ready while cleanup still holds it. The
                // scan thread's finish (session identity check)
                // resets the button and writes nothing.
                (scanCancelling27)!![0] = true
                (handler)!!.removeCallbacks(((scanBtnAnim)!![0])!!)
                ((scanBtn)!!.animate())!!.cancel()
                (scanBtn)!!.setAlpha(1f)
                (scanBtn)!!.setEnabled(false)
                (scanBtn)!!.setText(getString(R.string.speed_cancelled) + "…")
                // scan-ui-6: TalkBack announce cancel once.
                try { (scanBtn)!!.announceForAccessibility(getString(R.string.speed_cancelled)) } catch (ignored: Throwable) {}
                return@__lam208
            }
            if (((IcyVpnService.running || (IcyVpnService.statusCode == IcyVpnService.ST_CONNECTING)) || ((collectRef)!![0] == null))) {
                toast(getString(R.string.ae_scan_disconnect_first))
                return@__lam208
            }
            // Psiphon-only has no WARP endpoint to scan: the
            // engine never logs a selected endpoint there, so a
            // no-cap scan would spin forever (audit v2.46).
            if (((collectRef)!![0] != null)) {
                var cf: AetherEditor.Fields? = ((collectRef)!![0])!!.`get`()
                if ("only".equals((cf)!!.psiphon)) {
                    toast(getString(R.string.ae_endpoint_none))
                    return@__lam208
                }
            }
            val session: AetherEngine.ScanSession? = AetherEngine.ScanSession()
            val engine: AetherEngine? = AetherEngine()
            if (!(AetherEngine.claimScan(session))) {
                toast(getString(R.string.ae_scan_disconnect_first))
                return@__lam208
            }
            // Write-then-read ordering vs connect claim: connect sets
            // CONNECTING before checking SCAN_ACTIVE, so rechecking
            // here closes the scan/connect race (audit v2.27).
            if ((IcyVpnService.running || (IcyVpnService.statusCode == IcyVpnService.ST_CONNECTING))) {
                AetherEngine.releaseScanClaim(session)
                toast(getString(R.string.ae_scan_disconnect_first))
                return@__lam208
            }
            // Capture editor fields on the UI thread; rounds reuse
            // them and never read EditTexts from the scan thread.
            val scanFields: AetherEditor.Fields? = ((collectRef)!![0])!!.`get`()
            if (!((java.util.Arrays.asList(*(AetherEditor.SCAN_MODES)!!))!!.contains(((scanFields)!!.scan)!!))) {
                (scanFields)!!.scan = "turbo"
            }
            // IP family is the editor choice (v2.78): forcing
            // both broke v4-only/v6-only scan intent.
            (scanSession)!![0] = session
            (scanEngine)!![0] = engine
            AetherEngine.registerScan(session, engine)
            (scanning)!![0] = true
            (scanCancelling27)!![0] = false
            (scanStartMs26)!![0] = System.currentTimeMillis()
            (scanAttempts26)!![0] = 0
            (scanBtn)!!.setEnabled(true)
            (scanBtnDots)!![0] = 0
            (handler)!!.post(((scanBtnAnim)!![0])!!)
            Thread({ run __lam210@{
                // Real scan: the official engine itself scans on the
                // user's current network (operator/route/IPv4-IPv6),
                // round after round, until it really connects. An
                // endpoint counts only when the engine selected it
                // (data-plane log) AND real HTTPS traffic through
                // the engine SOCKS succeeded while that same
                // endpoint was active; its measured ping is recorded
                // and the lowest measured ping wins. A TCP-only
                // probe of random anycast IPs gave endpoints that
                // never connect, so it is never used here.
                var lastStartError: String? = ""
                var sniMove: java.util.concurrent.atomic.AtomicReference<String?>? = java.util.concurrent.atomic.AtomicReference<String?>("")
                try {
                    if (!((session)!!.isCancelled())) {
                        // single engine scan session
                        var round: Int = (session)!!.nextRound()
                        var tmp: Profile? = AetherEditor.toProfile(scanFields, existing)
                        (tmp)!!.address = ""
                        (tmp)!!.port = 0
                        __loop211@ for (k in arrayOf("outer_hop", "outerHop", "wiw_outer", "mim_outer", "gool_outer", "inner_hop", "innerHop", "wiw_inner", "mim_inner", "gool_peer", "gool_inner", "peer", "endpoint")) {
                            ((tmp)!!.params)!!.remove(k)
                        }
                        (tmp)!!.manualScan = true
                        // transient, never saved
                        var ep: java.util.concurrent.atomic.AtomicReference<String?>? = java.util.concurrent.atomic.AtomicReference<String?>("")
                        var epOuter: java.util.concurrent.atomic.AtomicReference<String?>? = java.util.concurrent.atomic.AtomicReference<String?>("")
                        var epInner: java.util.concurrent.atomic.AtomicReference<String?>? = java.util.concurrent.atomic.AtomicReference<String?>("")
                        (sniMove)!!.`set`("")
                        try {
                            (engine)!!.start(this, tmp, (getApplicationInfo())!!.nativeLibraryDir, java.io.File(getFilesDir(), "aether"), object : AetherEngine.LogSink { override fun log(line: String?) { run __lam212@{
                                var e: String? = AetherEngine.parseEndpointLog(line)
                                var ho: String? = AetherEngine.parseHopEndpointLog(line, false)
                                var hi: String? = AetherEngine.parseHopEndpointLog(line, true)
                                var sm293: String? = AetherEngine.parseMasqueSniMove(line)
                                if (!((sm293)!!.isEmpty())) (sniMove)!!.`set`(sm293)
                                // v2.90: a new outer must not
                                // pair with a stale inner from
                                // a previous attempt.
                                if ((!((ho)!!.isEmpty()) && !((ho)!!.equals((epOuter)!!.`get`())))) {
                                    (epOuter)!!.`set`(ho)
                                    (epInner)!!.`set`("")
                                } else if (((((!((e)!!.isEmpty()) && ((epInner)!!.`get`())!!.isEmpty()) && (AetherEditor.scanRequiresPair((scanFields)!!.protocol) || AetherEditor.scanOuterOnly((scanFields)!!.protocol))) && !((e)!!.equals((epOuter)!!.`get`()))) && !((((line)!!)!!.lowercase(java.util.Locale.ROOT))!!.contains("wireguard")))) {
                                    // v3.02 root fix: gool/mim outer-only,
                                    // generic candidate/selected line IS
                                    // the outer endpoint; gating on
                                    // scanRequiresPair left epOuter empty
                                    // and WG-over-MASQUE scan never recorded.
                                    // v2.93: a selected WireGuard
                                    // endpoint in gool is the INNER
                                    // hop; treating it as a new
                                    // outer cleared inner forever.
                                    (epOuter)!!.`set`(e)
                                    (epInner)!!.`set`("")
                                }
                                if (!((hi)!!.isEmpty())) {
                                    (epInner)!!.`set`(hi)
                                }
                                // qa-fixed3 A1 + v2.95 root fix:
                                // gool/mim record the proven outer
                                // alone (inner optional, appended
                                // only when a distinct inner was
                                // really logged); only wiw/
                                // gool = WARP-in-WARP (pairRequired /
                                // scanRequiresPair) wait for a
                                // distinct pair. The SOCKS probe
                                // below still proves real traffic
                                // before recording.
                                if ((AetherEditor.scanOuterOnly((scanFields)!!.protocol) || ((AetherEditor.twoHops((scanFields)!!.protocol) && !(AetherEditor.pairRequired((scanFields)!!.protocol))) && !(AetherEditor.scanRequiresPair((scanFields)!!.protocol))))) {
                                    val outer295: String = (epOuter)!!.`get`() ?: ""
                                    // Outer-only result clears any
                                    // stale inner (audit v3.04) so
                                    // it cannot pair with this outer
                                    // in a later round.
                                    e = if (((epInner)!!.get() ?: "").isEmpty()) outer295 else outer295 + "\n" + (epInner)!!.get()
                                } else if (((((AetherEditor.scanRequiresPair((scanFields)!!.protocol) || AetherEditor.pairRequired((scanFields)!!.protocol)) && !(((epOuter)!!.`get`())!!.isEmpty())) && !(((epInner)!!.`get`())!!.isEmpty())) && !(((epOuter)!!.`get`())!!.equals((epInner)!!.`get`())))) {
                                    e = (((epOuter)!!.`get`() + "\n") + (epInner)!!.`get`())
                                } else if ((AetherEditor.scanRequiresPair((scanFields)!!.protocol) || AetherEditor.pairRequired((scanFields)!!.protocol))) {
                                    e = ""
                                }
                                // Track latest endpoint
                                // (v2.79): only an endpoint
                                // stable across a successful
                                // probe is recorded, so the
                                // first recorded = first
                                // proven healthy, not merely
                                // first logged (may be dead).
                                if (!((e)!!.isEmpty())) {
                                    (ep)!!.`set`(e)
                                }
                            } } })
                        } catch (e: Exception) {
                            // Deterministic start failure (no binary
                            // for this CPU, port squatted) must not
                            // spin forever with no message: 5 identical
                            // failures end the scan with the real
                            // error shown (audit v2.45). Transient
                            // failures still retry without a cap.
                            lastStartError = java.lang.String.valueOf((e)!!.message)
                            val startErr: String? = lastStartError
                            (handler)!!.post(({ toast(getString(R.string.ae_scan) + ": " + startErr) })!!) // scan-ui-7: localized scan error
                        }
                        if ((lastStartError)!!.isEmpty()) {
                            // Psiphon chain/reverse startup is slow:
                            // give the round extra time so the scan
                            // waits for the chain instead of giving up
                            // before the endpoint can appear.
                            // Plain endpoint scan (v2.78): no Psiphon,
                            // no handshake helper, and NO app-side
                            // deadline cap: the scan runs until the
                            // first healthy endpoint, user cancel, or
                            // definite engine death.
                            // Chain/reverse Psiphon scans get
                            // the longer probe timeout
                            // (batch3-25), from the snapshot.
                            var psiScan: Boolean = ((scanFields)!!.psiphon != null
                                && !("off".equals((scanFields)!!.psiphon))
                                && !((scanFields)!!.psiphon)!!.isEmpty())
                                || ((scanFields)!!.protocol ?: "").contains("chain", true)
                                || ((scanFields)!!.protocol ?: "").contains("reverse", true)
                            var settleDeadline: Long = (0).toLong()
                            var epStableSince311: Long = 0L
                            var epStableValue311: String? = ""
                            var attempt: Int = 0
                            var roundSamples: Int = 0
                            __loop213@ while ((!((session)!!.isCancelled()) && !(session)!!.deadlineReached() && (engine)!!.isRunning())) {
                                var epBefore: String? = (ep)!!.`get`()
                                if ((epBefore)!!.isEmpty()) {
                                    // No endpoint logged yet: do
                                    // not probe (batch3-24).
                                    sleepScan(session, AetherEngine.ScanSession.PROBE_INTERVAL_MS)
                                    continue@__loop213
                                }
                                // Escalate by attempt, not round
                                // (audit v2.80): the scan is a single
                                // session, round stayed 1, so the
                                // 2400/4800ms branches were dead and
                                // a healthy high-RTT endpoint could
                                // never pass a 1200ms HTTPS probe.
                                (scanAttempts26)!![0] = attempt + 1
                                if (!(epBefore)!!.equals(epStableValue311)) {
                                    epStableValue311 = epBefore
                                    epStableSince311 = System.currentTimeMillis()
                                }
                                // v3.11 (owner phone: 639s, 23764 probes, no result):
                                // engine-selected endpoint stable 30s + real SOCKS
                                // greeting = scan result, like PattNG; external HTTPS
                                // probe alone must not spin forever.
                                // v3.14 PattNG reference: scan ends on the
                                // engine-selected endpoint line itself; no
                                // external HTTPS/greeting gate may spin it.
                                if (System.currentTimeMillis() - epStableSince311 >= 3000L) {
                                    var greetT0: Long = System.currentTimeMillis()
                                    var greetOk: Boolean = (engine)!!.waitSocks((engine)!!.exitPortFor(tmp), 1500L)
                                    var greetMs: Long = Math.max(1L, System.currentTimeMillis() - greetT0)
                                    if (greetOk && (session)!!.record(epBefore, greetMs)) {
                                        roundSamples++
                                        break@__loop213
                                    }
                                    epStableSince311 = System.currentTimeMillis()
                                }
                                var ms: Long = (engine)!!.probeSocksOnce((engine)!!.exitPortFor(tmp), (AetherEngine.ScanSession.probeTimeoutMs(psiScan, (1 + (attempt / 15)))).toInt(), attempt++)
                                // Attribute the sample only when the same
                                // validated endpoint was active before
                                // and after the probe; an endpoint that
                                // appeared/changed mid-probe is measured
                                // again on the next probe, never guessed.
                                if (((((ms > (0).toLong()) && !((epBefore)!!.isEmpty())) && (epBefore)!!.equals((ep)!!.`get`())) && (session)!!.record(epBefore, ms))) {
                                    roundSamples++
                                    if ((settleDeadline == (0).toLong())) {
                                        settleDeadline = (System.currentTimeMillis() + AetherEngine.ScanSession.SETTLE_MS)
                                    }
                                    // Inner-hop display grace (v3.02):
                                    // first proven outer often precedes
                                    // the inner log line.
                                    var innerGrace302: Boolean = Health.innerScanGraceActive(
                                        AetherEditor.scanOuterOnly((scanFields)!!.protocol),
                                        !((epInner)!!.`get`())!!.isEmpty(),
                                        settleDeadline,
                                        System.currentTimeMillis())
                                    if ((session)!!.enoughCandidates(round) && !innerGrace302) {
                                        break@__loop213
                                    }
                                    if (!((epInner)!!.`get`())!!.isEmpty()
                                        && !((ep)!!.`get`())!!.isEmpty()) {
                                        (session)!!.record((ep)!!.`get`(), ms)
                                        break@__loop213
                                    }
                                }
                                // Settle only on THIS round's samples:
                                // hasResult() from an earlier round with
                                // settleDeadline==0 broke every later
                                // round after one probe (audit v2.24).
                                // Table 27: settle-fail honours
                                // the same inner grace; it may
                                // not end the scan ~1s after the
                                // first proven outer endpoint.
                                var settleGrace27: Boolean = Health.innerScanGraceActive(
                                    AetherEditor.scanOuterOnly((scanFields)!!.protocol),
                                    !((epInner)!!.`get`())!!.isEmpty(),
                                    settleDeadline,
                                    System.currentTimeMillis())
                                if (((((roundSamples > 0) && (settleDeadline > (0).toLong())) && (session)!!.hasResult()) && (System.currentTimeMillis() >= settleDeadline) && !settleGrace27)) {
                                    break@__loop213
                                }
                                sleepScan(session, AetherEngine.ScanSession.PROBE_INTERVAL_MS)
                            }
                        }
                    }
                } finally {
                    // Single session ends here: result,
                    // no-result error, or cancel. No app-side
                    // retry rounds.
                    var scanStopConfirmed: Boolean = false
                    try {
                        scanStopConfirmed = (engine)!!.stop()
                    } catch (ignored: Exception) {
                    }
                    AetherEngine.unregisterScan(session)
                    // Claim released only after confirmed engine
                    // death; an unconfirmed stop keeps the claim
                    // so no concurrent scan/connect spawns over it.
                    if (scanStopConfirmed) {
                        AetherEngine.releaseScanClaim(session)
                    }
                }
                var cancelled: Boolean = (session)!!.isCancelled()
                var result: String? = (if (cancelled) "" else (session)!!.bestEndpoint())
                var ms: Long = ((if (cancelled) (-(1)).toLong() else (session)!!.bestPingMs())).toLong()
                (handler)!!.post(({ run __lam214@{
                    if (((scanSession)!![0] != session)) {
                        return@__lam214
                    }
                    // cancelled
                    (scanning)!![0] = false
                    (scanCancelling27)!![0] = false
                    (scanSession)!![0] = null
                    (scanEngine)!![0] = null
                    (handler)!!.removeCallbacks(((scanBtnAnim)!![0])!!)
                    ((scanBtn)!!.animate())!!.cancel()
                    (scanBtn)!!.setAlpha(1f)
                    (scanBtn)!!.setEnabled(true)
                    (scanBtn)!!.setText(getString(R.string.ae_scan_endpoint))
                    if (cancelled) {
                        toast(getString(R.string.cancel))
                    } else if (((result)!!.isEmpty() || (ms <= (0).toLong()))) {
                        toast(getString(R.string.ae_endpoint_none))
                    } else if (((collectRef)!![0] != null)) {
                        var now: AetherEditor.Fields? = ((collectRef)!![0])!!.`get`()
                        if (AetherEditor.applyScannedEndpoint(now, result, ms, (scanFields)!!.protocol)) {
                            // Reference audit: persist engine SNI move.
                            if (!(((sniMove)!!.`get`())!!.isEmpty())) {
                                (now)!!.sni = (sniMove)!!.`get`()
                                (sni)!!.setText((sniMove)!!.`get`())
                            }
                            if (AetherEditor.scannedEndpointIsOuterHop((now)!!.protocol)) {
                                (outerHop)!!.setText((now)!!.outerHop)
                                (innerHop)!!.setText((now)!!.innerHop)
                            } else {
                                (address)!!.setText((now)!!.address)
                                (port)!!.setText(java.lang.String.valueOf((now)!!.port))
                            }
                            // Keep the user's IP-family choice
                            // (batch3-29): only widen when the
                            // endpoint family cannot connect
                            // under the current choice.
                            var epV6: Boolean = (result)!!.contains("[")
                            if ((epV6 && (ip)!![0] == 1)
                                || (!epV6 && (ip)!![0] == 2)) {
                                (ip)!![0] = 0
                                (ipBtn)!!.setText("IPv4+IPv6  ⌄")
                            }
                            var innerNeeded: Boolean = (((AetherEditor.pairRequired((now)!!.protocol) || AetherEditor.scanRequiresPair((now)!!.protocol))) && (((now)!!.innerHop)!!.trim { it <= ' ' })!!.isEmpty())
                            // Endpoint itself never in a toast
                            // (batch3-14): ping only.
                            // scan-ui-4: persistent result on button
                            var scanResult4: String? = (if (innerNeeded) getString(R.string.ae_endpoint_inner_needed) else getString(R.string.ae_endpoint_found, (ms.toString() + " ms")))
                            (scanBtn)!!.setText(scanResult4)
                            (scanBtn)!!.setContentDescription(scanResult4)
                            toast(scanResult4)
                        } else {
                            toast(getString(R.string.ae_endpoint_none))
                        }
                    }
                } })!!)
            } }, "aether").start()
        } })
        var warpPickListener: View.OnClickListener? = object : View.OnClickListener { override fun onClick(v: View?) { run __lam215@{
            var labels: Array<String?>? = arrayOf("All", "WireGuard", "MASQUE", "WARP-in-WARP", "MASQUE-in-MASQUE", "WireGuard over MASQUE")
            optionSheet(getString(R.string.ae_warp_keys_mode), labels, -(1), object : java.util.function.IntConsumer { override fun accept(pick: Int) { run __lam216@{
                var mode: String? = (AetherEngine.WARP_KEY_MODES)!![pick]
                var protoForMode: String? = AetherEngine.warpKeyProtocol(mode)
                if (!((protoForMode)!!.isEmpty())) {
                    (proto)!![0] = aeIdx(protoValues, protoForMode)
                    (protoBtn)!!.setText(((protoLabels)!![(proto)!![0]] + "  ⌄"))
                    if (((updateVis)!![0] != null)) {
                        ((updateVis)!![0])!!.run()
                    }
                }
                val warpGen: Int = AetherEngine.WarpReg.begin()
                if (warpGen <= 0) {
                    // Registration already running (finding 21):
                    // surface Cancel state, never start a second.
                    toast(getString(R.string.ae_keys_registering))
                    return@__lam216
                }
                var warpLabel: CharSequence? = (warpKeys)!!.getText()
                (warpKeys)!!.setText(getString(R.string.cancel))
                var warpCancelListener: View.OnClickListener? =
                    object : View.OnClickListener {
                        override fun onClick(cancelView: View?) {
                            AetherEngine.WarpReg.cancel(warpGen)
                            (warpKeys)!!.setEnabled(false)
                            if ((warpGetBtnRef)!![0] != null) {
                                ((warpGetBtnRef)!![0])!!
                                    .setEnabled(false)
                            }
                        }
                    }
                (warpKeys)!!.setOnClickListener(warpCancelListener)
                if ((warpGetBtnRef)!![0] != null) {
                    ((warpGetBtnRef)!![0])!!
                        .setText(getString(R.string.cancel))
                    ((warpGetBtnRef)!![0])!!
                        .setOnClickListener(warpCancelListener)
                }
                (warpLastStatus)!![0] =
                    getString(R.string.ae_keys_registering)
                if ((warpStatusRef)!![0] != null) {
                    ((warpStatusRef)!![0])!!
                        .setText((warpLastStatus)!![0])
                }
                toast(getString(R.string.ae_keys_registering))
                // API fields ride along so registration uses them too.
                var apiSrc: Profile? = Profile()
                ((apiSrc)!!.params)!!.put("api_address", (((apiAddress)!!.getText())!!.toString())!!.trim { it <= ' ' })
                ((apiSrc)!!.params)!!.put("api_sni", (((apiSni)!!.getText())!!.toString())!!.trim { it <= ' ' })
                ((apiSrc)!!.params)!!.put("api_host", (((apiHost)!!.getText())!!.toString())!!.trim { it <= ' ' })
                ((apiSrc)!!.params)!!.put("ech", (if ((ech)!!.isChecked()) "auto" else "off"))
                if ((fragment)!!.isChecked()) {
                    ((apiSrc)!!.params)!!.put("fragment", "1")
                }
                ((apiSrc)!!.params)!!.put("fingerprint", (AetherEditor.FINGERPRINTS)!![(fp)!![0]])
                ((apiSrc)!!.params)!!.put("exit_loc", (f)!!.exitCountry)
                ((apiSrc)!!.params)!!.put("finalMask", (((exitFm)!!.getText())!!.toString())!!.trim { it <= ' ' })
                ((apiSrc)!!.params)!!.put("dialMode", (((exitDm)!!.getText())!!.toString())!!.trim { it <= ' ' })
                Thread({ run __lam218@{
                    var ok: Boolean = registerWarpKeys(mode, apiSrc, warpGen)
                    var cancelled: Boolean = AetherEngine.WarpReg.isCancelled(warpGen)
                    (handler)!!.post(({ run __lam219@{
                        if (ok && !cancelled) {
                            // Fresh keys back into the SAME editor
                            // fields save reads (finding 22); no
                            // extractable key = clear stale keys
                            // so applyWarpKeys cannot overwrite
                            // the new shared identity.
                            var freshKeys = AetherEngine.readIdentityKeys(
                                java.io.File(getFilesDir(), "aether"))
                            (priv)!!.setText(freshKeys.first)
                            (pub)!!.setText(freshKeys.second)
                            // Owner: scanned WARP key is saved for
                            // ALL Aether configs at once, not only
                            // this editor / on editor save.
                            var scannedPriv: String = (freshKeys.first ?: "").trim { it <= ' ' }
                            var scannedPub: String = (freshKeys.second ?: "").trim { it <= ' ' }
                            if (!scannedPriv.isEmpty()) {
                                (f)!!.privateKey = scannedPriv
                                (f)!!.publicKey = scannedPub
                                Thread({ try {
                                    (store)!!.updateData(object : java.util.function.Function<StoreData.Data?, Boolean?> { override fun apply(d: StoreData.Data?): Boolean? {
                                        for (prof in (d!!.profiles)!!) {
                                            if ("aether".equals((prof)!!.protocol)) {
                                                ((prof)!!.params)!!.put("privateKey", scannedPriv)
                                                ((prof)!!.params)!!.put("publicKey", scannedPub)
                                                ((prof)!!.params)!!.remove("private_key")
                                                ((prof)!!.params)!!.remove("public_key")
                                                (prof)!!.credential = scannedPriv
                                            }
                                        }
                                        return true
                                    } })
                                } catch (ignored: Throwable) { } }, "warp-key-save-all").start()
                            }
                        }
                        (warpKeys)!!.setEnabled(true)
                        (warpKeys)!!.setText(warpLabel)
                        // Restore the keys-sheet opener (tag
                        // listener installed below).
                        var restore: Any? = (warpKeys)!!.getTag()
                        if ((restore is View.OnClickListener)) {
                            (warpKeys)!!.setOnClickListener(((restore) as View.OnClickListener?))
                        }
                        if ((warpGetBtnRef)!![0] != null) {
                            ((warpGetBtnRef)!![0])!!.setEnabled(true)
                            ((warpGetBtnRef)!![0])!!.setText(
                                getString(R.string.ae_get_warp_keys))
                            ((warpGetBtnRef)!![0])!!
                                .setOnClickListener({ v2 ->
                                    if ((warpGetActionRef)!![0] != null) {
                                        ((warpGetActionRef)!![0])!!.run()
                                    }
                                })
                        }
                        var warpResult: String? = getString(
                            (if (cancelled) R.string.cancel
                                else (if (ok) R.string.ae_keys_registered
                                    else R.string.ae_keys_failed)))
                        (warpLastStatus)!![0] = warpResult
                        if ((warpStatusRef)!![0] != null) {
                            ((warpStatusRef)!![0])!!
                                .setText(warpResult)
                        }
                        if (alive()) {
                            toast(warpResult)
                        }
                    } })!!)
                } }).start()
            } } })
        } } }
        (warpGetActionRef)!![0] = object : Runnable {
            override fun run() {
                (warpPickListener)!!.onClick(null)
            }
        }
        var warpOpenListener: View.OnClickListener? =
            object : View.OnClickListener {
                override fun onClick(v: View?) {
                    (openAetherKeys)!!.run()
                }
            }
        (warpKeys)!!.setTag(warpOpenListener)
        (warpKeys)!!.setOnClickListener(warpOpenListener)
        // Command preview hidden (owner screenshot v3.10): placeholder text must not show.
        var preview: TextView? = tv("", 11, (P)!!.muted, false)
        (preview)!!.setBackground(rounded((P)!!.surface2, (P)!!.border, 14))
        (preview)!!.setPadding(dp(12), dp(10), dp(12), dp(10))
        (preview)!!.setTypeface(Typeface.MONOSPACE)
        (preview)!!.setTextDirection(View.TEXT_DIRECTION_LTR)
        var collect: java.util.function.Supplier<AetherEditor.Fields?>? = object : java.util.function.Supplier<AetherEditor.Fields?> { override fun get(): AetherEditor.Fields? { return run __lam220@{
            var g: AetherEditor.Fields? = AetherEditor.Fields()
            ((g)!!.extra)!!.putAll(((f)!!.extra)!!)
            (g)!!.remarks = ((remarks)!!.getText())!!.toString()
            (g)!!.protocol = (protoValues)!![(proto)!![0]]
            (g)!!.transport = (AetherEditor.TRANSPORTS)!![(transport)!![0]]
            (g)!!.sni = ((sni)!!.getText())!!.toString()
            (g)!!.ech = (ech)!!.isChecked()
            (g)!!.fragment = (fragment)!!.isChecked()
            (g)!!.scan = (AetherEditor.SCAN_MODES)!![(scan)!![0]]
            (g)!!.obfuscation = (AetherEditor.OBFUSCATIONS)!![(obf)!![0]]
            (g)!!.fingerprint = (AetherEditor.FINGERPRINTS)!![(fp)!![0]]
            (g)!!.opener = (AetherEditor.OPENERS)!![(opener)!![0]]
            (g)!!.handshake = ""
            // merged into switch+country below
            (g)!!.exitCountry = (f)!!.exitCountry
            (g)!!.psiphonRegion = (if ((psiOn)!!.isChecked()) (psiphonRegion)!![0] else "")
            (g)!!.handshakeRegion = (handshakeRegion)!![0]
            (g)!!.outerHop = ((outerHop)!!.getText())!!.toString()
            (g)!!.innerHop = ((innerHop)!!.getText())!!.toString()
            (g)!!.nat64 = ((nat64)!!.getText())!!.toString()
            (g)!!.apiAddress = ((apiAddress)!!.getText())!!.toString()
            (g)!!.apiSni = ((apiSni)!!.getText())!!.toString()
            (g)!!.apiHost = ((apiHost)!!.getText())!!.toString()
            (g)!!.psiphonMode = (AetherEditor.PSIPHON_MODES)!![(psiMode)!![0]]
            (g)!!.psiphonTacticsMode = (AetherEditor.TACTICS_MODES)!![(tacticsMode)!![0]]
            (g)!!.psiphonTactics = ((psiTactics)!!.getText())!!.toString()
            (g)!!.psiphonCdnIps = ((psiCdnIps)!!.getText())!!.toString()
            (g)!!.psiphonCdnSni = ((psiCdnSni)!!.getText())!!.toString()
            var cdnSets: StringBuilder? = StringBuilder()
            var i____loop221: Int = 0
            __loop221@ while ((i____loop221 < (cdnSwitches)!!.size)) {
                if (((cdnSwitches)!![i____loop221])!!.isChecked()) {
                    if (((cdnSets)!!.length > 0)) {
                        (cdnSets)!!.append(',')
                    }
                    (cdnSets)!!.append((AetherEditor.CDN_SETS)!![i____loop221])
                }
                i____loop221++
            }
            (g)!!.psiphonCdnSets = (cdnSets)!!.toString()
            (g)!!.psiphonBundled = (psiBundled)!!.isChecked()
            (g)!!.dnsInside = (dnsInside)!!.isChecked()
            (g)!!.targetStrategy = (AetherEditor.TARGET_STRATEGIES)!![(targetStrategy)!![0]]
            (g)!!.exitNode = (exitValueArr)!![(exitIdx)!![0]]
            (g)!!.exitFinalMask = ((exitFm)!!.getText())!!.toString()
            (g)!!.dialMode = ((exitDm)!!.getText())!!.toString()
            (g)!!.decoySni = ((decoySni)!!.getText())!!.toString()
            (g)!!.psiphon = (if ((psiOn)!!.isChecked()) (AetherEditor.SHAPES)!![(psi)!![0]] else "off")
            (g)!!.handshakePsiphon = (hsPsi)!!.isChecked()
            (g)!!.privateKey = ((priv)!!.getText())!!.toString()
            (g)!!.publicKey = ((pub)!!.getText())!!.toString()
            var prTrim: String = ((g)!!.privateKey ?: "").trim { it <= ' ' }
            if (Profile.validWgKey(prTrim)) {
                (g)!!.publicKey = (X25519.fromPrivate(B64.decodeCanonical(prTrim)))!!.publicKeyB64()!!
            }
            (g)!!.address = ((address)!!.getText())!!.toString()
            var portText: String = (((port)!!.getText())!!.toString())!!.trim { it <= ' ' }
            if ((portText)!!.isEmpty()) {
                (g)!!.port = 0
            } else {
                // empty = scan
                try {
                    (g)!!.port = java.lang.Integer.parseInt(portText)
                } catch (e: Exception) {
                    (g)!!.port = -(1)
                }
            }
            // garbage != scan
            (g)!!.ipVersion = (AetherEditor.IP_VERSIONS)!![(ip)!![0]]
            AetherEditor.normalizeDialMode(g)
            AetherEditor.normalizeHandshakeCombo(g)
            AetherEditor.normalizeReverseCombo(g)
            return@__lam220 g
        } } }
        (collectRef)!![0] = collect
        var previewBtn: Button? = compactBtn(btn(getString(R.string.ae_preview), (P)!!.surface2, (P)!!.primaryLight), 14)
        (previewBtn)!!.setOnClickListener({ v -> (preview)!!.setText(AetherEditor.previewCommand((collect)!!.`get`())) })
        var cmdRow: LinearLayout? = LinearLayout(this)
        (cmdRow)!!.setOrientation(LinearLayout.HORIZONTAL)
        var copyCmd: Button? = compactBtn(btn(getString(R.string.ae_command_copy), (P)!!.surface2, (P)!!.teal), 14)
        (copyCmd)!!.setOnClickListener({ v -> run __lam222@{
            var cmd: String? = AetherEditor.previewCommand((collect)!!.`get`())
            (preview)!!.setText(cmd)
            copy(cmd)
            toast(getString(R.string.ae_command_copied))
        } })
        var logBtn: Button? = compactBtn(btn(getString(R.string.ae_command_log), (P)!!.surface2, (P)!!.teal), 14)
        (logBtn)!!.setOnClickListener({ v -> run __lam223@{
            var sb: StringBuilder? = StringBuilder()
            synchronized((IcyVpnService.logs)!!) {
                __loop224@ for (e in (IcyVpnService.logs)!!) {
                    // Item 11: only this Aether config's log.
                    // Untagged/global lines are not shown here.
                    // Unsaved config: only its untagged lines.
                    if ((e)!!.size <= 4 ||
                        !(if (existing == null) "" else (existing)!!.id)!!.equals((e)!![4] ?: "")) {
                        continue@__loop224
                    }
                    ((sb)!!.append(renderLog(e)))!!.append("\n")
                }
            }
            var logBox: LinearLayout? = LinearLayout(this)
            (logBox)!!.setOrientation(LinearLayout.VERTICAL)
            var logView: TextView? = tv((if (((sb)!!.length == 0)) "—" else (sb)!!.toString()), 12, (P)!!.muted, false)
            (logView)!!.setTypeface(Typeface.MONOSPACE)
            (logView)!!.setTextDirection(View.TEXT_DIRECTION_FIRST_STRONG)
            (logBox)!!.addView(logView)
            var copyLog: Button? = compactBtn(btn(getString(R.string.ae_command_copy), (P)!!.surface2, (P)!!.teal), 14)
            // Table 14: same redact+sanitize as every other
            // log copy path; host/IP never ride along.
            (copyLog)!!.setOnClickListener({ v2 -> copy(Feedback.sanitize(Health.redact((sb)!!.toString()))) })
            (logBox)!!.addView(copyLog)
            sheet(getString(R.string.ae_command_log), logBox, null, true)
        } })
        __loop225@ for (b in arrayOf(copyCmd, logBtn)) {
            var blp: LinearLayout.LayoutParams? = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            (blp)!!.setMargins(dp(3), dp(2), dp(3), dp(2))
            (b)!!.setLayoutParams(blp)
            (cmdRow)!!.addView(b)
        }
        (box)!!.addView(cmdRow)
        sheet(getString(R.string.aether_editor_title), box, { run __lam226@{
            var g: AetherEditor.Fields? = (collect)!!.`get`()
            var errors: MutableList<String?>? = AetherEditor.validate(g)
            // Pre-existing hidden-field values the user did
            // not touch never lock save (batch4-19).
            errors = (errors ?: ArrayList()).filter { code ->
                !(code == "nat64" && (g)!!.nat64.equals((f)!!.nat64)
                    || code == "api-sni" && (g)!!.apiSni.equals((f)!!.apiSni)
                    || code == "psiphon-cdn-sni"
                        && (g)!!.psiphonCdnSni.equals((f)!!.psiphonCdnSni))
            }.toMutableList()
            if (!((errors)!!.isEmpty())) {
                toast(aeErrorText(errors))
                return@__lam226 false
            }
            var saved: Profile? = AetherEditor.toProfile(g, existing)
            // Atomic upsert on fresh data by pre-edit id: a
            // delete/cleanup/addFree/refresh that landed while
            // the editor was open is never overwritten, and a
            // deleted profile is not resurrected from the stale
            // in-memory list (it is re-added only as the explicit
            // save the user just confirmed).
            var selectSaved: BooleanArray? = booleanArrayOf((existing == null))
            var ok: Boolean = (store)!!.updateData(object : java.util.function.Function<StoreData.Data?, Boolean?> { override fun apply(d: StoreData.Data?): Boolean? { return run __lam227@{
                if (((existing != null) && ((existing)!!.id)!!.equals((store)!!.getSelectedId()))) {
                    (selectSaved)!![0] = true
                }
                Organize.upsertById((d)!!.profiles, saved, (if ((existing == null)) "" else (existing)!!.id))
                if ((selectSaved)!![0]) {
                    (d)!!.selectedId = (saved)!!.id
                    (store)!!.setSelectedId((saved)!!.id)
                }
                return@__lam227 true
            } } })
            if (!(ok)) {
                toastSaveFailed()
                return@__lam226 false
            }
            reloadProfilesKeepingSelection()
            toast(getString(R.string.ae_saved))
            IcyWidgetProvider.refreshAll(this)
            if (((existing != null) && ((((existing)!!.id)!!.equals(IcyVpnService.activeId) || ((saved)!!.id)!!.equals(IcyVpnService.activeId))))) {
                reconnectAfterSettings((saved)!!.id)
            }
            buildShell()
            return@__lam226 true
        } }, true)
    }
    /**
         * Get new WARP keys for real: run the official Aether engine
         * --register for the chosen shape. Existing identity files are
         * archived first (engine keeps existing identities), and restored
         * untouched if registration fails, so a failure never loses the
         * working keys. Identity material stays in app-private storage.
         */
    // WARP registration cancel (audit v2.51): registration held
    // the scan/connect claim up to 2x180s with no way out. The
    // button becomes Cancel while registering; cancelling
    // destroys the engine process and the existing rollback
    // restores the previous identity untouched.
    internal open fun registerWarpKeys(mode: String?, apiSrc: Profile?, warpGen: Int): Boolean {
        // Claim the shared engine ownership: registration moves
        // identity files for up to 180s, and a connect/scan/second
        // registration starting meanwhile could read a half-moved
        // identity or have its new keys deleted by our rollback
        // (audit v2.29). Connect/scan both honour SCAN_ACTIVE.
        var claim: Any? = Any()
        if (!(AetherEngine.claimScan(claim))) {
            AetherEngine.WarpReg.finish(warpGen)
            return false
        }
        var claimTransferred: BooleanArray? = booleanArrayOf(false)
        try {
            return registerWarpKeysClaimed(mode, apiSrc, warpGen, claim, claimTransferred)
        } finally {
            if (!((claimTransferred)!![0])) {
                AetherEngine.releaseScanClaim(claim)
                AetherEngine.WarpReg.finish(warpGen)
            }
        }
    }
    private fun registerWarpKeysClaimed(mode: String?, apiSrc: Profile?, warpGen: Int, claim: Any?, claimTransferred: BooleanArray?): Boolean {
        var claimTransferred = claimTransferred
        // Never move identity files under a live engine.
        if ((IcyVpnService.running || (IcyVpnService.statusCode == IcyVpnService.ST_CONNECTING))) {
            return false
        }
        var nativeDir: String? = (getApplicationInfo())!!.nativeLibraryDir
        if (!(AetherEngine.available(nativeDir))) {
            return false
        }
        var dir: java.io.File? = java.io.File(getFilesDir(), "aether")
        (dir)!!.mkdirs()
        var backup: java.io.File? = java.io.File(dir, ("keys-backup-" + System.currentTimeMillis()))
        var moved: MutableList<Array<java.io.File?>?>? = ArrayList<Array<java.io.File?>?>()
        try {
            var files: Array<java.io.File?>? = (dir)!!.listFiles()
            if ((files != null)) {
                __loop228@ for (`file` in (files)!!) {
                    if (((`file`)!!.isFile() && AetherEngine.isIdentityFile((`file`)!!.getName()))) {
                        (backup)!!.mkdirs()
                        var dest: java.io.File? = java.io.File(backup, (`file`)!!.getName())
                        if (!((`file`)!!.renameTo(dest))) {
                            // Never register over a half-archived
                            // identity: restore and abort.
                            __loop229@ for (pair in (moved)!!) {
                                ((pair)!![1])!!.renameTo((pair)!![0])
                            }
                            return false
                        }
                        (moved)!!.add(arrayOf(`file`, dest))
                    }
                }
            }
            // Owner: WARP keys could not be obtained. Registration
            // API is DPI-sensitive: retry once with TLS fragment
            // when the plain attempt fails, and only call it
            // success when a real identity file was saved.
            var ok: Boolean = false
            var triedRegArgs: MutableSet<String?>? = java.util.HashSet<String?>()
            var attempt____loop230: Int = 0
            __loop230@ while ((((attempt____loop230 < 4) && !(ok)) && !(AetherEngine.WarpReg.isCancelled(warpGen)))) {
                // Attempts (v2.81, WARP key fail on phone):
                // 0 normal, 1 +fragment, 2 minimal (no API
                // extras that may break registration),
                // 3 minimal+fragment.
                var regArgs: MutableList<String?>? = AetherEngine.registerArgs(mode, nativeDir, (if ((attempt____loop230 >= 2)) null else apiSrc))
                // --fragment only for MASQUE-family modes, and
                // never re-run identical args (v2.82: fragment
                // toggle already on made attempt 1 == attempt 0,
                // burning up to 180s + a server-side device).
                var masqueFamily: Boolean = AetherEngine.isMasqueFamilyMode(mode)
                if ((((((attempt____loop230 == 1) || (attempt____loop230 == 3))) && masqueFamily) && !((regArgs)!!.contains("--fragment")))) {
                    (regArgs)!!.add("--fragment")
                }
                if (!((triedRegArgs)!!.add(regArgs!!.joinToString("\u0000") { it ?: "" }))) {
                    attempt____loop230++
                    continue@__loop230
                }
                var pb: ProcessBuilder? = ProcessBuilder(regArgs)
                (pb)!!.directory(dir)
                (pb)!!.redirectErrorStream(true)
                ((pb)!!.environment())!!.clear()
                ((pb)!!.environment())!!.put("PATH", "/system/bin:/bin")
                ((pb)!!.environment())!!.put("HOME", (dir)!!.getAbsolutePath())
                ((pb)!!.environment())!!.put("AETHER_CONFIG", java.io.File(dir, "config").getAbsolutePath())
                var proc: Process? = (pb)!!.start()
                AetherEngine.WarpReg.setProc(warpGen, proc)
                if (AetherEngine.WarpReg.isCancelled(warpGen)) {
                    try {
                        (proc)!!.destroy()
                    } catch (ignored: Throwable) {
                    }
                }
                var drain: Thread? = Thread({ run __lam231@{
                    val r: BufferedReader? = BufferedReader(InputStreamReader((proc)!!.getInputStream()))
                    try {
                        var __ex232: Throwable? = null
                        try {
                            var line: String? = null
                            __loop233@ while (((run { line = Health.readBoundedLine(r, 4096); line }) != null)) {
                                IcyVpnService.logFor(if (apiSrc == null) "" else (apiSrc)!!.id, "log_aether_line", Health.redact(line))
                            }
                        } catch (__t: Throwable) { __ex232 = __t; throw __t } finally {
                            try { r?.close() } catch (__ce: Throwable) { if (__ex232 == null) throw __ce else __ex232!!.addSuppressed(__ce) }
                        }
                    } catch (ignored: Exception) {
                    }
                } })
                (drain)!!.setDaemon(true)
                (drain)!!.start()
                var done: Boolean = waitExit(proc, 180000L)
                // Cancel escalation: SIGTERM-deaf engine must not
                // hold cancel for the full attempt (audit v2.63).
                if ((!(done) && AetherEngine.WarpReg.isCancelled(warpGen))) {
                    try {
                        (((proc)!!.javaClass)!!.getMethod("destroyForcibly"))!!.invoke(proc)
                    } catch (ignored: Exception) {
                    }
                    done = waitExit(proc, 2000L)
                }
                if (!(done)) {
                    // Kill and CONFIRM death before retry/rollback:
                    // a still-dying registration process writing
                    // identity files raced the fragment retry and
                    // the rollback (audit v2.46).
                    (proc)!!.destroy()
                    if (!(waitExit(proc, 2000L))) {
                        try {
                            (((proc)!!.javaClass)!!.getMethod("destroyForcibly"))!!.invoke(proc)
                        } catch (ignored: Exception) {
                        }
                        if (!(waitExit(proc, 2000L))) {
                            // Death unconfirmed: keep claim +
                            // generation; reaper rolls back and
                            // releases only after confirmed death.
                            (claimTransferred)!![0] = true
                            val movedF: MutableList<Array<java.io.File?>?>? = moved
                            val dirF: java.io.File? = dir
                            Thread({ run __lam234@{
                                __loop235@ while (!(waitExit(proc, 60000L))) {
                                }
                                rollbackWarpIdentity(dirF, movedF, backup)
                                AetherEngine.releaseScanClaim(claim)
                                AetherEngine.WarpReg.finish(warpGen)
                            } }, "warp-reg-reaper").start()
                            return false
                        }
                    }
                }
                var identitySaved: Boolean = false
                var after: Array<java.io.File?>? = (dir)!!.listFiles()
                if ((after != null)) {
                    __loop236@ for (`file` in (after)!!) {
                        if ((((`file`)!!.isFile() && AetherEngine.isIdentityFile((`file`)!!.getName())) && ((`file`)!!.length() > 0))) {
                            identitySaved = true
                        }
                    }
                }
                ok = ((((done && ((proc)!!.exitValue() == 0)) && identitySaved) && !(AetherEngine.WarpReg.isCancelled(warpGen))) && AetherEngine.WarpReg.isCurrent(warpGen))
                if ((!(ok) && (attempt____loop230 < 3))) {
                    // Clear partial identity before fragment retry.
                    if ((after != null)) {
                        __loop237@ for (`file` in (after)!!) {
                            if (((`file`)!!.isFile() && AetherEngine.isIdentityFile((`file`)!!.getName()))) {
                                (`file`)!!.delete()
                            }
                        }
                    }
                }
                attempt____loop230++
            }
            // Atomic commit gate: cancel after ok but before
            // prune must roll back, never commit (audit v2.63).
            if ((ok && !(AetherEngine.WarpReg.tryCommit(warpGen)))) {
                ok = false
            }
            if (ok) {
                pruneWarpKeyBackups(dir, backup)
            }
            if (!(ok)) {
                rollbackWarpIdentity(dir, moved, backup)
            }
            return ok
        } catch (e: Exception) {
            rollbackWarpIdentity(dir, moved, backup)
            return false
        }
    }
    /** Identity backups hold private key material: keep only the
         *  newest one, delete older keys-backup-* dirs for real. */
    internal open fun serviceBusy(): Boolean {
        return ((IcyVpnService.running || (IcyVpnService.statusCode == IcyVpnService.ST_CONNECTING)) || (AetherEngine.SCAN_ACTIVE)!!.`get`())
    }
    // ---------- Add menu (PattNG simple structure, original IcyNG) ----------
    /**
     * QR/text/file/clipboard import is preview-first: parsing alone
     * never saves, fetches, or moves the selection. Cancelling the
     * preview (close/back) and invalid input therefore leave both
     * stored data and the current selection untouched. A lone
     * subscription link is recognized as such instead of being
     * rejected as an invalid profile link.
     */
    internal open fun importText(text: String?) {
        if (text.isNullOrBlank()) {
            toast(getString(R.string.clipboard_empty))
            return
        }
        // Paste/import length cap (audit v3.04 third pass):
        // refuse explicitly instead of parsing unbounded.
        if ((text)!!.length > Profile.MAX_IMPORT_CHARS) {
            toast(getString(R.string.import_rejected,
                fmtNum(1L)) + " (too large)")
            return
        }

        fun saveConfirmedImport(
            found: MutableList<Profile?>,
            parsedImport: Profile.ImportResult
        ) {
            Thread saveThread@{ try {
                val addedBox = intArrayOf(0)
                var preIdsBox309: Array<Set<String?>?> = arrayOfNulls(1)
                val saved = store!!.updateData(
                    object : java.util.function.Function<StoreData.Data?, Boolean?> {
                        override fun apply(d: StoreData.Data?): Boolean {
                            preIdsBox309[0] = (d!!.profiles)!!.map { (it)!!.id }.toSet()
                            addedBox[0] =
                                Subscription.addManual(d!!.profiles, found)
                            return true
                        }
                    })
                handler!!.post post@{
                    if (!alive()) return@post
                    if (!saved) {
                        toastSaveFailed()
                        return@post
                    }
                    // Orphan consent from a previously deleted
                    // profile must not revive on re-import:
                    // clear consent for every newly-added id.
                    clearConsent309((found)!!.map { (it)!!.id }.filter { id -> !(preIdsBox309[0]?.contains(id) ?: true) })
                    val previousSelectedId =
                        selected?.id ?: store!!.getSelectedId()
                    profiles = store!!.loadProfiles()
                    val nextSelectedId =
                        Subscription.selectedIdAfterImport(
                            previousSelectedId,
                            profiles!!.firstOrNull()?.id)
                    selected = profiles!!.firstOrNull {
                        it?.id == nextSelectedId
                    }
                    // Import never persists a new selection: the
                    // existing choice (or never-selected fallback)
                    // stands until the user taps a station.
                    val added = addedBox[0]
                    toast(getString(
                        R.string.configs_added,
                        fmtNum(added.toLong())))
                    if (profiles!!.size >= StoreData.MAX_PROFILES &&
                        added < found.size) {
                        toast(getString(
                            R.string.import_rejected,
                            fmtNum((found.size - added).toLong())))
                    }
                    if (parsedImport.invalid > 0) {
                        toast(getString(
                            R.string.import_rejected,
                            fmtNum(parsedImport.invalid.toLong())))
                    }
                    if (parsedImport.rejected > 0) {
                        toast(getString(
                            R.string.import_rejected,
                            fmtNum(parsedImport.rejected.toLong())))
                    }
                    if (parsedImport.truncated) {
                        // Oversized input was cut (truncated):
                        // say so, never silently drop the tail.
                        toast(getString(
                            R.string.import_preview_truncated))
                    }
                    buildShell()
                }
            } catch (e: Throwable) {
                handler!!.post({ if (alive()) toastSaveFailed() })
            } }.start()
        }

        // Parse off the UI thread (audit v2.38): a multi-MB paste
        // must not ANR. Nothing is merged or fetched here.
        Thread parseThread@{ try {
            val subscriptionUrl =
                Subscription.importSubscriptionUrl(text)
            if (subscriptionUrl.isNotEmpty()) {
                handler!!.post post@{
                    if (!alive()) return@post
                    confirmSheet(
                        getString(R.string.import_preview_title),
                        getString(
                            R.string.import_preview_subscription_full,
                            Subscription.importSubscriptionHost(
                                subscriptionUrl),
                            Routing.maskedUrlForPreview(
                                subscriptionUrl)),
                        getString(R.string.fetch),
                        Runnable {
                            fetchSubscription(subscriptionUrl)
                        })
                }
                return@parseThread
            }

            var existingIds312 = try { (store)!!.loadProfiles()!!.map { (it)!!.id }.toSet() } catch (e: Throwable) { emptySet<String?>() }
            val parsedImport = Profile.parseImportResult(text)!!
            val found = parsedImport.profiles!!
            if (found.isEmpty()) {
                handler!!.post post@{
                    if (alive()) {
                        toast(getString(R.string.invalid_link))
                    }
                }
                return@parseThread
            }

            handler!!.post post@{
                if (!alive()) return@post
                val preview = StringBuilder(getString(
                    R.string.import_preview_profiles,
                    fmtNum(found.size.toLong())))
                for (profile in found.take(5)) {
                    if (profile == null) continue
                    // Imported names are untrusted; strip
                    // control/newline chars so a name cannot
                    // spoof the preview lines (qa vc30700).
                    val name = Profile.sanitizeName(profile.name)
                        .orEmpty()
                        .filter { ch -> !ch.isISOControl() }
                        .take(80)
                    val protocol = profile.protocol.orEmpty().take(32)
                    val address = profile.address.orEmpty().take(80)
                    preview.append("\n• ")
                        .append(name.ifEmpty { protocol })
                        .append(" (").append(protocol)
                    if (address.isNotEmpty()) {
                        preview.append(' ').append(address)
                        if (profile.port > 0) {
                            preview.append(':').append(profile.port)
                        }
                    }
                    preview.append(')')
                }
                if (found.size > 5) preview.append("\n…")
                // vc31200: existing ids from store (fresh), qa
                // vc31100: distinct ids so duplicates inside the
                // import are not counted as several new.
                var existing309 = existingIds312
                var new309 = (found)!!.map { (it)!!.id }.toSet().count { !existing309.contains(it) }
                preview.append("\nnew ").append(new309)
                    .append(" • duplicate ").append(found.size - new309)
                if (Regex("(?i)(allow[_-]?insecure|skip[_-]?cert[_-]?verify|insecure)[=:\\s\"]+(1|true)\\b").containsMatchIn(text ?: ""))
                    preview.append("\nallowInsecure: off unless you enable per profile")
                if (parsedImport.invalid > 0) {
                    preview.append("\n").append(getString(
                        R.string.import_rejected,
                        fmtNum(parsedImport.invalid.toLong())))
                }
                if (parsedImport.rejected > 0) {
                    preview.append("\n").append(getString(
                        R.string.import_rejected,
                        fmtNum(parsedImport.rejected.toLong())))
                }
                if (parsedImport.truncated) {
                    preview.append("\n").append(getString(
                        R.string.import_preview_truncated))
                }
                confirmSheet(
                    getString(R.string.import_preview_title),
                    preview.toString(),
                    getString(R.string.add),
                    Runnable {
                        saveConfirmedImport(found, parsedImport)
                    })
            }
          } catch (e: Throwable) {
            handler!!.post({ if (alive()) toast(getString(R.string.invalid_link)) })
          } }.start()
    }
    /** Built-in QR scanner; camera permission only on this tap. */
    internal open fun openQrScanner() {
        if ((checkSelfPermission(android.Manifest.permission.CAMERA) == android.content.pm.PackageManager.PERMISSION_GRANTED)) {
            startActivityForResult(Intent(this, QrScanActivity::class.java), 77)
        } else {
            requestPermissions(arrayOf(android.Manifest.permission.CAMERA), 79)
        }
    }
    /** Import from the clipboard, on the UI thread only (audit
     *  f95122aa): clipboard reads and the empty-clipboard message
     *  belong there. A missing/blank clip and any read failure are
     *  told to the user explicitly (and logged without the clip
     *  content), never a silent no-op or an NPE from a clip that
     *  vanished between hasPrimaryClip and getPrimaryClip. */
    internal open fun importFromClipboard() {
        if ((Looper.myLooper() != Looper.getMainLooper())) {
            (handler)!!.post({ importFromClipboard() })
            return
        }
        try {
            var cm: ClipboardManager? = ((getSystemService(CLIPBOARD_SERVICE)) as ClipboardManager?)
            var clipData: ClipData? = (if ((cm == null)) null else (cm)!!.getPrimaryClip())
            if (((clipData == null) || ((clipData)!!.getItemCount() == 0))) {
                android.util.Log.w("IcyNG-QR", "clipboard import: no primary clip")
                toast(getString(R.string.clipboard_empty))
                return
            }
            // Every clip item, not only the first (item 38).
            var clipSb: StringBuilder? = StringBuilder()
            for (ci in 0 until (clipData)!!.getItemCount()) {
                var item: ClipData.Item? = (clipData)!!.getItemAt(ci)
                var part: CharSequence? = (if ((item == null)) null else (item)!!.coerceToText(this))
                if (!part.isNullOrBlank()) {
                    if ((clipSb)!!.length > 0) (clipSb)!!.append("\n")
                    (clipSb)!!.append(part)
                }
            }
            var clip: CharSequence? = (clipSb)!!.toString()
            if ((clip.isNullOrBlank())) {
                android.util.Log.w("IcyNG-QR", "clipboard import: clip is empty")
                toast(getString(R.string.clipboard_empty))
                return
            }
            importText((clip)!!.toString())
        } catch (e: Exception) {
            android.util.Log.e("IcyNG-QR", "clipboard import failed", e)
            toast(getString(R.string.clipboard_empty) + " (" + e.javaClass.simpleName + ")")
        }
    }
    internal open fun showAddMenu() {
        var box: LinearLayout? = LinearLayout(this)
        (box)!!.setOrientation(LinearLayout.VERTICAL)
        (box)!!.setPadding(0, dp(6), 0, 0)
        val holder: Array<Dialog?>? = arrayOfNulls<Dialog>(1)
        var close: Runnable? = object : Runnable { override fun run() { run __lam241@{
            if (((holder)!![0] != null)) {
                ((holder)!![0])!!.dismiss()
            }
        } } }
        (box)!!.addView(menuRow(R.drawable.ic_add_plus, null, getString(R.string.free_section), object : Runnable { override fun run() { run __lamAddFree@{ (close)!!.run(); freePage = true; buildShell() } } }))
        (box)!!.addView(menuRow(R.drawable.ic_add_plus, null, getString(R.string.mitm_title), object : Runnable { override fun run() { run __lamAddMitm@{ (close)!!.run(); addOfficialSubscription(true) } } }))
        (box)!!.addView(menuRow(R.drawable.ic_add_plus, null, getString(R.string.serverless_title), object : Runnable { override fun run() { run __lamAddSrv@{ (close)!!.run(); addOfficialSubscription(false) } } }))
        (box)!!.addView(menuRow(R.drawable.ic_add_qr, null, getString(R.string.add_qr), object : Runnable { override fun run() { run __lam242@{
            (close)!!.run()
            openQrScanner()
        } } }))
        (box)!!.addView(menuRow(R.drawable.ic_add_clipboard, null, getString(R.string.add_clipboard), object : Runnable { override fun run() { run __lam243@{
            (close)!!.run()
            importFromClipboard()
        } } }))
        (box)!!.addView(menuRow(R.drawable.ic_add_file, null, getString(R.string.add_file), object : Runnable { override fun run() { run __lam244@{
            (close)!!.run()
            var i: Intent? = Intent(Intent.ACTION_OPEN_DOCUMENT)
            (i)!!.setType("*/*")
            (i)!!.addCategory(Intent.CATEGORY_OPENABLE)
            try {
                startActivityForResult(i, 78)
            } catch (e: Exception) {
                toast(getString(R.string.invalid_link) + " (" + e.javaClass.simpleName + ")")
            }
        } } }))
        (box)!!.addView(menuRow(R.drawable.ic_add_policy, null, getString(R.string.add_policy), object : Runnable { override fun run() { run __lam245@{
            (close)!!.run()
            var strategies: Array<String?>? = arrayOf("", "leastPing", "leastLoad", "roundRobin", "random", "first", "sticky")
            optionSheet(getString(R.string.add_policy), arrayOf(getString(R.string.balancer_off), getString(R.string.balancer_least_ping), getString(R.string.balancer_least_load), getString(R.string.balancer_round_robin), getString(R.string.balancer_random), getString(R.string.balancer_first), getString(R.string.balancer_sticky)), -(1), object : java.util.function.IntConsumer { override fun accept(w2: Int) { run __lam246@{
                (store)!!.setStr("balancerStrategy", (strategies)!![w2])
                toast(getString(R.string.policy_saved, (strategies)!![w2]))
            } } })
        } } }))
        (box)!!.addView(menuRow(R.drawable.ic_add_chain, null, getString(R.string.add_chain), object : Runnable { override fun run() { run __lam247@{
            (close)!!.run()
            chainPicker()
        } } }))
        // Manual protocols: two-column grid of short monogram rows.
        var protos: Array<Array<String?>>? = arrayOf(arrayOf("vmess", "VMess", "VM"), arrayOf("vless", "VLESS", "VL"), arrayOf("shadowsocks", "Shadowsocks", "SS"), arrayOf("socks", "SOCKS", "SO"), arrayOf("http", "HTTP", "HT"), arrayOf("trojan", "Trojan", "TR"), arrayOf("wireguard", "WireGuard", "WG"), arrayOf("hysteria2", "Hysteria2", "HY"), arrayOf("masque", "MASQUE", "MQ"), arrayOf("hysteria", "Hysteria", "HY1"), arrayOf("policygroup", "Policy group", "PG"), arrayOf("customoutbound", "Custom outbound", "CO"), arrayOf("proxychain", "ProxyChain", "PC"))
        var r____loop248: Int = 0
        __loop248@ while ((r____loop248 < (protos)!!.size)) {
            var row: LinearLayout? = LinearLayout(this)
            (row)!!.setOrientation(LinearLayout.HORIZONTAL)
            var c____loop249: Int = 0
            __loop249@ while (((c____loop249 < 2) && ((r____loop248 + c____loop249) < (protos)!!.size))) {
                val proto: String? = ((protos)!![(r____loop248 + c____loop249)])!![0]
                var item: LinearLayout? = LinearLayout(this)
                (item)!!.setOrientation(LinearLayout.HORIZONTAL)
                (item)!!.setGravity(Gravity.CENTER_VERTICAL)
                (item)!!.setBackground(rounded((P)!!.surface2, (P)!!.border, 14))
                (item)!!.setPadding(dp(8), dp(8), dp(8), dp(8))
                var mono: TextView? = tv(((protos)!![(r____loop248 + c____loop249)])!![2], 11, (P)!!.amber, true)
                (mono)!!.setGravity(Gravity.CENTER)
                (mono)!!.setBackground(rounded((P)!!.surface, (P)!!.border, 999))
                var mlp2: LinearLayout.LayoutParams? = LinearLayout.LayoutParams(dp(32), dp(32))
                (mlp2)!!.setMarginEnd(dp(8))
                (mono)!!.setLayoutParams(mlp2)
                (item)!!.addView(mono)
                var pname: TextView? = tv(((protos)!![(r____loop248 + c____loop249)])!![1], 13, (P)!!.text, true)
                (pname)!!.setSingleLine(true)
                (item)!!.addView(pname, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
                ripple(item, 14)
                pressFeedback(item)
                (item)!!.setContentDescription(((protos)!![(r____loop248 + c____loop249)])!![1])
                (item)!!.setOnClickListener({ v -> run __lam250@{
                    (close)!!.run()
                    showManualEditor(proto)
                } })
                var lp: LinearLayout.LayoutParams? = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                (lp)!!.setMargins(dp(3), dp(3), dp(3), dp(3))
                (item)!!.setLayoutParams(lp)
                (row)!!.addView(item)
                c____loop249++
            }
            (box)!!.addView(row)
            r____loop248 = (r____loop248 + 2)
        }
        (box)!!.addView(menuRow(R.drawable.ic_add_plus, null, getString(R.string.aether_add_manual), object : Runnable { override fun run() { run __lam251@{
            (close)!!.run()
            showAetherEditor(null)
        } } }))
        (holder)!![0] = sheet(getString(R.string.add_menu), box, null, true)
    }
    /** Manual editor: field-by-field per protocol, explanation under
         *  every field, validated by ManualProfile before saving. */
    internal open fun showManualEditor(proto: String?) {
        showManualEditor(proto, null)
    }
    /** Create or edit any config field-by-field. Editing prefills
         *  every stored field and parameter; saving replaces the config
         *  in place (as a manual config, so subscription refresh cannot
         *  overwrite the edit) and keeps selection/favorite. */
    internal open fun showManualEditor(proto: String?, existing: Profile?) {
        showManualEditor(proto, existing, null)
    }
    internal open fun showManualEditor(proto: String?, existing: Profile?, initOverride: ManualProfile.Fields?) {
        var `init`: ManualProfile.Fields? = (if ((initOverride != null)) initOverride else (if ((existing != null)) ManualProfile.fromProfile(existing) else ManualProfile.Fields()))
        // Tor profiles are created through extra params: seed
        // the real fields so creation is not import-only.
        var box: LinearLayout? = LinearLayout(this)
        (box)!!.setOrientation(LinearLayout.VERTICAL)
        (box)!!.setPadding(dp(16), dp(8), dp(16), dp(8))
        if (((existing != null) && !((existing)!!.manual))) {
            var note: TextView? = tv(getString(R.string.edit_detach_note), 13, (P)!!.muted, false)
            (note)!!.setPadding(0, dp(4), 0, dp(8))
            (box)!!.addView(note)
        }
        // Protocol at the top, PattNG-style: switching re-renders the
        // editor with the new protocol's sections, keeping the
        // shared name/address/port values.
        var isProxyChain: Boolean = (proto)!!.equals("proxychain")
        var chainDraft: MutableList<String> = ArrayList()
        if (isProxyChain) {
            if (existing != null) {
                chainDraft.addAll(chainMemberIdsOf(existing))
            }
            if (chainDraft.isEmpty()) {
                var initCsv: String? = ((`init`)!!.extraParams)
                    ?.get("chainMemberIds")
                if (initCsv.isNullOrEmpty()) {
                    try {
                        var fv: Any? = (`init`)!!.javaClass
                            .getField("chainMemberIds").get(`init`)
                        initCsv = when (fv) {
                            is String -> fv
                            is Iterable<*> -> fv.joinToString(",") {
                                java.lang.String.valueOf(it) }
                            else -> null
                        }
                    } catch (ignored: Throwable) { }
                }
                for (part in (initCsv ?: "").split(",")) {
                    var mid: String = part.trim { it <= ' ' }
                    if (mid.isNotEmpty()
                            && !chainDraft.contains(mid)) {
                        chainDraft.add(mid)
                    }
                }
            }
        }
        var manualProtos: Array<String?>? = arrayOf("vmess", "vless", "shadowsocks", "socks", "http", "trojan", "wireguard", "hysteria2", "hysteria", "masque", "custom", "policygroup", "proxychain", "customoutbound")
        var protoIdx: IntArray? = intArrayOf(aeIdx(manualProtos, proto))
        var common: Array<EditText?>? = arrayOfNulls<EditText>(4)
        var allInputs4: Array<MutableMap<String?, EditText?>?> = arrayOfNulls(1)
        aeChooser(box, R.string.ae_protocol, 0, manualProtos, manualProtos, protoIdx, object : Runnable { override fun run() { run __lam252@{
            var next: String? = (manualProtos)!![(protoIdx)!![0]]
            if ((next)!!.equals(proto)) {
                return@__lam252
            }
            var keep: ManualProfile.Fields? = `init`
            if (chainDraft.isNotEmpty()) {
                ((keep)!!.extraParams)!!.put("chainMemberIds",
                    chainDraft.joinToString(","))
            }
            if (((common)!![0] != null)) {
                (keep)!!.name = (((common)!![0])!!.getText())!!.toString()
                (keep)!!.address = (((common)!![1])!!.getText())!!.toString()
                (keep)!!.port = (((common)!![2])!!.getText())!!.toString()
                if (((common)!![3] != null)) {
                    (keep)!!.credential = (((common)!![3])!!.getText())!!.toString()
                }
            }
            // Every field survives a protocol round-trip
            // (batch4-13), not just the shared four.
            var inputs4 = allInputs4[0]
            if (inputs4 != null) {
                for ((k4, v4) in inputs4) {
                    if (k4 == null || v4 == null) continue
                    try {
                        var fld = keep!!.javaClass.getField(k4)
                        if (fld.type == String::class.java) {
                            fld.set(keep, v4.getText().toString())
                        }
                    } catch (ignored: Throwable) {
                    }
                }
            }
            if ((openSheet != null)) {
                (openSheet)!!.dismiss()
            }
            (handler)!!.post(({ showManualEditor(next, existing, keep) })!!)
        } } })
        var name: EditText? = aeInput(box, R.string.manual_name, R.string.ae_remarks_desc, (`init`)!!.name, false)
        // Custom is raw JSON only (audit v2.54): address/port are
        // ignored by build, so do not show dead fields. Inputs
        // still exist (empty) for the shared save path.
        var isCustom: Boolean = (proto)!!.equals("custom")
        var addrBox: LinearLayout? = (if ((isCustom || (proto)!!.equals("proxychain") || (proto)!!.equals("policygroup") || (proto)!!.equals("customoutbound"))) LinearLayout(this) else box)
        var address: EditText? = aeInput(addrBox, R.string.manual_address, R.string.manual_address_desc, (`init`)!!.address, true)
        var port: EditText? = aeInput(addrBox, R.string.manual_port, R.string.manual_port_desc, (if ((existing != null)) (`init`)!!.port else "443"), true)
        (port)!!.setInputType(InputType.TYPE_CLASS_NUMBER)
        (common)!![0] = name
        (common)!![1] = address
        (common)!![2] = port
        if (isProxyChain) {
            // Ordered member list (vc32800): draft order is
            // the stored chainMemberIds order (first stored =
            // final direct hop, last = entry outbound).
            (box)!!.addView(fieldLabel(getString(R.string.hc_011)))
            (box)!!.addView(tv(getString(R.string.hc_012),
                12, (P)!!.muted, false))
            var chainListBox: LinearLayout? = LinearLayout(this)
            (chainListBox)!!.setOrientation(LinearLayout.VERTICAL)
            (box)!!.addView(chainListBox)
            fun renderChainDraft() {
                (chainListBox)!!.removeAllViews()
                if (chainDraft.isEmpty()) {
                    (chainListBox)!!.addView(tv(getString(R.string.hc_013),
                        13, (P)!!.amber, false))
                }
                for (idx in chainDraft.indices) {
                    val memberIdx: Int = idx
                    var memberId: String = chainDraft[idx]
                    var member: Profile? = null
                    for (pr in (profiles ?: ArrayList<Profile?>())!!) {
                        if (pr != null
                                && memberId.equals((pr)!!.id)) {
                            member = pr
                        }
                    }
                    var mRow: LinearLayout? = LinearLayout(this)
                    (mRow)!!.setOrientation(LinearLayout.HORIZONTAL)
                    (mRow)!!.setGravity(Gravity.CENTER_VERTICAL)
                    var mLabel: TextView? = tv(
                        (memberIdx + 1).toString() + ". "
                            + (if (member == null) "?"
                                else (member)!!.name ?: "?")
                            + (if (member == null) ""
                                else " (" + (member)!!.badge() + ")"),
                        13, (P)!!.text, false)
                    (mLabel)!!.setSingleLine(true)
                    (mLabel)!!.setEllipsize(
                        android.text.TextUtils.TruncateAt.END)
                    (mRow)!!.addView(mLabel, LinearLayout.LayoutParams(
                        0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
                    var upBtn: Button? = compactBtn(btn("\u2191",
                        (P)!!.surface2, (P)!!.teal), 12)
                    (upBtn)!!.setContentDescription(getString(R.string.hc_009))
                    (upBtn)!!.setEnabled(memberIdx > 0)
                    (upBtn)!!.setOnClickListener({ v ->
                        if (memberIdx > 0) {
                            var tmpId: String =
                                chainDraft[memberIdx - 1]
                            chainDraft[memberIdx - 1] =
                                chainDraft[memberIdx]
                            chainDraft[memberIdx] = tmpId
                            renderChainDraft()
                        }
                    })
                    (mRow)!!.addView(upBtn)
                    var downBtn: Button? = compactBtn(btn("\u2193",
                        (P)!!.surface2, (P)!!.teal), 12)
                    (downBtn)!!.setContentDescription(getString(R.string.hc_010))
                    (downBtn)!!.setEnabled(
                        memberIdx < chainDraft.size - 1)
                    (downBtn)!!.setOnClickListener({ v ->
                        if (memberIdx < chainDraft.size - 1) {
                            var tmpId2: String =
                                chainDraft[memberIdx + 1]
                            chainDraft[memberIdx + 1] =
                                chainDraft[memberIdx]
                            chainDraft[memberIdx] = tmpId2
                            renderChainDraft()
                        }
                    })
                    (mRow)!!.addView(downBtn)
                    var removeBtn: Button? = compactBtn(btn(
                        getString(R.string.delete),
                        (P)!!.surface2, (P)!!.red), 12)
                    (removeBtn)!!.setOnClickListener({ v ->
                        chainDraft.removeAt(memberIdx)
                        renderChainDraft()
                    })
                    (mRow)!!.addView(removeBtn)
                    (chainListBox)!!.addView(mRow)
                }
            }
            renderChainDraft()
            var addMemberBtn: Button? = compactBtn(btn(getString(R.string.hc_014),
                (P)!!.surface2, (P)!!.primaryLight), 14)
            (addMemberBtn)!!.setOnClickListener({ v ->
                var options: MutableList<Profile?> = ArrayList()
                for (pr in (profiles ?: ArrayList<Profile?>())!!) {
                    if (pr == null) continue
                    var prProto: String = ((pr)!!.protocol ?: "")
                        .lowercase(java.util.Locale.ROOT)
                    if (prProto.equals("custom")
                            || prProto.equals("customoutbound")
                            || prProto.equals("policygroup")
                            || prProto.equals("proxychain")
                            || Profile.isRemovedProtocol(prProto)) {
                        continue
                    }
                    if (existing != null
                            && ((existing)!!.id).equals((pr)!!.id)) {
                        continue
                    }
                    if (chainDraft.contains((pr)!!.id)) continue
                    options.add(pr)
                }
                if (options.isEmpty()) {
                    toast(getString(R.string.hc_015))
                } else {
                    var labels: Array<String?> =
                        arrayOfNulls<String>(options.size)
                    for (i in options.indices) {
                        labels[i] = ((options[i])!!.name ?: "?") +
                            " (" + (options[i])!!.badge() + ")"
                    }
                    optionSheet(getString(R.string.hc_014),
                        labels, -(1),
                        object : java.util.function.IntConsumer {
                            override fun accept(pick: Int) {
                                var pickedId: String? =
                                    (options[pick])!!.id
                                if (!pickedId.isNullOrEmpty()
                                        && !chainDraft.contains(pickedId)) {
                                    chainDraft.add(pickedId)
                                    renderChainDraft()
                                }
                            }
                        })
                }
            })
            (box)!!.addView(addMemberBtn)
        }
        var f: MutableMap<String?, EditText?>? = java.util.LinkedHashMap<String?, EditText?>()
        allInputs4[0] = f
        var groups: MutableMap<String?, LinearLayout?>? = java.util.LinkedHashMap<String?, LinearLayout?>()
        var updateManualVis: Array<Runnable?>? = arrayOf(null)
        var transportValues: Array<String?>? = chooserValues(ManualProfile.TRANSPORTS, (if (((`init`)!!.transport)!!.isEmpty()) "tcp" else (`init`)!!.transport))
        var securityValues: Array<String?>? = chooserValues(ManualProfile.SECURITIES, (if (((`init`)!!.security)!!.isEmpty()) (if ((proto)!!.equals("trojan")) "tls" else "none") else (`init`)!!.security))
        var transportIdx: IntArray? = intArrayOf(aeIdx(transportValues, (if (((`init`)!!.transport)!!.isEmpty()) "tcp" else (`init`)!!.transport)))
        var securityIdx: IntArray? = intArrayOf(aeIdx(securityValues, (if (((`init`)!!.security)!!.isEmpty()) (if ((proto)!!.equals("trojan")) "tls" else "none") else (`init`)!!.security)))
        var vmessVless: Boolean = ((proto)!!.equals("vmess") || (proto)!!.equals("vless"))
        var transportProto: Boolean = (vmessVless || (proto)!!.equals("trojan"))
        if (vmessVless) {
            (f)!!.put("uuid", aeInput(box, R.string.manual_uuid, R.string.manual_uuid_desc, (`init`)!!.uuid, true))
            if ((proto)!!.equals("vless")) {
                (f)!!.put("flow", aeInput(box, R.string.manual_flow, R.string.manual_flow_desc, (`init`)!!.flow, true))
            }
            (f)!!.put("encryption", aeInput(box, R.string.manual_encryption, R.string.manual_encryption_desc, (`init`)!!.encryption, true))
        }
        if (((((((proto)!!.equals("trojan") || (proto)!!.equals("hysteria2")) || (proto)!!.equals("hysteria")) || (proto)!!.equals("shadowsocks")) || (proto)!!.equals("socks")) || (proto)!!.equals("http"))) {
            if ((proto)!!.equals("shadowsocks")) {
                (f)!!.put("method", aeInput(box, R.string.manual_method, R.string.manual_method_desc, (if (((`init`)!!.method)!!.isEmpty()) "aes-256-gcm" else (`init`)!!.method), true))
            }
            if (((proto)!!.equals("socks") || (proto)!!.equals("http"))) {
                (f)!!.put("username", aeInput(box, R.string.manual_username, R.string.manual_username_desc, (`init`)!!.username, true))
            }
            (f)!!.put("password", aeInput(box, R.string.manual_password, R.string.manual_password_desc, (`init`)!!.password, true))
            ((f)!!.get("password"))!!.setInputType(
                android.text.InputType.TYPE_CLASS_TEXT
                    or android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD)
        }
        if ((proto)!!.equals("hysteria2")
                || (proto)!!.equals("hysteria")) {
            // Table 18: v1 gets the same obfs/obfsPassword/sni
            // inputs visibleFields promises, so a name-only
            // edit cannot silently drop them.
            (f)!!.put("obfs", aeInput(box, R.string.manual_obfs, R.string.manual_obfs_desc, (`init`)!!.obfs, true))
            (f)!!.put("obfsPassword", aeInput(box, R.string.manual_obfs_password, R.string.manual_obfs_password_desc, (`init`)!!.obfsPassword, true))
            if ((proto)!!.equals("hysteria2")) {
                (f)!!.put("pinSha256", aeInput(box, R.string.manual_pin, R.string.manual_pin_desc, (`init`)!!.pinSha256, true))
            }
            (f)!!.put("sni", aeSniInput(box, R.string.manual_sni, R.string.manual_sni_desc, (`init`)!!.sni, AetherEditor.MANUAL_SNI_PRESETS))
        }
        if ((proto)!!.equals("wireguard")) {
            (f)!!.put("privateKey", aeInput(box, R.string.manual_private_key, R.string.manual_private_key_desc, (`init`)!!.privateKey, true))
            (f)!!.put("publicKey", aeInput(box, R.string.manual_public_key, R.string.manual_public_key_desc, (`init`)!!.publicKey, true))
            (f)!!.put("localAddress", aeInput(box, R.string.manual_local_address, R.string.manual_local_address_desc, (if (((`init`)!!.localAddress)!!.isEmpty() && existing == null) "10.0.0.2/32, fd00::2/128" else if (((`init`)!!.localAddress)!!.isEmpty()) "10.0.0.2/32" else (`init`)!!.localAddress), true))
            (f)!!.put("mtu", aeInput(box, R.string.manual_mtu, R.string.manual_mtu_desc, (if (((`init`)!!.mtu)!!.isEmpty() && existing == null) "1280" else (`init`)!!.mtu), true))
            ((f)!!.`get`("mtu"))!!.setInputType(InputType.TYPE_CLASS_NUMBER)
        }
        if ((proto)!!.equals("masque")) {
            (f)!!.put("sni", aeSniInput(box, R.string.manual_sni, R.string.manual_masque_sni_desc, (`init`)!!.sni, AetherEditor.MASQUE_SNI_PRESETS))
        }
        if (transportProto) {
            aeChooser(box, R.string.manual_transport, 0, transportValues, transportValues, transportIdx, object : Runnable { override fun run() { run __lam253@{
                if (((updateManualVis)!![0] != null)) {
                    ((updateManualVis)!![0])!!.run()
                }
            } } })
            aeChooser(box, R.string.manual_security, 0, securityValues, securityValues, securityIdx, object : Runnable { override fun run() { run __lam254@{
                if (((updateManualVis)!![0] != null)) {
                    ((updateManualVis)!![0])!!.run()
                }
            } } })
            (groups)!!.put("sni", aeGroup(box))
            (f)!!.put("sni", aeSniInput((groups)!!.`get`("sni"), R.string.manual_sni, R.string.manual_sni_desc, (`init`)!!.sni, AetherEditor.MANUAL_SNI_PRESETS))
            (groups)!!.put("host", aeGroup(box))
            (f)!!.put("host", aeInput((groups)!!.`get`("host"), R.string.manual_host, R.string.manual_host_desc, (`init`)!!.host, true))
            (groups)!!.put("path", aeGroup(box))
            (f)!!.put("path", aeInput((groups)!!.`get`("path"), R.string.manual_path, R.string.manual_path_desc, (`init`)!!.path, true))
            (groups)!!.put("fingerprint", aeGroup(box))
            (f)!!.put("fingerprint", aeInput((groups)!!.`get`("fingerprint"), R.string.manual_fingerprint, R.string.manual_fingerprint_desc, (`init`)!!.fingerprint, true))
            (groups)!!.put("publicKeyReality", aeGroup(box))
            (f)!!.put("publicKeyReality", aeInput((groups)!!.`get`("publicKeyReality"), R.string.manual_reality_pbk, R.string.manual_reality_pbk_desc, (`init`)!!.publicKeyReality, true))
            (groups)!!.put("shortId", aeGroup(box))
            (f)!!.put("shortId", aeInput((groups)!!.`get`("shortId"), R.string.manual_reality_sid, R.string.manual_reality_sid_desc, (`init`)!!.shortId, true))
        }
        if ((proto)!!.equals("http")) {
            if ((securityIdx)!![0] > 1) (securityIdx)!![0] =
                if ("tls".equals((`init`)!!.security)) 1 else 0
            aeChooser(box, R.string.manual_security, 0, arrayOf("none", "tls"), arrayOf("none", "tls"), securityIdx, object : Runnable { override fun run() { run __lam255@{
                if (((updateManualVis)!![0] != null)) {
                    ((updateManualVis)!![0])!!.run()
                }
            } } })
            (groups)!!.put("sni", aeGroup(box))
            (f)!!.put("sni", aeSniInput((groups)!!.`get`("sni"), R.string.manual_sni, R.string.manual_sni_desc, (`init`)!!.sni, AetherEditor.MANUAL_SNI_PRESETS))
        }
        // PattNG advanced subsections, field-by-field, all applied.
        // Hidden for custom: none of them reach the raw JSON.
        var advHead: LinearLayout? = (if (isCustom) null else aeSection(box, R.string.manual_advanced))
        var adv: Array<Array<String?>>? = arrayOf(arrayOf("mux", "Mux (concurrency)", (`init`)!!.mux), arrayOf("finalMask", "finalMask (JSON)", (`init`)!!.finalMask), arrayOf("dialMode", "dialMode", (`init`)!!.dialMode), arrayOf("decoySni", "Decoy SNI", (`init`)!!.decoySni), arrayOf("tcpUserTimeout", "tcpUserTimeout", (`init`)!!.tcpUserTimeout), arrayOf("browserDialer", "Browser Dialer", (`init`)!!.browserDialer), arrayOf("targetStrategy", "targetStrategy", (`init`)!!.targetStrategy), arrayOf("allowInsecure", "allowInsecure (1/0)", (`init`)!!.allowInsecure), arrayOf("alpn", "ALPN", (`init`)!!.alpn), arrayOf("cipherSuites", "Cipher Suites", (`init`)!!.cipherSuites), arrayOf("curvePreferences", "Curve Preferences", (`init`)!!.curvePreferences), arrayOf("sessionResumption", "Session Resumption (1/0)", (`init`)!!.sessionResumption), arrayOf("ech", "ECH config list", (`init`)!!.ech), arrayOf("echOutbound", "ECH outbound (JSON)", (`init`)!!.echOutbound), arrayOf("customOutbound", "Custom outbound (JSON)", (`init`)!!.customOutbound), arrayOf("policyGroupType", "Policy strategy", (`init`)!!.policyGroupType), arrayOf("policyGroupFilter", "Policy filter (regex)", (`init`)!!.policyGroupFilter), arrayOf("policyGroupSubscriptionId", "Policy subscription id", (`init`)!!.policyGroupSubscriptionId), arrayOf("policyGroupFallback", "Policy fallback (id/name)", (`init`)!!.policyGroupFallback), arrayOf("verifyName", "Verify name (vcn)", (`init`)!!.verifyName), arrayOf("certFingerprint", "Certificate fingerprint (pcs)", (`init`)!!.certFingerprint), arrayOf("spiderX", "spiderX (spx)", (`init`)!!.spiderX), arrayOf("pqv", "pqv (ML-DSA verify)", (`init`)!!.pqv), arrayOf("mode", "Mode (xhttp)", (`init`)!!.mode), arrayOf("serviceName", "Service name (gRPC)", (`init`)!!.serviceName), arrayOf("headerType", "Header type", (`init`)!!.headerType), arrayOf("alterId", "Alter ID (VMess)", (`init`)!!.alterId), arrayOf("xdriveService", "xdrive service", (`init`)!!.extraParams?.get("xdriveService") ?: ""), arrayOf("xdriveSecrets", "xdrive secrets (csv/JSON)", (`init`)!!.extraParams?.get("xdriveSecrets") ?: ""), arrayOf("xdriveExtra", "xdrive extra (JSON)", (`init`)!!.extraParams?.get("xdriveExtra") ?: ""), arrayOf("presharedKey", "Preshared key (WG)", (`init`)!!.presharedKey), arrayOf("reserved", "Reserved (WG, 0,0,0)", (if (((`init`)!!.reserved)!!.isEmpty() && existing == null && (proto)!!.equals("wireguard")) "0,0,0" else (`init`)!!.reserved)), arrayOf("remoteDns", "remoteDNS (WG)", (if (((`init`)!!.remoteDns)!!.isEmpty() && existing == null && (proto)!!.equals("wireguard")) "1.1.1.1" else (`init`)!!.remoteDns)), arrayOf("hy2Up", "Bandwidth up (HY2, mbps)", (`init`)!!.hy2Up), arrayOf("hy2Down", "Bandwidth down (HY2, mbps)", (`init`)!!.hy2Down), arrayOf("hy2Mport", "Port hopping mport (HY2)", (`init`)!!.hy2Mport), arrayOf("hy2HopInterval", "Hop interval sec (HY2)", (`init`)!!.hy2HopInterval), arrayOf("hy2MinPacket", "Min packet size (HY2)", (`init`)!!.hy2MinPacket), arrayOf("hy2MaxPacket", "Max packet size (HY2)", (`init`)!!.hy2MaxPacket))
        var advBox: LinearLayout? = aeGroup(box)
        __loop256@ for (a in (adv)!!) {
            var g: LinearLayout? = aeGroup(advBox)
            (groups)!!.put((a)!![0], g)
            var lab: TextView? = tv((a)!![1], 14, (P)!!.text, true)
            (lab)!!.setPadding(0, dp(10), 0, 0)
            (g)!!.addView(lab)
            if (((a)!![0])!!.equals("allowInsecure")) {
                var d: TextView? = tv(getString(R.string.manual_allow_insecure_desc), 12, (P)!!.muted, false)
                (g)!!.addView(d)
            }
            var input: EditText? = styledInput(EditText(this))
            (input)!!.setText((a)!![2])
            (input)!!.setSingleLine(true)
            (input)!!.setTextDirection(View.TEXT_DIRECTION_LTR)
            (g)!!.addView(input)
            (f)!!.put((a)!![0], input)
        }
        (updateManualVis)!![0] = object : Runnable { override fun run() { run __lam257@{
            var vis: MutableSet<String?>? = ManualProfile.visibleFields(proto, (transportValues)!![(transportIdx)!![0]], (securityValues)!![(securityIdx)!![0]])
            var anyAdv: Boolean = false
            __loop258@ for (e in ((groups)!!.entries)!!) {
                var show: Boolean = (vis)!!.contains(((e)!!.key)!!)
                ((e)!!.value)!!.setVisibility((if (show) View.VISIBLE else View.GONE))
                if ((show && ((advBox)!!.indexOfChild((e)!!.value) >= 0))) {
                    anyAdv = true
                }
            }
            (advBox)!!.setVisibility((if (anyAdv) View.VISIBLE else View.GONE))
            if ((advHead != null)) {
                (advHead)!!.setVisibility((if (anyAdv) View.VISIBLE else View.GONE))
            }
            var fc: View? = (box)!!.findViewWithTag("fetchCert")
            if ((fc != null)) {
                (fc)!!.setVisibility((if ((vis)!!.contains("certFingerprint")) View.VISIBLE else View.GONE))
            }
        } } }
        ((updateManualVis)!![0])!!.run()
        var fetchCert: Button? = compactBtn(btn(getString(R.string.manual_fetch_cert), (P)!!.surface2, (P)!!.teal), 13)
        (fetchCert)!!.setTag("fetchCert")
        (fetchCert)!!.setOnClickListener({ v -> run __lam259@{
            var addr: String = (((address)!!.getText())!!.toString())!!.trim { it <= ' ' }
            var prt: String = (((port)!!.getText())!!.toString())!!.trim { it <= ' ' }
            Thread({ run __lam260@{
                var result: String? = ""
                try {
                    result = libv2ray.Libv2ray.fetchTlsCertSha256(((addr + ":") + prt))
                } catch (ignored: Throwable) {
                }
                var r: String = (if ((result == null)) "" else (result)!!.trim { it <= ' ' })
                (handler)!!.post(({ run __lam261@{
                    if (!(alive())) {
                        return@__lam261
                    }
                    if ((r)!!.isEmpty()) {
                        toast(getString(R.string.manual_fetch_failed))
                    } else if (((f)!!.`get`("certFingerprint") != null)) {
                        ((f)!!.`get`("certFingerprint"))!!.setText(r)
                        ((f)!!.`get`("pinSha256"))?.setText(r)
                    }
                } })!!)
            } }).start()
        } })
        if (!(isCustom)) {
            (box)!!.addView(fetchCert)
            (fetchCert)!!.setVisibility((if ((ManualProfile.visibleFields(proto, (transportValues)!![(transportIdx)!![0]], (securityValues)!![(securityIdx)!![0]]))!!.contains("certFingerprint")) View.VISIBLE else View.GONE))
        }
        var generic: Boolean = ((proto)!!.equals("masque") || (proto)!!.equals("custom"))
        if (generic) {
            // Custom credential field is the raw JSON (audit v2.54).
            (f)!!.put("credential", aeInput(box, (if (isCustom) R.string.manual_raw_json else R.string.manual_credential), (if (isCustom) R.string.manual_raw_json_desc else R.string.manual_credential_desc), (`init`)!!.credential, true))
            (common)!![3] = (f)!!.`get`("credential")
            if (isCustom) {
                ((f)!!.`get`("credential"))!!.setSingleLine(false)
                ((f)!!.`get`("credential"))!!.setMinLines(6)
            }
        }
        var extraInputs: MutableMap<String?, EditText?>? = java.util.LinkedHashMap<String?, EditText?>()
        __loop262@ for (e in (((`init`)!!.extraParams)!!.entries)!!) {
            // Consent/internal markers are never editable extra
            // params (audit v3.02): showing user_allow_insecure
            // let an edit restore/forge the per-profile consent
            // marker instead of the explicit toggle+confirm.
            var ekNorm: String = ((e)!!.key ?: "").lowercase(java.util.Locale.ROOT).replace('-', '_')
            if (ekNorm.equals("user_allow_insecure") || ekNorm.equals("user_dns_outside") ||
                ekNorm.equals("scan_fresh")) {
                continue@__loop262
            }
            if (isProxyChain && ekNorm.equals("chainmemberids")) {
                continue@__loop262
            }
            if ((isCustom && (((((e)!!.key)!!.equals("customKind") || ((e)!!.key)!!.equals("customVariant")) || ((e)!!.key)!!.equals("coreMinVersion"))))) {
                continue@__loop262
            }
            // preserved, not dead-editable
            var lab: TextView? = tv(getString(R.string.manual_extra_param, (e)!!.key), 14, (P)!!.text, true)
            (lab)!!.setPadding(0, dp(10), 0, 0)
            (box)!!.addView(lab)
            var input: EditText? = styledInput(EditText(this))
            (input)!!.setText((e)!!.value)
            (input)!!.setSingleLine((((e)!!.value)!!.length <= 200))
            (input)!!.setTextDirection(View.TEXT_DIRECTION_LTR)
            (input)!!.setGravity((android.view.Gravity.START or android.view.Gravity.CENTER_VERTICAL))
            (box)!!.addView(input)
            (extraInputs)!!.put((e)!!.key, input)
        }
        sheet((if ((existing != null)) getString(R.string.edit_config_title, proto) else getString(R.string.add_manual_proto, proto)), box, { run __lam263@{
            var fields: ManualProfile.Fields? = ManualProfile.Fields()
            (fields)!!.protocol = proto
            (fields)!!.name = ((name)!!.getText())!!.toString()
            (fields)!!.address = ((address)!!.getText())!!.toString()
            (fields)!!.port = ((port)!!.getText())!!.toString()
            (fields)!!.uuid = textOf(f, "uuid")
            (fields)!!.flow = textOf(f, "flow")
            (fields)!!.encryption = textOf(f, "encryption")
            (fields)!!.password = textOf(f, "password")
            (fields)!!.method = textOf(f, "method")
            (fields)!!.username = textOf(f, "username")
            (fields)!!.obfs = textOf(f, "obfs")
            (fields)!!.obfsPassword = textOf(f, "obfsPassword")
            (fields)!!.pinSha256 = textOf(f, "pinSha256")
            (fields)!!.privateKey = textOf(f, "privateKey")
            (fields)!!.publicKey = textOf(f, "publicKey")
            (fields)!!.localAddress = textOf(f, "localAddress")
            (fields)!!.mtu = textOf(f, "mtu")
            var vis: MutableSet<String?>? = ManualProfile.visibleFields(proto, (transportValues)!![(transportIdx)!![0]], (securityValues)!![(securityIdx)!![0]])
            (fields)!!.transport = (if ((vis)!!.contains("transport")) (transportValues)!![(transportIdx)!![0]] else "")
            (fields)!!.security = (if ((vis)!!.contains("security")) (securityValues)!![(securityIdx)!![0]] else "")
            (fields)!!.sni = (if ((vis)!!.contains("sni")) textOf(f, "sni") else (`init`)!!.sni)
            (fields)!!.host = (if ((vis)!!.contains("host")) textOf(f, "host") else (`init`)!!.host)
            (fields)!!.path = (if ((vis)!!.contains("path")) textOf(f, "path") else (`init`)!!.path)
            (fields)!!.fingerprint = (if ((vis)!!.contains("fingerprint")) textOf(f, "fingerprint") else (`init`)!!.fingerprint)
            (fields)!!.publicKeyReality = (if ((vis)!!.contains("publicKeyReality")) textOf(f, "publicKeyReality") else (`init`)!!.publicKeyReality)
            (fields)!!.shortId = (if ((vis)!!.contains("shortId")) textOf(f, "shortId") else (`init`)!!.shortId)
            (fields)!!.credential = textOf(f, "credential")
            (fields)!!.mux = (if ((vis)!!.contains("mux")) textOf(f, "mux") else (`init`)!!.mux)
            (fields)!!.finalMask = (if ((vis)!!.contains("finalMask")) textOf(f, "finalMask") else (`init`)!!.finalMask)
            (fields)!!.dialMode = (if ((vis)!!.contains("dialMode")) textOf(f, "dialMode") else (`init`)!!.dialMode)
            (fields)!!.decoySni = (if ((vis)!!.contains("decoySni")) textOf(f, "decoySni") else (`init`)!!.decoySni)
            (fields)!!.tcpUserTimeout = (if ((vis)!!.contains("tcpUserTimeout")) textOf(f, "tcpUserTimeout") else (`init`)!!.tcpUserTimeout)
            (fields)!!.browserDialer = (if ((vis)!!.contains("browserDialer")) textOf(f, "browserDialer") else (`init`)!!.browserDialer)
            (fields)!!.targetStrategy = (if ((vis)!!.contains("targetStrategy")) textOf(f, "targetStrategy") else (`init`)!!.targetStrategy)
            (fields)!!.allowInsecure = (if ((vis)!!.contains("allowInsecure")) textOf(f, "allowInsecure") else "")
            (fields)!!.alpn = (if ((vis)!!.contains("alpn")) textOf(f, "alpn") else (`init`)!!.alpn)
            (fields)!!.cipherSuites = (if ((vis)!!.contains("cipherSuites")) textOf(f, "cipherSuites") else (`init`)!!.cipherSuites)
            (fields)!!.curvePreferences = (if ((vis)!!.contains("curvePreferences")) textOf(f, "curvePreferences") else (`init`)!!.curvePreferences)
            (fields)!!.sessionResumption = (if ((vis)!!.contains("sessionResumption")) textOf(f, "sessionResumption") else (`init`)!!.sessionResumption)
            (fields)!!.ech = (if ((vis)!!.contains("ech")) textOf(f, "ech") else (`init`)!!.ech)
            (fields)!!.echOutbound = (if ((vis)!!.contains("echOutbound")) textOf(f, "echOutbound") else (`init`)!!.echOutbound)
            (fields)!!.customOutbound = (if ((vis)!!.contains("customOutbound")) textOf(f, "customOutbound") else (`init`)!!.customOutbound)
            (fields)!!.policyGroupType = (if ((vis)!!.contains("policyGroupType")) textOf(f, "policyGroupType") else (`init`)!!.policyGroupType)
            (fields)!!.policyGroupFilter = (if ((vis)!!.contains("policyGroupFilter")) textOf(f, "policyGroupFilter") else (`init`)!!.policyGroupFilter)
            (fields)!!.policyGroupSubscriptionId = (if ((vis)!!.contains("policyGroupSubscriptionId")) textOf(f, "policyGroupSubscriptionId") else (`init`)!!.policyGroupSubscriptionId)
            (fields)!!.policyGroupFallback = (if ((vis)!!.contains("policyGroupFallback")) textOf(f, "policyGroupFallback") else (`init`)!!.policyGroupFallback)
            (fields)!!.verifyName = (if ((vis)!!.contains("verifyName")) textOf(f, "verifyName") else (`init`)!!.verifyName)
            (fields)!!.certFingerprint = (if ((vis)!!.contains("certFingerprint")) textOf(f, "certFingerprint") else (`init`)!!.certFingerprint)
            (fields)!!.spiderX = (if ((vis)!!.contains("spiderX")) textOf(f, "spiderX") else (`init`)!!.spiderX)
            (fields)!!.pqv = (if ((vis)!!.contains("pqv")) textOf(f, "pqv") else (`init`)!!.pqv)
            (fields)!!.mode = (if ((vis)!!.contains("mode")) textOf(f, "mode") else (`init`)!!.mode)
            (fields)!!.serviceName = (if ((vis)!!.contains("serviceName")) textOf(f, "serviceName") else (`init`)!!.serviceName)
            (fields)!!.headerType = (if ((vis)!!.contains("headerType")) textOf(f, "headerType") else (`init`)!!.headerType)
            (fields)!!.alterId = (if ((vis)!!.contains("alterId")) textOf(f, "alterId") else (`init`)!!.alterId)
            (fields)!!.presharedKey = (if ((vis)!!.contains("presharedKey")) textOf(f, "presharedKey") else (`init`)!!.presharedKey)
            (fields)!!.reserved = (if ((vis)!!.contains("reserved")) textOf(f, "reserved") else (`init`)!!.reserved)
            (fields)!!.remoteDns = (if ((vis)!!.contains("remoteDns")) textOf(f, "remoteDns") else (`init`)!!.remoteDns)
            (fields)!!.hy2Up = (if ((vis)!!.contains("hy2Up")) textOf(f, "hy2Up") else (`init`)!!.hy2Up)
            (fields)!!.hy2Down = (if ((vis)!!.contains("hy2Down")) textOf(f, "hy2Down") else (`init`)!!.hy2Down)
            (fields)!!.hy2Mport = (if ((vis)!!.contains("hy2Mport")) textOf(f, "hy2Mport") else (`init`)!!.hy2Mport)
            (fields)!!.hy2HopInterval = (if ((vis)!!.contains("hy2HopInterval")) textOf(f, "hy2HopInterval") else (`init`)!!.hy2HopInterval)
            (fields)!!.hy2MinPacket = (if ((vis)!!.contains("hy2MinPacket")) textOf(f, "hy2MinPacket") else (`init`)!!.hy2MinPacket)
            (fields)!!.hy2MaxPacket = (if ((vis)!!.contains("hy2MaxPacket")) textOf(f, "hy2MaxPacket") else (`init`)!!.hy2MaxPacket)
            if (isCustom) {
                __loop264@ for (k in arrayOf("customKind", "customVariant", "coreMinVersion")) {
                    var v: String? = ((`init`)!!.extraParams)!!.`get`(k)
                    if (((v != null) && !(((v)!!.trim { it <= ' ' })!!.isEmpty()))) {
                        ((fields)!!.extraParams)!!.put(k, (v)!!.trim { it <= ' ' })
                    }
                }
            }
            __loop265@ for (e in ((extraInputs)!!.entries)!!) {
                // Extra params may carry secrets: never trim
                // (audit v2.72).
                var v: String? = (((e)!!.value)!!.getText())!!.toString()
                if (!((v)!!.isEmpty())) {
                    ((fields)!!.extraParams)!!.put((e)!!.key, v)
                }
            }
            // Strip consent markers even if they arrived via an
            // initOverride (audit v3.02).
            ((fields)!!.extraParams)!!.keys.removeIf { k ->
                var kn: String = (k ?: "").lowercase(java.util.Locale.ROOT).replace('-', '_')
                kn.equals("user_allow_insecure") || kn.equals("user_dns_outside") ||
                    kn.equals("scan_fresh")
            }
            if (isProxyChain) {
                if (chainDraft.size < 2) {
                    toast(getString(R.string.hc_016))
                    return@__lam263 false
                }
                var chainCsv: String = chainDraft.joinToString(",")
                var chainFieldSet: Boolean = false
                try {
                    var chainFld = (fields)!!.javaClass
                        .getField("chainMemberIds")
                    if (chainFld.type == String::class.java) {
                        chainFld.set(fields, chainCsv)
                        chainFieldSet = true
                    } else if (java.util.List::class.java
                            .isAssignableFrom(chainFld.type)) {
                        chainFld.set(fields,
                            ArrayList<String>(chainDraft))
                        chainFieldSet = true
                    }
                } catch (ignored: Throwable) { }
                if (!chainFieldSet) {
                    ((fields)!!.extraParams)!!.put(
                        "chainMemberIds", chainCsv)
                }
            }
            var errors: MutableList<String?>? =
                ManualProfile.validate(fields)
            // batch10-6: mark the offending fields inline
            // (setError + focus), not only a toast.
            if (!((errors)!!.isEmpty())) {
                var firstBad: EditText? = null
                for (k in errors!!) {
                    var bad: EditText? = (when (k) {
                        "name" -> name
                        "address" -> address
                        "port" -> port
                        else -> (f)!!.`get`(k)
                    })
                    if (bad != null) {
                        (bad)!!.setError(getString(R.string.manual_invalid))
                        if (firstBad == null) firstBad = bad
                    }
                }
                if (firstBad != null) (firstBad)!!.requestFocus()
            }
            var link: String? = (if ((errors)!!.isEmpty()) ManualProfile.build(fields) else "")
            var found: MutableList<Profile?>? = (if ((link)!!.isEmpty()) ArrayList<Profile?>() else Profile.parseImport(link))
            if ((found)!!.isEmpty() && (errors)!!.isEmpty()
                    && (proto)!!.equals("policygroup")) {
                var gp: Profile? = ManualProfile.toEditedProfile(fields)
                if (gp != null) (found)!!.add(gp)
            }
            if (isProxyChain && (errors)!!.isEmpty()) {
                // Canonical ManualProfile shape first; direct
                // profile (protocol + ordered chainMemberIds
                // param, local ids only) as fallback.
                (found)!!.clear()
                var canonicalChain: Profile? =
                    ManualProfile.toEditedProfile(fields)
                if (canonicalChain != null
                        && "proxychain".equals(
                            (canonicalChain)!!.protocol)
                        && chainMemberIdsOf(canonicalChain).size >= 2) {
                    (found)!!.add(canonicalChain)
                } else {
                var chainProfile: Profile? = Profile()
                (chainProfile)!!.protocol = "proxychain"
                var chainName: String = ((fields)!!.name ?: "")
                    .trim { it <= ' ' }
                (chainProfile)!!.name = if (chainName.isEmpty()) {
                    getString(R.string.hc_003)
                } else {
                    Profile.sanitizeName(chainName)
                }
                ((chainProfile)!!.params)!!.put("chainMemberIds",
                    chainDraft.joinToString(","))
                for (e in (((fields)!!.extraParams)!!.entries)!!) {
                    var ek2: String? = (e)!!.key
                    if (ek2 != null
                            && !ek2.equals("chainMemberIds")
                            && !((chainProfile)!!.params)!!
                                .containsKey(ek2)) {
                        ((chainProfile)!!.params)!!.put(ek2, (e)!!.value)
                    }
                }
                (chainProfile)!!.manual = true
                (chainProfile)!!.refreshId()
                (found)!!.add(chainProfile)
                }
            }
            // Audit v3.02: a valid-but-not-yet-connectable
            // profile (unsupported feature) must still be
            // saveable so the user can repair it later; only
            // validation errors / unparseable input refuse.
            if (((found)!!.isEmpty())) {
                toast((java.lang.String.valueOf(getString(R.string.manual_invalid)) + ((if ((errors)!!.isEmpty()) "" else ((" (" + joinStr(", ", errors)) + ")")))))
                return@__lam263 false
            }
            if ((existing != null)) {
                var saved: Profile? =
                    ManualProfile.toEditedProfile(fields)
                        ?: (if (isProxyChain) (found)!!.`get`(0)
                            else null)
                if ((saved == null)) {
                    toast(getString(R.string.manual_invalid))
                    return@__lam263 false
                }
                // Atomic on fresh data (audit v2.53): deleted
                // while editing is never resurrected, an edited
                // identity colliding with another profile is
                // refused, and favorites/selection move only
                // after the save succeeds.
                val editResult: IntArray? = intArrayOf(0)
                var editOk: Boolean = (store)!!.updateData(object : java.util.function.Function<StoreData.Data?, Boolean?> { override fun apply(d: StoreData.Data?): Boolean? { return run __lam266@{
                    (editResult)!![0] = Subscription.replaceEdited((d)!!.profiles, (existing)!!.id, saved)
                    return@__lam266 ((editResult)!![0] == 1)
                } } })
                if (((editResult)!![0] != 1)) {
                    // Keep sheet + user edits (audit v2.53).
                    toast(getString(R.string.import_rejected, fmtNum((1).toLong())))
                    return@__lam263 false
                }
                if (!(editOk)) {
                    toastSaveFailed()
                    return@__lam263 false
                }
                // Consent is per profile identity (audit v3.02):
                // an edit that changes the id must not leave the
                // old consent marker orphaned for a later
                // re-import to silently regain, and consent does
                // not transfer to the changed profile.
                // Table 33: consent+pin also clear when the
                // endpoint (address/port/SNI) changed under
                // the same id; a pin for the old server must
                // never apply to the new one.
                var endpointChanged33: Boolean =
                    !((existing)!!.address ?: "").equals(
                        (saved)!!.address ?: "", true)
                    || (existing)!!.port != (saved)!!.port
                    || !(CertPinCapture.captureSni(existing))
                        .equals(CertPinCapture.captureSni(saved),
                            true)
                if (!((existing)!!.id).equals((saved)!!.id)
                        || endpointChanged33) {
                    (store)!!.clearAllowInsecureConsent(
                        listOf((existing)!!.id, (saved)!!.id))
                }
                profiles = (store)!!.loadProfiles()
                var favs: MutableSet<String?>? = favoriteIds()
                if ((favs)!!.remove((existing)!!.id)) {
                    (favs)!!.add((saved)!!.id)
                    (store)!!.setStr("favoriteIds", joinStr(",", favs))
                }
                if (((selected != null) && ((selected)!!.id)!!.equals((existing)!!.id))) {
                    selected = saved
                    (store)!!.setSelectedId((saved)!!.id)
                }
                if (((existing)!!.id)!!.equals(
                        (store)!!.getStr("chainProfileId", ""))) {
                    (store)!!.setStr("chainProfileId", (saved)!!.id)
                }
                toast(getString(R.string.profile_edited))
                IcyWidgetProvider.refreshAll(this)
                if ((((existing)!!.id)!!.equals(IcyVpnService.activeId) || ((saved)!!.id)!!.equals(IcyVpnService.activeId))) {
                    reconnectAfterSettings((saved)!!.id)
                }
            } else {
                // Fresh atomic add (audit v2.53): stale in-memory
                // list lost concurrent merges; save result was
                // ignored while selection already moved.
                if (selectedSubGroup != null && !"all".equals(selectedSubGroup)) {
                    for (fp in (found)!!) {
                        if (fp != null) (fp)!!.subscriptionId = selectedSubGroup
                    }
                }
                val addedBox: IntArray? = intArrayOf(0)
                val beforeIds304 = HashSet<String?>()
                val addedIdBox = arrayOfNulls<String>(1)
                var addOk: Boolean = (store)!!.updateData(object : java.util.function.Function<StoreData.Data?, Boolean?> { override fun apply(d: StoreData.Data?): Boolean? { return run __lam267@{
                    for (pr in (d)!!.profiles!!) beforeIds304.add((pr)!!.id)
                    (addedBox)!![0] = Subscription.addManual((d)!!.profiles, found)
                    val afterIds = HashSet<String?>()
                    for (pr in (d)!!.profiles!!) afterIds.add((pr)!!.id)
                    addedIdBox[0] = Subscription.firstAddedId(
                        found, beforeIds304, afterIds)
                    return@__lam267 ((addedBox)!![0] > 0)
                } } })
                if ((((addedBox)!![0] > 0) && addOk)) {
                    profiles = (store)!!.loadProfiles()
                    if (!addedIdBox[0].isNullOrEmpty()) {
                        for (pr in (profiles)!!) {
                            if (((pr)!!.id)!!.equals(addedIdBox[0])) {
                                selected = pr
                            }
                        }
                        (store)!!.setSelectedId(addedIdBox[0])
                    }
                } else if (((addedBox)!![0] > 0)) {
                    toastSaveFailed()
                    return@__lam263 false
                } else {
                    toast(getString(R.string.import_rejected, fmtNum(((found)!!.size).toLong())))
                    return@__lam263 false
                }
            }
            if (!(((found)!!.`get`(0))!!.isConnectable())) {
                toast(getString(R.string.unsupported_badge,
                    ((found)!!.`get`(0))!!.connectability()))
            }
            // keep edits on duplicate
            buildShell()
            return@__lam263 true
        } }, true)
    }
    /** Edit subscription name/link (owner): stable id, HTTPS only
         *  unless insecure HTTP was explicitly opted in, ping cleared
         *  until retest, refresh from the new link after save, previous
         *  configs kept until the refresh merge replaces them. */
    internal open fun promptEditSubscription(sub: Subscription?) {
        var box: LinearLayout? = LinearLayout(this)
        (box)!!.setOrientation(LinearLayout.VERTICAL)
        (box)!!.setPadding(0, dp(6), 0, 0)
        var name: EditText? = styledInput(EditText(this))
        (name)!!.setHint((((java.lang.String.valueOf(getString(R.string.sub_name_hint)) + " (") + (sub)!!.displayTitle()) + ")"))
        (name)!!.setText((sub)!!.userTitle)
        (box)!!.addView(name)
        var link: EditText? = styledInput(EditText(this))
        (link)!!.setHint("https://…")
        (link)!!.setText((sub)!!.url)
        (link)!!.setInputType(InputType.TYPE_TEXT_VARIATION_URI)
        (link)!!.setTextDirection(View.TEXT_DIRECTION_LTR)
        (box)!!.addView(link)
        // Full edit fields (owner): every Subscription user field
        // is editable here and persisted by StoreData.
        var extra: MutableMap<String?, EditText?>? = java.util.LinkedHashMap<String?, EditText?>()
        // Localized labels (audit v3.04 third pass), all
        // five languages via resources.
        var fields: Array<Array<String?>>? = arrayOf(arrayOf("userAgent", getString(R.string.sub_user_agent), (sub)!!.userAgent), arrayOf("filterInclude", getString(R.string.sub_filter_include), (sub)!!.filterInclude), arrayOf("filterExclude", getString(R.string.sub_filter_exclude), (sub)!!.filterExclude), arrayOf("filterRegexInclude", "Filter regex include", (sub)!!.filterRegexInclude), arrayOf("filterRegexExclude", "Filter regex exclude", (sub)!!.filterRegexExclude), arrayOf("overrideAddress", getString(R.string.sub_override_address), (sub)!!.overrideAddress), arrayOf("overridePort", getString(R.string.sub_override_port), (if (((sub)!!.overridePort > 0)) java.lang.String.valueOf((sub)!!.overridePort) else "")), arrayOf("userIntervalHours", getString(R.string.sub_update_interval_hours), (if (((sub)!!.userIntervalHours >= (0).toLong())) java.lang.String.valueOf((sub)!!.userIntervalHours) else "")), arrayOf("exitProxyId", getString(R.string.sub_exit_proxy_id), (sub)!!.exitProxyId))
        __loop268@ for (fd in (fields)!!) {
            var e: EditText? = styledInput(EditText(this))
            (e)!!.setHint((fd)!![1])
            (e)!!.setText((fd)!![2])
            (e)!!.setTextDirection(View.TEXT_DIRECTION_LTR)
            (box)!!.addView(e)
            (extra)!!.put((fd)!![0], e)
        }
        var hdr: StringBuilder? = StringBuilder()
        __loop269@ for (e in (((sub)!!.customHeaders)!!.entries)!!) {
            if (((hdr)!!.length > 0)) {
                (hdr)!!.append("\n")
            }
            (((hdr)!!.append((e)!!.key))!!.append(": "))!!.append((e)!!.value)
        }
        var headers: EditText? = styledInput(EditText(this))
        (headers)!!.setHint(R.string.sub_headers_hint)
        (headers)!!.setText((hdr)!!.toString())
        (headers)!!.setTextDirection(View.TEXT_DIRECTION_LTR)
        (box)!!.addView(headers)
        var insecureHttp: android.widget.CheckBox? = android.widget.CheckBox(this)
        (insecureHttp)!!.setText(R.string.sub_allow_insecure_http)
        (insecureHttp)!!.setChecked((sub)!!.allowInsecureHttp)
        (insecureHttp)!!.setTextColor((P)!!.text)
        (box)!!.addView(insecureHttp)
        var autoUpd: android.widget.CheckBox? = android.widget.CheckBox(this)
        (autoUpd)!!.setText(R.string.sub_auto_update)
        (autoUpd)!!.setChecked((sub)!!.autoUpdate)
        (autoUpd)!!.setTextColor((P)!!.text)
        (box)!!.addView(autoUpd)
        var subEnabled: android.widget.CheckBox? = android.widget.CheckBox(this)
        (subEnabled)!!.setText("Enabled")
        (subEnabled)!!.setChecked((sub)!!.enabled)
        (subEnabled)!!.setTextColor((P)!!.text)
        (box)!!.addView(subEnabled)
        val holder: Array<Dialog?>? = arrayOfNulls<Dialog>(1)
        var save: Button? = btn(getString(R.string.save), (P)!!.primary, (P)!!.onPrimary)
        (save)!!.setOnClickListener({ v -> run __lam270@{
            var newUrl: String = (((link)!!.getText())!!.toString())!!.trim { it <= ' ' }
            __loop271@ for (other in ((store)!!.loadSubscriptions())!!) {
                if ((!(((other)!!.id)!!.equals((sub)!!.id))
                    && Subscription.normalizeUrlForDuplicate((other)!!.url)
                        == Subscription.normalizeUrlForDuplicate(newUrl))) {
                    toast(getString(R.string.sub_edit_duplicate))
                    return@__lam270
                }
            }
            // Strict parse + validateEdit BEFORE mutating the
            // stored object: invalid values were silently
            // coerced (99999->65535, text->0) with an "edited"
            // toast (audit v2.51).
            var parsedPort: Int = 0
            var parsedInterval: Long = 0L
            try {
                var op0: String = ((((extra)!!.`get`("overridePort"))!!.getText())!!.toString())!!.trim { it <= ' ' }
                parsedPort = (if ((op0)!!.isEmpty()) 0 else java.lang.Integer.parseInt(L10n.normalizeDigits(op0)))
                var ui0: String = ((((extra)!!.`get`("userIntervalHours"))!!.getText())!!.toString())!!.trim { it <= ' ' }
                parsedInterval = ((if ((ui0)!!.isEmpty()) (-(1)).toLong() else java.lang.Long.parseLong(L10n.normalizeDigits(ui0)))).toLong()
            } catch (nfe: NumberFormatException) {
                toast(getString(R.string.sub_edit_invalid))
                return@__lam270
            }
            var probe: Subscription? = Subscription()
            // Complete probe (audit v3.04 third pass): EVERY
            // capped field is populated before validateEdit,
            // so no over-cap value reaches the stored record.
            (probe)!!.id = (sub)!!.id
            (probe)!!.userTitle = ((name)!!.getText())!!.toString()
            (probe)!!.title = (sub)!!.title
            (probe)!!.announce = (sub)!!.announce
            (probe)!!.supportUrl = (sub)!!.supportUrl
            (probe)!!.webPageUrl = (sub)!!.webPageUrl
            (probe)!!.quotaPeriod = (sub)!!.quotaPeriod
            (probe)!!.fetchProxyId = (sub)!!.fetchProxyId
            (probe)!!.url = newUrl
            (probe)!!.allowInsecureHttp = (insecureHttp)!!.isChecked()
            (probe)!!.overridePort = parsedPort
            (probe)!!.overrideAddress = ((((extra)!!.`get`("overrideAddress"))!!.getText())!!.toString())!!.trim { it <= ' ' }
            (probe)!!.userIntervalHours = parsedInterval
            (probe)!!.userAgent = ((((extra)!!.`get`("userAgent"))!!.getText())!!.toString())!!.trim { it <= ' ' }
            (probe)!!.filterInclude = ((((extra)!!.`get`("filterInclude"))!!.getText())!!.toString())!!.trim { it <= ' ' }
            (probe)!!.filterExclude = ((((extra)!!.`get`("filterExclude"))!!.getText())!!.toString())!!.trim { it <= ' ' }
            (probe)!!.filterRegexInclude = ((((extra)!!.`get`("filterRegexInclude"))!!.getText())!!.toString())!!.trim { it <= ' ' }
            (probe)!!.filterRegexExclude = ((((extra)!!.`get`("filterRegexExclude"))!!.getText())!!.toString())!!.trim { it <= ' ' }
            (probe)!!.enabled = (subEnabled)!!.isChecked()
            (probe)!!.exitProxyId = ((((extra)!!.`get`("exitProxyId"))!!.getText())!!.toString())!!.trim { it <= ' ' }
            var badHeaderLine: Boolean = false
            __loop272@ for (line in (java.util.regex.Pattern.compile("\n").split((((headers)!!.getText())!!.toString())!!))!!) {
                if (((line)!!.trim { it <= ' ' })!!.isEmpty()) {
                    continue@__loop272
                }
                var c: Int = (line)!!.indexOf(':')
                if ((c <= 0)) {
                    badHeaderLine = true
                    continue@__loop272
                }
                ((probe)!!.customHeaders)!!.put(((line)!!.substring(0, c))!!.trim { it <= ' ' }, ((line)!!.substring((c + 1)))!!.trim { it <= ' ' })
            }
            if (badHeaderLine) {
                toast(getString(R.string.sub_edit_invalid))
                return@__lam270
            }
            var editErrs304 = (probe)!!.validateEdit()
            var editErr304: String? = if (editErrs304.isNullOrEmpty())
                "" else editErrs304[0]
            if (((editErr304)!!.isEmpty())
                && StoreData.subscriptionFieldOverCap(probe)) {
                editErr304 = "field-too-long"
            }
            if (!((editErr304)!!.isEmpty())) {
                // Field-specific error code.
                toast(getString(R.string.sub_edit_invalid)
                    + " (" + editErr304 + ")")
                return@__lam270
            }
            var err: String? = (probe)!!.editNameAndUrl(((name)!!.getText())!!.toString(), newUrl)
            if (!((err)!!.isEmpty())) {
                toast(getString(R.string.sub_edit_invalid)
                    + " (" + err + ")")
                return@__lam270
            }
            (sub)!!.allowInsecureHttp = (insecureHttp)!!.isChecked()
            (sub)!!.editNameAndUrl(((name)!!.getText())!!.toString(), newUrl)
            (sub)!!.userAgent = ((((extra)!!.`get`("userAgent"))!!.getText())!!.toString())!!.trim { it <= ' ' }
            (sub)!!.filterInclude = ((((extra)!!.`get`("filterInclude"))!!.getText())!!.toString())!!.trim { it <= ' ' }
            (sub)!!.filterExclude = ((((extra)!!.`get`("filterExclude"))!!.getText())!!.toString())!!.trim { it <= ' ' }
            (sub)!!.filterRegexInclude = ((((extra)!!.`get`("filterRegexInclude"))!!.getText())!!.toString())!!.trim { it <= ' ' }
            (sub)!!.filterRegexExclude = ((((extra)!!.`get`("filterRegexExclude"))!!.getText())!!.toString())!!.trim { it <= ' ' }
            (sub)!!.enabled = (subEnabled)!!.isChecked()
            (sub)!!.overrideAddress = ((((extra)!!.`get`("overrideAddress"))!!.getText())!!.toString())!!.trim { it <= ' ' }
            (sub)!!.overridePort = parsedPort
            (sub)!!.userIntervalHours = parsedInterval
            // fetchProxyId preserved: clearing it silently
            // changed the fetch route/fingerprint.
            (sub)!!.exitProxyId = ((((extra)!!.`get`("exitProxyId"))!!.getText())!!.toString())!!.trim { it <= ' ' }
            ((sub)!!.customHeaders)!!.clear()
            __loop273@ for (line in (java.util.regex.Pattern.compile("\n").split((((headers)!!.getText())!!.toString())!!))!!) {
                var c: Int = (line)!!.indexOf(':')
                if (((c > 0) && (((sub)!!.customHeaders)!!.size < 32))) {
                    ((sub)!!.customHeaders)!!.put(((line)!!.substring(0, c))!!.trim { it <= ' ' }, ((line)!!.substring((c + 1)))!!.trim { it <= ' ' })
                }
            }
            (sub)!!.autoUpdate = (autoUpd)!!.isChecked()
            // Ping cleared until the user retests (owner rule),
            // atomically with the edit (vc31300 F9/#102).
            if (!((store)!!.upsertSubscriptionClearingPing313(sub))) {
                toastSaveFailed()
                return@__lam270
            }
            profiles = (store)!!.loadProfiles()
            SubscriptionFetcher.scheduleAll(this)
            if (((holder)!![0] != null)) {
                ((holder)!![0])!!.dismiss()
            }
            toast(getString(R.string.sub_edited))
            buildShell()
            if ((sub)!!.enabled) {
                fetchSubscription((sub)!!.url)
            }
        } })
        (box)!!.addView(save)
        var sv: ScrollView? = ScrollView(this)
        (sv)!!.addView(box)
        (holder)!![0] = sheet(getString(R.string.sub_edit), sv, null, false)
    }
    internal open fun promptSubscription() {
        var box: LinearLayout? = LinearLayout(this)
        (box)!!.setOrientation(LinearLayout.VERTICAL)
        (box)!!.setPadding(0, dp(6), 0, 0)
        var input: EditText? = styledInput(EditText(this))
        (input)!!.setHint("https://…")
        // Owner: link field empty by default, no ready link inside.
        (input)!!.setInputType(InputType.TYPE_TEXT_VARIATION_URI)
        (input)!!.setTextDirection(View.TEXT_DIRECTION_LTR)
        (box)!!.addView(input)
        // New HTTP subscription (item 43): explicit opt-in at
        // creation, same as the edit sheet.
        var insecureHttp: android.widget.CheckBox? = android.widget.CheckBox(this)
        (insecureHttp)!!.setText(R.string.sub_allow_insecure_http)
        (insecureHttp)!!.setTextColor((P)!!.text)
        (box)!!.addView(insecureHttp)
        val holder: Array<Dialog?>? = arrayOfNulls<Dialog>(1)
        var fetch: Button? = btn(getString(R.string.fetch), (P)!!.primary, (P)!!.onPrimary)
        (fetch)!!.setOnClickListener({ v -> run __lam276@{
            var urlText: String = (((input)!!.getText())!!.toString())!!.trim { it <= ' ' }
            if ((urlText)!!.isEmpty()) {
                // Empty URL is announced and the sheet stays
                // open (item 41), never a silent dismiss.
                toast(getString(R.string.sub_fetch_failed, "empty"))
                return@__lam276
            }
            if (((holder)!![0] != null)) {
                ((holder)!![0])!!.dismiss()
            }
            fetchSubscription(urlText, (insecureHttp)!!.isChecked())
        } })
        (box)!!.addView(fetch)
        (holder)!![0] = sheet(getString(R.string.sub_link_title), box, null, false)
    }
    internal open fun fetchSubscription(url: String?) {
        fetchSubscription(url, false)
    }
    internal open fun fetchSubscription(url: String?, allowHttp: Boolean) {
        if ((url.isNullOrEmpty())) {
            toast(getString(R.string.sub_fetch_failed, "empty"))
            return
        }
        // Same URL reuses the stored record; a previous URL
        // whose id was kept by an edited subscription is added
        // as its own subscription (audit v2.76).
        var sub: Subscription? = Subscription.resolveForAdd((store)!!.loadSubscriptions(), url)
        if (allowHttp) {
            (sub)!!.allowInsecureHttp = true
        }
        val target: Subscription? = sub
        // Validate before persisting: an invalid/http link must
        // not leave an empty auto-updating subscription behind.
        var urlErr: String? = Subscription.validateUrl((target)!!.url, (target)!!.allowInsecureHttp)
        if (!((urlErr)!!.isEmpty())) {
            toast(getString(R.string.sub_fetch_failed, urlErr))
            return
        }
        var known: Boolean = false
        __loop277@ for (e in ((store)!!.loadSubscriptions())!!) {
            if (((e)!!.id)!!.equals((target)!!.id)) {
                known = true
            }
        }
        if ((!(known) && !((store)!!.upsertSubscription(target)))) {
            toast(getString(R.string.sub_fetch_failed, "save"))
            return
        }
        toast(getString(R.string.fetching_sub))
        if ((target)!!.isHttp()) {
            toast(getString(R.string.sub_http_warning))
        }
        Thread({ run __lam278@{
            try {
                var merged: Subscription.MergeResult? = SubscriptionFetcher.refresh(this, target)
                (handler)!!.post(({ run __lam279@{
                    // A confirmed subscription fetch/refresh keeps
                    // the existing selection (persisted or the
                    // never-selected fallback on screen); it never
                    // switches to a newly arrived station.
                    val previousSelectedId =
                        selected?.id ?: (store)!!.getSelectedId()
                    profiles = (store)!!.loadProfiles()
                    val nextSelectedId =
                        Subscription.selectedIdAfterImport(
                            previousSelectedId,
                            (profiles)!!.firstOrNull()?.id)
                    selected = (profiles)!!.firstOrNull {
                        it?.id == nextSelectedId
                    }
                    toast(getString(R.string.stations_arrived, fmtNum(((merged)!!.added).toLong())))
                    if (((merged)!!.capped > 0)) {
                        toast(getString(R.string.sub_capped, fmtNum(((merged)!!.capped).toLong())))
                    }
                    if ((merged)!!.filterEmptied) {
                        toast(getString(R.string.sub_filter_emptied))
                    }
                    buildShell()
                } })!!)
            } catch (e: Exception) {
                if (!(known)) {
                    // A brand-new subscription whose first fetch
                    // failed must not stay behind empty and
                    // auto-updating (item 42).
                    try {
                        (store)!!.updateData(object : java.util.function.Function<StoreData.Data?, Boolean?> { override fun apply(d: StoreData.Data?): Boolean? { return run __lam42@{
                            ((d)!!.subscriptions)!!.removeIf({ s -> ((s)!!.id)!!.equals((target)!!.id) })
                            return@__lam42 true
                        } } })
                    } catch (ignored: Throwable) {
                    }
                }
                (handler)!!.post(({ toast(getString(R.string.sub_fetch_failed, java.lang.String.valueOf((e)!!.message))) })!!)
            }
        } }).start()
    }
    internal open fun promptPaste() {
        var box: LinearLayout? = LinearLayout(this)
        (box)!!.setOrientation(LinearLayout.VERTICAL)
        (box)!!.setPadding(0, dp(6), 0, 0)
        var input: EditText? = styledInput(EditText(this))
        (input)!!.setHint(R.string.paste_hint)
        (input)!!.setMinLines(4)
        (input)!!.setGravity(Gravity.TOP)
        (input)!!.setTextDirection(View.TEXT_DIRECTION_LTR)
        (box)!!.addView(input)
        val holder: Array<Dialog?>? = arrayOfNulls<Dialog>(1)
        var add: Button? = btn(getString(R.string.add), (P)!!.primary, (P)!!.onPrimary)
        (add)!!.setOnClickListener({ v -> run __lam281@{
            var text: String? = ((input)!!.getText())!!.toString()
            // Paste cap (audit v3.04 third pass): keep the
            // sheet open and refuse explicitly.
            if (((text)!!.length > Profile.MAX_IMPORT_CHARS)) {
                toast(getString(R.string.import_rejected,
                    fmtNum(1L)) + " (too large)")
                return@__lam281
            }
            if (((holder)!![0] != null)) {
                ((holder)!![0])!!.dismiss()
            }
            importText(text)
        } })
        (box)!!.addView(add)
        (holder)!![0] = sheet(getString(R.string.paste_config_title), box, null, false)
    }
    /** Test real delays only: core outbound delay per config, one by
         *  one, result beside that same config, -1 when it does not
         *  answer. TCPing results are not touched. */
    internal open fun testAll() {
        testRealDelay(null)
    }
    internal open fun testRealDelay(only: Profile?) {
        if (pingBusy) {
            toast(getString(R.string.testing_ping))
            return
        }
        var snapshot: MutableList<Profile?>? = (if ((only != null)) ArrayList<Profile?>(java.util.Collections.singletonList(only)) else ArrayList<Profile?>((profiles)!!.filter { pr -> selectedSubGroup == null || "all".equals(selectedSubGroup) || selectedSubGroup.equals((pr)!!.subscriptionId ?: "") }))
        // Engine protocols (Aether, incl. its Psiphon shapes)
        // have no Xray probe: measuring them always
        // recorded -1 and auto-delete could remove the profile
        // (audit v2.30). Skip like TCPing does.
        (snapshot)!!.removeIf({ pr -> !((pr)!!.realDelayApplicable()) })
        if ((snapshot)!!.isEmpty()) {
            toast(getString((if ((only != null)) R.string.ping_not_applicable else R.string.no_station_title)))
            return
        }
        pingBusy = true
        pingCancel = false
        (pingPrecheckFailedIds)!!.clear(); (pingDedupedIds)!!.clear()
        var myPingGen: Long = (pingGen8)!!.incrementAndGet()
        pingEpochAtStart = (Health.PING_EPOCH)!!.`get`()
        toast(getString(R.string.testing_ping))
        setScanning(true, getString(R.string.test_real_delay))
        Thread({ run __lam282@{
            // Concurrent like the reference worker: stored
            // concurrency (default 16, clamp 1..128). Custom and
            // engine profiles are already excluded above, so no
            // serialized native-probe class remains in the batch.
            var results: MutableMap<String?, Long?>? = java.util.concurrent.ConcurrentHashMap<String?, Long?>()
            var doneCount: java.util.concurrent.atomic.AtomicInteger = java.util.concurrent.atomic.AtomicInteger(0)
            var pool: java.util.concurrent.ExecutorService? = java.util.concurrent.Executors.newFixedThreadPool(Health.pingConcurrency((store)!!.getInt("concurrentTests", 16), false))
            var futures: MutableList<java.util.concurrent.Future<*>?>? = ArrayList<java.util.concurrent.Future<*>?>()
            __loop283@ for (pr in (snapshot)!!) {
                (futures)!!.add((pool)!!.submit(object : java.util.concurrent.Callable<String?> { override fun call(): String? { return run __lamPing@{
                    if (!(pingCancel) && (pingGen8)!!.`get`() == myPingGen) {
                        var v: Long = 0L
                        try {
                            // Fast fail on a dead TCP endpoint (1s)
                            // before the core probe; never when the
                            // probe path is chained/private/KCP/h3.
                            // -2 (public-only refusal) falls back to
                            // the core probe, never a fake -1.
                            // Precheck only a plain direct TCP
                            // profile (finding 19): own detour,
                            // Browser Dialer or global chain all
                            // disqualify the direct probe.
                            var chainOn: Boolean = !(((store)!!.getStr("chainProfileId", ""))!!.isEmpty()) ||
                                ((pr)!!.paramAny("detour_protocol", "detourProtocol") ?: "").isNotEmpty() ||
                                ((pr)!!.paramAny("browserDialer", "browser_dialer") ?: "").let { it.isNotEmpty() && it != "0" && !it.equals("false", true) }
                            var pre: Long = 0L
                            var preStartNs: Long = System.nanoTime()
                            var preFailed: Boolean = Health.realPingTcpPrecheck((pr)!!.protocol, (pr)!!.paramAny("alpn", "ALPN"), chainOn, (pr)!!.paramAny("type", "network"), (pr)!!.address) &&
                                run { pre = tcpPingMode(pr, true); pre == (-(1)).toLong() }
                            if (preFailed) (pingPrecheckFailedIds)!!.add((pr)!!.id)
                            if (preFailed) {
                                v = (-(1)).toLong()
                            } else {
                                // Precheck spends from the same
                                // 12s budget as the core probe.
                                var elapsedMs: Long =
                                    (System.nanoTime() - preStartNs) / 1000000L
                                var remainingMs: Long =
                                    Health.REAL_DELAY_BUDGET_MS - elapsedMs
                                v = if (remainingMs <= 0L) (-(1)).toLong()
                                    else measure(pr, remainingMs)
                            }
                        } catch (e: Throwable) {
                            v = (-(1)).toLong()
                        }
                        if (!(pingCancel) && (pingGen8)!!.`get`() == myPingGen) {
                            (results)!!.put((pr)!!.id, Health.normalizeMeasuredPing(v))
                        }
                    }
                    var done: Int = doneCount.incrementAndGet()
                    var liveId: String? = (pr)!!.id
                    var liveV: Long? = (results)!!.get(liveId)
                    (handler)!!.post(({ run __lamPingP@{
                        if (pingBusy && !(pingCancel) && (pingGen8)!!.`get`() == myPingGen) {
                            // PattNG live display: each result shown at once.
                            if (liveV != null) mergePingResults(mutableMapOf(liveId to liveV), false)
                            setScanning(true, getString(R.string.test_real_delay) + " " + done + " / " + (snapshot)!!.size)
                        }
                    } })!!)
                    return@__lamPing null
                } } }))
            }
            // Wait for every worker even after cancel: native
            // probes cannot be interrupted, and pingBusy must stay
            // set until they finish so batches never overlap.
            __loop283b@ for (f in (futures)!!) {
                try {
                    (f)!!.`get`()
                } catch (ignored: Exception) {
                }
            }
            (pool)!!.shutdownNow()
            if ((pingGen8)!!.`get`() == myPingGen) {
                // Cancelled: only really-measured configs merge;
                // untested ones keep their old value, never fake -1.
                mergePingResults(results, false)
                pingBusy = false
                pingCancel = false
            }
        } }).start()
    }
    internal open fun logText(): String? {
        var sb: StringBuilder? = StringBuilder()
        synchronized((IcyVpnService.logs)!!) {
            __loop284@ for (e in (IcyVpnService.logs)!!) {
                ((sb)!!.append(renderLog(e)))!!.append("\n")
            }
        }
        return (if (((sb)!!.length == 0)) "—" else (sb)!!.toString())
    }
    /** Direct log view: selectable/copyable text + copy button. */
    /** Share the sanitized log as a real .txt file through
     *  the existing share provider (audit #52). */
    internal open fun shareLogFile() {
        shareLogFile(logText())
    }
    /** Share exactly this log text (full, or the filtered
     *  view when a search query is active); always redacted
     *  + sanitized before it leaves the app. */
    internal open fun shareLogFile(text: String?) {
        try {
            var dir: java.io.File? = java.io.File(getCacheDir(), "share")
            (dir)!!.mkdirs()
            // Finding 66: a fixed name + URI meant a previous
            // recipient's grant could read the NEXT log written
            // to the same URI. Revoke and delete every previous
            // log share, then use a fresh unique name per share
            // so no old grant ever points at new content.
            var oldShares66: Array<java.io.File>? = (dir)!!.listFiles()
            if (oldShares66 != null) {
                for (old66 in oldShares66) {
                    var oldName66: String = (old66)!!.getName()
                    if (oldName66.startsWith("icyng-log") &&
                            oldName66.endsWith(".txt")) {
                        try {
                            revokeUriPermission(android.net.Uri.parse(
                                "content://com.ali.icyng.share/" +
                                    oldName66),
                                Intent.FLAG_GRANT_READ_URI_PERMISSION)
                        } catch (ignored: Throwable) { }
                        try { (old66)!!.delete() }
                        catch (ignored: Throwable) { }
                    }
                }
            }
            var shareName66: String = "icyng-log-" +
                java.util.UUID.randomUUID().toString() + ".txt"
            var f: java.io.File? = java.io.File(dir, shareName66)
            (f)!!.writeText(Feedback.sanitize(
                Health.redact(text ?: "")) ?: "",
                Charsets.UTF_8)
            var uri: android.net.Uri? = android.net.Uri.parse(
                "content://com.ali.icyng.share/" + shareName66)
            var i: Intent? = Intent(Intent.ACTION_SEND)
            (i)!!.setType("text/plain")
            (i)!!.putExtra(Intent.EXTRA_STREAM, uri)
            (i)!!.putExtra(Intent.EXTRA_SUBJECT,
                getString(R.string.log_title))
            (i)!!.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            startActivity((Intent.createChooser(i,
                getString(R.string.log_title)))!!)
        } catch (e: Throwable) {
            toast(getString(R.string.copy_failed,
                java.lang.String.valueOf((e)!!.message)))
        }
    }
    /** Raw logcat of this app's own process (PattNG parity),
         *  read on a worker thread, bounded. Android only ever
         *  exposes the app's own log lines here. */
    internal open fun rawLogcat(done: java.util.function.Consumer<String?>) {
        Thread({
            var out: String = ""
            try {
                var proc: Process = ProcessBuilder("logcat", "-d", "-t", "3000",
                    "--pid=" + android.os.Process.myPid())
                    .redirectErrorStream(true).start()
                var bytes: ByteArray = proc.inputStream.readBytes()
                proc.waitFor()
                if (bytes.size > 512 * 1024) {
                    bytes = bytes.copyOfRange(bytes.size - 512 * 1024, bytes.size)
                }
                out = String(bytes, Charsets.UTF_8)
            } catch (e: Throwable) {
                out = ""
            }
            (handler)!!.post({ done.accept(if (out.isEmpty()) "—" else out) })
        }).start()
    }
    internal open fun showLogSheet() {
        var rawMode: BooleanArray = booleanArrayOf(false)
        var rawText: Array<String?> = arrayOfNulls<String>(1)
        var box: LinearLayout? = LinearLayout(this)
        (box)!!.setOrientation(LinearLayout.VERTICAL)
        var logView: TextView? = tv(logText(), 12, (P)!!.muted, false)
        (logView)!!.setTextDirection(View.TEXT_DIRECTION_FIRST_STRONG)
        (logView)!!.setTypeface(Typeface.MONOSPACE)
        (logView)!!.setTextIsSelectable(true)
        var logSource: Array<String?>? = arrayOf(logText())
        var logSearch: EditText? = styledInput(EditText(this))
        (logSearch)!!.setHint(getString(R.string.log_search_hint))
        var shareLog: Button? = btn(
            getString(R.string.log_share_file),
            (P)!!.surface2, (P)!!.primaryLight)
        // One source model for display/copy/share/clear:
        // raw snapshot in raw mode, else logSource (app log or
        // logcat snapshot), always through the active filter.
        var filteredLog: java.util.function.Supplier<String?>? =
            object : java.util.function.Supplier<String?> {
                override fun get(): String? {
                    var src: String? = if (rawMode[0])
                        (rawText[0] ?: "—") else (logSource)!![0]
                    return Health.filterLog(src,
                        ((logSearch)!!.getText())!!.toString())
                }
            }
        (logSearch)!!.addTextChangedListener(
            object : android.text.TextWatcher {
            override fun beforeTextChanged(s2: CharSequence?,
                    a2: Int, b2: Int, c2: Int) {}
            override fun onTextChanged(s2: CharSequence?,
                    a2: Int, b2: Int, c2: Int) {}
            override fun afterTextChanged(s2: android.text.Editable?) {
                (logView)!!.setText((filteredLog)!!.`get`())
            }
        })
        (box)!!.addView(logSearch)
        var rawLogBtn: Button? = btn(
            getString(R.string.log_raw_logcat),
            (P)!!.surface2, (P)!!.primaryLight)
        (rawLogBtn)!!.setOnClickListener({ v ->
            rawMode[0] = !rawMode[0]
            if (rawMode[0]) {
                (logView)!!.setText("…")
                rawLogcat(java.util.function.Consumer { t ->
                    rawText[0] = t
                    if (rawMode[0]) (logView)!!.setText(Health.filterLog(t,
                        ((logSearch)!!.getText())!!.toString()))
                })
            } else {
                (logSource)!![0] = logText()
                (logView)!!.setText((filteredLog)!!.`get`())
            }
        })
        (box)!!.addView(rawLogBtn)
        var copyLog: Button? = btn(getString(R.string.copy_details), (P)!!.surface2, (P)!!.primaryLight)
        (copyLog)!!.setOnClickListener({ v ->
            // Copy is redacted+sanitized and filter-scoped exactly
            // like share, even in raw mode: no unredacted clipboard.
            copy(Feedback.sanitize(Health.redact(
                (filteredLog)!!.`get`() ?: "")))
        })
        (box)!!.addView(copyLog)
        (shareLog)!!.setOnClickListener({ v ->
            shareLogFile((filteredLog)!!.`get`()) })
        (box)!!.addView(shareLog)
        // Item 3: one logcat surface only (raw toggle above).
        var clearLog4: Button? = btn(getString(R.string.delete), (P)!!.surface2, (P)!!.red)
        (clearLog4)!!.setOnClickListener({ v ->
            // Clear every source so nothing "deleted" can still be
            // displayed, copied or shared from a stale snapshot.
            Thread({ try {
                ProcessBuilder("logcat", "-c").start().waitFor()
            } catch (ignored: Throwable) { } }).start()
            synchronized((IcyVpnService.logs)!!) { (IcyVpnService.logs)!!.clear() }
            rawText[0] = "—"
            (logSource)!![0] = "—"
            (logView)!!.setText("—")
        })
        (box)!!.addView(clearLog4)
        var refreshLog4: Button? = btn(getString(R.string.refresh), (P)!!.surface2, (P)!!.primaryLight)
        (refreshLog4)!!.setOnClickListener({ v ->
            if (rawMode[0]) {
                rawLogcat(java.util.function.Consumer { t ->
                    rawText[0] = t
                    if (rawMode[0]) (logView)!!.setText(Health.filterLog(t,
                        ((logSearch)!!.getText())!!.toString()))
                })
            } else {
                (logSource)!![0] = logText()
                (logView)!!.setText((filteredLog)!!.`get`())
            } })
        (box)!!.addView(refreshLog4)
        (box)!!.addView(logView)
        sheet(getString(R.string.log_title), box, null, false)
    }
    // ---------- Live status + log (Tools) ----------
    internal open fun addCockpitCards(content: LinearLayout?) {
        var c: LinearLayout? = card()
        (c)!!.addView(tv(getString(R.string.cockpit_title), 17, (P)!!.text, true))
        var dur: Long = (if (IcyVpnService.running) IcyVpnService.sessionSeconds() else (0).toLong())
        (c)!!.addView(tv(getString(R.string.status_label, svcStatus()), 15, (P)!!.text, false))
        (c)!!.addView(tv(getString(R.string.active_server, (if ((IcyVpnService.activeName)!!.isEmpty()) "—" else IcyVpnService.activeName)), 15, (P)!!.muted, false))
        (c)!!.addView(tv(getString(R.string.connection_duration, fmtDur(dur)), 15, (P)!!.muted, false))
        (c)!!.addView(tv(getString(R.string.download_upload, fmtBytes(IcyVpnService.downBytes), fmtBytes(IcyVpnService.upBytes)), 15, (P)!!.teal, false))
        (c)!!.addView(tv(getString(R.string.selected_ping, (if ((selected != null)) pingText((selected)!!.pingMs) else "—")), 15, (P)!!.muted, false))
        (content)!!.addView(c)
        if ((selected != null)) {
            var det: LinearLayout? = card()
            (det)!!.addView(tv(getString(R.string.server_card), 16, (P)!!.text, true))
            (det)!!.addView(tv((((((((selected)!!.name + "\n") + (selected)!!.badge()) + "\n") + (selected)!!.address) + ":") + (selected)!!.port), 14, (P)!!.muted, false))
            var copyBtn: Button? = btn(getString(R.string.copy_config_link), (P)!!.surface2, (P)!!.primaryLight)
            (copyBtn)!!.setOnClickListener({ v -> copy(shareLink(selected)) })
            (det)!!.addView(copyBtn)
            (content)!!.addView(det)
        }
        // Items 3+16: diagnostics has no second log surface.
        // The single Log category in Settings opens the one
        // searchable/copyable/shareable log sheet.
    }
    /** Settings category: titled collapsible subsection, persisted. */
    internal open fun settingsCategory(labelRes: Int, key: String?): LinearLayout? {
        var `open`: Boolean = (store)!!.getBool(("settingsOpen:" + key), "ui".equals(key))
        var box: LinearLayout? = aeCollapsible(content, getString(labelRes), `open`)
        // Persist open/closed: wrap the header toggle.
        var head: View? = (content)!!.getChildAt(((content)!!.getChildCount() - 2))
        (head)!!.setOnClickListener({ v -> run __lam286@{
            var show: Boolean = ((box)!!.getVisibility() != View.VISIBLE)
            (box)!!.setVisibility((if (show) View.VISIBLE else View.GONE))
            if ((head is Button)) {
                (((head) as Button?))!!.setText((java.lang.String.valueOf(getString(labelRes)) + ((if (show) "  ⌃" else "  ⌄"))))
            }
            if ((show && (animatorScale() > 0f))) {
                (box)!!.setAlpha(0f)
                ((((box)!!.animate())!!.alpha(1f))!!.setDuration(dur((180).toLong())))!!.start()
            }
            (store)!!.setBool(("settingsOpen:" + key), show)
        } })
        return box
    }
    internal open fun textSetting(labelRes: Int, key: String?, def: String?, password: Boolean): Button? {
        var cur: String? = (store)!!.getStr(key, def)
        var b: Button? = btn(((java.lang.String.valueOf(getString(labelRes)) + ": ") + ((if ((cur)!!.isEmpty()) "—" else (if (password) "••••" else cur)))), (P)!!.surface2, (P)!!.primaryLight)
        (b)!!.setOnClickListener({ v -> promptText(labelRes, labelRes, cur, password, object : java.util.function.Consumer<String?> { override fun accept(`val`: String?) { run __lam287@{
            (store)!!.setStr(key, (`val`)!!.trim { it <= ' ' })
            buildShell()
        } } }) })
        return b
    }
    /** LAN credential setting: stored encrypted, never plaintext. */
    internal open fun secretTextSetting(labelRes: Int, key: String?, password: Boolean): Button? {
        var cur: String? = (store)!!.getSecretStr(key)
        var b: Button? = btn(((java.lang.String.valueOf(getString(labelRes)) + ": ") + ((if ((cur)!!.isEmpty()) "—" else (if (password) "••••" else cur)))), (P)!!.surface2, (P)!!.primaryLight)
        (b)!!.setOnClickListener({ v -> promptText(labelRes, labelRes, cur, password, object : java.util.function.Consumer<String?> { override fun accept(`val`: String?) { run __lam288@{
            // Secret is never trimmed (audit v3.04 third
            // pass): leading/trailing spaces in a proxy
            // password are part of the password.
            var secret304: String? = if (password) `val`
                else (`val`)!!.trim { it <= ' ' }
            if (!((store)!!.setSecretStr(key, secret304))) {
                toast(getString(R.string.hc_017))
            } else {
                reconnectAfterSettings()
            }
            buildShell()
        } } }) })
        return b
    }
    /** Text setting that refuses values the core/service would
         *  reject at connect time (Settings must really work). */
    internal open fun validatedTextSetting(labelRes: Int, key: String?, def: String?, valid: java.util.function.Predicate<String?>?): Button? {
        var cur: String? = (store)!!.getStr(key, def)
        var b: Button? = btn(((java.lang.String.valueOf(getString(labelRes)) + ": ") + ((if ((cur)!!.isEmpty()) "—" else cur))), (P)!!.surface2, (P)!!.primaryLight)
        (b)!!.setOnClickListener({ v -> promptText(labelRes, labelRes, cur, false, object : java.util.function.Consumer<String?> { override fun accept(`val`: String?) { run __lam289@{
            var t: String = (`val`)!!.trim { it <= ' ' }
            if ((valid)!!.test(t)) {
                (store)!!.setStr(key, t)
                reconnectAfterSettings()
            } else {
                toast(getString(R.string.hc_018))
            }
            buildShell()
        } } }) })
        return b
    }
    internal open fun explainRes(resId: Int): TextView? {
        var t: TextView? = tv(getString(resId), 12, (P)!!.muted, false)
        (t)!!.setPadding(dp(6), dp(1), dp(6), dp(4))
        return t
    }
    internal open fun intSetting(labelRes: Int, key: String?, def: Int): Button? {
        return intSetting(labelRes, key, def, java.lang.Integer.MIN_VALUE, java.lang.Integer.MAX_VALUE)
    }
    /** Settings that never touch the live session (v2.85C):
         *  Health's list plus autoTestAfterUpdate (only pings after
         *  a subscription update) and concurrentTests (only ping
         *  parallelism). Toggling/editing these while connected
         *  used to tear the TUN down for a needless reconnect. */
    internal open fun intSetting(labelRes: Int, key: String?, def: Int, min: Int, max: Int): Button? {
        var b: Button? = btn(((java.lang.String.valueOf(getString(labelRes)) + ": ") + (store)!!.getInt(key, def)), (P)!!.surface2, (P)!!.primaryLight)
        (b)!!.setOnClickListener({ v -> promptText(labelRes, labelRes, java.lang.String.valueOf((store)!!.getInt(key, def)), false, object : java.util.function.Consumer<String?> { override fun accept(`val`: String?) { run __lam290@{
            try {
                var n: Int = java.lang.Integer.parseInt(L10n.normalizeDigits((`val`)!!.trim { it <= ' ' }))
                if (((n < min) || (n > max))) {
                    throw IllegalArgumentException()
                }
                if ((("aetherListenPort".equals(key) && (n != 0)) && (n < 1024))) {
                    throw IllegalArgumentException()
                }
                if ("aetherListenPort".equals(key) && n != 0
                    && (n == (store)!!.getInt("socksPort", 10808)
                        || n == (store)!!.getInt("httpPort", 10809)
                        || n in 1819..1821)) {
                    throw IllegalArgumentException()
                }
                (store)!!.setInt(key, n)
                if (!(nonSessionSetting(key))) {
                    reconnectAfterSettings()
                }
            } catch (e: Exception) {
                toast(getString(R.string.hc_018))
            }
            buildShell()
        } } }) })
        return b
    }
    /** PattNG settings extension cards (all real, saved + applied). */
    internal open fun pattUiCard(): LinearLayout? {
        var c: LinearLayout? = card()
        (c)!!.addView(toggle(getString(R.string.set_delete_confirm), "deleteConfirm", false))
        (c)!!.addView(toggle(getString(R.string.set_two_column), "twoColumn", false))
        (c)!!.addView(toggle(getString(R.string.set_all_group), "allGroupTab", false))
        (c)!!.addView(toggle(getString(R.string.set_dynamic_color), "dynamicColor", false))
        return c
    }
    internal open fun pattVpnCard(): LinearLayout? {
        var c: LinearLayout? = card()
        (c)!!.addView(toggle(getString(R.string.set_prefer_ipv6), "preferIpv6", false))
        (c)!!.addView(explainRes(R.string.hc_022))
        (c)!!.addView(toggle(getString(R.string.set_local_dns), "localDns", true))
        if ((store)!!.getBool("localDns", true)) {
            (c)!!.addView(tv(getString(R.string.hc_023), 12, (P)!!.amber, false))
        }
        (c)!!.addView(validatedTextSetting(R.string.set_vpn_iface, "vpnIfaceAddr", "172.19.0.1", Routing::isValidTunAddrV4))
        // Hev TUN (vc32800): real pinned hev-socks5-tunnel
        // 2.21.0; TUN fd -> hev -> authenticated loopback SOCKS
        // (TCP+UDP). Off = core-managed TUN (proven path).
        (c)!!.addView(toggle(getString(R.string.set_hev_tun), "hevTun", false))
        (c)!!.addView(explainRes(R.string.hc_024))
        if ((store)!!.getBool("hevTun", false)) {
            (c)!!.addView(settingChooser(getString(R.string.set_hev_log), arrayOf("debug", "info", "warn", "error"), arrayOf("debug", "info", "warn", "error"), "hevLogLevel", "warn"))
            (c)!!.addView(intSetting(R.string.set_hev_tcp_timeout, "hevTcpTimeoutSec", 300, 5, 3600))
            (c)!!.addView(intSetting(R.string.set_hev_udp_timeout, "hevUdpTimeoutSec", 60, 5, 3600))
        }
        // Share VPN with LAN (Mode row, vc32800): same lanShare
        // key as the Core card; authenticated only, never open.
        (c)!!.addView(toggle(getString(R.string.set_share_lan), "lanShare", false))
        (c)!!.addView(explainRes(R.string.hc_025))
        // Root mode: the single rootMode toggle lives in the
        // VPN card above (showSettings); no second copy here.
        (c)!!.addView(tv(getString(R.string.set_mode_help), 12, (P)!!.muted, false))
        return c
    }
    internal open fun pattCoreCard(): LinearLayout? {
        var c: LinearLayout? = card()
        (c)!!.addView(toggle(getString(R.string.sniffing), "sniffing", true))
        (c)!!.addView(toggle(getString(R.string.set_sniff_route), "sniffingRouteOnly", false))
        (c)!!.addView(toggle(getString(R.string.set_local_proxy), "localProxy", true))
        (c)!!.addView(toggle(getString(R.string.set_http_proxy_vpn), "httpProxyVpn", false))
        // httpProxyVpn warning (audit v2.74): ProxyInfo cannot
        // carry credentials, so this opens an unauthenticated
        // loopback HTTP proxy any app on the device can use
        // while the VPN is up; Android <10 ignores ProxyInfo.
        (c)!!.addView(tv(getString(R.string.hc_026), 12, (P)!!.amber, false))
        // lanShare lives once, in the VPN card (reaudit 70):
        // a second same-key toggle here only confused state.
        (c)!!.addView(toggle(getString(R.string.set_dynamic_port), "dynamicPort", false))
        var socksBtn: Button? = btn(((java.lang.String.valueOf(getString(R.string.set_socks_port)) + ": ") + (store)!!.getInt("socksPort", 10808)), (P)!!.surface2, (P)!!.primaryLight)
        (socksBtn)!!.setOnClickListener({ v -> promptPort("socksPort", 10808) })
        (c)!!.addView(socksBtn)
        (c)!!.addView(secretTextSetting(R.string.set_proxy_user, "proxyUser", false))
        (c)!!.addView(secretTextSetting(R.string.set_proxy_pass, "proxyPass", true))
        (c)!!.addView(toggle(getString(R.string.set_socks_udp), "socksUdp", true))
        (c)!!.addView(settingChooser(getString(R.string.set_log_level), arrayOf("debug", "info", "warning", "error", "none"), arrayOf("debug", "info", "warning", "error", "none"), "logLevel", "warning"))
        (c)!!.addView(settingChooser(getString(R.string.set_domain_strategy), arrayOf("AsIs", "IPIfNonMatch", "IPOnDemand"), arrayOf("AsIs", "IPIfNonMatch", "IPOnDemand"), "domainStrategy", "AsIs"))
        (c)!!.addView(tv(getString(R.string.set_observatory), 15, (P)!!.text, true))
        // No observatoryType row (reaudit 40): nothing consumed
        // it; balancerStrategy alone picks observatory vs burst.
        (c)!!.addView(intSetting(R.string.set_obs_interval, "observatoryInterval", 180, 5, 3600))
        (c)!!.addView(intSetting(R.string.set_leastload_interval, "leastLoadInterval", 300, 5, 3600))
        (c)!!.addView(settingChooser(getString(R.string.set_leastload_method), arrayOf("HEAD", "GET"), arrayOf("HEAD", "GET"), "leastLoadMethod", "HEAD"))
        (c)!!.addView(intSetting(R.string.set_leastload_sampling, "leastLoadSampling", 2, 1, 10))
        (c)!!.addView(intSetting(R.string.set_leastload_timeout, "leastLoadTimeout", 30, 1, 300))
        (c)!!.addView(intSetting(R.string.set_port_hopping, "hysteriaHopInterval", 30, 5, 3600))
        // vc32900: no fixed Aether listen-port row. The engine
        // upstream SOCKS has no auth flag, so its port stays a
        // fresh random loopback port behind the authenticated
        // gateway; a fixed-port setting would either weaken that
        // or be a dead control. Stored legacy values are ignored
        // (never applied, never backed up).
        (c)!!.addView(explainRes(R.string.hc_027))
        return c
    }
    internal open fun pattDnsCard(): LinearLayout? {
        var c: LinearLayout? = card()
        (c)!!.addView(validatedTextSetting(R.string.set_remote_dns, "dns", "https://8.8.8.8/dns-query", object : java.util.function.Predicate<String?> { override fun test(v: String?): Boolean { return XrayConfig.isValidDnsSetting(v, (store)!!.getStr("dnsMode", "plain"), false) } }))
        (c)!!.addView(validatedTextSetting(R.string.set_vpn_dns, "vpnDns", "8.8.8.8", object : java.util.function.Predicate<String?> { override fun test(v: String?): Boolean {
            var ip4: String = (v)!!.trim { it <= ' ' }
            return Routing.isIpLiteral(ip4) && !Routing.isPrivateIp(ip4)
                && ip4 != "0.0.0.0" && ip4 != "::"
        } }))
        (c)!!.addView(explainRes(R.string.hc_028))
        (c)!!.addView(validatedTextSetting(R.string.set_direct_dns, "directDns", "localhost", object : java.util.function.Predicate<String?> { override fun test(v: String?): Boolean { return XrayConfig.isValidDnsSetting(v, (store)!!.getStr("dnsMode", "plain"), true) } }))
        if (!((((store)!!.getStr("directDns", "localhost"))!!.trim { it <= ' ' })!!.isEmpty())) {
            (c)!!.addView(tv(getString(R.string.hc_029), 12, (P)!!.amber, false))
        }
        (c)!!.addView(toggle(getString(R.string.set_dns_parallel), "dnsParallel", false))
        (c)!!.addView(explainRes(R.string.hc_030))
        (c)!!.addView(toggle(getString(R.string.set_dns_stale), "dnsServeStale", false))
        (c)!!.addView(toggle(getString(R.string.set_dns_validate), "dnsValidateRegion", false))
        (c)!!.addView(explainRes(R.string.hc_031))
        (c)!!.addView(validatedTextSetting(R.string.set_dns_hosts, "dnsHosts", "", XrayConfig::isValidDnsHosts))
        return c
    }
    internal open fun pattAdvancedCard(): LinearLayout? {
        var c: LinearLayout? = card()
        (c)!!.addView(toggle(getString(R.string.set_boot), "connectAfterBoot", false))
        // batch8-priv1: exit-IP auto-check defaults OFF everywhere;
        // the service already defaults false, UI must match.
        (c)!!.addView(toggle(getString(R.string.set_exit_ip_auto), "exitIpAuto", false))
        var sysVpn: Button? = btn(getString(R.string.set_system_vpn), (P)!!.surface2, (P)!!.primaryLight)
        (sysVpn)!!.setOnClickListener({ v -> run __lam291@{
            try {
                startActivity(Intent("android.settings.VPN_SETTINGS"))
            } catch (e: Exception) {
                toast(getString(R.string.set_system_vpn))
            }
        } })
        (c)!!.addView(sysVpn)
        (c)!!.addView(validatedTextSetting(R.string.set_real_delay_url, "realDelayUrl", "https://www.gstatic.com/generate_204", object : java.util.function.Predicate<String?> { override fun test(v: String?): Boolean {
            return (v)!!.trim().startsWith("https://")
        } }))
        (c)!!.addView(intSetting(R.string.set_concurrent, "concurrentTests", 16, 1, 128))
        (c)!!.addView(validatedTextSetting(R.string.set_conn_info_url, "connInfoUrl", "", object : java.util.function.Predicate<String?> { override fun test(v: String?): Boolean {
            return (v)!!.trim().startsWith("https://")
        } }))
        (c)!!.addView(toggle(getString(R.string.set_auto_delete), "autoDeleteInvalid", false))
        (c)!!.addView(toggle(getString(R.string.set_auto_sort), "autoSort", false))
        (c)!!.addView(toggle(getString(R.string.set_auto_test_update), "autoTestAfterUpdate", false))
        return c
    }
    // ---------- Settings: six categories, everything titled ----------
    // UI / VPN / Core / DNS / Routing / App. Backup, geo and asset
    // files moved here from the removed Tools tab; diagnostics/log
    // too, so no function was lost.
    internal open fun showSettings() {
        pageHeader(R.string.page_settings_title)
        var ui: LinearLayout? = settingsCategory(R.string.settings_ui_section, "ui")
        var notifSpeedCard: LinearLayout? = card()
        (notifSpeedCard)!!.addView(toggle(getString(R.string.notif_speed), "notifSpeed", false))
        (ui)!!.addView(notifSpeedCard)
        (ui)!!.addView(languageCard())
        (ui)!!.addView(appearanceCard())
        (ui)!!.addView(pattUiCard())
        var vpnBox: LinearLayout? = settingsCategory(R.string.settings_vpn_section, "vpn")
        var vpn: LinearLayout? = card()
        (vpn)!!.addView(toggle(getString(R.string.ipv6_route), "ipv6", true))
        (vpn)!!.addView(explainRes(R.string.hc_032))
        (vpn)!!.addView(toggle(getString(R.string.proxy_only), "proxyOnly", false))
        (vpn)!!.addView(toggle(getString(R.string.hc_033), "hevTun", false))
        (vpn)!!.addView(toggle(getString(R.string.hc_034), "taskerEnabled", false))
        if ((store)!!.getBool("proxyOnly", false)) {
            (vpn)!!.addView(tv(getString(R.string.hc_035), 12, (P)!!.amber, false))
        }
        (vpn)!!.addView(toggle(getString(R.string.kill_switch), "killSwitch", true))
        (vpn)!!.addView(tv(getString(R.string.kill_switch_note), 12, (P)!!.muted, false))
        if (((store)!!.getBool("killSwitch", true) && (android.os.Build.VERSION.SDK_INT < 29))) {
            (vpn)!!.addView(tv(getString(R.string.hc_036), 12, (P)!!.amber, false))
        }
        if (((store)!!.getBool("proxyOnly", false) && !((Routing.PER_APP_OFF)!!.equals(Routing.normalizePerAppMode(((store)!!.loadPerApp())!!.mode))))) {
            (vpn)!!.addView(tv(getString(R.string.perapp_proxy_only), 12, (P)!!.amber, false))
        }
        (vpn)!!.addView(toggle(getString(R.string.auto_reconnect), "autoReconnect", true))
        (vpn)!!.addView(explainRes(R.string.hc_037))
        // Show the EFFECTIVE TUN MTU, not the raw stored value:
        // the service clamps to [1280,1500] (PMTU-safe), so a
        // legacy/imported 576 or 9000 shown as-is was a false
        // claim about what the tunnel actually uses (v2.85C).
        var storedMtu: Int = (store)!!.getInt("mtu", 1500)
        var effectiveMtu: Int = Profile.clampTunMtu(storedMtu, false)
        var mtuBtn: Button? = btn((((java.lang.String.valueOf(getString(R.string.mtu_settings)) + ": ") + effectiveMtu) + ((if ((storedMtu != effectiveMtu)) ((((" (" + storedMtu) + " → ") + effectiveMtu) + ")") else ""))), (P)!!.surface2, (P)!!.primaryLight)
        (mtuBtn)!!.setOnClickListener({ v -> promptMtu() })
        (vpn)!!.addView(mtuBtn)
        (vpn)!!.addView(explainRes(R.string.hc_038))
        (vpnBox)!!.addView(vpn)
        (vpnBox)!!.addView(pattVpnCard())
        var coreBox: LinearLayout? = settingsCategory(R.string.settings_core_section, "core")
        (coreBox)!!.addView(coreCard())
        (coreBox)!!.addView(pattCoreCard())
        (coreBox)!!.addView(geoCard())
        (coreBox)!!.addView(assetFilesCard())
        var dnsBox: LinearLayout? = settingsCategory(R.string.settings_dns_section, "dns")
        (dnsBox)!!.addView(dnsCard())
        (dnsBox)!!.addView(pattDnsCard())
        var routingBox: LinearLayout? = settingsCategory(R.string.settings_routing_section, "routing")
        var route: LinearLayout? = card()
        // Iran-direct / block-ads / block-+18 live in the
        // Apps & Routing tab (owner), not Settings.
        (route)!!.addView(toggle(getString(R.string.lan_bypass), "lanBypass", true))
        (route)!!.addView(explainRes(R.string.hc_039))
        (route)!!.addView(toggle(getString(R.string.block_quic), "blockQuic", true)) // R3-44
        (route)!!.addView(explainRes(R.string.hc_040))
        (routingBox)!!.addView(route)
        (routingBox)!!.addView(rulesCard())
        var appBox: LinearLayout? = settingsCategory(R.string.settings_app_section, "app")
        (appBox)!!.addView(pattAdvancedCard())
        var notifCard: LinearLayout? = card()
        if (((android.os.Build.VERSION.SDK_INT >= 33) && (checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) != android.content.pm.PackageManager.PERMISSION_GRANTED))) {
            var notifPerm: Button? = btn(getString(R.string.notif_perm_settings), (P)!!.surface2, (P)!!.primaryLight)
            (notifPerm)!!.setOnClickListener({ v -> run __lam292@{
                try {
                    var i: Intent? = Intent(android.provider.Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(android.provider.Settings.EXTRA_APP_PACKAGE, (getPackageName())!!)
                    startActivity((i)!!)
                } catch (e: Exception) {
                    toast(java.lang.String.valueOf((e)!!.message))
                }
            } })
            (notifCard)!!.addView(notifPerm)
        }
        (notifCard)!!.addView(allowInsecureToggle())
        (notifCard)!!.addView(tv(getString(R.string.allow_insecure_scope_short), 12, (P)!!.amber, false))
        (appBox)!!.addView(notifCard)
        (appBox)!!.addView(backupCard())
        var diag: LinearLayout? = aeCollapsible(appBox, getString(R.string.tools_test_section), false)
        addCockpitCards(diag)
        var logBox: LinearLayout? = settingsCategory(R.string.log_title, "log")
        var viewLog: Button? = btn(getString(R.string.home_view_log), (P)!!.surface2, (P)!!.primaryLight)
        (viewLog)!!.setOnClickListener({ v -> showLogSheet() })
        (logBox)!!.addView(viewLog)
        // Items 1-2: Help lives in Settings as one collapsible
        // category; there is no Help tab and no duplicate log
        // button in the help card.
        var helpBox: LinearLayout? = settingsCategory(
            R.string.page_help_title, "help")
        (helpBox)!!.addView(helpCard())
    }
    // About/Update lives only in the Update tab (owner);
    // not duplicated in Settings.
    /** Chooser row: label + current value, opens the option sheet. */
    internal open fun settingChooser(label: String?, values: Array<String?>?, labels: Array<String?>?, key: String?, def: String?): View? {
        var cur: String? = (store)!!.getStr(key, def)
        // Invalid stored value labels the canonical default,
        // not the first option (audit v3.04 third pass).
        var idx: Int = -1
        var defIdx304: Int = 0
        var i____loop293: Int = 0
        __loop293@ while ((i____loop293 < (values)!!.size)) {
            if (((values)!![i____loop293])!!.equals(cur)) {
                idx = i____loop293
            }
            if (((values)!![i____loop293])!!.equals(def)) {
                defIdx304 = i____loop293
            }
            i____loop293++
        }
        if (idx < 0) idx = defIdx304
        val curIdx: Int = idx
        var b: Button? = btn((((label + ": ") + (labels)!![curIdx]) + "  ⌄"), (P)!!.surface2, (P)!!.primaryLight)
        (b)!!.setOnClickListener({ v -> optionSheet(label, labels, curIdx, object : java.util.function.IntConsumer { override fun accept(pick: Int) { run __lam294@{
            (store)!!.setStr(key, (values)!![pick])
            reconnectAfterSettings()
            buildShell()
        } } }) })
        return b
    }
    internal open fun dnsCard(): LinearLayout? {
        var c: LinearLayout? = card()
        var dnsMode: String? = (store)!!.getStr("dnsMode", "")
        if (dnsMode.isNullOrBlank()) {
            var dnsVal4: String = ((store)!!.getStr("dns", "https://8.8.8.8/dns-query") ?: "").lowercase() // R3-28
            dnsMode = when {
                dnsVal4.startsWith("https://") -> "doh"
                dnsVal4.startsWith("tcp://") -> "tcp"
                else -> "plain"
            }
        }
        (c)!!.addView(prefOption(getString(R.string.dns_mode_plain), "plain".equals(dnsMode), object : Runnable { override fun run() { run __lam295@{
            (store)!!.setStr("dnsMode", "plain")
            reconnectAfterSettings()
            buildShell()
        } } }))
        (c)!!.addView(prefOption(getString(R.string.dns_mode_doh), "doh".equals(dnsMode), object : Runnable { override fun run() { run __lam296@{
            (store)!!.setStr("dnsMode", "doh")
            reconnectAfterSettings()
            buildShell()
        } } }))
        (c)!!.addView(prefOption(getString(R.string.dns_mode_tcp), "tcp".equals(dnsMode), object : Runnable { override fun run() { run __lam297@{
            (store)!!.setStr("dnsMode", "tcp")
            reconnectAfterSettings()
            buildShell()
        } } }))
        (c)!!.addView(toggle(getString(R.string.fake_dns), "fakeDns", true))
        return c
    }
    // ---------- Help ----------
    /** Update as a main tab (owner): version, repo, check,
         *  interval and Telegram live here; the home banner and the
         *  update dialog both lead to this same tab. */
    internal open fun showUpdate() {
        pageHeader(R.string.tab_update)
        var pending: String? = validPendingUpdateTag()
        if (!((pending)!!.isEmpty())) {
            var c: LinearLayout? = card()
            (c)!!.setBackground(rounded((P)!!.surface, (P)!!.teal, 20))
            (c)!!.addView(tv(getString(R.string.update_available, pending), 16, (P)!!.text, true))
            // Real action (audit v2.53): the label promises
            // the release page and the pending tag is
            // already known: open it directly.
            // A failed re-check must not block the release.
            var dl: Button? = compactBtn(btn(getString(R.string.update_open_release_page), (P)!!.teal, Color.WHITE), 13)
            (dl)!!.setOnClickListener({ v -> openUpdateReleasePage(pending) })
            (c)!!.addView(dl)
            (content)!!.addView(c)
        }
        (content)!!.addView(aboutCard())
    }
    internal open fun languageCard(): LinearLayout? {
        // Collapsible language section (owner v3.02): header
        // shows current choice, tap expands/collapses smoothly;
        // chosen language preserved.
        var lang: LinearLayout? = card()
        var pref: String? = L10n.preference(this)
        var sysName: String? = L10n.nativeName(L10n.resolveList(L10n.SYSTEM, L10n.systemLanguages()))
        var currentName: String? = if (L10n.SYSTEM.equals(pref))
            getString(R.string.lang_system, sysName)
            else L10n.nativeName(pref)
        var header: LinearLayout? = LinearLayout(this)
        (header)!!.setOrientation(LinearLayout.HORIZONTAL)
        (header)!!.setGravity(android.view.Gravity.CENTER_VERTICAL)
        var title: TextView? = tv(getString(R.string.language_title), 17, (P)!!.text, true)
        (title)!!.setLayoutParams(LinearLayout.LayoutParams(0,
            LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        (header)!!.addView(title)
        (header)!!.addView(tv(currentName, 14, (P)!!.muted, false))
        var chevron: TextView? = tv("⌄", 16, (P)!!.muted, true)
        (chevron)!!.setPadding(16, 0, 0, 0)
        (header)!!.addView(chevron)
        (lang)!!.addView(header)
        var body: LinearLayout? = LinearLayout(this)
        (body)!!.setOrientation(LinearLayout.VERTICAL)
        (body)!!.setVisibility(View.GONE)
        (body)!!.addView(langOption(getString(R.string.lang_system, sysName), L10n.SYSTEM, pref))
        for (code in L10n.SUPPORTED) {
            (body)!!.addView(langOption(L10n.nativeName(code), code, pref))
        }
        (lang)!!.addView(body)
        (header)!!.setOnClickListener({ v -> run {
            var expand: Boolean = (body)!!.getVisibility() != View.VISIBLE
            (chevron)!!.setText(if (expand) "⌃" else "⌄")
            if (expand) {
                (body)!!.setAlpha(0f)
                (body)!!.setVisibility(View.VISIBLE)
                (body)!!.animate()!!.alpha(1f)!!.setDuration(180)!!.start()
            } else {
                (body)!!.animate()!!.alpha(0f)!!.setDuration(150)!!
                    .withEndAction({ (body)!!.setVisibility(View.GONE) })!!.start()
            }
        } })
        return lang
    }
    internal open fun aboutCard(): LinearLayout? {
        var about: LinearLayout? = card()
        (about)!!.addView(tv(getString(R.string.about_title), 17, (P)!!.text, true))
        // Native core version loads libgojni: never on the UI thread
        // or merely by opening Settings; fill in asynchronously.
        var aboutBody: TextView? = tv(getString(R.string.about_body, "—", currentVersion()), 14, (P)!!.muted, false)
        (about)!!.addView(aboutBody)
        // No native core load just to show About (QA v2.17); "—".
        // PattNG-style update (owner 2026-12-28): fixed internal
        // repo, no repo field; current version, Check pre-release
        // toggle, Check for update button, Already latest state.
        (about)!!.addView(tv(getString(R.string.update_current, currentVersion()), 14, (P)!!.text, true))
        (about)!!.addView(toggle(getString(R.string.update_prerelease), "updatePrerelease", false))
        if ((((validPendingUpdateTag())!!.isEmpty() && ((store)!!.getLong("lastUpdateCheckMs", (0).toLong()) > (0).toLong())) && (store)!!.getBool("lastUpdateLatest", false))) {
            (about)!!.addView(tv(getString(R.string.update_up_to_date, currentVersion()), 14, (P)!!.teal, false))
        }
        var check: Button? = compactBtn(btn(getString(R.string.update_check), (P)!!.surface2, (P)!!.primaryLight), 13)
        (check)!!.setOnClickListener({ v -> checkUpdate(false) })
        (about)!!.addView(check)
        // Scheduled check of the source project at the interval the
        // user set; everything updates from inside the app (geo,
        // subscriptions, free configs already scheduled; app release
        // check here). Interval 0 = manual only.
        var intervals: LongArray? = longArrayOf((0).toLong(), (6).toLong(), (24).toLong(), (72).toLong(), (168).toLong())
        var curInterval: Long = (store)!!.getLong("updateIntervalHours", (24).toLong())
        var curLabel: String? = (if ((curInterval <= (0).toLong())) getString(R.string.update_interval_off) else getString(R.string.update_interval_hours, fmtNum(curInterval)))
        var intervalBtn: Button? = compactBtn(btn(getString(R.string.update_interval, curLabel), (P)!!.surface2, (P)!!.primaryLight), 13)
        (intervalBtn)!!.setOnClickListener({ v -> run __lam298@{
            var labels: Array<String?>? = arrayOfNulls<String>((intervals)!!.size)
            var sel: Int = 0
            var i____loop299: Int = 0
            __loop299@ while ((i____loop299 < (intervals)!!.size)) {
                (labels)!![i____loop299] = (if (((intervals)!![i____loop299] <= (0).toLong())) getString(R.string.update_interval_off) else getString(R.string.update_interval_hours, fmtNum((intervals)!![i____loop299])))
                if (((intervals)!![i____loop299] == curInterval)) {
                    sel = i____loop299
                }
                i____loop299++
            }
            optionSheet(getString(R.string.update_interval, curLabel), labels, sel, object : java.util.function.IntConsumer { override fun accept(pick: Int) { run __lam300@{
                (store)!!.setLong("updateIntervalHours", (intervals)!![pick])
                Updater.scheduleNextCheck(this)
                buildShell()
            } } })
        } })
        (about)!!.addView(intervalBtn)
        var telegram: Button? = compactBtn(btn((java.lang.String.valueOf(getString(R.string.telegram_channel)) + "  t.me/IcyClient"), (P)!!.surface2, (P)!!.teal), 13)
        (telegram)!!.setOnClickListener({ v -> openTelegram() })
        (about)!!.addView(telegram)
        // PattNG-style About: source/licenses/Aether AGPL/
        // translators/feedback/privacy/version-package, real links.
        // five locales: fa/en/ar/tr/ru
        // Items 23+27: version shown once above; duplicate
        // repo buttons (languages/translators) removed; links
        // collapsed behind one header (item 29).
        var linksBox: LinearLayout? = aeCollapsible(about, getString(R.string.hc_042), false)
        var links: Array<Array<String?>>? = arrayOf(arrayOf(getString(R.string.hc_042), "https://github.com/IcyClient/IcyNG"), arrayOf(getString(R.string.hc_043), "https://github.com/IcyClient/IcyNG/blob/main/NOTICES.md"), arrayOf("Aether (AGPL-3.0)", "https://github.com/CluvexStudio/Aether"), arrayOf(getString(R.string.hc_046), "feedback:sheet"), arrayOf(getString(R.string.hc_047), "https://github.com/IcyClient/IcyNG/blob/main/docs/PRIVACY.md"))
        __loop301@ for (l in (links)!!) {
            var b: Button? = compactBtn(btn((l)!![0], (P)!!.surface2, (P)!!.primaryLight), 13)
            val url: String? = (l)!![1]
            if ((url)!!.startsWith("feedback:")) {
                (b)!!.setOnClickListener({ v -> feedbackSheet() })
            } else {
                (b)!!.setOnClickListener({ v -> run __lam302@{
                    try {
                        startActivity(Intent(Intent.ACTION_VIEW, android.net.Uri.parse(url)))
                    } catch (e: Exception) {
                        toast(url)
                    }
                } })
            }
            (linksBox)!!.addView(b)
        }
        return about
    }
    /** Open the Telegram app directly; web only if not installed. */
    internal open fun openTelegram() {
        try {
            startActivity(Intent(Intent.ACTION_VIEW, android.net.Uri.parse("tg://resolve?domain=IcyClient")).setPackage("org.telegram.messenger"))
        } catch (e: Exception) {
            try {
                startActivity(Intent(Intent.ACTION_VIEW, android.net.Uri.parse("https://t.me/IcyClient")))
            } catch (e2: Exception) {
                toast("https://t.me/IcyClient")
            }
        }
    }
    /** Update check against the fixed internal repo. */
    internal open fun checkUpdate() {
        checkUpdate(false)
    }
    private val updateCheckInFlight: java.util.concurrent.atomic.AtomicBoolean? = java.util.concurrent.atomic.AtomicBoolean(false)
    private var lanSharePermPending: Boolean = false
    /** Quiet flag of the in-flight check; a manual tap promotes
         *  it so the result surfaces instead of being suppressed
         *  (audit v2.54). */
    private @Volatile var updateCheckQuiet: Boolean = false
    /** Pending tag only while it is really newer than installed;
         *  stale tags clear themselves after updating (audit v2.48). */
    internal open fun validPendingUpdateTag(): String? {
        var tag: String? = (store)!!.getStr("pendingUpdateTag", "")
        if ((tag)!!.isEmpty()) {
            return ""
        }
        if (((Updater.compareVersions(tag, currentVersion()) <= 0) || (Updater.isPrereleaseTag(tag) && !((store)!!.getBool("updatePrerelease", false))))) {
            (store)!!.setStr("pendingUpdateTag", "")
            return ""
        }
        return tag
    }
    internal open fun checkUpdate(quiet: Boolean) {
        if (!((updateCheckInFlight)!!.compareAndSet(false, true))) {
            // Never a silent no-op (audit v2.54): promote a
            // quiet in-flight check to manual.
            if (!(quiet)) {
                updateCheckQuiet = false
                toast(getString(R.string.update_checking))
            }
            return
        }
        updateCheckQuiet = quiet
        if (!(updateCheckQuiet)) {
            toast(getString(R.string.update_checking))
        }
        Thread({ run __lam303@{
            try {
                var rel: Updater.Release? = Updater.fetchLatest((store)!!.getBool("updatePrerelease", false), 15000)
                // Stamp only after a successful fetch: a failed
                // quiet check must not suppress retry for the
                // whole interval (audit v2.48).
                (store)!!.setLong("lastUpdateCheckMs", System.currentTimeMillis())
                if ((((rel)!!.draft || ((rel)!!.prerelease && !((store)!!.getBool("updatePrerelease", false)))) || (Updater.compareVersions((rel)!!.tag, currentVersion()) <= 0))) {
                    (store)!!.setStr("pendingUpdateTag", "")
                    (store)!!.setBool("lastUpdateLatest", true)
                    if (!(updateCheckQuiet)) {
                        runOnUiThread({ run __lam304@{
                            if (alive()) {
                                toast(getString(R.string.update_up_to_date, currentVersion()))
                            }
                        } })
                    }
                    return@__lam303
                }
                var installedAbi: String? = Updater.installedVariant((getApplicationInfo())!!.nativeLibraryDir)
                var asset: Updater.Asset? = Updater.selectAssetForInstalled(rel, installedAbi, android.os.Build.SUPPORTED_ABIS)
                runOnUiThread({ run __lam305@{
                    if (!(alive())) {
                        return@__lam305
                    }
                    if (true) {
                        // Notify-only update (item 11): a newer
                        // tag notifies even with no matching
                        // asset; no APK is downloaded in-app.
                        (store)!!.setStr("pendingUpdateTag", (rel)!!.tag)
                        (store)!!.setBool("lastUpdateLatest", false)
                        if (!(updateCheckQuiet)) {
                            showUpdateDialog(rel, asset)
                        }
                    }
                } })
            } catch (e: Exception) {
                if (!(updateCheckQuiet)) {
                    runOnUiThread({ run __lam306@{
                        if (alive()) {
                            toast(getString(R.string.update_error, java.lang.String.valueOf((e)!!.message)))
                        }
                    } })
                }
            } finally {
                (updateCheckInFlight)!!.`set`(false)
            }
        } }).start()
    }
    internal open fun showUpdateDialog(rel: Updater.Release?, asset: Updater.Asset?) {
        var installedAbi: String? = Updater.installedVariant((getApplicationInfo())!!.nativeLibraryDir)
        var notes62: String = ((rel)!!.notes ?: "").trim { it <= ' ' }
        if (((notes62)!!.length > 600)) {
            notes62 = ((notes62)!!.substring(0, 600) + "…")
        }
        var message: String? = ((((java.lang.String.valueOf(getString(R.string.update_current, (currentVersion() + ((if ((installedAbi)!!.isEmpty()) "" else ((" (" + installedAbi) + ")")))))) + "\n") + (asset)!!.name) + "\n")
            + fmtBytes((asset)!!.size)
            + (if ((notes62)!!.isEmpty()) "" else ("\n\n" + notes62))
            + (if (((asset)!!.digest ?: "").isEmpty()) "" else ("\n" + (asset)!!.digest)))
        confirmSheet(getString(R.string.update_available, (rel)!!.tag), message, getString(R.string.update_open_release_page), object : Runnable { override fun run() { openUpdateReleasePage(rel) } })
    }
    /** Progress + cancel sheet for geo/asset downloads
         *  (audit v3.02): downloads previously ran with
         *  progress=null — no progress, no cancel, only a toast.
         *  Cancel button, ✕, back and outside tap all cancel;
         *  holder[0] is the finish runnable (dismiss without
         *  cancelling) for the download thread's finally. */
    internal open fun downloadProgressSheet(title: String?, holder: Array<Runnable?>): Updater.Progress? {
        var cancelled: java.util.concurrent.atomic.AtomicBoolean? =
            java.util.concurrent.atomic.AtomicBoolean(false)
        var finished: java.util.concurrent.atomic.AtomicBoolean? =
            java.util.concurrent.atomic.AtomicBoolean(false)
        var box: LinearLayout? = LinearLayout(this)
        (box)!!.setOrientation(LinearLayout.VERTICAL)
        var status: TextView? = tv("—", 14, (P)!!.text, false)
        (box)!!.addView(status)
        var bar: android.widget.ProgressBar? = android.widget.ProgressBar(
            this, null, android.R.attr.progressBarStyleHorizontal)
        (bar)!!.setMax(100)
        (bar)!!.setIndeterminate(true)
        (box)!!.addView(bar)
        var cancelBtn: Button? = btn(getString(R.string.cancel), (P)!!.surface2, (P)!!.red)
        (box)!!.addView(cancelBtn)
        val dialogHolder: Array<Dialog?>? = arrayOfNulls<Dialog>(1)
        (cancelBtn)!!.setOnClickListener({ v ->
            (cancelled)!!.set(true)
            if ((dialogHolder)!![0] != null) ((dialogHolder)!![0])!!.dismiss()
        })
        (dialogHolder)!![0] = sheet(title, box, null, false, object : Runnable {
            override fun run() {
                if (!(finished)!!.get()) (cancelled)!!.set(true)
            }
        })
        (holder)!![0] = object : Runnable {
            override fun run() {
                (finished)!!.set(true)
                (handler)!!.post({
                    if ((dialogHolder)!![0] != null) ((dialogHolder)!![0])!!.dismiss()
                })
            }
        }
        return object : Updater.Progress {
            override fun onProgress(done: Long, total: Long) {
                (handler)!!.post({
                    if ((finished)!!.get()) return@post
                    if (total > 0L) {
                        (bar)!!.setIndeterminate(false)
                        (bar)!!.setProgress(
                            Math.min(100L, done * 100L / total).toInt())
                        (status)!!.setText(fmtBytes(done) + " / " +
                            fmtBytes(total) + " (" +
                            Math.min(100L, done * 100L / total) + "%)")
                    } else {
                        (status)!!.setText(fmtBytes(done))
                    }
                })
            }
            override fun isCancelled(): Boolean =
                (cancelled)!!.get()
        }
    }
    /** Item 11 (notify-only, PattNG-style): the app only
         *  checks and notifies; tapping opens the release page
         *  in the browser. No in-app APK download, no asset
         *  download URL, no installer handoff, no
         *  REQUEST_INSTALL_PACKAGES. */
    internal open fun openUpdateReleasePage(rel: Updater.Release?) {
        openUpdateReleasePage(rel?.tag)
    }
    internal open fun openUpdateReleasePage(tag: String?) {
        val url: String? = Updater.releasePageUrl(tag)
        if (url.isNullOrEmpty()
                || !url.startsWith("https://github.com/IcyClient/IcyNG/")) {
            toast(getString(R.string.update_error, url ?: ""))
            return
        }
        try {
            startActivity(Intent(Intent.ACTION_VIEW, android.net.Uri.parse(url)))
        } catch (e: Exception) {
            toast(url)
        }
    }
    /** User-asset SHA-256 pin: the sha256 field when the
     *  model has one, else a #sha256=<64hex> suffix kept on
     *  the stored line (name=url#sha256=...). "" when none. */
    internal open fun userAssetSha256(ua: StoreData.UserAsset?): String {
        if (ua == null) return ""
        try {
            var v: Any? = (ua)!!.javaClass.getField("sha256").get(ua)
            var fv: String = java.lang.String.valueOf(v ?: "")
                .trim { it <= ' ' }.lowercase(java.util.Locale.ROOT)
            if (fv.matches(Regex("[0-9a-f]{64}"))) return fv
        } catch (ignored: Throwable) { }
        var m = Regex("(?i)#sha256=([0-9a-f]{64})$")
            .find(((ua)!!.url ?: "").trim { it <= ' ' })
        return if (m == null) "" else m.groupValues[1]
            .lowercase(java.util.Locale.ROOT)
    }
    /** Set a user asset's SHA-256 pin in whichever shape the
     *  model supports: sha256 field if present, else the
     *  #sha256= line suffix on the URL. */
    internal open fun setUserAssetSha256(ua: StoreData.UserAsset?,
            sha: String?) {
        if (ua == null) return
        var clean: String = (sha ?: "").trim { it <= ' ' }
            .lowercase(java.util.Locale.ROOT)
        if (!clean.matches(Regex("[0-9a-f]{64}"))) clean = ""
        try {
            var fld = (ua)!!.javaClass.getField("sha256")
            if (fld.type == String::class.java) {
                fld.set(ua, clean)
                // Field shape: URL stays clean.
                (ua)!!.url = Regex("(?i)#sha256=[0-9a-f]{64}$")
                    .replace(((ua)!!.url ?: "").trim { it <= ' ' }, "")
                return
            }
        } catch (ignored: Throwable) { }
        var base: String = Regex("(?i)#sha256=[0-9a-f]{64}$")
            .replace(((ua)!!.url ?: "").trim { it <= ' ' }, "")
        (ua)!!.url = if (clean.isEmpty()) base
            else base + "#sha256=" + clean
    }
    /** Asset files (PattNG): import/list/delete files in the core
         *  asset folder (filesDir), e.g. mycert.crt/key for MITM. */
    internal open fun assetFilesCard(): LinearLayout? {
        var c: LinearLayout? = card()
        (c)!!.addView(tv(getString(R.string.asset_files_title), 17, (P)!!.text, true))
        // Controls first, always visible (owner screenshot v2.17:
        // card looked empty). Geo source default FDeghy/Iran.
        var geoSrcId: String? = (store)!!.getStr("geoSource", "iran")
        var geoSrc: Button? = btn(getString(R.string.geo_source, (GeoUpdate.sourceById(geoSrcId))!!.label), (P)!!.surface2, (P)!!.primaryLight)
        (geoSrc)!!.setOnClickListener({ v -> run __lam311@{
            var labels: Array<String?>? = arrayOfNulls<String>((GeoUpdate.SOURCES)!!.size)
            var i____loop312: Int = 0
            __loop312@ while ((i____loop312 < (labels)!!.size)) {
                (labels)!![i____loop312] = ((GeoUpdate.SOURCES)!![i____loop312])!!.label
                i____loop312++
            }
            optionSheet(getString(R.string.geo_source_title), labels, -(1), object : java.util.function.IntConsumer { override fun accept(pick: Int) { run __lam313@{
                (store)!!.setStr("geoSource", ((GeoUpdate.SOURCES)!![pick])!!.id)
                buildShell()
            } } })
        } })
        (c)!!.addView(geoSrc)
        var actions: LinearLayout? = LinearLayout(this)
        (actions)!!.setOrientation(LinearLayout.HORIZONTAL)
        var geoDl: Button? = btn(getString(R.string.geo_download_update), (P)!!.surface2, (P)!!.primaryLight)
        (geoDl)!!.setOnClickListener({ v -> run __lam314@{
            // No geo/asset mutation under a live session: the core
            // would pick the new files up on a silent reconnect.
            if (serviceBusy()) {
                toast(getString(R.string.asset_busy_disconnect))
                return@__lam314
            }
            (geoDl)!!.setEnabled(false)
            var geoHolder: Array<Runnable?>? = arrayOfNulls<Runnable>(1)
            var geoProgress: Updater.Progress? =
                downloadProgressSheet(getString(R.string.geo_download_update), geoHolder!!)
            Thread({ run __lam315@{
                try {
                    val geoDone = GeoUpdate.updateFromSource(getFilesDir(), GeoUpdate.sourceById((store)!!.getStr("geoSource", "iran")), geoProgress)
                    (handler)!!.post(({ run __lam316@{
                        if (geoDone < 0) {
                            toast(getString(R.string.geo_updated) + " " + getString(R.string.hc_048))
                        } else {
                            toast(getString(R.string.geo_updated))
                        }
                        buildShell()
                    } })!!)
                } catch (e: Exception) {
                    (handler)!!.post(({ run __lam317@{
                        (geoDl)!!.setEnabled(true)
                        if ("cancelled".equals((e)!!.message)) {
                            toast(getString(R.string.speed_cancelled))
                        } else {
                            toast(getString(R.string.update_error, java.lang.String.valueOf((e)!!.message)))
                        }
                    } })!!)
                } finally {
                    if ((geoHolder)!![0] != null) ((geoHolder)!![0])!!.run()
                }
            } }).start()
        } })
        (actions)!!.addView(geoDl, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        var imp: Button? = btn(("+ " + getString(R.string.asset_import)), (P)!!.surface2, (P)!!.primaryLight)
        (imp)!!.setOnClickListener({ v -> run __lam318@{
            if (serviceBusy()) {
                toast(getString(R.string.asset_busy_disconnect))
                return@__lam318
            }
            var i: Intent? = Intent(Intent.ACTION_OPEN_DOCUMENT)
            (i)!!.setType("*/*")
            (i)!!.addCategory(Intent.CATEGORY_OPENABLE)
            try {
                startActivityForResult(i, 79)
            } catch (e: Exception) {
                toast(getString(R.string.asset_import_failed) + " (" + e.javaClass.simpleName + ")")
            }
        } })
        (actions)!!.addView(imp, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        (c)!!.addView(actions)
        // Known asset files always listed with real size/date or
        // bundled/missing status; plus any other imported file.
        var names: java.util.LinkedHashSet<String?>? = java.util.LinkedHashSet<String?>(java.util.Arrays.asList("geosite.dat", "geoip.dat", "geoip-only-cn-private.dat", "psiphon_servers.dat"))
        var files: Array<java.io.File?>? = (getFilesDir())!!.listFiles({ d, n -> !MitmCertStore.isProtectedAssetName(n) && ((((n)!!.endsWith(".crt") || (n)!!.endsWith(".key")) || (n)!!.endsWith(".dat")) || (n)!!.endsWith(".pem")) })
        if ((files != null)) {
            __loop319@ for (f in (files)!!) {
                (names)!!.add((f)!!.getName())
            }
        }
        (names)!!.removeAll { MitmCertStore.isProtectedAssetName(it) }
        __loop320@ for (name in (names)!!) {
            var `file`: java.io.File? = java.io.File(getFilesDir(), name)
            var exists: Boolean = ((`file`)!!.exists() && ((`file`)!!.length() > 0))
            var detail: String? = null
            if (exists) {
                detail = ((fmtBytes(((`file`)!!.length()).toLong()) + "  ·  ") + java.text.SimpleDateFormat("yyyy-MM-dd", java.util.Locale.US).format(java.util.Date((`file`)!!.lastModified())))
            } else if (((name)!!.equals("geoip.dat") || (name)!!.equals("geosite.dat"))) {
                detail = getString(R.string.asset_bundled)
            } else {
                detail = getString(R.string.asset_missing)
            }
            var row: LinearLayout? = LinearLayout(this)
            (row)!!.setOrientation(LinearLayout.HORIZONTAL)
            (row)!!.setGravity(Gravity.CENTER_VERTICAL)
            (row)!!.addView(tv(((name + "  ·  ") + detail), 13, (if (exists) (P)!!.text else (P)!!.muted), false), LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
            if (exists) {
                var del: android.widget.ImageView? = iconBtn(R.drawable.ic_delete, (P)!!.red, getString(R.string.delete))
                (del)!!.setOnClickListener({ v -> run __lam321@{
                    if (MitmCertStore.isProtectedAssetName(name)) {
                        buildShell()
                        return@__lam321
                    }
                    if (serviceBusy()) {
                        toast(getString(R.string.asset_busy_disconnect))
                        return@__lam321
                    }
                    synchronized((GeoUpdate::class.java)!!) {
                        //noinspection ResultOfMethodCallIgnored
                        (`file`)!!.delete()
                        // Marker must not claim updated for a
                        // missing file (audit v2.38).
                        java.io.File(getFilesDir(), (name + ".updated")).delete()
                    }
                    buildShell()
                } })
                (row)!!.addView(del)
            }
            (c)!!.addView(row)
        }
        // User assets (PattNG shape): named .dat files from
        // https URLs, stored as name=url lines.
        (c)!!.addView(tv(getString(R.string.user_assets_title),
            15, (P)!!.text, true))
        var userAssets: MutableList<StoreData.UserAsset?> =
            StoreData.parseUserAssets(
                (store)!!.getStr("userAssets", ""))
        for (ua in userAssets) {
            if (ua == null) continue
            var uaRow: LinearLayout? = LinearLayout(this)
            (uaRow)!!.setOrientation(LinearLayout.HORIZONTAL)
            (uaRow)!!.setGravity(Gravity.CENTER_VERTICAL)
            var uaFile: java.io.File? = java.io.File(
                getFilesDir(), (ua)!!.name)
            var uaDetail: String? = if ((uaFile)!!.exists()
                    && (uaFile)!!.length() > 0) {
                fmtBytes((uaFile)!!.length())
            } else {
                getString(R.string.asset_missing)
            }
            var uaSha: String = userAssetSha256(ua)
            var uaUrlShown: String = Regex(
                "(?i)#sha256=[0-9a-f]{64}$")
                .replace(((ua)!!.url ?: ""), "")
            (uaRow)!!.addView(tv(((ua)!!.name + "  ·  "
                + uaDetail
                + (if (uaSha.isEmpty()) ""
                    else "\nsha256: " + uaSha.substring(0, 12) + "\u2026")
                + "\n" + uaUrlShown), 12,
                (P)!!.muted, false),
                LinearLayout.LayoutParams(0,
                    LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
            var uaDl: Button? = compactBtn(btn(
                getString(R.string.geo_download_update),
                (P)!!.surface2, (P)!!.teal), 12)
            (uaDl)!!.setOnClickListener({ v -> run __lamUaDl@{
                if (serviceBusy()) {
                    toast(getString(
                        R.string.asset_busy_disconnect))
                    return@__lamUaDl
                }
                var holder: Array<Runnable?>? =
                    arrayOfNulls<Runnable>(1)
                var prog: Updater.Progress? =
                    downloadProgressSheet(
                        (ua)!!.name ?: "", holder!!)
                Thread({ run __lamUaDl2@{
                    try {
                        var okUa: Boolean =
                            GeoUpdate.downloadUserAsset(
                                getFilesDir(), ua, prog)
                        (handler)!!.post(({ run __lamUaDl3@{
                            toast(getString(if (okUa)
                                R.string.geo_updated
                                else R.string.update_verify_failed))
                            buildShell()
                        } })!!)
                    } catch (e: Exception) {
                        (handler)!!.post(({ run __lamUaDl4@{
                            if ("cancelled".equals(
                                    (e)!!.message)) {
                                toast(getString(
                                    R.string.speed_cancelled))
                            } else {
                                toast(getString(
                                    R.string.update_error,
                                    java.lang.String.valueOf(
                                        (e)!!.message)))
                            }
                        } })!!)
                    } finally {
                        if ((holder)!![0] != null) {
                            ((holder)!![0])!!.run()
                        }
                    }
                } }).start()
            } })
            (uaRow)!!.addView(uaDl)
            var uaDel: Button? = compactBtn(btn(
                getString(R.string.delete), (P)!!.surface2,
                (P)!!.red), 12)
            (uaDel)!!.setOnClickListener({ v ->
                var kept: MutableList<StoreData.UserAsset?> =
                    ArrayList()
                for (x in StoreData.parseUserAssets(
                        (store)!!.getStr("userAssets", ""))) {
                    if (x != null && !((x)!!.name ?: "")
                            .equals((ua)!!.name, true)) {
                        kept.add(x)
                    }
                }
                (store)!!.setStr("userAssets",
                    StoreData.serializeUserAssets(kept))
                buildShell()
            })
            (uaRow)!!.addView(uaDel)
            (c)!!.addView(uaRow)
        }
        var uaAdd: Button? = btn(
            getString(R.string.user_assets_add),
            (P)!!.surface2, (P)!!.primaryLight)
        (uaAdd)!!.setOnClickListener({ v ->
            promptTextHint(R.string.asset_files_title,
                "name.dat=https://\u2026#sha256=<64hex>", "", false,
                object : java.util.function.Consumer<String?> {
                    override fun accept(t: String?) {
                        run __lamUaAdd@{
                        // Optional #sha256=<64hex> pin per line:
                        // extract before parsing so the stored
                        // shape is the model's (field or suffix).
                        // Pin stays attached to its own line (by
                        // index), never keyed by name: a duplicate
                        // name must not move a pin to another URL.
                        var uaPins: MutableList<String?> = ArrayList()
                        var uaCleanLines: MutableList<String> =
                            ArrayList()
                        var uaNames: MutableSet<String> = HashSet()
                        for (uaLine in (t ?: "").split("\n")) {
                            var uaTrim: String =
                                uaLine.trim { it <= ' ' }
                            if (uaTrim.isEmpty()) continue
                            var uaPinM = Regex(
                                "(?i)#sha256=([^#\\s]*)$")
                                .find(uaTrim)
                            if (uaPinM != null) {
                                var uaPin: String =
                                    uaPinM.groupValues[1]
                                        .lowercase(java.util.Locale.ROOT)
                                if (!uaPin.matches(
                                        Regex("[0-9a-f]{64}"))) {
                                    toast(getString(
                                        R.string.user_assets_sha256_invalid))
                                    return@__lamUaAdd
                                }
                                uaTrim = uaTrim.substring(0,
                                    uaPinM.range.first)
                                uaPins.add(uaPin)
                            } else {
                                uaPins.add(null)
                            }
                            var uaEq2: Int = uaTrim.indexOf('=')
                            // Table 37: a pin line with no
                            // matching asset line is an explicit
                            // error, never silently dropped.
                            if (uaPinM != null && uaEq2 <= 0) {
                                toast(getString(
                                    R.string.user_assets_pin_unmatched))
                                return@__lamUaAdd
                            }
                            var uaName2: String = if (uaEq2 > 0)
                                uaTrim.substring(0, uaEq2)
                                    .trim { it <= ' ' }
                                    .lowercase(java.util.Locale.ROOT) else ""
                            if (uaName2.isEmpty()
                                    || !uaNames.add(uaName2)) {
                                toast(getString(R.string.hc_049))
                                return@__lamUaAdd
                            }
                            uaCleanLines.add(uaTrim)
                        }
                        var parsed: MutableList<StoreData.UserAsset?> =
                            StoreData.parseUserAssets(
                                uaCleanLines.joinToString("\n"))
                        if (parsed.size != uaCleanLines.size) {
                            // An invalid line is an explicit error,
                            // never silently skipped beside valid ones.
                            toast(getString(
                                R.string.invalid_link))
                            return@__lamUaAdd
                        }
                        for ((uaIdx, uaParsed) in parsed.withIndex()) {
                            if (uaParsed == null) continue
                            var uaPin2: String? = uaPins.getOrNull(uaIdx)
                            if (!uaPin2.isNullOrEmpty()) {
                                setUserAssetSha256(uaParsed, uaPin2)
                            }
                        }
                        if (parsed.isEmpty()) {
                            toast(getString(
                                R.string.invalid_link))
                            return@__lamUaAdd
                        }
                        var merged: MutableList<StoreData.UserAsset?> =
                            StoreData.parseUserAssets(
                                (store)!!.getStr(
                                    "userAssets", ""))
                        for (na in parsed) {
                            merged.removeAll { x ->
                                x != null && ((x)!!.name ?: "")
                                    .equals((na)!!.name, true)
                            }
                            merged.add(na)
                        }
                        if (merged.size > 32) {
                            toast(getString(R.string.hc_050))
                            return@__lamUaAdd
                        }
                        (store)!!.setStr("userAssets",
                            StoreData.serializeUserAssets(merged))
                        buildShell()
                        }
                    }
                })
        })
        (c)!!.addView(uaAdd)
        // MITM personal certificate: generated on-device, private
        // key stays in the app-private folder and is never exported.
        (c)!!.addView(tv(getString(R.string.mitm_cert_title), 15, (P)!!.text, true))
        (c)!!.addView(tv(getString(R.string.mitm_cert_desc), 13, (P)!!.amber, false))
        recoverCertPairBak305()
            if (MitmCertStore.hasPlaintextLeftover(getFilesDir())) {
                toast(getString(R.string.mitm_cert_plaintext_delete_failed))
            }
        val pairStatus: String = MitmCertStore.status(getFilesDir(), System.currentTimeMillis())
        var hasCert: Boolean = MitmCertStore.hasAnyPairShape(getFilesDir())
        var pairOk: Boolean = "ok".equals(pairStatus)
        (c)!!.addView(tv(if (pairOk) getString(R.string.mitm_cert_exists) else if ("legacy-key-migration-required".equals(pairStatus)) getString(R.string.mitm_cert_migrate_required) else if (hasCert) getString(R.string.mitm_cert_missing) + " (" + pairStatus + ")" else getString(R.string.mitm_cert_missing), 13, (if (pairOk) (P)!!.teal else (P)!!.amber), false))
        val certInfo: CertGen.Info? = (if (hasCert) CertGen.info(readFileText(java.io.File(getFilesDir(), "mycert.crt"))) else CertGen.Info())
        if ((hasCert && !(((certInfo)!!.fingerprint)!!.isEmpty()))) {
            var fp: TextView? = tv(getString(R.string.mitm_cert_fingerprint, (certInfo)!!.fingerprint), 11, (P)!!.muted, false)
            (fp)!!.setTextDirection(View.TEXT_DIRECTION_LTR)
            (c)!!.addView(fp)
            var df: java.text.SimpleDateFormat? = java.text.SimpleDateFormat("yyyy-MM-dd", java.util.Locale.US)
            (c)!!.addView(tv(getString(R.string.mitm_cert_validity, (df)!!.format(java.util.Date((certInfo)!!.notBeforeMs)), (df)!!.format(java.util.Date((certInfo)!!.notAfterMs))), 12, (if ((certInfo)!!.validNow) (P)!!.teal else (P)!!.red), false))
            var trusted: Boolean = certTrustedInAndroid((certInfo)!!.fingerprint)
            var confirmed: Boolean = ((certInfo)!!.fingerprint)!!.equals((store)!!.getStr("mitmCertConfirmedFp", ""))
            (c)!!.addView(tv(getString((if (trusted) R.string.mitm_cert_trusted else (if (confirmed) R.string.mitm_cert_confirmed else R.string.mitm_cert_not_trusted))), 12, (if (trusted) (P)!!.teal else (P)!!.amber), false))
        }
        var gen: Button? = btn(getString((if (hasCert) R.string.mitm_cert_regenerate else R.string.mitm_cert_generate)), (P)!!.surface2, (P)!!.primaryLight)
        var doGen: Runnable? = object : Runnable { override fun run() { run __lam322@{
            if (serviceBusy()) {
                toast(getString(R.string.asset_busy_disconnect))
                return@__lam322
            }
            Thread({ run __lam323@{
                var g: CertGen.Generated? = null
                try {
                    if (serviceBusy()) throw IllegalStateException("asset-busy")
                    if (!recoverCertPairBak305()) throw IllegalStateException("mitm-plaintext-delete-failed")
                    g = CertGen.generate("IcyNG Personal CA")
                    MitmCertStore.saveGeneratedPair(getFilesDir(), (g)!!.certPem, (g)!!.keyPem)
                    (store)!!.setStr("mitmCertConfirmedFp", "")
                    (handler)!!.post(({ run __lam324@{
                        if (!(alive())) return@__lam324
                        toast(getString(R.string.mitm_cert_done))
                        buildShell()
                    } })!!)
                } catch (e: Exception) {
                    val msg: String = when (e.message) {
                        "mitm-plaintext-delete-failed" -> getString(R.string.mitm_cert_plaintext_delete_failed)
                        "mitm-keystore-unavailable" -> getString(R.string.mitm_cert_keystore_unavailable)
                        "asset-busy" -> getString(R.string.asset_busy_disconnect)
                        else -> java.lang.String.valueOf(e.message)
                    }
                    (handler)!!.post(({ run __lam325@{ if (alive()) toast(msg) } })!!)
                } finally {
                    if (g != null) (g)!!.keyPem = null
                }
            } }).start()
        } } }
        (gen)!!.setOnClickListener({ v -> run __lam326@{
            if (hasCert) {
                confirmSheet(getString(R.string.mitm_cert_regenerate), getString(R.string.mitm_cert_regen_confirm), getString(R.string.mitm_cert_regenerate), doGen)
            } else {
                (doGen)!!.run()
            }
        } })
        (c)!!.addView(gen)
        if ("legacy-key-migration-required".equals(pairStatus)) {
            var migrate: Button? = btn(getString(R.string.mitm_cert_migrate_required), (P)!!.primary, (P)!!.onPrimary)
            (migrate)!!.setOnClickListener({ v -> confirmSheet(getString(R.string.mitm_cert_migrate_required), getString(R.string.mitm_cert_desc), getString(R.string.mitm_cert_migrate_required), object : Runnable { override fun run() { run __lamMitmMigrate@{
                if (serviceBusy()) { toast(getString(R.string.asset_busy_disconnect)); return@__lamMitmMigrate }
                Thread({ run __lamMitmMigrate2@{
                    try {
                        MitmCertStore.migrateLegacyPair(getFilesDir())
                        (handler)!!.post(({ if (alive()) { toast(getString(R.string.mitm_cert_done)); buildShell() } })!!)
                    } catch (e: Exception) {
                        (handler)!!.post(({ if (alive()) toast(java.lang.String.valueOf(e.message)) })!!)
                    }
                } }).start()
            } } }) })
            (c)!!.addView(migrate)
        }
        if (hasCert) {
            var deletePair: Button? = btn(getString(R.string.delete), (P)!!.surface2, (P)!!.red)
            (deletePair)!!.setOnClickListener({ v -> confirmSheet(getString(R.string.delete), getString(R.string.mitm_cert_desc) + "\n" + getString(R.string.mitm_ca_guide), getString(R.string.delete), object : Runnable { override fun run() { run __lamMitmDelete@{
                if (serviceBusy()) { toast(getString(R.string.asset_busy_disconnect)); return@__lamMitmDelete }
                Thread({ run __lamMitmDelete2@{
                    try {
                        MitmCertStore.deletePair(getFilesDir())
                        (store)!!.setStr("mitmCertConfirmedFp", "")
                        (handler)!!.post(({ if (alive()) buildShell() })!!)
                    } catch (e: Exception) {
                        (handler)!!.post(({ if (alive()) toast(java.lang.String.valueOf(e.message)) })!!)
                    }
                } }).start()
            } } }) })
            (c)!!.addView(deletePair)
        }
        if (pairOk) {
            var exp: Button? = btn(getString(R.string.mitm_cert_export), (P)!!.surface2, (P)!!.primaryLight)
            (exp)!!.setOnClickListener({ v -> run __lam327@{
                var i: Intent? = Intent(Intent.ACTION_CREATE_DOCUMENT)
                (i)!!.setType("application/x-x509-ca-cert")
                (i)!!.putExtra(Intent.EXTRA_TITLE, "mycert.crt")
                (i)!!.addCategory(Intent.CATEGORY_OPENABLE)
                try {
                    startActivityForResult(i, 80)
                } catch (e: Exception) {
                    toast(getString(R.string.mitm_cert_missing)
                        + " (" + e.javaClass.simpleName + ")")
                }
            } })
            (c)!!.addView(exp)
            var install: Button? = btn(getString(R.string.mitm_cert_install), (P)!!.primary, (P)!!.onPrimary)
            (install)!!.setOnClickListener({ v -> confirmSheet(getString(R.string.mitm_cert_install), getString(R.string.mitm_cert_install_confirm), getString(R.string.mitm_cert_install), object : Runnable { override fun run() { run __lam328@{
                try {
                    var i: Intent? = android.security.KeyChain.createInstallIntent()
                    (i)!!.putExtra(android.security.KeyChain.EXTRA_CERTIFICATE, ((certInfo)!!.der)!!)
                    (i)!!.putExtra(android.security.KeyChain.EXTRA_NAME, "IcyNG Personal CA")
                    if (!((certInfo)!!.validNow)
                            || ((certInfo)!!.der)!!.isEmpty()) {
                        toast(getString(R.string.mitm_cert_missing))
                        return@__lam328
                    }
                    // Confirmation only from install result
                    // (qa v3.05 req 83), never before shown.
                    pendingCertFp305 = (certInfo)!!.fingerprint
                    startActivityForResult((i)!!, 83)
                } catch (e: Exception) {
                    toast(java.lang.String.valueOf((e)!!.message))
                }
            } } }) })
            (c)!!.addView(install)
        }
        (c)!!.addView(tv(getString(R.string.mitm_ca_guide), 13, (P)!!.muted, false))
        var sec: Button? = btn(getString(R.string.mitm_open_security), (P)!!.surface2, (P)!!.primaryLight)
        (sec)!!.setOnClickListener({ v -> run __lam329@{
            try {
                startActivity(Intent(android.provider.Settings.ACTION_SECURITY_SETTINGS))
            } catch (ignored: Exception) {
            }
        } })
        (c)!!.addView(sec)
        return c
    }
    /** Crash between crt/key replace left a mismatched pair
     *  and a healthy .bak pair (v3.05): restore the backup
     *  pair when the live pair is not usable and the backup
     *  pair validates. Never touches a usable live pair. */
    internal open fun recoverCertPairBak305(): Boolean {
        if (serviceBusy()) return true
        return try {
            MitmCertStore.recoverPairBackup(getFilesDir())
            true
        } catch (e: Throwable) {
            !"mitm-plaintext-delete-failed".equals(e.message)
        }
    }
    internal open fun readFileText(f: java.io.File?): String? {
        try {
            return String(((f)!!.readBytes())!!, java.nio.charset.StandardCharsets.UTF_8)
        } catch (e: Exception) {
            return ""
        }
    }
    /** Fresh trust read: is this exact certificate in Android's
         *  user CA store right now? */
    internal open fun certTrustedInAndroid(fingerprint: String?): Boolean {
        if (((fingerprint == null) || (fingerprint)!!.isEmpty())) {
            return false
        }
        try {
            var ks: java.security.KeyStore? = java.security.KeyStore.getInstance("AndroidCAStore")
            (ks)!!.load(null, null)
            var aliases: java.util.Enumeration<String?>? = (ks)!!.aliases()
            __loop330@ while ((aliases)!!.hasMoreElements()) {
                var cert: java.security.cert.Certificate? = (ks)!!.getCertificate((aliases)!!.nextElement())
                if ((cert == null)) {
                    continue@__loop330
                }
                var info: CertGen.Info? = CertGen.info((("-----BEGIN CERTIFICATE-----\n" + B64.encode((cert)!!.getEncoded())) + "\n-----END CERTIFICATE-----"))
                if ((fingerprint)!!.equals((info)!!.fingerprint)) {
                    return true
                }
            }
        } catch (ignored: Exception) {
        }
        return false
    }
    /** Simple geo data update with rollback (Tools > backup area). */
    internal open fun geoCard(): LinearLayout? {
        var c: LinearLayout? = card()
        (c)!!.addView(tv(getString(R.string.geo_title), 17, (P)!!.text, true))
        var geoipMark: String? = GeoUpdate.geoMarkerShort(getFilesDir(), "geoip.dat")
        var geositeMark: String? = GeoUpdate.geoMarkerShort(getFilesDir(), "geosite.dat")
        (c)!!.addView(tv((if ((!((geoipMark)!!.isEmpty()) || !((geositeMark)!!.isEmpty()))) getString(R.string.geo_status_updated, (if ((geoipMark)!!.isEmpty()) "—" else geoipMark), (if ((geositeMark)!!.isEmpty()) "—" else geositeMark)) else getString(R.string.geo_status_bundled)), 13, (P)!!.teal, false))
        var geo: Button? = btn(getString(R.string.geo_update), (P)!!.surface2, (P)!!.primaryLight)
        (geo)!!.setOnClickListener({ v -> run __lam331@{
            // Same guard as the asset card (v2.56): no geo
            // mutation under a live session, no double-tap race
            // on the same .download/.tmp files.
            if (serviceBusy()) {
                toast(getString(R.string.asset_busy_disconnect))
                return@__lam331
            }
            (geo)!!.setEnabled(false)
            var geoPairHolder: Array<Runnable?>? = arrayOfNulls<Runnable>(1)
            var geoPairProgress: Updater.Progress? =
                downloadProgressSheet(getString(R.string.geo_update), geoPairHolder!!)
            Thread({ run __lam332@{
                try {
                    var ok: Boolean = GeoUpdate.updateGeoPair(getFilesDir(), geoPairProgress)
                    runOnUiThread({ run __lam333@{
                        (geo)!!.setEnabled(true)
                        toast((if (ok) getString(R.string.geo_updated) else getString(R.string.update_verify_failed)))
                        if (ok) {
                            buildShell()
                        }
                    } })
                } catch (e: Exception) {
                    runOnUiThread({ run __lam334@{
                        (geo)!!.setEnabled(true)
                        if ("cancelled".equals((e)!!.message)) {
                            toast(getString(R.string.speed_cancelled))
                        } else {
                            toast(getString(R.string.update_error, java.lang.String.valueOf((e)!!.message)))
                        }
                    } })
                } finally {
                    if ((geoPairHolder)!![0] != null) ((geoPairHolder)!![0])!!.run()
                }
            } }).start()
        } })
        (c)!!.addView(geo)
        var rollback: Button? = btn(getString(R.string.geo_rollback), (P)!!.surface2, (P)!!.primaryLight)
        (rollback)!!.setOnClickListener({ v -> run __lam335@{
            if (serviceBusy()) {
                toast(getString(R.string.asset_busy_disconnect))
                return@__lam335
            }
            (rollback)!!.setEnabled(false)
            Thread({ run __lam336@{
                try {
                    var ok: Boolean = GeoUpdate.rollbackGeoPair(getFilesDir())
                    runOnUiThread({ run __lam337@{
                        (rollback)!!.setEnabled(true)
                        toast((if (ok) getString(R.string.geo_rolled_back) else getString(R.string.update_verify_failed)))
                        if (ok) {
                            buildShell()
                        }
                    } })
                } catch (e: Exception) {
                    runOnUiThread({ run __lam338@{
                        (rollback)!!.setEnabled(true)
                        toast(getString(R.string.update_error, java.lang.String.valueOf((e)!!.message)))
                    } })
                }
            } }).start()
        } })
        (c)!!.addView(rollback)
        return c
    }
    /** Smooth height+alpha expand/collapse (240ms, reduced-motion aware). */
    internal open fun expandCollapse(body: View?, show: Boolean) {
        if ((animatorScale() <= 0f)) {
            (body)!!.setVisibility((if (show) View.VISIBLE else View.GONE))
            return
        }
        (body)!!.measure(View.MeasureSpec.makeMeasureSpec((if ((content != null)) (content)!!.getWidth() else 0), View.MeasureSpec.AT_MOST), View.MeasureSpec.makeMeasureSpec(0, View.MeasureSpec.UNSPECIFIED))
        val target: Int = (body)!!.getMeasuredHeight()
        var existing: android.view.ViewGroup.LayoutParams? = (body)!!.getLayoutParams()
        val lp: android.view.ViewGroup.LayoutParams? = (if ((existing != null)) existing else LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT))
        (body)!!.setLayoutParams(lp)
        if (show) {
            (body)!!.setVisibility(View.VISIBLE)
            (body)!!.setAlpha(0f)
            (lp)!!.height = 0
            (body)!!.requestLayout()
            var anim: android.animation.ValueAnimator? = android.animation.ValueAnimator.ofInt(0, target)
            (anim)!!.setDuration(dur((240).toLong()))
            (anim)!!.setInterpolator(android.view.animation.DecelerateInterpolator(1.6f))
            (anim)!!.addUpdateListener({ a -> run __lam339@{
                (lp)!!.height = ((((a)!!.getAnimatedValue()) as Number?)!!).toInt()
                (body)!!.requestLayout()
            } })
            (anim)!!.addListener(object : android.animation.AnimatorListenerAdapter() {
            override fun onAnimationEnd(a: android.animation.Animator) {
                (lp)!!.height = android.view.ViewGroup.LayoutParams.WRAP_CONTENT
                (body)!!.requestLayout()
            }
            })
            (anim)!!.start()
            ((((body)!!.animate())!!.alpha(1f))!!.setDuration(dur((240).toLong())))!!.start()
        } else {
            val from: Int = (if (((body)!!.getHeight() > 0)) (body)!!.getHeight() else target)
            var anim: android.animation.ValueAnimator? = android.animation.ValueAnimator.ofInt(from, 0)
            (anim)!!.setDuration(dur((200).toLong()))
            (anim)!!.setInterpolator(android.view.animation.AccelerateInterpolator(1.4f))
            (anim)!!.addUpdateListener({ a -> run __lam340@{
                (lp)!!.height = ((((a)!!.getAnimatedValue()) as Number?)!!).toInt()
                (body)!!.requestLayout()
            } })
            (anim)!!.addListener(object : android.animation.AnimatorListenerAdapter() {
            override fun onAnimationEnd(a: android.animation.Animator) {
                (body)!!.setVisibility(View.GONE)
                (lp)!!.height = android.view.ViewGroup.LayoutParams.WRAP_CONTENT
                (body)!!.setAlpha(1f)
                (body)!!.requestLayout()
            }
            })
            (anim)!!.start()
            ((((body)!!.animate())!!.alpha(0f))!!.setDuration(dur((180).toLong())))!!.start()
        }
    }
    // ---------- Help (offline, fa/en) ----------
    internal open fun helpCard(): LinearLayout? {
        var c: LinearLayout? = card()
        (c)!!.addView(tv(getString(R.string.help_title), 17, (P)!!.text, true))
                // Item 2: extra/duplicate help explanations removed;
        // only the 12 essential sections remain, collapsible.
        var sections: Array<IntArray>? = arrayOf(intArrayOf((R.string.help_start_title)!!, (R.string.help_start_body)!!), intArrayOf((R.string.help_import_title)!!, (R.string.help_import_body)!!), intArrayOf((R.string.help_kill_title)!!, (R.string.help_kill_body)!!), intArrayOf((R.string.help_aether_title)!!, (R.string.help_aether_body)!!), intArrayOf((R.string.help_chain_title)!!, (R.string.help_chain_body)!!), intArrayOf((R.string.help_rules_title)!!, (R.string.help_rules_body)!!), intArrayOf((R.string.help_backup_title)!!, (R.string.help_backup_body)!!), intArrayOf((R.string.help_conn_title)!!, (R.string.help_conn_body)!!), intArrayOf((R.string.help_free_title)!!, (R.string.help_free_body)!!), intArrayOf((R.string.help_sub_title)!!, (R.string.help_sub_body)!!), intArrayOf((R.string.help_settings_title)!!, (R.string.help_settings_body)!!), intArrayOf((R.string.help_privacy_title)!!, (R.string.help_privacy_body)!!))
        __loop341@ for (s in (sections)!!) {
            var head: Button? = btn((java.lang.String.valueOf(getString((s)!![0])) + "  ⌄"), (P)!!.surface2, (P)!!.primaryLight)
            (head)!!.setGravity((Gravity.START or Gravity.CENTER_VERTICAL))
            var body: TextView? = tv(getString((s)!![1]), 14, (P)!!.muted, false)
            (body)!!.setPadding(dp(6), dp(4), dp(6), dp(10))
            var `open`: Boolean = (helpOpen)!!.contains(((s)!![0])!!)
            (body)!!.setVisibility((if (`open`) View.VISIBLE else View.GONE))
            (head)!!.setOnClickListener({ v -> run __lam342@{
                var show: Boolean = ((body)!!.getVisibility() != View.VISIBLE)
                if (show) {
                    (helpOpen)!!.add((s)!![0])
                } else {
                    (helpOpen)!!.remove((s)!![0])
                }
                expandCollapse(body, show)
            } })
            (c)!!.addView(head)
            (c)!!.addView(body)
        }
        var sample: Button? = btn(getString(R.string.help_aether_sample_add), (P)!!.surface2, (P)!!.teal)
        (sample)!!.setOnClickListener({ v -> run __lam343@{
            var found: MutableList<Profile?>? = Profile.parseImport(AetherEditor.SAMPLE_LINK)
            if ((found)!!.isEmpty()) {
                toast(getString(R.string.invalid_link))
                return@__lam343
            }
            profiles = (store)!!.loadProfiles()
            val beforeIds304 = HashSet<String?>()
            for (pr in (profiles)!!) beforeIds304.add((pr)!!.id)
            var added: Int = Subscription.addManual(profiles, found)
            if (!((store)!!.saveProfiles(profiles))) {
                toastSaveFailed()
                return@__lam343
            }
            val afterIds304 = HashSet<String?>()
            for (pr in (profiles)!!) afterIds304.add((pr)!!.id)
            val addedId304 = Subscription.firstAddedId(
                found, beforeIds304, afterIds304)
            if ((added > 0) && addedId304.isNotEmpty()) {
                for (pr in (profiles)!!) {
                    if (((pr)!!.id)!!.equals(addedId304)) {
                        selected = pr
                    }
                }
                (store)!!.setSelectedId(addedId304)
            }
            toast(getString(R.string.configs_added, fmtNum((added).toLong())))
            buildShell()
        } })
        (c)!!.addView(sample)
        var fb: Button? = btn(getString(R.string.fb_title), (P)!!.surface2, (P)!!.teal)
        (fb)!!.setOnClickListener({ v -> feedbackSheet() })
        (c)!!.addView(fb)
        return c
    }
    /** Dedicated real speed-test page: through the connected
         *  config when connected; item 18 also allows a clearly
         *  labelled direct test when no VPN session is running.
         *  Direct mode is refused while a session is connecting,
         *  errored or otherwise running, so it cannot bypass it. */
    internal open fun speedTestSheet() {
        var box: LinearLayout? = LinearLayout(this)
        (box)!!.setOrientation(LinearLayout.VERTICAL)
        var status: TextView? = tv("", 14, (P)!!.text, false)
        var ping: TextView? = tv((java.lang.String.valueOf(getString(R.string.speed_ping)) + ": —"), 16, (P)!!.text, true)
        var down: TextView? = tv((java.lang.String.valueOf(getString(R.string.speed_download)) + ": —"), 16, (P)!!.text, true)
        var up: TextView? = tv((java.lang.String.valueOf(getString(R.string.speed_upload)) + ": —"), 16, (P)!!.text, true)
        (box)!!.addView(status)
        (box)!!.addView(ping)
        (box)!!.addView(down)
        (box)!!.addView(up)
        // Reaudit 72: data-use warning before Start, with the
        // hard byte caps SpeedTest enforces.
        (box)!!.addView(tv(getString(R.string.speed_data_warning,
            fmtNum((SpeedTest.MAX_DOWNLOAD_BYTES / 1000000L)),
            fmtNum((SpeedTest.MAX_UPLOAD_BYTES / 1000000L))),
            12, (P)!!.amber, false))
        var connected: Boolean = (IcyVpnService.running
            && IcyVpnService.statusCode == IcyVpnService.ST_CONNECTED)
        var directMode: Boolean = (!IcyVpnService.running
            && IcyVpnService.statusCode != IcyVpnService.ST_CONNECTING)
        if (directMode) {
            (status)!!.setText(getString(R.string.speed_direct_note))
        } else if (!(connected)) {
            (status)!!.setText(getString(R.string.speed_vpn_busy))
        }
        val current: Array<SpeedTest?>? = arrayOfNulls<SpeedTest>(1)
        val speedGen: IntArray? = intArrayOf(0)
        var start: Button? = btn(getString(R.string.speed_start), (P)!!.surface2, (P)!!.teal)
        var cancel: Button? = btn(getString(R.string.speed_cancel), (P)!!.surface2, (P)!!.primaryLight)
        (cancel)!!.setEnabled(false)
        (start)!!.setEnabled(connected || directMode)
        (start)!!.setOnClickListener({ v -> run __lam344@{
            var nowConnected: Boolean = (IcyVpnService.running
                && IcyVpnService.statusCode ==
                    IcyVpnService.ST_CONNECTED)
            var nowDirect: Boolean = (!IcyVpnService.running
                && IcyVpnService.statusCode != IcyVpnService.ST_CONNECTING)
            if (!(nowConnected || nowDirect)) {
                (start)!!.setEnabled(false)
                (status)!!.setText(getString(R.string.speed_vpn_busy))
                return@__lam344
            }
            directMode = nowDirect
            (start)!!.setEnabled(false)
            (cancel)!!.setEnabled(true)
            (status)!!.setText(getString(R.string.speed_running))
            (ping)!!.setText((java.lang.String.valueOf(getString(R.string.speed_ping)) + ": —"))
            (down)!!.setText((java.lang.String.valueOf(getString(R.string.speed_download)) + ": —"))
            (up)!!.setText((java.lang.String.valueOf(getString(R.string.speed_upload)) + ": —"))
            var myGen: Int = ++(speedGen)!![0]
            var mySvcGen: Long = (IcyVpnService.currentGeneration()).toLong()
            var myActiveId: String? = IcyVpnService.activeId
            var test: SpeedTest? = SpeedTest()
            (current)!![0] = test
            var port: Int = if (directMode) 0
                else IcyVpnService.sessionSocksPort
            var user: String? = if (directMode) null
                else IcyVpnService.sessionLoopbackUser
            var pass: String? = if (directMode) null
                else IcyVpnService.sessionLoopbackPass
            Thread({ run __lam345@{
                var r: SpeedTest.Result? = (test)!!.run(port, user, pass, object : SpeedTest.Progress { override fun onPhase(phase: String?, bytes: Long, elapsed: Long) { runOnUiThread({ run __lam346@{
                    // Generation + usable-sample gate: stale or
                    // tiny-elapsed extrapolated numbers never paint.
                    if (!(Health.speedCallbackAccept(myGen, (speedGen)!![0], mySvcGen, (IcyVpnService.currentGeneration()).toLong(), (directMode && !IcyVpnService.running) || (IcyVpnService.statusCode == IcyVpnService.ST_CONNECTED))) || !(SpeedTest.sampleUsable(bytes, elapsed)) || (test)!!.isCancelled()) {
                        return@__lam346
                    }
                    var live: String? = java.lang.String.format(java.util.Locale.US, "%.1f Mbps", (SpeedTest.bps(bytes, Math.max(1, elapsed)) / 1e6))
                    if ("download".equals(phase)) {
                        (down)!!.setText(((java.lang.String.valueOf(getString(R.string.speed_download)) + ": ") + live))
                    } else if ("upload".equals(phase)) {
                        (up)!!.setText(((java.lang.String.valueOf(getString(R.string.speed_upload)) + ": ") + live))
                    }
                } }) } })
                runOnUiThread({ run __lam347@{
                    var stillValid: Boolean = if (directMode)
                        !IcyVpnService.running
                        else ((myActiveId)!!.equals(
                            IcyVpnService.activeId) &&
                            IcyVpnService.statusCode ==
                                IcyVpnService.ST_CONNECTED)
                    if ((myGen != (speedGen)!![0]) ||
                        (!stillValid && !(r)!!.cancelled)) {
                        (start)!!.setEnabled(
                            (IcyVpnService.running &&
                                IcyVpnService.statusCode ==
                                    IcyVpnService.ST_CONNECTED) ||
                                !IcyVpnService.running)
                        (cancel)!!.setEnabled(false)
                        (status)!!.setText(getString(
                            R.string.speed_vpn_busy))
                        return@__lam347
                    }
                    (start)!!.setEnabled(
                        (IcyVpnService.running &&
                            IcyVpnService.statusCode ==
                                IcyVpnService.ST_CONNECTED) ||
                            !IcyVpnService.running)
                    (cancel)!!.setEnabled(false)
                    if ((r)!!.cancelled) {
                        (status)!!.setText(getString(R.string.speed_cancelled))
                        return@__lam347
                    }
                    (status)!!.setText(if (((r)!!.error)!!.isEmpty()) "" else ((java.lang.String.valueOf(getString(R.string.speed_failed)) + ": ") + (r)!!.error))
                    (ping)!!.setText(((java.lang.String.valueOf(getString(R.string.speed_ping)) + ": ") + ((if (((r)!!.pingMs >= 0)) (java.lang.String.valueOf((r)!!.pingMs) + " ms") else "—"))))
                    (down)!!.setText(((java.lang.String.valueOf(getString(R.string.speed_download)) + ": ") + ((if (((r)!!.downloadBps >= 0)) java.lang.String.format(java.util.Locale.US, "%.1f Mbps", ((r)!!.downloadBps / 1e6)) else "—"))))
                    (up)!!.setText(((java.lang.String.valueOf(getString(R.string.speed_upload)) + ": ") + ((if (((r)!!.uploadBps >= 0)) java.lang.String.format(java.util.Locale.US, "%.1f Mbps", ((r)!!.uploadBps / 1e6)) else "—"))))
                } })
            } }, "speed-test").start()
        } })
        (cancel)!!.setOnClickListener({ v -> run __lam348@{
            if (((current)!![0] != null)) {
                ((current)!![0])!!.cancel()
            }
        } })
        (box)!!.addView(start)
        (box)!!.addView(cancel)
        // Cancel on EVERY dismiss (✕/back/outside), not only
        // the ✓ save button (audit v3.02): a running test left
        // behind a closed sheet kept consuming tunnel traffic.
        sheet(getString(R.string.speed_title), box, null, false, object : Runnable {
            override fun run() {
                if (((current)!![0] != null)) {
                    ((current)!![0])!!.cancel()
                }
            }
        })
    }
    /** Real report/feedback form: compose, optionally attach the
         *  redacted log, hand to Telegram/GitHub/share/copy and show
         *  the actual result (opened/copied/failed). No fake sent. */
    internal open fun feedbackSheet() {
        var box: LinearLayout? = LinearLayout(this)
        (box)!!.setOrientation(LinearLayout.VERTICAL)
        var title: EditText? = styledInput(EditText(this))
        (title)!!.setHint(R.string.fb_hint_title)
        (box)!!.addView(title)
        var body: EditText? = styledInput(EditText(this))
        (body)!!.setHint(R.string.fb_hint_body)
        (body)!!.setMinLines(4)
        (body)!!.setGravity(Gravity.TOP)
        (box)!!.addView(body)
        // Item 24-ب/29: include-options + preview collapsed.
        var fbDetails: LinearLayout? = aeCollapsible(box, getString(R.string.ae_other_settings), false)
        var incVersion: Switch? = Switch(this)
        tintSwitch(incVersion)
        (incVersion)!!.setText(R.string.fb_inc_version)
        (incVersion)!!.setChecked(false)
        (incVersion)!!.setTextColor((P)!!.text)
        (fbDetails)!!.addView(incVersion)
        var incAndroid: Switch? = Switch(this)
        tintSwitch(incAndroid)
        (incAndroid)!!.setText(R.string.fb_inc_android)
        (incAndroid)!!.setChecked(false)
        (incAndroid)!!.setTextColor((P)!!.text)
        (fbDetails)!!.addView(incAndroid)
        var incAbi: Switch? = Switch(this)
        tintSwitch(incAbi)
        (incAbi)!!.setText(R.string.fb_inc_abi)
        (incAbi)!!.setChecked(false)
        (incAbi)!!.setTextColor((P)!!.text)
        (fbDetails)!!.addView(incAbi)
        var incStatus: Switch? = Switch(this)
        tintSwitch(incStatus)
        (incStatus)!!.setText(R.string.fb_inc_status)
        (incStatus)!!.setChecked(false)
        (incStatus)!!.setTextColor((P)!!.text)
        (fbDetails)!!.addView(incStatus)
        var incLog: Switch? = Switch(this)
        tintSwitch(incLog)
        (incLog)!!.setText(R.string.fb_include_log)
        (incLog)!!.setChecked(false)
        // log optional, off by default
        (incLog)!!.setTextColor((P)!!.text)
        (fbDetails)!!.addView(incLog)
        var previewLabel: TextView? = tv(getString(R.string.fb_preview), 13, (P)!!.muted, true)
        (fbDetails)!!.addView(previewLabel)
        var preview: TextView? = tv("", 12, (P)!!.text, false)
        (preview)!!.setTextIsSelectable(true)
        var previewScroll: ScrollView? = ScrollView(this)
        (previewScroll)!!.addView(preview)
        (previewScroll)!!.setLayoutParams(LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(160)))
        (fbDetails)!!.addView(previewScroll)
        var report: java.util.function.Supplier<String?>? = object : java.util.function.Supplier<String?> { override fun get(): String? { return run __lam350@{
            var log: StringBuilder? = StringBuilder()
            synchronized((IcyVpnService.logs)!!) {
                __loop351@ for (e in (IcyVpnService.logs)!!) {
                    ((log)!!.append(renderLog(e)))!!.append("\n")
                }
            }
            return@__lam350 Feedback.buildReport(((title)!!.getText())!!.toString(), ((body)!!.getText())!!.toString(), (if ((incVersion)!!.isChecked()) currentVersion() else ""), (if ((incAndroid)!!.isChecked()) (((java.lang.String.valueOf(android.os.Build.VERSION.RELEASE) + " (SDK ") + android.os.Build.VERSION.SDK_INT) + ")") else ""), (if (((incAbi)!!.isChecked() && (android.os.Build.SUPPORTED_ABIS.size > 0))) (android.os.Build.SUPPORTED_ABIS)!![0] else ""), (if ((incStatus)!!.isChecked()) svcStatus() else ""), (log)!!.toString(), (incLog)!!.isChecked())
        } } }
        var refreshPreview: Runnable = object : Runnable { override fun run() {
            // Preview is the full report every channel sends
            // (batch4-44); Telegram cap is noted, not hidden.
            (preview)!!.setText((report)!!.`get`())
        } }
        var watcher: android.text.TextWatcher? = object : android.text.TextWatcher {
        override fun beforeTextChanged(s: CharSequence,  a: Int,  b: Int,  c: Int) {
        }
        override fun onTextChanged(s: CharSequence,  a: Int,  b: Int,  c: Int) {
            // batch8-priv10: debounce full-report preview rebuild
            // so a large paste/keystrokes cannot ANR the UI thread.
            (handler)!!.removeCallbacks(refreshPreview)
            (handler)!!.postDelayed(refreshPreview, 300L)
        }
        override fun afterTextChanged(s: android.text.Editable) {
        }
        }
        (title)!!.addTextChangedListener(watcher)
        (body)!!.addTextChangedListener(watcher)
        (incLog)!!.setOnCheckedChangeListener({ v, checked -> (refreshPreview)!!.run() })
        (incVersion)!!.setOnCheckedChangeListener({ v, checked -> (refreshPreview)!!.run() })
        (incAndroid)!!.setOnCheckedChangeListener({ v, checked -> (refreshPreview)!!.run() })
        (incAbi)!!.setOnCheckedChangeListener({ v, checked -> (refreshPreview)!!.run() })
        (incStatus)!!.setOnCheckedChangeListener({ v, checked -> (refreshPreview)!!.run() })
        (refreshPreview)!!.run()
        var `open`: java.util.function.Consumer<String?>? = object : java.util.function.Consumer<String?> { override fun accept(url: String?) { run __lam352@{
            if (!(Feedback.isValid(((title)!!.getText())!!.toString(), ((body)!!.getText())!!.toString()))) {
                toast(getString(R.string.fb_empty))
                return@__lam352
            }
            try {
                startActivity(Intent(Intent.ACTION_VIEW, android.net.Uri.parse(url)))
                toast(getString(R.string.fb_opened))
            } catch (e: Exception) {
                copy((report)!!.`get`())
                toast(getString(R.string.fb_failed))
            }
        } } }
        var tg: Button? = btn(getString(R.string.fb_telegram), (P)!!.surface2, (P)!!.teal)
        (tg)!!.setOnClickListener({ v -> run __lam353@{
            // Direct to @IcyClientbot (QA v2.85): capped exact
            // preview text copied, bot chat opened directly
            // (no contact picker), user pastes and sends.
            // No bot token in the app.
            if (!(Feedback.isValid(((title)!!.getText())!!.toString(), ((body)!!.getText())!!.toString()))) {
                toast(getString(R.string.fb_empty))
                return@__lam353
            }
            var text: String? = Feedback.capForTelegram((report)!!.`get`())
            if (!(copy(text))) {
                toast(getString(R.string.fb_failed))
                return@__lam353
            }
            try {
                startActivity(Intent(Intent.ACTION_VIEW, android.net.Uri.parse(Feedback.telegramBotDeepLink())).setPackage("org.telegram.messenger"))
                toast(getString(R.string.fb_paste_hint))
            } catch (e: Exception) {
                try {
                    startActivity(Intent(Intent.ACTION_VIEW, android.net.Uri.parse(Feedback.TELEGRAM_BOT_URL)))
                    toast(getString(R.string.fb_paste_hint))
                } catch (e2: Exception) {
                    toast(getString(R.string.fb_failed))
                }
            }
        } })
        (box)!!.addView(tg)
        var gh: Button? = btn(getString(R.string.fb_github), (P)!!.surface2, (P)!!.primaryLight)
        (gh)!!.setOnClickListener({ v -> (`open`)!!.accept(Feedback.githubIssueUrl(((title)!!.getText())!!.toString(), (report)!!.`get`())) })
        (box)!!.addView(gh)
        var sh: Button? = btn(getString(R.string.fb_share), (P)!!.surface2, (P)!!.primaryLight)
        (sh)!!.setOnClickListener({ v -> run __lam354@{
            if (!(Feedback.isValid(((title)!!.getText())!!.toString(), ((body)!!.getText())!!.toString()))) {
                toast(getString(R.string.fb_empty))
                return@__lam354
            }
            try {
                if (shareText(getString(R.string.fb_title), (report)!!.`get`())) {
                    toast(getString(R.string.fb_opened))
                }
            } catch (e: Exception) {
                copy((report)!!.`get`())
                toast(getString(R.string.fb_failed))
            }
        } })
        (box)!!.addView(sh)
        var cp: Button? = btn(getString(R.string.fb_copy), (P)!!.surface2, (P)!!.primaryLight)
        (cp)!!.setOnClickListener({ v -> run __lam355@{
            if (!(Feedback.isValid(((title)!!.getText())!!.toString(), ((body)!!.getText())!!.toString()))) {
                toast(getString(R.string.fb_empty))
                return@__lam355
            }
            copy((report)!!.`get`())
        } })
        // copy() toasts its own result
        (box)!!.addView(cp)
        sheet(getString(R.string.fb_title), box, { true }, false)
    }
    internal open fun coreCard(): LinearLayout? {
        var c: LinearLayout? = card()
        var firstHop: Button? = btn(getString(R.string.chain_first_hop, chainName()), (P)!!.surface2, (P)!!.primaryLight)
        (firstHop)!!.setOnClickListener({ v -> chainPicker() })
        (c)!!.addView(firstHop)
        (c)!!.addView(toggle(getString(R.string.fragment_title), "fragmentEnabled", false))
        (c)!!.addView(settingChooser(getString(R.string.dial_mode), arrayOf("", "Decoy222", "oob", "ttl"), arrayOf(getString(R.string.chain_none), "Decoy222 (SNI spoofing)", "oob", "ttl"), "dialMode", ""))
        var decoyBtn: Button? = btn(((java.lang.String.valueOf(getString(R.string.decoy_sni)) + ": ") + ((if (((store)!!.getStr("decoySni", ""))!!.isEmpty()) "—" else (store)!!.getStr("decoySni", "")))), (P)!!.surface2, (P)!!.primaryLight)
        (decoyBtn)!!.setOnClickListener({ v -> run __lam356@{
            var presets: Array<String?>? = AetherEditor.DECOY_SNI_PRESETS
            var labels: Array<String?>? = arrayOfNulls<String>(((presets)!!.size + 1))
            System.arraycopy(presets, 0, labels, 0, (presets)!!.size)
            (labels)!![(presets)!!.size] = getString(R.string.ae_sni_manual)
            optionSheet(getString(R.string.ae_sni_presets), labels, -(1), object : java.util.function.IntConsumer { override fun accept(pick: Int) { run __lam357@{
                if ((pick < (presets)!!.size)) {
                    (store)!!.setStr("decoySni", (presets)!![pick])
                    buildShell()
                } else {
                    promptText(R.string.decoy_sni, R.string.decoy_sni, (store)!!.getStr("decoySni", ""), false, object : java.util.function.Consumer<String?> { override fun accept(v0: String?) { run __lam358@{
                        var host: String = ((v0)!!.trim { it <= ' ' })!!.lowercase(java.util.Locale.ROOT)
                        if (((host)!!.isEmpty() || (host)!!.matches(Regex("[a-z0-9.-]+\\.[a-z]{2,}")))) {
                            (store)!!.setStr("decoySni", host)
                        } else {
                            toast(getString(R.string.ae_err_decoy_sni))
                        }
                        buildShell()
                    } } })
                }
            } } })
        } })
        (c)!!.addView(decoyBtn)
        (c)!!.addView(settingChooser(getString(R.string.decoy_method), arrayOf("swap", "hello", "get", "post", "embed", "hex"), arrayOf("swap", "hello", "get", "post", "embed", "hex"), "decoyMethod", "swap"))
        var httpBtn: Button? = btn(((java.lang.String.valueOf(getString(R.string.http_port)) + ": ") + (store)!!.getInt("httpPort", 10809)), (P)!!.surface2, (P)!!.primaryLight)
        (httpBtn)!!.setOnClickListener({ v -> promptPort("httpPort", 10809) })
        (c)!!.addView(httpBtn)
        (c)!!.addView(tv(storageStatusText(), 13, (P)!!.muted, false))
        (c)!!.addView(tv(getString(R.string.help_backup2_body), 12, (P)!!.muted, false))
        return c
    }
    internal open fun promptPort(key: String?, def: Int) {
        promptText((if ("socksPort".equals(key)) R.string.socks_port else R.string.http_port), R.string.manual_port, java.lang.String.valueOf((store)!!.getInt(key, def)), false, object : java.util.function.Consumer<String?> { override fun accept(v0: String?) { run __lam359@{
            try {
                var port: Int = java.lang.Integer.parseInt(L10n.normalizeDigits((v0)!!.trim { it <= ' ' }))
                var other: Int = (store)!!.getInt((if ("socksPort".equals(key)) "httpPort" else "socksPort"), (if ("socksPort".equals(key)) 10809 else 10808))
                if (((((((port >= 1024) && (port <= 65535)) && (port != other)) && (port != 1819)) && (port != 1820)) && (port != 1821))) {
                    (store)!!.setInt(key, port)
                    reconnectAfterSettings()
                } else {
                    toast(getString(R.string.manual_invalid))
                }
            } catch (e: Exception) {
                toast(getString(R.string.manual_invalid))
            }
            buildShell()
        } } })
    }
    internal open fun promptDns() {
        promptText(R.string.dns_settings, R.string.dns_settings, (store)!!.getStr("dns", "https://8.8.8.8/dns-query"), false, object : java.util.function.Consumer<String?> { override fun accept(v0: String?) { run __lam360@{
            var v: String = (v0)!!.trim { it <= ' ' }
            try {
                XrayConfig.normalizeDns(v, (store)!!.getStr("dnsMode", "plain"))
                (store)!!.setStr("dns", (if ((v)!!.isEmpty()) "https://8.8.8.8/dns-query" else v)) // R3-28
                reconnectAfterSettings()
            } catch (e: IllegalArgumentException) {
                toast(java.lang.String.valueOf((e)!!.message))
            }
            buildShell()
        } } })
    }
    internal open fun promptMtu() {
        // Only the effective range is accepted (v2.85C): the
        // service clamps TUN MTU to [1280,1500], so accepting
        // 576-9000 here silently stored a value the tunnel
        // never used. Parse errors now say so instead of the
        // old silent catch. (Per-profile WireGuard MTU in the
        // manual editor is a different field and stays wide.)
        promptText(R.string.mtu_settings, R.string.mtu_settings, java.lang.String.valueOf(Profile.clampTunMtu((store)!!.getInt("mtu", 1500), false)), false, object : java.util.function.Consumer<String?> { override fun accept(v0: String?) { run __lam361@{
            try {
                var mtu: Int = java.lang.Integer.parseInt(L10n.normalizeDigits((v0)!!.trim { it <= ' ' }))
                if (((mtu >= 1280) && (mtu <= 1500))) {
                    (store)!!.setInt("mtu", mtu)
                    reconnectAfterSettings()
                } else {
                    toast(getString(R.string.manual_invalid))
                }
            } catch (e: Exception) {
                toast(getString(R.string.manual_invalid))
            }
            buildShell()
        } } })
    }
    // ---------- rules / per-app / backup ----------
    internal open fun promptText(title: Int, hint: Int, initial: String?, password: Boolean, done: java.util.function.Consumer<String?>?) {
        promptText304(title, hint, initial, password, 0, done)
    }
    /** promptText with a literal placeholder/hint text. */
    internal open fun promptTextHint(title: Int, hintText: String?, initial: String?, password: Boolean, done: java.util.function.Consumer<String?>?) {
        promptText304(title, 0, initial, password, 0, done, hintText)
    }
    internal open fun promptText304(title: Int, hint: Int, initial: String?, password: Boolean, maxChars: Int, done: java.util.function.Consumer<String?>?, hintText: String? = null) {
        var box: LinearLayout? = LinearLayout(this)
        (box)!!.setOrientation(LinearLayout.VERTICAL)
        (box)!!.setPadding(0, dp(6), 0, 0)
        var input: EditText? = styledInput(EditText(this))
        if (hintText != null) (input)!!.setHint(hintText) else (input)!!.setHint(hint)
        if ((initial != null)) {
            (input)!!.setText(initial)
        }
        if (password) {
            (input)!!.setInputType((InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD))
        }
        (box)!!.addView(input)
        val holder: Array<Dialog?>? = arrayOfNulls<Dialog>(1)
        // Button label by operation (audit v3.04 third
        // pass): not everything is "Add".
        var okLabel304: String = when (title) {
            R.string.backup_import -> getString(R.string.backup_import)
            R.string.backup_export -> getString(R.string.backup_export)
            R.string.rules_add_domain -> getString(R.string.add)
            R.string.preset_import -> getString(R.string.preset_import)
            else -> getString(R.string.save)
        }
        var add: Button? = btn(okLabel304, (P)!!.primary, (P)!!.onPrimary)
        (add)!!.setOnClickListener({ v -> run __lam362@{
            var value304: String = ((input)!!.getText())!!.toString()
            if (maxChars > 0 && value304.length > maxChars) {
                toast(getString(R.string.import_rejected,
                    fmtNum(1L)) + " (too large)")
                return@__lam362
            }
            if (((holder)!![0] != null)) {
                ((holder)!![0])!!.dismiss()
            }
            (done)!!.accept(value304)
        } })
        (box)!!.addView(add)
        (holder)!![0] = sheet(getString(title), box, null, false)
    }
    internal open fun moveRuleBy(r: Routing.Rule?, delta: Int) {
        var cur: MutableList<Routing.Rule?>? = (store)!!.loadRules()
        if (Routing.moveRule(cur, (r)!!.id, delta)) {
            if (!((store)!!.saveRules(cur))) {
                toastSaveFailed()
                return
            }
            reconnectAfterSettings()
        }
        buildShell()
    }
    /** Full routing-rule editor (audit #18): remarks,
     *  domain/ip/process/protocol/port/network, outboundTag,
     *  enabled, locked. Locked rules never open here. */
    internal open fun showRuleEditor(existing: Routing.Rule?) {
        if (existing != null && (existing)!!.locked) return
        var box: LinearLayout? = LinearLayout(this)
        (box)!!.setOrientation(LinearLayout.VERTICAL)
        (box)!!.setPadding(dp(16), dp(8), dp(16), dp(8))
        fun ruleInput(label: String?, value: String?,
                hint: String?): EditText {
            (box)!!.addView(fieldLabel(label))
            var e: EditText? = styledInput(EditText(this))
            (e)!!.setText(value ?: "")
            if (hint != null) (e)!!.setHint(hint)
            (e)!!.setTextDirection(View.TEXT_DIRECTION_LTR)
            (box)!!.addView(e)
            return e!!
        }
        var nameIn: EditText = ruleInput(getString(R.string.hc_051), existing?.name, null)
        (nameIn).setTextDirection(
            View.TEXT_DIRECTION_FIRST_STRONG)
        var domainsIn: EditText = ruleInput("domain",
            existing?.domains?.joinToString(", "),
            "domain:example.com, geosite:ir")
        var ipsIn: EditText = ruleInput("ip",
            existing?.ips?.joinToString(", "),
            "geoip:ir, 1.2.3.0/24")
        var processIn: EditText = ruleInput("process",
            existing?.processes?.joinToString(", "),
            "com.example.app")
        var protocolIn: EditText = ruleInput("protocol",
            existing?.protocols?.joinToString(", "),
            "http, tls, quic, bittorrent")
        var portsIn: EditText = ruleInput("port",
            existing?.ports, "443, 1000-2000")
        var networks: Array<String?>? =
            arrayOf("", "tcp", "udp", "tcp,udp")
        var netIdx: IntArray? = intArrayOf(
            (networks)!!.indexOf(existing?.network ?: "")
                .coerceAtLeast(0))
        (box)!!.addView(fieldLabel("network"))
        var netBtn: Button? = compactBtn(btn(
            ((networks)!![(netIdx)!![0]]!!.ifEmpty { "—" })
                + "  \u2304", (P)!!.surface2,
            (P)!!.primaryLight), 14)
        (netBtn)!!.setOnClickListener({ v ->
            optionSheet("network",
                arrayOf("—", "tcp", "udp", "tcp,udp"),
                (netIdx)!![0],
                object : java.util.function.IntConsumer {
                    override fun accept(pick: Int) {
                        (netIdx)!![0] = pick
                        (netBtn)!!.setText(
                            ((networks)!![pick]!!.ifEmpty { "—" })
                                + "  \u2304")
                    }
                })
        })
        (box)!!.addView(netBtn)
        var tags: Array<String?>? = arrayOf(
            Routing.ACTION_PROXY, Routing.ACTION_DIRECT,
            Routing.ACTION_BLOCK)
        var tagIdx: IntArray? = intArrayOf(
            (tags)!!.indexOf(Routing.outboundTagOf(existing))
                .coerceAtLeast(0))
        (box)!!.addView(fieldLabel("outboundTag"))
        var tagBtn: Button? = compactBtn(btn(
            (tags)!![(tagIdx)!![0]] + "  \u2304",
            (P)!!.surface2, (P)!!.primaryLight), 14)
        (tagBtn)!!.setOnClickListener({ v ->
            optionSheet("outboundTag", tags, (tagIdx)!![0],
                object : java.util.function.IntConsumer {
                    override fun accept(pick: Int) {
                        (tagIdx)!![0] = pick
                        (tagBtn)!!.setText(
                            (tags)!![pick] + "  \u2304")
                    }
                })
        })
        (box)!!.addView(tagBtn)
        var enabledRow: LinearLayout? = LinearLayout(this)
        (enabledRow)!!.setOrientation(LinearLayout.HORIZONTAL)
        (enabledRow)!!.setGravity(Gravity.CENTER_VERTICAL)
        (enabledRow)!!.addView(tv(getString(R.string.hc_008),
            14, (P)!!.text, false),
            LinearLayout.LayoutParams(0,
                LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        var enabledSw: Switch? = Switch(this)
        (enabledSw)!!.setChecked(existing?.enabled ?: true)
        tintSwitch(enabledSw)
        (enabledRow)!!.addView(enabledSw)
        (box)!!.addView(enabledRow)
        var lockedRow: LinearLayout? = LinearLayout(this)
        (lockedRow)!!.setOrientation(LinearLayout.HORIZONTAL)
        (lockedRow)!!.setGravity(Gravity.CENTER_VERTICAL)
        (lockedRow)!!.addView(tv(getString(R.string.hc_052),
            14, (P)!!.text, false),
            LinearLayout.LayoutParams(0,
                LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        var lockedSw: Switch? = Switch(this)
        (lockedSw)!!.setChecked(false)
        tintSwitch(lockedSw)
        (lockedRow)!!.addView(lockedSw)
        (box)!!.addView(lockedRow)
        sheet(getString(R.string.hc_053), box,
            { run __lamRuleSave@{
            var name: String = ((nameIn).getText())!!.toString()
                .trim { it <= ' ' }
            if (name.isEmpty()) {
                (nameIn).setError(getString(
                    R.string.manual_invalid))
                (nameIn).requestFocus()
                return@__lamRuleSave false
            }
            var r: Routing.Rule? = Routing.Rule(name,
                (tags)!![(tagIdx)!![0]])
            if (existing != null
                    && !(existing.id ?: "").isEmpty()) {
                (r)!!.id = existing.id
            }
            (r)!!.enabled = (enabledSw)!!.isChecked()
            (r)!!.locked = (lockedSw)!!.isChecked()
            ((r)!!.domains)!!.addAll(Routing.parseRuleList(
                ((domainsIn).getText())!!.toString()))
            ((r)!!.ips)!!.addAll(Routing.parseRuleList(
                ((ipsIn).getText())!!.toString()))
            ((r)!!.processes)!!.addAll(Routing.parseRuleList(
                ((processIn).getText())!!.toString()))
            ((r)!!.protocols)!!.addAll(Routing.parseRuleList(
                ((protocolIn).getText())!!.toString()))
            (r)!!.ports = ((portsIn).getText())!!.toString()
                .trim { it <= ' ' }
            (r)!!.network = (networks)!![(netIdx)!![0]]
            if ((r)!!.isEmpty()) {
                toast(getString(R.string.site_invalid))
                return@__lamRuleSave false
            }
            var err: String? = Routing.validate(r)
            if (!err.isNullOrEmpty()) {
                toast(getString(R.string.site_invalid)
                    + " (" + err + ")")
                return@__lamRuleSave false
            }
            var cur: MutableList<Routing.Rule?>? =
                (store)!!.loadRules()
            var others: MutableList<Routing.Rule?> = ArrayList()
            for (x in (cur)!!) {
                if (x != null && !((x)!!.id ?: "")
                        .equals((r)!!.id)) {
                    others.add(x)
                }
            }
            var conflict: String =
                Routing.ruleConflict(others, r)
            if (conflict.isNotEmpty()) {
                toast(getString(R.string.hc_054))
                return@__lamRuleSave false
            }
            var next: MutableList<Routing.Rule?> = ArrayList()
            var replaced: Boolean = false
            for (x in (cur)!!) {
                if (x != null && ((x)!!.id ?: "")
                        .equals((r)!!.id)
                        && !(x.locked)) {
                    next.add(r)
                    replaced = true
                } else {
                    next.add(x)
                }
            }
            if (!replaced) next.add(r)
            if (!((Routing.validateAll(next))!!.isEmpty())) {
                toast(getString(R.string.rules_catchall))
                return@__lamRuleSave false
            }
            if (!((store)!!.saveRules(next))) {
                toastSaveFailed()
                return@__lamRuleSave false
            }
            reconnectAfterSettings()
            toast(getString(R.string.rules_added))
            buildShell()
            return@__lamRuleSave true
        } }, true)
    }
    internal open fun rulesCard(): LinearLayout? {
        var c: LinearLayout? = card()
        (c)!!.addView(tv(getString(R.string.rules_title), 17, (P)!!.text, true))
        var rules: MutableList<Routing.Rule?>? = (store)!!.loadRules()
        (c)!!.addView(tv((if ((rules)!!.isEmpty()) getString(R.string.rules_empty) else getString(R.string.rules_count, fmtNum(((rules)!!.size).toLong()))), 13, (P)!!.muted, false))
        // Union catch-all (split ports/CIDR/regexp beside scoped)
        // is shown here and blocked at add time, not only at
        // connect time (v2.43 validateAll in UI).
        if (!((Routing.validateAll(rules))!!.isEmpty())) {
            (c)!!.addView(tv(getString(R.string.rules_catchall), 13, (P)!!.red, true))
        }
        var i____loop363: Int = 0
        __loop363@ while ((i____loop363 < (rules)!!.size)) {
            val idx: Int = i____loop363
            var r: Routing.Rule? = (rules)!!.`get`(i____loop363)
            if (r == null) { i____loop363++; continue@__loop363 }
            // Full rule row (audit #21): lock, name, every
            // matcher, outboundTag; locked rules are not
            // editable/deletable/movable in the UI.
            var rowBox: LinearLayout? = LinearLayout(this)
            (rowBox)!!.setOrientation(LinearLayout.VERTICAL)
            (rowBox)!!.setPadding(0, dp(4), 0, dp(4))
            var label: TextView? = tv(Routing.ruleSummary(r), 12,
                (if ((r)!!.enabled) (P)!!.text else (P)!!.muted),
                false)
            (label)!!.setMaxLines(3)
            (label)!!.setEllipsize(
                android.text.TextUtils.TruncateAt.END)
            (label)!!.setAlpha((if ((r)!!.enabled) 1f else 0.45f))
            (rowBox)!!.addView(label)
            var row: LinearLayout? = LinearLayout(this)
            (row)!!.setOrientation(LinearLayout.HORIZONTAL)
            (row)!!.setGravity(Gravity.CENTER_VERTICAL)
            if (!((r)!!.locked)) {
                (row)!!.addView(dragHandle("rule", (r)!!.id))
            }
            var ruleSwitch4 = Switch(this)
            (ruleSwitch4).setChecked((r)!!.enabled)
            (ruleSwitch4).setEnabled(!((r)!!.locked))
            tintSwitch(ruleSwitch4)
            (ruleSwitch4).setOnCheckedChangeListener({ b, checked ->
                var cur4: MutableList<Routing.Rule?>? = (store)!!.loadRules()
                var target4 = (cur4)!!.firstOrNull {
                    it != null && !it.locked
                        && ((it.id ?: "").equals(r!!.id)
                            && !(it.id ?: "").isEmpty())
                }
                if (target4 != null) {
                    target4.enabled = checked
                    if (!((store)!!.saveRules(cur4))) toastSaveFailed()
                    reconnectAfterSettings()
                }
                buildShell()
            })
            (row)!!.addView(ruleSwitch4)
            if (!((r)!!.locked)) {
                var editB: Button? = compactBtn(btn(
                    getString(R.string.profile_edit),
                    (P)!!.surface2, (P)!!.primaryLight), 12)
                (editB)!!.setOnClickListener({ v ->
                    showRuleEditor(r) })
                (row)!!.addView(editB, LinearLayout.LayoutParams(0,
                    LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
                var upB: Button? = compactBtn(btn("\u2191",
                    (P)!!.surface2, (P)!!.teal), 12)
                (upB)!!.setContentDescription(getString(R.string.hc_009))
                (upB)!!.setOnClickListener({ v ->
                    moveRuleBy(r, -1) })
                (row)!!.addView(upB, LinearLayout.LayoutParams(0,
                    LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
                var downB: Button? = compactBtn(btn("\u2193",
                    (P)!!.surface2, (P)!!.teal), 12)
                (downB)!!.setContentDescription(getString(R.string.hc_010))
                (downB)!!.setOnClickListener({ v ->
                    moveRuleBy(r, 1) })
                (row)!!.addView(downB, LinearLayout.LayoutParams(0,
                    LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
                var del: Button? = compactBtn(btn(
                    getString(R.string.delete), (P)!!.surface2,
                    (P)!!.red), 12)
                (del)!!.setOnClickListener({ v -> run __lam364@{
                    var cur: MutableList<Routing.Rule?>? =
                        (store)!!.loadRules()
                    (cur)!!.removeAll {
                        it != null && !it.locked
                            && (it.id ?: "").equals(r!!.id)
                            && !(it.id ?: "").isEmpty()
                    }
                    if (!((store)!!.saveRules(cur))) {
                        toastSaveFailed()
                        return@__lam364
                    }
                    reconnectAfterSettings()
                    buildShell()
                } })
                (row)!!.addView(del, LinearLayout.LayoutParams(0,
                    LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
            }
            (rowBox)!!.addView(row)
            installDropTarget(rowBox, "rule", (r)!!.id,
                object : java.util.function.Consumer<String?> {
                    override fun accept(draggedId: String?) {
                        moveRuleToTarget(draggedId, (r)!!.id)
                    }
                }, (r)!!.locked)
            (c)!!.addView(rowBox)
            i____loop363++
        }
        var addRule: Button? = btn(getString(R.string.hc_055), (P)!!.surface2, (P)!!.primaryLight)
        (addRule)!!.setOnClickListener({ v -> showRuleEditor(null) })
        (c)!!.addView(addRule)
        var add: Button? = btn(getString(R.string.rules_add_domain), (P)!!.surface2, (P)!!.primaryLight)
        (add)!!.setOnClickListener({ v -> promptText(R.string.rules_add_domain, R.string.rules_domain_hint, "", false, object : java.util.function.Consumer<String?> { override fun accept(domain: String?) { run __lam365@{
            var dom: String? = Routing.siteDomain(domain)
            if ((dom == null) || (dom)!!.isEmpty()) {
                toast(getString(R.string.site_invalid))
                return@__lam365
            }
            optionSheet(dom, arrayOf(getString(R.string.rules_to_proxy), getString(R.string.rules_to_direct), getString(R.string.rules_to_block)), -(1), object : java.util.function.IntConsumer { override fun accept(w: Int) { run __lam366@{
                var action: String? = (if ((w == 0)) Routing.ACTION_PROXY else (if ((w == 1)) Routing.ACTION_DIRECT else Routing.ACTION_BLOCK))
                var r: Routing.Rule? = Routing.Rule(dom, action)
                ((r)!!.domains)!!.add(("domain:" + dom))
                var err: String? = Routing.validate(r)
                if (((err != null) && !((err)!!.isEmpty()))) {
                    toast(getString(R.string.site_invalid))
                    return@__lam366
                }
                var cur: MutableList<Routing.Rule?>? = (store)!!.loadRules()
                var conflict4: String = Routing.ruleConflict(cur, r)
                if (conflict4.isNotEmpty()) {
                    toast(getString(if (conflict4 == "duplicate")
                        R.string.rule_duplicate
                        else R.string.rule_shadowed))
                    return@__lam366
                }
                (cur)!!.add(r)
                if (!((Routing.validateAll(cur))!!.isEmpty())) {
                    toast(getString(R.string.rules_catchall))
                    return@__lam366
                }
                if (!((store)!!.saveRules(cur))) {
                    toastSaveFailed()
                    return@__lam366
                }
                reconnectAfterSettings()
                toast(getString(R.string.rules_added))
                buildShell()
            } } })
        } } }) })
        (c)!!.addView(add)
        // Reaudit 71: export is copy/share, not a dead Save.
        var presetExport: Button? = btn(getString(R.string.preset_export), (P)!!.surface2, (P)!!.primaryLight)
        (presetExport)!!.setOnClickListener({ v ->
            var presetJson: String =
                Routing.exportPreset((store)!!.loadRules())
            var boxPreset: LinearLayout? = LinearLayout(this)
            (boxPreset)!!.setOrientation(LinearLayout.VERTICAL)
            var presetText: TextView? = tv(presetJson, 12,
                (P)!!.muted, false)
            (presetText)!!.setTextIsSelectable(true)
            (presetText)!!.setMaxLines(8)
            (presetText)!!.setEllipsize(
                android.text.TextUtils.TruncateAt.END)
            (boxPreset)!!.addView(presetText)
            var copyPreset: Button? = btn(
                getString(R.string.preset_copy),
                (P)!!.primary, (P)!!.onPrimary)
            (copyPreset)!!.setOnClickListener({ v2 ->
                copy(presetJson) })
            (boxPreset)!!.addView(copyPreset)
            var sharePreset: Button? = btn(
                getString(R.string.share_link),
                (P)!!.surface2, (P)!!.primaryLight)
            (sharePreset)!!.setOnClickListener({ v2 ->
                shareText(getString(R.string.preset_export),
                    presetJson) })
            (boxPreset)!!.addView(sharePreset)
            sheet(getString(R.string.preset_export),
                boxPreset, null, false)
        })
        (c)!!.addView(presetExport)
        var presetImport: Button? = btn(getString(R.string.preset_import), (P)!!.surface2, (P)!!.primaryLight)
        (presetImport)!!.setOnClickListener({ v -> promptTextHint(R.string.preset_import, getString(R.string.preset_json_hint), "", false, object : java.util.function.Consumer<String?> { override fun accept(t: String?) { run __lamPresetIn@{
            // Reaudit 31: preview + explicit confirm before
            // unlocked rules are replaced; nothing saves here.
            var existingPreset = (store)!!.loadRules()
            var res304 = Routing.importPreset(t ?: "",
                existingPreset)
            if (res304.imported <= 0) {
                toast(getString(R.string.site_invalid))
                return@__lamPresetIn
            }
            var countsPreset: IntArray =
                Routing.presetReplaceCounts(existingPreset)
            confirmSheet(getString(R.string.preset_import),
                getString(R.string.preset_import_preview,
                    fmtNum(res304.imported.toLong()),
                    fmtNum(res304.dropped.toLong()),
                    fmtNum(countsPreset[0].toLong()),
                    fmtNum(countsPreset[1].toLong())),
                getString(R.string.preset_import),
                object : Runnable { override fun run() {
                    if (!((Routing.validateAll(res304.rules))!!.isEmpty())) {
                        toast(getString(R.string.rules_catchall))
                        return
                    }
                    if (!((store)!!.saveRules(res304.rules))) {
                        toastSaveFailed()
                        return
                    }
                    reconnectAfterSettings()
                    toast(getString(R.string.rules_added)
                        + " (" + res304.imported + "/"
                        + res304.dropped + ")")
                    buildShell()
                } })
        } } }) })
        (c)!!.addView(presetImport)
        if (!((rules)!!.isEmpty())) {
            var clear: Button? = btn(getString(R.string.rules_clear), (P)!!.surface2, (P)!!.red)
            (clear)!!.setOnClickListener({ v -> run __lam367@{
                confirmSheet(getString(R.string.rules_clear),
                    getString(R.string.rules_count, fmtNum(((rules)!!.size).toLong())),
                    getString(R.string.delete), object : Runnable {
                        override fun run() {
                            var keepLocked: MutableList<Routing.Rule?> =
                                ArrayList()
                            for (lr in (store)!!.loadRules()!!) {
                                if (lr != null && (lr)!!.locked) {
                                    keepLocked.add(lr)
                                }
                            }
                            if (!((store)!!.saveRules(keepLocked))) {
                                toastSaveFailed()
                                return
                            }
                            reconnectAfterSettings()
                            toast(getString(R.string.rules_cleared))
                            buildShell()
                        }
                    })
            } })
            (c)!!.addView(clear)
        }
        return c
    }
    /** Per-app proxy: enable + mode (only selected / bypass selected)
         *  + app checkboxes. Apps are listed with
         *  getInstalledApplications under QUERY_ALL_PACKAGES (every
         *  installed app, not only launcher-visible ones); Play
         *  distribution needs a Permissions Declaration for it (see
         *  docs/PLAY-RELEASE.md). Selection
         *  persists in the existing Routing.PerApp store format and is
         *  applied by the service on the next connection. */
    /** +18 block toggle in the Apps tab (owner): one key
         *  (blockAdult), same toggle also in Settings > Routing. */
    internal open fun adultBlockCard(): View? {
        var c: LinearLayout? = card()
        (c)!!.addView(toggle(getString(R.string.block_adult), "blockAdult", false))
        (c)!!.addView(explainRes(R.string.hc_056))
        (c)!!.addView(toggle(getString(R.string.iran_bypass), "iranBypass", true))
        (c)!!.addView(explainRes(R.string.hc_057))
        (c)!!.addView(toggle(getString(R.string.block_ads), "blockAds", false))
        (c)!!.addView(explainRes(R.string.hc_058))
        return c
    }
    // ---------- Per-app tab: apps (installed/system, icons) + sites ----------
    /** Replace per-app selection, reconnect live session. */
    internal open fun applyPerAppPackages(
            pkgs: MutableList<String?>?) {
        var cur: Routing.PerApp? = (store)!!.loadPerApp()
        ((cur)!!.packages)!!.clear()
        for (pkg in (pkgs ?: ArrayList())) {
            if (Routing.isValidPackageName(pkg)
                    && !((cur)!!.packages)!!.contains(pkg)) {
                ((cur)!!.packages)!!.add(pkg)
            }
        }
        if (!((store)!!.savePerApp(cur))) {
            toastSaveFailed()
            return
        }
        reconnectAfterSettings()
        buildShell()
    }
    internal open fun showPerApp() {
        pageHeader(R.string.perapp_title)
        // Item 6: per-app first, then sites, then routing block.
        (content)!!.addView(perAppCard())
        (content)!!.addView(siteLinksCard())
        (content)!!.addView(adultBlockCard())
        var perApp: Routing.PerApp? = (store)!!.loadPerApp()
        if ((Routing.PER_APP_OFF)!!.equals((perApp)!!.mode)) {
            return
        }
        var c: LinearLayout? = card()
        var search: EditText? = styledInput(EditText(this))
        (search)!!.setHint(R.string.perapp_search_hint)
        (c)!!.addView(search)
        var count: TextView? = tv(getString(R.string.perapp_selected_count, fmtNum((((perApp)!!.packages)!!.size).toLong())), 13, (P)!!.teal, false)
        (c)!!.addView(count)
        var installedBox: LinearLayout? = aeCollapsible(c, getString(R.string.perapp_installed), true)
        var systemBox: LinearLayout? = aeCollapsible(c, getString(R.string.perapp_system), false)
        (content)!!.addView(c)
        open class AppRow {
            // Load every installed app off-thread
            // (getInstalledApplications under QUERY_ALL_PACKAGES),
            // split installed vs system,
            // show the real icon of each app.
            internal @JvmField var label: String? = null
            internal @JvmField var pkg: String? = null
            internal @JvmField var system: Boolean = false
            internal @JvmField var icon: android.graphics.drawable.Drawable? = null
        }
        var apps: MutableList<AppRow?>? = ArrayList<AppRow?>()
        var perAppIconCache: MutableMap<String?,
            android.graphics.drawable.Drawable?> =
            java.util.Collections.synchronizedMap(
                HashMap<String?,
                    android.graphics.drawable.Drawable?>())
        // Per-app menu (audit #15): all / invert / auto /
        // import / export via clipboard.
        var perAppMenu: LinearLayout? = LinearLayout(this)
        (perAppMenu)!!.setOrientation(LinearLayout.HORIZONTAL)
        // Table 24: All/Invert/Auto stay disabled until the
        // background app load finishes; tapping them early
        // applied an empty selection and wiped the current
        // one. Import/Export do not need the loaded list.
        var perAppLoadGated: MutableList<Button> = ArrayList()
        var perAppLoaded24: BooleanArray = booleanArrayOf(false)
        fun perAppMenuBtn(label: String?,
                action: Runnable,
                gated: Boolean = false): Button {
            var b: Button? = compactBtn(btn(label,
                (P)!!.surface2, (P)!!.primaryLight), 12)
            if (gated) {
                perAppLoadGated.add(b!!)
                (b)!!.setEnabled(false)
                (b)!!.setAlpha(0.5f)
            }
            (b)!!.setOnClickListener({ v ->
                if (!gated || perAppLoaded24[0]) action.run()
            })
            (perAppMenu)!!.addView(b, LinearLayout.LayoutParams(0,
                LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
            return b!!
        }
        perAppMenuBtn(getString(R.string.hc_059), Runnable {
            var all: MutableList<String?> = ArrayList()
            for (a in (apps)!!) {
                if (a != null) all.add((a)!!.pkg)
            }
            applyPerAppPackages(all)
        }, true)
        perAppMenuBtn(getString(R.string.hc_060), Runnable {
            var known: MutableList<String?> = ArrayList()
            for (a in (apps)!!) {
                if (a != null) known.add((a)!!.pkg)
            }
            applyPerAppPackages(Routing.invertPackages(known,
                ((store)!!.loadPerApp())!!.packages))
        }, true)
        perAppMenuBtn(getString(R.string.hc_061), Runnable {
            var auto: MutableList<String?> = ArrayList()
            for (a in (apps)!!) {
                if (a != null && Routing.isProxyAppName(
                        (a)!!.pkg, (a)!!.label)) {
                    auto.add((a)!!.pkg)
                }
            }
            applyPerAppPackages(auto)
        }, true)
        perAppMenuBtn(getString(R.string.hc_062), Runnable {
            var cm: android.content.ClipboardManager? =
                getSystemService(
                    android.content.ClipboardManager::class.java)
            var clip: android.content.ClipData? =
                (cm)?.primaryClip
            var text: String = if (clip != null
                    && (clip)!!.itemCount > 0) {
                ((clip)!!.getItemAt(0)
                    .coerceToText(this@MainActivity)
                    ?: "").toString()
            } else ""
            var pkgs: MutableList<String?> =
                Routing.parsePackageList(text)
            if (pkgs.isEmpty()) {
                toast(getString(R.string.clipboard_empty))
            } else {
                applyPerAppPackages(pkgs)
            }
        })
        perAppMenuBtn(getString(R.string.hc_063), Runnable {
            var text: String = Routing.exportPackageList(
                ((store)!!.loadPerApp())!!.packages)
            if (text.isEmpty()) {
                toast(getString(R.string.clipboard_empty))
            } else if (copy(text)) {
                toast(getString(R.string.copied))
            }
        })
        (c)!!.addView(perAppMenu, 2)
        var renderRef: Array<Runnable?>? = arrayOfNulls<Runnable>(1)
        (renderRef)!![0] = object : Runnable { override fun run() { run __lam368@{
            (installedBox)!!.removeAllViews()
            (systemBox)!!.removeAllViews()
            var q: String = ((((search)!!.getText())!!.toString())!!.trim { it <= ' ' })!!.lowercase(java.util.Locale.ROOT)
            var cur: Routing.PerApp? = (store)!!.loadPerApp()
            var shownI: Int = 0
            var shownS: Int = 0
            var hiddenCap4: Int = 0
            // Selected packages with no launcher row stay
            // visible and removable (batch4-21).
            var knownPkgs4 = (apps)!!.map { it!!.pkg }.toSet()
            for (pkg4 in ((cur)!!.packages)!!) {
                if (pkg4 == null || knownPkgs4.contains(pkg4)) continue
                var missRow = LinearLayout(this@MainActivity)
                (missRow).setOrientation(LinearLayout.HORIZONTAL)
                (missRow).setGravity(Gravity.CENTER_VERTICAL)
                (missRow).addView(tv(pkg4, 13, (P)!!.amber, false),
                    LinearLayout.LayoutParams(0,
                        LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
                var missCb = CheckBox(this@MainActivity)
                (missCb).setChecked(true)
                (missCb).setOnCheckedChangeListener({ b, checked ->
                    if (!checked) {
                        var now4: Routing.PerApp? = (store)!!.loadPerApp()
                        ((now4)!!.packages)!!.remove(pkg4)
                        if (!((store)!!.savePerApp(now4))) toastSaveFailed()
                        reconnectAfterSettings()
                        buildShell()
                    }
                })
                (missRow).addView(missCb)
                (installedBox)!!.addView(missRow)
            }
            __loop369@ for (a in (apps)!!) {
                if (((!((q)!!.isEmpty()) && !((((a)!!.label)!!.lowercase(java.util.Locale.ROOT))!!.contains((q)!!))) && !((((a)!!.pkg)!!.lowercase(java.util.Locale.ROOT))!!.contains((q)!!)))) {
                    continue@__loop369
                }
                if ((if ((a)!!.system) (shownS >= 150) else (shownI >= 150))) {
                    hiddenCap4++
                    continue@__loop369
                }
                if ((a)!!.system) {
                    shownS++
                } else {
                    shownI++
                }
                var row: LinearLayout? = LinearLayout(this@MainActivity)
                (row)!!.setOrientation(LinearLayout.HORIZONTAL)
                (row)!!.setGravity(Gravity.CENTER_VERTICAL)
                (row)!!.setPadding(dp(4), dp(6), dp(4), dp(6))
                var iv: ImageView? = ImageView(this@MainActivity)
                // Table 24: icons load off the UI thread into
                // a package-keyed cache; rendering up to 300
                // rows never blocks on PackageManager.
                (iv)!!.setTag((a)!!.pkg)
                var cachedIcon = perAppIconCache[(a)!!.pkg]
                    ?: (a)!!.icon
                if (cachedIcon != null) {
                    (iv)!!.setImageDrawable(cachedIcon)
                } else {
                    val iconPkg: String? = (a)!!.pkg
                    val iconRow = a
                    Thread({
                        var loaded: android.graphics.drawable
                            .Drawable? = null
                        try {
                            loaded = (getPackageManager())!!
                                .getApplicationIcon(iconPkg!!)
                        } catch (ignored: Exception) {
                        }
                        if (loaded != null) {
                            perAppIconCache[iconPkg] = loaded
                            (iconRow)!!.icon = loaded
                            (handler)!!.post({
                                if ((iconPkg ?: "").equals(
                                        (iv)!!.getTag())) {
                                    (iv)!!.setImageDrawable(
                                        loaded)
                                }
                            })
                        }
                    }).start()
                }
                (row)!!.addView(iv, LinearLayout.LayoutParams(dp(40), dp(40)))
                var texts: LinearLayout? = LinearLayout(this@MainActivity)
                (texts)!!.setOrientation(LinearLayout.VERTICAL)
                (texts)!!.setPadding(dp(10), 0, dp(6), 0)
                (texts)!!.addView(tv((a)!!.label, 15, (P)!!.text, false))
                (texts)!!.addView(tv((a)!!.pkg, 12, (P)!!.muted, false))
                (row)!!.addView(texts, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
                var cb: CheckBox? = CheckBox(this@MainActivity)
                (cb)!!.setChecked(((cur)!!.packages)!!.contains(((a)!!.pkg)!!))
                (cb)!!.setOnCheckedChangeListener({ b, isChecked -> run __lam370@{
                    var now: Routing.PerApp? = (store)!!.loadPerApp()
                    if (isChecked) {
                        if (!(((now)!!.packages)!!.contains(((a)!!.pkg)!!))) {
                            ((now)!!.packages)!!.add((a)!!.pkg)
                        }
                    } else {
                        ((now)!!.packages)!!.remove((a)!!.pkg)
                    }
                    if (!((store)!!.savePerApp(now))) {
                        toastSaveFailed()
                        buildShell()
                        return@__lam370
                    }
                    (count)!!.setText(getString(R.string.perapp_selected_count, fmtNum((((now)!!.packages)!!.size).toLong())))
                    reconnectAfterSettings()
                } })
                (row)!!.addView(cb)
                (row)!!.setOnClickListener({ v -> (cb)!!.setChecked(!((cb)!!.isChecked())) })
                (((if ((a)!!.system) systemBox else installedBox)))!!.addView(row)
            }
            if (hiddenCap4 > 0) {
                (installedBox)!!.addView(tv(getString(
                    R.string.perapp_hidden_more,
                    fmtNum(hiddenCap4.toLong())),
                    12, (P)!!.amber, false))
            }
        } } }
        Thread({ run __lam371@{
            var pm: android.content.pm.PackageManager? = getPackageManager()
            var found: MutableMap<String?, AppRow?>? = java.util.TreeMap<String?, AppRow?>()
            // QUERY_ALL_PACKAGES: every installed app, not only
            // launcher-visible ones (reference parity).
            __loop372@ for (info in (pm)!!.getInstalledApplications(0)) {
                var pkg: String? = (info)!!.packageName
                if (((pkg)!!.equals(getPackageName()))) {
                    continue@__loop372
                }
                var a: AppRow? = AppRow()
                var label: CharSequence? = (info)!!.loadLabel(pm)
                (a)!!.label = (if ((label == null)) pkg else (label)!!.toString())
                (a)!!.pkg = pkg
                (a)!!.system = (((info)!!.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM) != 0)
                // batch8-perf15: app icons load lazily at row
                // render, not for every installed app upfront.
                (found)!!.put(((java.lang.String.valueOf(((a)!!.label)!!.lowercase(java.util.Locale.ROOT)) + "|") + pkg), a)
            }
            (handler)!!.post(({ run __lam373@{
                if ((!(alive()) || (tab != 2))) {
                    return@__lam373
                }
                (apps)!!.addAll(((found)!!.values)!!)
                perAppLoaded24[0] = true
                for (gb in perAppLoadGated) {
                    gb.setEnabled(true); gb.setAlpha(1f)
                }
                // One load, not deep-copy per comparison (v2.81).
                var perAppPkgs: MutableSet<String?>? = java.util.HashSet<String?>(((store)!!.loadPerApp())!!.packages)
                (apps)!!.sortWith({ x, y -> java.lang.Boolean.compare((perAppPkgs)!!.contains(((y)!!.pkg)!!), (perAppPkgs)!!.contains(((x)!!.pkg)!!)) })
                ((renderRef)!![0])!!.run()
            } })!!)
        } }).start()
        (search)!!.addTextChangedListener(object : android.text.TextWatcher {
        override fun beforeTextChanged(s2: CharSequence,  a2: Int,  b2: Int,  c2: Int) {
        }
        override fun onTextChanged(s2: CharSequence,  a2: Int,  b2: Int,  c2: Int) {
            (handler)!!.removeCallbacks(((renderRef)!![0])!!)
            (handler)!!.postDelayed(((renderRef)!![0])!!, 200)
        }
        override fun afterTextChanged(s2: android.text.Editable) {
        }
        })
    }
    /** Site links: add a website/domain rule (proxy/direct/block),
         *  stored as a real routing rule applied on connect. */
    internal open fun siteLinksCard(): LinearLayout? {
        var c: LinearLayout? = card()
        (c)!!.addView(tv(getString(R.string.site_title), 17, (P)!!.text, true))
        (c)!!.addView(tv(getString(R.string.site_desc), 13, (P)!!.muted, false))
        var input: EditText? = styledInput(EditText(this))
        (input)!!.setHint(R.string.site_hint)
        (input)!!.setTextDirection(View.TEXT_DIRECTION_LTR)
        (c)!!.addView(input)
        var actions: Array<String?>? = arrayOf((Routing.ACTION_PROXY)!!, (Routing.ACTION_DIRECT)!!, (Routing.ACTION_BLOCK)!!)
        var actionLabels: Array<String?>? = arrayOf(getString(R.string.site_action_proxy), getString(R.string.site_action_direct), getString(R.string.site_action_block))
        val picked: IntArray? = intArrayOf(0)
        var chips: LinearLayout? = LinearLayout(this)
        (chips)!!.setOrientation(LinearLayout.HORIZONTAL)
        var chipBtns: Array<Button?>? = arrayOfNulls<Button>(3)
        var i____loop374: Int = 0
        __loop374@ while ((i____loop374 < 3)) {
            val idx: Int = i____loop374
            (chipBtns)!![i____loop374] = compactBtn(btn((actionLabels)!![i____loop374], (if ((i____loop374 == 0)) (P)!!.primary else (P)!!.surface2), (if ((i____loop374 == 0)) (P)!!.onPrimary else (P)!!.primaryLight)), 13)
            ((chipBtns)!![i____loop374])!!.setOnClickListener({ v -> run __lam375@{
                (picked)!![0] = idx
                var j____loop376: Int = 0
                __loop376@ while ((j____loop376 < 3)) {
                    ((chipBtns)!![j____loop376])!!.setBackground(rounded((if ((j____loop376 == idx)) (P)!!.primary else (P)!!.surface2), (P)!!.border, 14))
                    ((chipBtns)!![j____loop376])!!.setTextColor((if ((j____loop376 == idx)) (P)!!.onPrimary else (P)!!.primaryLight))
                    j____loop376++
                }
            } })
            var lp: LinearLayout.LayoutParams? = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            (lp)!!.setMargins(dp(3), dp(6), dp(3), dp(6))
            (chips)!!.addView((chipBtns)!![i____loop374], lp)
            i____loop374++
        }
        (c)!!.addView(chips)
        var add: Button? = btn(getString(R.string.site_add), (P)!!.primary, (P)!!.onPrimary)
        (add)!!.setOnClickListener({ v -> run __lam377@{
            var domain: String? = Routing.siteDomain(((input)!!.getText())!!.toString())
            if ((domain == null)) {
                toast(getString(R.string.site_invalid))
                return@__lam377
            }
            var rules: MutableList<Routing.Rule?>? = (store)!!.loadRules()
            var r: Routing.Rule? = Routing.Rule(domain, (actions)!![(picked)!![0]])
            ((r)!!.domains)!!.add(("domain:" + domain))
            if (Routing.ruleConflict(rules, r).isNotEmpty()) {
                toast(getString(R.string.hc_064))
                return@__lam377
            }
            (rules)!!.add(r)
            if (!((Routing.validateAll(rules))!!.isEmpty())) {
                toast(getString(R.string.rules_catchall))
                return@__lam377
            }
            if (!((store)!!.saveRules(rules))) {
                toastSaveFailed()
                buildShell()
                return@__lam377
            }
            reconnectAfterSettings()
            toast(getString(R.string.site_added))
            buildShell()
        } })
        (c)!!.addView(add)
        var rules: MutableList<Routing.Rule?>? = (store)!!.loadRules()
        var any: Boolean = false
        __loop378@ for (r in (rules)!!) {
            if (((r)!!.domains)!!.isEmpty()) {
                continue@__loop378
            }
            any = true
            var row: LinearLayout? = LinearLayout(this)
            (row)!!.setOrientation(LinearLayout.HORIZONTAL)
            (row)!!.setGravity(Gravity.CENTER_VERTICAL)
            var act: String? = (if ((Routing.ACTION_DIRECT)!!.equals((r)!!.action)) getString(R.string.site_action_direct) else (if ((Routing.ACTION_BLOCK)!!.equals((r)!!.action)) getString(R.string.site_action_block) else getString(R.string.site_action_proxy)))
            var t: TextView? = tv((((r)!!.name + "  ·  ") + act), 14, (P)!!.text, false)
            (row)!!.addView(t, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
            var del: Button? = compactBtn(btn(getString(R.string.site_delete), (P)!!.surface2, (P)!!.red), 13)
            (del)!!.setOnClickListener({ v -> run __lam379@{
                var now: MutableList<Routing.Rule?>? = (store)!!.loadRules()
                (now)!!.removeIf({ x -> ((x)!!.id)!!.equals((r)!!.id) })
                if (!((store)!!.saveRules(now))) {
                    toastSaveFailed()
                } else {
                    reconnectAfterSettings()
                }
                buildShell()
            } })
            (row)!!.addView(del)
            (c)!!.addView(row)
        }
        if (!(any)) {
            (c)!!.addView(tv(getString(R.string.site_empty), 13, (P)!!.muted, false))
        }
        return c
    }
    internal open fun perAppCard(): LinearLayout? {
        var c: LinearLayout? = card()
        // Item 6: page header already titles this tab.
        if ((store)!!.getBool("proxyOnly", false)) {
            (c)!!.addView(tv(getString(R.string.perapp_proxy_only), 13, (P)!!.amber, false))
        }
        var perApp: Routing.PerApp? = (store)!!.loadPerApp()
        var enabled: Boolean = !((Routing.PER_APP_OFF)!!.equals((perApp)!!.mode))
        var row: LinearLayout? = LinearLayout(this)
        (row)!!.setOrientation(LinearLayout.HORIZONTAL)
        (row)!!.setGravity(Gravity.CENTER_VERTICAL)
        var label: TextView? = tv(getString(R.string.perapp_enable), 15, (P)!!.text, false)
        (row)!!.addView(label, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        var sw: Switch? = Switch(this)
        (sw)!!.setChecked(enabled)
        tintSwitch(sw)
        (sw)!!.setOnCheckedChangeListener({ b, checked -> run __lam380@{
            var cur: Routing.PerApp? = (store)!!.loadPerApp()
            // Re-enable restores the previous mode (allow/bypass),
            // it does not silently flip bypass to allow-only.
            if (checked) {
                (cur)!!.enable()
            } else {
                (cur)!!.setMode(Routing.PER_APP_OFF)
            }
            if (!((store)!!.savePerApp(cur))) {
                toastSaveFailed()
            }
            reconnectAfterSettings()
            buildShell()
        } })
        (row)!!.addView(sw)
        (c)!!.addView(row)
        if (!(enabled)) {
            return c
        }
        (c)!!.addView(prefOption(getString(R.string.perapp_mode_allow), (Routing.PER_APP_ALLOW)!!.equals((perApp)!!.mode), object : Runnable { override fun run() { run __lam381@{
            var cur: Routing.PerApp? = (store)!!.loadPerApp()
            (cur)!!.setMode(Routing.PER_APP_ALLOW)
            if (!((store)!!.savePerApp(cur))) {
                toastSaveFailed()
            }
            reconnectAfterSettings()
            buildShell()
        } } }))
        (c)!!.addView(prefOption(getString(R.string.perapp_mode_bypass), (Routing.PER_APP_DISALLOW)!!.equals((perApp)!!.mode), object : Runnable { override fun run() { run __lam382@{
            var cur: Routing.PerApp? = (store)!!.loadPerApp()
            (cur)!!.setMode(Routing.PER_APP_DISALLOW)
            if (!((store)!!.savePerApp(cur))) {
                toastSaveFailed()
            }
            reconnectAfterSettings()
            buildShell()
        } } }))
        // Item 6: selected count lives once, in the list card.
        if ((Routing.PER_APP_ALLOW)!!.equals((perApp)!!.mode)
            && ((perApp)!!.packages)!!.isEmpty()) {
            (c)!!.addView(tv(getString(R.string.hc_065),
                13, (P)!!.amber, true))
        }
        return c
    }
    internal open fun showPerAppPicker() {
        var perApp: Routing.PerApp? = (store)!!.loadPerApp()
        var checked: MutableSet<String?>? = java.util.HashSet<String?>((perApp)!!.packages)
        var box: LinearLayout? = LinearLayout(this)
        (box)!!.setOrientation(LinearLayout.VERTICAL)
        (box)!!.setPadding(dp(16), dp(8), dp(16), dp(8))
        var search: EditText? = styledInput(EditText(this))
        (search)!!.setHint(R.string.perapp_search_hint)
        (box)!!.addView(search)
        var count: TextView? = tv(getString(R.string.perapp_selected_count, fmtNum(((checked)!!.size).toLong())), 13, (P)!!.teal, false)
        (box)!!.addView(count)
        var listBox: LinearLayout? = LinearLayout(this)
        (listBox)!!.setOrientation(LinearLayout.VERTICAL)
        (box)!!.addView(listBox)
        // App query + label loading off the main thread (no jank);
        // render capped, selected apps first.
        var apps: MutableMap<String?, String?>? = java.util.TreeMap<String?, String?>()
        var renderRef: Array<Runnable?>? = arrayOfNulls<Runnable>(1)
        (renderRef)!![0] = object : Runnable { override fun run() { run __lam383@{
            (listBox)!!.removeAllViews()
            var q: String = ((((search)!!.getText())!!.toString())!!.trim { it <= ' ' })!!.lowercase(java.util.Locale.ROOT)
            var rows: MutableList<MutableMap.MutableEntry<String?, String?>?>? = ArrayList<MutableMap.MutableEntry<String?, String?>?>((apps)!!.entries)
            (rows)!!.sortWith({ a, b -> java.lang.Boolean.compare((checked)!!.contains(((b)!!.key)!!), (checked)!!.contains(((a)!!.key)!!)) })
            var shown: Int = 0
            __loop384@ for (e in (rows)!!) {
                if ((shown >= 120)) {
                    break@__loop384
                }
                if (((!((q)!!.isEmpty()) && !((((e)!!.key)!!.lowercase(java.util.Locale.ROOT))!!.contains((q)!!))) && !((((e)!!.value)!!.lowercase(java.util.Locale.ROOT))!!.contains((q)!!)))) {
                    continue@__loop384
                }
                shown++
                var cb: CheckBox? = CheckBox(this@MainActivity)
                (cb)!!.setText(((java.lang.String.valueOf((e)!!.value) + "\n") + (e)!!.key))
                (cb)!!.setTextColor((P)!!.text)
                (cb)!!.setTypeface(font(false))
                (cb)!!.setPadding(dp(8), dp(8), dp(8), dp(8))
                (cb)!!.setChecked((checked)!!.contains(((e)!!.key)!!))
                (cb)!!.setOnCheckedChangeListener({ b, isChecked -> run __lam385@{
                    if (isChecked) {
                        (checked)!!.add((e)!!.key)
                    } else {
                        (checked)!!.remove((e)!!.key)
                    }
                    (count)!!.setText(getString(R.string.perapp_selected_count, fmtNum(((checked)!!.size).toLong())))
                } })
                (listBox)!!.addView(cb)
            }
        } } }
        Thread({ run __lam386@{
            var pm: android.content.pm.PackageManager? = getPackageManager()
            var found: MutableMap<String?, String?>? = java.util.TreeMap<String?, String?>()
            __loop387@ for (info in (pm)!!.getInstalledApplications(0)) {
                var pkg: String? = (info)!!.packageName
                if ((pkg)!!.equals(getPackageName())) {
                    continue@__loop387
                }
                var label: CharSequence? = (info)!!.loadLabel(pm)
                // Table 24: keyed by package, never label;
                // same-label apps stay individually selectable.
                (found)!!.put(pkg,
                    (if ((label == null)) pkg else (label)!!.toString()))
            }
            (handler)!!.post(({ run __lam388@{
                if (!(alive())) {
                    return@__lam388
                }
                (apps)!!.putAll((found)!!)
                ((renderRef)!![0])!!.run()
            } })!!)
        } }).start()
        (search)!!.addTextChangedListener(object : android.text.TextWatcher {
        override fun beforeTextChanged(s2: CharSequence,  a2: Int,  b2: Int,  c2: Int) {
        }
        override fun onTextChanged(s2: CharSequence,  a2: Int,  b2: Int,  c2: Int) {
            (handler)!!.removeCallbacks(((renderRef)!![0])!!)
            (handler)!!.postDelayed(((renderRef)!![0])!!, 200)
        }
        override fun afterTextChanged(s2: android.text.Editable) {
        }
        })
        sheet(getString(R.string.perapp_pick), box, { run __lam389@{
            var cur: Routing.PerApp? = (store)!!.loadPerApp()
            ((cur)!!.packages)!!.clear()
            ((cur)!!.packages)!!.addAll((checked)!!)
            if (!((store)!!.savePerApp(cur))) {
                toastSaveFailed()
            }
            reconnectAfterSettings()
            buildShell()
            return@__lam389 true
        } }, true)
    }
    internal open fun backupExportPrompts() {
        promptText(R.string.backup_export, R.string.backup_password_hint, "", true, object : java.util.function.Consumer<String?> { override fun accept(pass: String?) { promptText(R.string.backup_export, R.string.backup_password_hint, "", true, object : java.util.function.Consumer<String?> { override fun accept(pass2: String?) { run __lam390@{
            // Confirm password (v2.84): one typo must not
            // make the backup unrecoverable.
            if (!((pass)!!.equals(pass2))) {
                toast(getString(R.string.backup_failed, "password mismatch"))
                return@__lam390
            }
            // Duplicate-export guard (audit v2.54): set
            // only on confirm, so cancelling the password
            // sheet never wedges later exports; a second
            // confirm cannot race pendingBackupEnv.
            if (!((backupExportInFlight)!!.compareAndSet(false, true))) {
                toast(getString(R.string.fetching_sub))
                return@__lam390
            }
            Thread({ run __lam391@{
                try {
                    // Atomic snapshot (audit v3.02): one lock
                    // hold for data+settings+selected; a degraded
                    // recovery view exports via the rescue path
                    // instead of being refused or truncated.
                    var `data`: StoreData.Data? =
                        (store)!!.exportSnapshot()
                    if (`data` == null) {
                        throw Exception("store not exportable: " +
                            (store)!!.encryptionStatus())
                    }
                    if (StoreData.isEmptyBackup(`data`)) {
                        throw Exception("empty backup refused")
                    }
                    var payload: String? = StoreData.encodeChecked(`data`)
                    var env: String? = Backup.encrypt(pass, payload, (0).toLong())
                    // vc31100: envelope must decrypt back before any
                    // success path; credential headers + insecure
                    // HTTP opt-in are not transferred (disclosed).
                    if (!Backup.verifyExportRoundtrip(pass, env, payload))
                        throw Exception("backup envelope roundtrip failed")
                    if (!writePendingBackupEnv(env)) {
                        throw Exception("pending backup write failed")
                    }
                    (handler)!!.post(({ run __lam392@{
                        toast(getString(R.string.hc_066))
                        var i: Intent? = Intent(Intent.ACTION_CREATE_DOCUMENT)
                        (i)!!.setType("text/plain")
                        (i)!!.putExtra(Intent.EXTRA_TITLE,
                            "icyng-backup-" + java.text.SimpleDateFormat(
                                "yyyyMMdd-HHmm", java.util.Locale.US)
                                .format(java.util.Date()) + ".txt")
                        (i)!!.addCategory(Intent.CATEGORY_OPENABLE)
                        try {
                            startActivityForResult(i, 81)
                        } catch (e: Exception) {
                            // F7: clipboard fallback must not leak the
                            // pending envelope into a later export.
                            pendingBackupEnv = null
                            clearPendingBackupEnv()
                            (backupExportInFlight)!!.`set`(false)
                            if (copySensitive(env)) {
                                toast(getString(R.string.backup_exported))
                            } else {
                                toast(getString(R.string.backup_failed, java.lang.String.valueOf((e)!!.message)))
                            }
                        }
                    } })!!)
                } catch (e: Exception) {
                    clearPendingBackupEnv()
                    (backupExportInFlight)!!.`set`(false)
                    (handler)!!.post(({ toast(getString(R.string.backup_failed, java.lang.String.valueOf((e)!!.message))) })!!)
                }
            } }).start()
        } } }) } })
    }
    internal open fun backupCard(): LinearLayout? {
        var c: LinearLayout? = card()
        (c)!!.addView(tv(getString(R.string.backup_title), 17, (P)!!.text, true))
        (c)!!.addView(tv(storageStatusText(), 13, (P)!!.muted, false))
        if ((store)!!.hasHealthyRecoveryCopy305()) {
            var rec: Button? = btn(getString(R.string.hc_067),
                (P)!!.primary, (P)!!.onPrimary)
            (rec)!!.setOnClickListener({ v ->
                confirmSheet(getString(R.string.hc_068),
                    getString(R.string.hc_069),
                    getString(R.string.hc_070),
                    object : Runnable { override fun run() {
                        Thread({
                            var okRec: Boolean =
                                (store)!!.recoverHealthyCopy305()
                            (handler)!!.post({
                                if (okRec) {
                                    profiles = (store)!!.loadProfiles()
                                    toast(getString(R.string.hc_071))
                                } else {
                                    toastSaveFailed()
                                }
                                buildShell()
                            })
                        }).start()
                    } })
            })
            (c)!!.addView(rec)
        }
        var exp: Button? = btn(getString(R.string.backup_export), (P)!!.surface2, (P)!!.primaryLight)
        (exp)!!.setOnClickListener({ v -> run __lam390pre@{
            // Rescue export (qa v3.02 DATA): degraded recovery
            // view exports only after explicit confirmation it
            // may be incomplete, never as a complete backup.
            (store)!!.loadData()
            if (StoreData.isRescueExportStatus((store)!!.encryptionStatus())) {
                confirmSheet(getString(R.string.backup_export),
                    getString(R.string.hc_072),
                    getString(R.string.backup_export),
                    object : Runnable { override fun run() { backupExportPrompts() } })
            } else {
                backupExportPrompts()
            }
        } })
        (c)!!.addView(exp)
        var imp: Button? = btn(getString(R.string.backup_import), (P)!!.surface2, (P)!!.teal)
        (imp)!!.setOnClickListener({ v -> promptText304(R.string.backup_import, R.string.backup_paste_hint, "", true, Backup.MAX_ENVELOPE_CHARS, object : java.util.function.Consumer<String?> { override fun accept(text: String?) { promptText(R.string.backup_import, R.string.backup_password_hint, "", true, object : java.util.function.Consumer<String?> { override fun accept(pass: String?) { Thread({ run __lam393@{
            try {
                var payload: String? = Backup.decrypt(pass, (text)!!.trim { it <= ' ' }, System.currentTimeMillis())
                if (StoreData.isCorrupt(payload)) {
                    throw Exception("corrupt backup")
                }
                var incoming: StoreData.Data? = StoreData.decode(payload)
                StoreData.sanitizeBackupImport(incoming)
                if (StoreData.isEmptyBackup(incoming)) {
                    throw Exception("empty backup")
                }
                // Preview + explicit confirm
                // before ANY write.
                val incomingF: StoreData.Data? = incoming
                (handler)!!.post(({ confirmSheet(getString(R.string.backup_import), (getString(R.string.backup_note) + backupEnvelopeMeta(text)), getString(R.string.backup_import), object : Runnable { override fun run() { Thread({ run __lam394@{
                    try {
                        applyBackupImport(incomingF)
                    } catch (e: Exception) {
                        (handler)!!.post(({ toast(getString(R.string.backup_failed, java.lang.String.valueOf((e)!!.message))) })!!)
                    }
                } }).start() } }) })!!)
            } catch (e: Exception) {
                (handler)!!.post(({ toast(getString(R.string.backup_failed, java.lang.String.valueOf((e)!!.message))) })!!)
            }
        } }).start() } }) } }) })
        (c)!!.addView(imp)
        var impFile: Button? = btn(getString(R.string.backup_import_file), (P)!!.surface2, (P)!!.teal)
        (impFile)!!.setOnClickListener({ v -> run __lam395@{
            var i: Intent? = Intent(Intent.ACTION_OPEN_DOCUMENT)
            (i)!!.setType("*/*")
            (i)!!.addCategory(Intent.CATEGORY_OPENABLE)
            try {
                startActivityForResult(i, 82)
            } catch (e: Exception) {
                toast(getString(R.string.backup_failed, java.lang.String.valueOf((e)!!.message)))
            }
        } })
        (c)!!.addView(impFile)
        // WebDAV backup (feature hook): settings in encrypted
        // Store only, upload/download of the encrypted envelope.
        (c)!!.addView(tv(getString(R.string.webdav_backup_title), 15, (P)!!.text, true))
        var wdCfg: Button? = btn(getString(R.string.hc_073), (P)!!.surface2, (P)!!.primaryLight)
        (wdCfg)!!.setOnClickListener({ v -> webDavSettingsPrompts() })
        (c)!!.addView(wdCfg)
        var wdUp: Button? = btn(getString(R.string.hc_074), (P)!!.surface2, (P)!!.teal)
        (wdUp)!!.setOnClickListener({ v -> webDavUploadPrompt() })
        (c)!!.addView(wdUp)
        var wdDown: Button? = btn(getString(R.string.hc_075), (P)!!.surface2, (P)!!.teal)
        (wdDown)!!.setOnClickListener({ v -> webDavDownload() })
        (c)!!.addView(wdDown)
        return c
    }
    internal open fun webDavSettingsPrompts() {
        var cur: WebDav.Config? = WebDav.loadSettings(StoreSecretSettings(store!!))
        promptText(R.string.webdav_backup_title, R.string.webdav_server_url_hint,
            if (cur == null) "" else cur.baseUrl, false,
            object : java.util.function.Consumer<String?> { override fun accept(url: String?) {
                promptText(R.string.webdav_backup_title, R.string.webdav_username_hint,
                    if (cur == null) "" else cur.username, false,
                    object : java.util.function.Consumer<String?> { override fun accept(user: String?) {
                        var hasStoredPass: Boolean =
                            cur != null && cur.password.isNotEmpty()
                        promptTextHint(R.string.webdav_backup_title,
                            if (hasStoredPass) getString(R.string.hc_076)
                            else getString(R.string.webdav_password_hint),
                            "", true,
                            object : java.util.function.Consumer<String?> { override fun accept(pass: String?) {
                                var cfg: WebDav.Config? = WebDav.editedConfig(
                                    cur, url, user, pass)
                                if (WebDav.saveSettings(StoreSecretSettings(store!!), cfg!!)) {
                                    toast(getString(R.string.hc_077))
                                } else {
                                    toast(getString(R.string.backup_failed, "webdav settings"))
                                }
                            } })
                    } })
            } })
    }
    internal open fun webDavUploadPrompt() {
        var cfg: WebDav.Config? = WebDav.loadSettings(StoreSecretSettings(store!!))
        if (cfg == null) {
            toast(getString(R.string.hc_078))
            return
        }
        promptText(R.string.backup_export, R.string.backup_password_hint, "", true,
            object : java.util.function.Consumer<String?> { override fun accept(pass: String?) {
                Thread({
                    try {
                        var data: StoreData.Data? = (store)!!.exportSnapshot()
                        if (data == null || StoreData.isEmptyBackup(data)) {
                            throw Exception("empty backup refused")
                        }
                        WebDav.uploadBackup(WebDav.Client(cfg!!), data, pass ?: "")
                        (handler)!!.post({ toast(getString(R.string.backup_exported)) })
                    } catch (e: Throwable) {
                        (handler)!!.post({ toast(getString(R.string.backup_failed,
                            java.lang.String.valueOf((e)!!.message))) })
                    }
                }).start()
            } })
    }
    internal open fun webDavDownload() {
        var cfg: WebDav.Config? = WebDav.loadSettings(StoreSecretSettings(store!!))
        if (cfg == null) {
            toast(getString(R.string.hc_078))
            return
        }
        Thread({
            try {
                var env: String? = WebDav.downloadBackupEnvelope(WebDav.Client(cfg!!))
                (handler)!!.post({
                    promptText(R.string.backup_import, R.string.backup_password_hint, "", true,
                        object : java.util.function.Consumer<String?> { override fun accept(pass: String?) {
                            Thread({
                                try {
                                    var payload: String? = Backup.decrypt(pass, (env)!!.trim { it <= ' ' }, System.currentTimeMillis())
                                    if (StoreData.isCorrupt(payload)) throw Exception("corrupt backup")
                                    var incoming: StoreData.Data? = StoreData.decode(payload)
                                    StoreData.sanitizeBackupImport(incoming)
                                    if (StoreData.isEmptyBackup(incoming)) throw Exception("empty backup")
                                    val incomingF: StoreData.Data? = incoming
                                    (handler)!!.post({
                                        confirmSheet(getString(R.string.backup_import),
                                            getString(R.string.backup_note),
                                            getString(R.string.backup_import),
                                            object : Runnable { override fun run() {
                                                Thread({
                                                    try { applyBackupImport(incomingF) }
                                                    catch (e: Throwable) {
                                                        (handler)!!.post({ toast(getString(R.string.backup_failed, java.lang.String.valueOf((e)!!.message))) })
                                                    }
                                                }).start()
                                            } })
                                    })
                                } catch (e: Throwable) {
                                    (handler)!!.post({ toast(getString(R.string.backup_failed, java.lang.String.valueOf((e)!!.message))) })
                                }
                            }).start()
                        } })
                })
            } catch (e: Throwable) {
                (handler)!!.post({ toast(getString(R.string.backup_failed,
                    java.lang.String.valueOf((e)!!.message))) })
            }
        }).start()
    }
    /** Apply a previewed+confirmed backup import atomically:
         *  merge runs on fresh data inside the store lock and data +
         *  settings + selected commit together (audit v2.36). */
    // No backup preview (QA vc33000 fix1 + independent APK
    // review): all four preview strings and the
    // preview code were removed; the confirm sheet shows
    // only the generic backup note plus the envelope
    // date/version line below.
    /** Backup envelope date/version line (item 66) from the
     *  non-secret envelope header. */
    internal open fun backupEnvelopeMeta(envText: String?): String? {
        return try {
            var meta: Backup.Metadata? = Backup.metadata(envText)
            if (meta == null) "" else ("\n" + fmtDate((meta)!!.createdAtMs)
                + " · v" + (meta)!!.version)
        } catch (e: Exception) {
            ""
        }
    }
    internal open fun applyBackupImport(incoming: StoreData.Data?) {
        if (StoreData.isEmptyBackup(incoming)) {
            throw Exception("empty backup")
        }
        if ((incoming)!!.futureVersion) {
            throw Exception("backup from a newer version")
        }
        if (!((store)!!.settingsValid((incoming)!!.settings))) {
            throw Exception("backup settings malformed")
        }
        val capped: IntArray? = intArrayOf(0)
        val mergedCount: IntArray? = intArrayOf(0)
        var ok: Boolean = (store)!!.importBackupAtomic(object : java.util.function.Function<StoreData.Data?, String?> { override fun apply(cur: StoreData.Data?): String? { return run __lam398@{
            var mr: Organize.MergeResult? = Organize.mergeImport((cur)!!.profiles, (incoming)!!.profiles)
            (cur)!!.profiles = (mr)!!.profiles
            (capped)!![0] = ((capped)!![0] + (mr)!!.capped)
            (mergedCount)!![0] = ((mr)!!.profiles)!!.size
            __loop399@ for (sub in ((incoming)!!.subscriptions)!!) {
                // A backup must never silently enable cleartext
                // subscription fetching: that opt-in is explicit
                // per-subscription in the UI (audit v2.50).
                (sub)!!.allowInsecureHttp = false
                var found: Boolean = false
                var i____loop400: Int = 0
                __loop400@ while ((i____loop400 < ((cur)!!.subscriptions)!!.size)) {
                    if (((((cur)!!.subscriptions)!!.`get`(i____loop400))!!.id)!!.equals((sub)!!.id)
                        || (((((cur)!!.subscriptions)!!.`get`(i____loop400))!!.url ?: "").trim { it <= ' ' }
                            .equals(((sub)!!.url ?: "").trim { it <= ' ' }, true)
                            && !(((sub)!!.url ?: "").isBlank()))) {
                        // Restore must not duplicate a
                        // subscription already present under a
                        // different id (item 70).
                        var curSub: Subscription? = ((cur)!!.subscriptions)!!.`get`(i____loop400)
                        // Credential headers / cleartext opt-in belong
                        // to the exact URL they were granted for: an
                        // imported record reusing the id with a new
                        // host must not inherit them (audit v3.02).
                        if (((curSub)!!.url)!!.equals((sub)!!.url)) {
                            if ((((sub)!!.customHeaders == null) || ((sub)!!.customHeaders)!!.isEmpty()) && ((curSub)!!.customHeaders != null)) {
                                ((sub)!!.customHeaders)!!.putAll(((curSub)!!.customHeaders)!!)
                            }
                            (sub)!!.allowInsecureHttp = (curSub)!!.allowInsecureHttp
                        }
                        ((cur)!!.subscriptions)!!.`set`(i____loop400, sub)
                        found = true
                    }
                    i____loop400++
                }
                if (!(found)) {
                    if ((((cur)!!.subscriptions)!!.size >= StoreData.MAX_SUBSCRIPTIONS)) {
                        (capped)!![0]++
                    } else {
                        ((cur)!!.subscriptions)!!.add(sub)
                    }
                }
            }
            // Rules/per-app/free sections are applied by
            // Store.importBackupAtomic via applyBackupSections
            // (audit v3.02): a section the backup carries
            // replaces current even when empty (import can
            // clear); an absent section never wipes (F2).
            __loop401@ for (pr in ((cur)!!.profiles)!!) {
                if (((pr)!!.id)!!.equals((incoming)!!.selectedId)) {
                    (cur)!!.selectedId = (incoming)!!.selectedId
                    return@__lam398 (incoming)!!.selectedId
                }
            }
            return@__lam398 ""
        } } }, (incoming)!!.settings, incoming)
        if (!(ok)) {
            throw Exception("save failed")
        }
        try {
            SubscriptionFetcher.scheduleAll(this)
        } catch (ignored: Throwable) {
        }
        try {
            FreeConfigFetcher.schedule(this)
        } catch (ignored: Throwable) {
        }
        (handler)!!.post(({ run __lam402@{
            profiles = (store)!!.loadProfiles()
            selected = null
            __loop403@ for (pr in (profiles)!!) {
                if (((pr)!!.id)!!.equals((store)!!.getSelectedId())) {
                    selected = pr
                }
            }
            if ((((selected == null) && !((profiles)!!.isEmpty())) && ((store)!!.getSelectedId())!!.isEmpty())) {
                selected = (profiles)!!.`get`(0)
            }
            toast((java.lang.String.valueOf(getString(R.string.backup_imported, fmtNum(((mergedCount)!![0]).toLong()))) + ((if (((capped)!![0] > 0)) ((" (capped: " + fmtNum(((capped)!![0]).toLong())) + ")") else ""))))
            // Appearance refresh (audit v2.53): imported theme/
            // language/font must apply now, not after restart.
            // Imported launcher icon + VPN notification language
            // too (audit v2.54), like the manual pickers do.
            fontRegular = null
            fontBold = null
            initTheme()
            IcyWidgetProvider.refreshAll(this)
            if ((IcyVpnService.running || (IcyVpnService.statusCode == IcyVpnService.ST_CONNECTING))) {
                try {
                    // Imported DNS/per-app/credentials must apply
                    // to the live session, not just refresh the
                    // notification (audit v2.59).
                    var restart: Intent? = Intent(this, IcyVpnService::class.java).setAction(IcyVpnService.ACTION_RESTART)
                    if ((android.os.Build.VERSION.SDK_INT >= 26)) {
                        startForegroundService(restart)
                    } else {
                        startService((restart)!!)
                    }
                } catch (ignored: Throwable) {
                }
            }
            recreate()
        } })!!)
    }
    internal open fun confirmOpenProvider(portal: String?) {
        confirmSheet(getString(R.string.sub_support_confirm_title), getString(R.string.sub_support_confirm_body, portal, providerHost(portal)), getString(R.string.sub_support_open_action), object : Runnable { override fun run() { run __lam404@{
            try {
                startActivity(Intent(Intent.ACTION_VIEW, android.net.Uri.parse(portal)))
            } catch (e: Exception) {
                toast(getString(R.string.sub_support_no_browser))
            }
        } } })
    }
    // warnText(fa,en) removed (reaudit 34): every such text is
    // now a string resource in all five languages (hc_* keys).
    internal open fun toastSaveFailed() {
        toast(getString(R.string.hc_079))
    }
    /** Honest storage status for every state Store can report. */
    internal open fun storageStatusText(): String? {
        var st: String? = (store)!!.encryptionStatus()
        when (st) {
            "keystore" -> {
                return getString(R.string.storage_encrypted)
            }
            "plaintext-legacy" -> {
                return getString(R.string.storage_plaintext)
            }
            "restored-backup", "recovered-prev" -> {
                return getString(R.string.hc_080)
            }
            "wipe-blocked" -> {
                return getString(R.string.hc_081)
            }
            "too-large" -> {
                return getString(R.string.hc_082)
            }
            "degraded-readonly" -> {
                return getString(R.string.hc_083)
            }
            "roundtrip-failed" -> {
                return getString(R.string.hc_084)
            }
            "decrypt-failed", "corrupt" -> {
                return getString(R.string.storage_decrypt_failed)
            }
            "future-version" -> {
                return getString(R.string.hc_085)
            }
            "legacy-pending" -> {
                return getString(R.string.hc_086)
            }
            "keystore-error" -> {
                return getString(R.string.hc_087)
            }
            else -> {
                return getString(R.string.hc_088)
            }
        }
    }
    /** allowInsecure: default off, explicit confirmation to turn
         *  on, synchronous save, never settable by imported data. */
    internal open fun allowInsecureToggle(): View? {
        var row: LinearLayout? = LinearLayout(this)
        (row)!!.setOrientation(LinearLayout.HORIZONTAL)
        (row)!!.setGravity(Gravity.CENTER_VERTICAL)
        (row)!!.setBackground(rounded((P)!!.surface2, (P)!!.border, 14))
        (row)!!.setPadding(dp(14), dp(8), dp(14), dp(8))
        var lp: LinearLayout.LayoutParams? = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT)
        (lp)!!.setMargins(0, dp(4), 0, dp(4))
        (row)!!.setLayoutParams(lp)
        val target: Profile? = selected
        val key: String? = (if ((target == null)) null else StoreData.allowInsecureKey((target)!!.id))
        // Table 8: consent only where TOFU capture can work
        // (vless/vmess/trojan over TLS). Elsewhere the toggle
        // is disabled with the reason, never a dead end the
        // user confirms into a still-impossible connect.
        val capturable8: Boolean =
            CertPinCapture.allowInsecureEffective(target)
        var t: TextView? = tv((java.lang.String.valueOf(getString(R.string.allow_insecure_toggle)) + ((if ((target == null)) "" else (" — " + (target)!!.name))) + (if (target == null) "\n" + getString(R.string.allow_insecure_select_profile) else if (!capturable8) "\n" + getString(R.string.allow_insecure_unsupported_here) else "")), 15, (P)!!.text, false)
        (row)!!.addView(t, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        var sw: Switch? = Switch(this)
        (sw)!!.setChecked(((key != null) && capturable8 && (store)!!.getBool(key, false)))
        (sw)!!.setEnabled((key != null) && capturable8)
        if (key == null || !capturable8) {
            // Whole row disabled without a profile (audit
            // v3.04 third pass), not just the switch.
            (row)!!.setEnabled(false)
            // Readable while disabled (fix2): the reason line
            // above must stay legible, not greyed out.
            (row)!!.setAlpha(0.85f)
            (t)!!.setAlpha(0.85f)
            (sw)!!.setAlpha(0.5f)
        }
        tintSwitch(sw)
        val guard: BooleanArray? = booleanArrayOf(false)
        (sw)!!.setOnCheckedChangeListener({ b, checked -> run __lam405@{
            if ((guard)!![0]) {
                return@__lam405
            }
            if (!(checked)) {
                if (((key == null) || !((store)!!.removeKeyCommit(key)))) {
                    toastSaveFailed()
                } else {
                    reconnectAfterSettings()
                }
                buildShell()
                return@__lam405
            }
            (guard)!![0] = true
            (sw)!!.setChecked(false)
            (guard)!![0] = false
            confirmSheet(getString(R.string.allow_insecure_toggle), getString(R.string.hc_089), getString(R.string.hc_090), object : Runnable { override fun run() { run __lam406@{
                if (((key == null) || !((store)!!.setBoolCommit(key, true)))) {
                    toastSaveFailed()
                } else {
                    reconnectAfterSettings()
                }
                buildShell()
            } } })
        } })
        // Table 33: visible pin reset when a captured pin
        // exists, so a legitimate server change is fixable
        // in the UI instead of failing pin verification.
        if (target != null && CertPinCapture.isHexPin(
                (store)!!.getStr(
                    StoreData.allowInsecurePinKey(
                        (target)!!.id), ""))) {
            var resetPin: Button? = compactBtn(btn(
                getString(R.string.allow_insecure_pin_reset),
                (P)!!.surface2, (P)!!.amber), 12)
            (resetPin)!!.setOnClickListener({ v ->
                (store)!!.clearAllowInsecureConsent(
                    listOf((target)!!.id))
                buildShell()
            })
            (row)!!.addView(resetPin)
        }
        (row)!!.addView(sw)
        if (key != null && capturable8) {
            ripple(row, 14)
            (row)!!.setOnClickListener({ v -> (sw)!!.setChecked(!((sw)!!.isChecked())) })
        }
        return row
    }
    internal open fun toggle(label: String?, key: String?, def: Boolean): View? {
        var row: LinearLayout? = LinearLayout(this)
        (row)!!.setOrientation(LinearLayout.HORIZONTAL)
        (row)!!.setGravity(Gravity.CENTER_VERTICAL)
        (row)!!.setBackground(rounded((P)!!.surface2, (P)!!.border, 14))
        (row)!!.setPadding(dp(14), dp(8), dp(14), dp(8))
        var lp: LinearLayout.LayoutParams? = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT)
        (lp)!!.setMargins(0, dp(4), 0, dp(4))
        (row)!!.setLayoutParams(lp)
        var t: TextView? = tv(label, 15, (P)!!.text, false)
        (row)!!.addView(t, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        var sw: Switch? = Switch(this)
        (sw)!!.setContentDescription(label) // batch12-17
        (sw)!!.setChecked((store)!!.getBool(key, def))
        tintSwitch(sw)
        (sw)!!.setOnCheckedChangeListener({ b, checked -> run __lam407@{
            var critical: Boolean = ((("proxyOnly".equals(key) || "killSwitch".equals(key)) || "localDns".equals(key)) || "lanShare".equals(key) || "hevTun".equals(key))
            if (!checked && "lanShare".equals(key) && lanSharePermPending) {
                // Visual revert while the permission dialog is up;
                // not a user toggle-off, nothing is committed yet.
                return@__lam407
            }
            if (checked && "lanShare".equals(key) &&
                android.os.Build.VERSION.SDK_INT >= 37 &&
                checkSelfPermission("android.permission.ACCESS_LOCAL_NETWORK") != android.content.pm.PackageManager.PERMISSION_GRANTED) {
                // Item 12: local-network permission only when the
                // LAN-share feature is used. Defer commit/reconnect
                // until the grant (onRequestPermissionsResult 178);
                // denial leaves LAN share off (fail-closed).
                lanSharePermPending = true
                toast(getString(R.string.set_share_lan))
                requestPermissions(arrayOf("android.permission.ACCESS_LOCAL_NETWORK"), 178)
                (b as? Switch)?.isChecked = false
                return@__lam407
            }
            if (critical) {
                if (!((store)!!.setBoolCommit(key, checked))) {
                    toastSaveFailed()
                } else {
                    reconnectAfterSettings()
                }
                // Mid-session changes apply from the NEXT connection;
                // say so instead of fake immediate protection.
                if (Health.nextConnectionWarning(key, Health.connectBusy(IcyVpnService.running, connecting, (IcyVpnService.statusCode == IcyVpnService.ST_CONNECTING)))) {
                    toast(getString((if (checked) R.string.toggle_on_next else R.string.toggle_off_next)))
                }
                buildShell()
            } else {
                // refresh leak/mode warnings
                if (Health.nextConnectionWarning(key, Health.connectBusy(IcyVpnService.running, connecting, (IcyVpnService.statusCode == IcyVpnService.ST_CONNECTING)))) {
                    toast(getString((if (checked) R.string.toggle_on_next else R.string.toggle_off_next)))
                }
                (store)!!.setBool(key, checked)
                if (!(nonSessionSetting(key))) {
                    reconnectAfterSettings()
                }
                if (("dynamicColor".equals(key)
                        || "notifSpeed".equals(key))) {
                    // Widget + notification refresh (audit
                    // v3.04 third pass): both kept showing the
                    // old palette / speed line until reconnect.
                    try {
                        IcyWidgetProvider.refreshAll(this@MainActivity)
                    } catch (ignored: Throwable) { }
                    if ((IcyVpnService.running)) {
                        try {
                            startService(Intent(this@MainActivity,
                                IcyVpnService::class.java)
                                .setAction(
                                    IcyVpnService.ACTION_REFRESH))
                        } catch (ignored: Throwable) { }
                    }
                }
                if (("dynamicColor".equals(key) || "twoColumn".equals(key))) {
                    // Apply immediately: dynamic color must visibly
                    // change the palette without an app restart.
                    initTheme()
                    buildShell()
                }
            }
        } })
        (row)!!.addView(sw)
        ripple(row, 14)
        (row)!!.setOnClickListener({ v -> (sw)!!.setChecked(!((sw)!!.isChecked())) })
        return row
    }
    /** Palette-tinted switch (identity instead of stock Material tint). */
    internal open fun tintSwitch(sw: Switch?) {
        try {
            var states: Array<IntArray>? = arrayOf(intArrayOf(android.R.attr.state_checked), intArrayOf())
            (sw)!!.setThumbTintList(android.content.res.ColorStateList(states, intArrayOf(((P)!!.onPrimary)!!, ((P)!!.muted)!!)))
            (sw)!!.setTrackTintList(android.content.res.ColorStateList(states, intArrayOf(((P)!!.primary)!!, ((P)!!.surface)!!)))
        } catch (ignored: Exception) {
        }
    }
    internal open fun prefOption(label: String?, active: Boolean, action: Runnable?): View? {
        var b: Button? = btn(label, (if (active) (P)!!.primary else (P)!!.surface2), (if (active) (P)!!.onPrimary else (P)!!.primaryLight))
        (b)!!.setOnClickListener({ v -> run __lam408@{
            // Active option re-applies too (audit v3.04):
            // tapping the already-active theme must re-run its
            // action (e.g. turn dynamic colour off again).
            (action)!!.run()
        } })
        return b
    }
    internal open fun appearanceCard(): LinearLayout? {
        var c: LinearLayout? = card()
        (c)!!.addView(tv(getString(R.string.appearance_title), 17, (P)!!.text, true))
        var cur: String? = Theme.resolveAppearance(
            (store)!!.getStr("appearance", Theme.APPEARANCE_SYSTEM))
        (c)!!.addView(prefOption(getString(R.string.appearance_system), (Theme.APPEARANCE_SYSTEM)!!.equals(cur), object : Runnable { override fun run() { setAppearance(Theme.APPEARANCE_SYSTEM) } }))
        (c)!!.addView(prefOption(getString(R.string.appearance_dark), (Theme.APPEARANCE_DARK)!!.equals(cur), object : Runnable { override fun run() { setAppearance(Theme.APPEARANCE_DARK) } }))
        (c)!!.addView(prefOption(getString(R.string.appearance_light), (Theme.APPEARANCE_LIGHT)!!.equals(cur), object : Runnable { override fun run() { setAppearance(Theme.APPEARANCE_LIGHT) } }))
        (c)!!.addView(tv(getString(R.string.theme_title), 15, (P)!!.text, true))
        var themeCur: String? = Theme.resolveThemeId(
            (store)!!.getStr("theme", null),
            (store)!!.getStr("themeId", null))
        var themes: Array<Array<String?>>? = arrayOf(arrayOf("blue", getString(R.string.theme_blue)), arrayOf("teal", getString(R.string.theme_teal)), arrayOf("violet", getString(R.string.theme_violet)), arrayOf("amoled", getString(R.string.theme_amoled)), arrayOf("rose", getString(R.string.theme_rose)))
        __loop409@ for (t in (themes)!!) {
            (c)!!.addView(prefOption((t)!![1], ((t)!![0])!!.equals(themeCur), object : Runnable { override fun run() { run __lam410@{
                // Theme choice keeps the user's explicit
                // dynamic-color setting (vc32600): dynamic is
                // default-off, so themes stay visible; forcing
                // it off here made the toggle look broken.
                (store)!!.setStrCommit("theme", (t)!![0])
                initTheme()
                IcyWidgetProvider.refreshAll(this@MainActivity)
                recreate()
            } } }))
        }
        return c
    }
    /** Launcher icon follows the selected theme (item 30):
     *  enable the theme alias first, then disable the rest,
     *  never killing the app and never leaving zero launcher
     *  entries. */
    internal open fun applyLauncherIconQuietDisabled(chosen: String?) { return
        try {
            val theme: String = Theme.resolveThemeId(
                (store)!!.getStr("theme", null),
                (store)!!.getStr("themeId", null))
            val aliases: Map<String, String> = mapOf(
                "blue" to ".IconBlue",
                "amoled" to ".IconAmoled",
                "teal" to ".IconTeal",
                "violet" to ".IconViolet",
                "rose" to ".IconRose")
            val target: String = aliases[theme] ?: ".IconBlue"
            val pm = packageManager
            pm.setComponentEnabledSetting(
                android.content.ComponentName(packageName, packageName + target),
                android.content.pm.PackageManager.COMPONENT_ENABLED_STATE_ENABLED,
                android.content.pm.PackageManager.DONT_KILL_APP)
            for ((_, alias) in aliases) {
                if (alias != target) {
                    pm.setComponentEnabledSetting(
                        android.content.ComponentName(packageName, packageName + alias),
                        android.content.pm.PackageManager.COMPONENT_ENABLED_STATE_DISABLED,
                        android.content.pm.PackageManager.DONT_KILL_APP)
                }
            }
            (store)!!.setStr("launcherIcon", target)
        } catch (ignored: Throwable) {
        }
    }
    internal open fun setAppearance(`value`: String?) {
        (store)!!.setStrCommit("appearance", `value`)
        IcyWidgetProvider.refreshAll(this)
        recreate()
    }
    internal open fun langOption(label: String?, `value`: String?, pref: String?): View? {
        var active: Boolean = (`value`)!!.equals(pref)
        var b: Button? = btn(label, (if (active) (P)!!.primary else (P)!!.surface2), (if (active) (P)!!.onPrimary else (P)!!.primaryLight))
        (b)!!.setOnClickListener({ v -> run __lam420@{
            if (!((`value`)!!.equals(L10n.preference(this)))) {
                L10n.setPreference(this, `value`)
                // Notification + widget re-render in the new language
                // immediately, connection untouched.
                IcyWidgetProvider.refreshAll(this)
                if ((IcyVpnService.running || (IcyVpnService.statusCode == IcyVpnService.ST_CONNECTING))) {
                    startService((Intent(this, IcyVpnService::class.java).setAction(IcyVpnService.ACTION_REFRESH))!!)
                }
                recreate()
            }
        } })
        // applies immediately; configs/settings/connection persist
        return b
    }
    internal open fun svcStatus(): String? {
        when (IcyVpnService.statusCode) {
            IcyVpnService.ST_CONNECTING -> {
                return getString(R.string.svc_connecting)
            }
            IcyVpnService.ST_CONNECTED -> {
                return getString(R.string.svc_connected)
            }
            IcyVpnService.ST_ERROR -> {
                return getString(R.string.svc_error, IcyVpnService.statusArg)
            }
            else -> {
                return getString(R.string.svc_disconnected)
            }
        }
    }
    internal open fun renderLog(e: Array<String?>?): String? {
        var stamp4: String = if ((e)!!.size > 3 && !(e)!![3].isNullOrEmpty())
            "[" + (e)!![3] + "] " else ""
        if ("raw".equals((e)!![0])) {
            return stamp4 + (e)!![1]
        }
        var id: Int = (getResources())!!.getIdentifier((e)!![0], "string", getPackageName())
        if ((id == 0)) {
            return (e)!![1]
        }
        try {
            return stamp4 + getString(id, (e)!![1], (e)!![2])
        } catch (ex: Exception) {
            return stamp4 + (e)!![1]
        }
    }
    /** Localized digits (Persian digits in fa, Latin in en); IPs/configs stay LTR. */
    internal open fun fmtNum(raw: Long): String? {
        val v: Long = if (raw < 0L) 0L else raw
        return (java.text.NumberFormat.getIntegerInstance(java.util.Locale.US))!!.format(v)
    }
    internal open fun localizeDigits(s: String?): String? {
        return s
    }
    // numbers always English
    internal @Volatile @JvmField var pendingBackupEnv: String? = null
    // Export envelope survives process death during SAF
    // (audit v3.04 third pass): private temp file, fsync
    // BEFORE the picker launches, deterministic cleanup on
    // every outcome (write, cancel, fallback, error, and
    // stale-file sweep on a fresh launch).
    internal fun pendingBackupFile(): java.io.File {
        return java.io.File(getFilesDir(),
            "backup-pending.txt") // item 67
    }
    internal fun writePendingBackupEnv(env: String?): Boolean {
        return try {
            val f = pendingBackupFile()
            java.io.FileOutputStream(f).use { out ->
                out.write((env ?: "").toByteArray(
                    java.nio.charset.StandardCharsets.UTF_8))
                out.flush()
                out.fd.sync()
            }
            try {
                f.setReadable(false, false)
                f.setReadable(true, true)
                f.setWritable(false, false)
                f.setWritable(true, true)
            } catch (ignored: Throwable) { }
            pendingBackupEnv = env
            true
        } catch (e: Throwable) {
            clearPendingBackupEnv()
            false
        }
    }
    internal fun readPendingBackupEnv(): String? {
        pendingBackupEnv?.let { return it }
        return try {
            var f = pendingBackupFile()
            if (!f.isFile) {
                // Pre-rename pending file from an older build.
                val legacy = java.io.File(getFilesDir(),
                    "backup-export-pending.txt")
                if (legacy.isFile) f = legacy
            }
            if (!f.isFile || f.length() == 0L
                || f.length() > Backup.MAX_ENVELOPE_CHARS) {
                null
            } else {
                String(f.readBytes(),
                    java.nio.charset.StandardCharsets.UTF_8)
            }
        } catch (e: Throwable) { null }
    }
    internal fun clearPendingBackupEnv() {
        pendingBackupEnv = null
        try { pendingBackupFile().delete() }
        catch (ignored: Throwable) { }
        try {
            java.io.File(getFilesDir(),
                "backup-export-pending.txt").delete()
        } catch (ignored: Throwable) { }
    }
    private val backupExportInFlight: java.util.concurrent.atomic.AtomicBoolean? = java.util.concurrent.atomic.AtomicBoolean(false)
    internal @JvmField var pendingCertFp305: String? = null
    /** Clipboard fallback for backup: sensitive flag (API 33+),
         *  size cap and try/catch so a large envelope can never crash
         *  with TransactionTooLargeException (audit v2.27).
         *  Clipboard writes and their toasts run on the UI thread
         *  only (audit f95122aa): called off it, the work is posted
         *  to the UI thread and true means "queued" — the real
         *  result is toasted there. Empty/blank input gets its own
         *  explicit message, distinct from too-large. */
    internal open fun copySensitive(s: String?): Boolean {
        if ((Looper.myLooper() != Looper.getMainLooper())) {
            (handler)!!.post({ copySensitive(s) })
            return true
        }
        try {
            if ((s.isNullOrBlank())) {
                toast(getString(R.string.backup_failed, "empty"))
                return false
            }
            if (((s)!!.length > 200000)) {
                toast(getString(R.string.backup_failed, "too large for clipboard"))
                return false
            }
            var clip: ClipData? = ClipData.newPlainText("icyng-backup", s)
            if ((android.os.Build.VERSION.SDK_INT >= 33)) {
                var extras: android.os.PersistableBundle? = android.os.PersistableBundle()
                (extras)!!.putBoolean("android.content.extra.IS_SENSITIVE", true)
                ((clip)!!.getDescription())!!.setExtras(extras)
            }
            var cm: ClipboardManager? = ((getSystemService(Context.CLIPBOARD_SERVICE)) as ClipboardManager?)
            if ((cm == null)) {
                throw IllegalStateException("no clipboard")
            }
            (cm)!!.setPrimaryClip((clip)!!)
            scheduleClipboardClear74()
            return true
        } catch (e: Throwable) {
            android.util.Log.e("IcyNG-QR", "sensitive clipboard copy failed", e)
            toast(getString(R.string.backup_failed, (if (((e)!!.message.isNullOrBlank())) e.javaClass.simpleName else (e)!!.message!!)))
            return false
        }
    }
    /** Clipboard cap (chars): beyond this setPrimaryClip can throw
         *  TransactionTooLargeException; fail clearly instead.
         *  UI thread only (audit f95122aa), like copySensitive:
         *  off-thread calls are posted to the UI thread and true
         *  means "queued", with the real result toasted there.
         *  Empty/blank text is an explicit clipboard-empty message,
         *  never a silent copy of spaces or an English "empty". */
    /** Sensitive clipboard content clears itself after 60s
     *  if it is still ours (item 74). */
    internal open fun scheduleClipboardClear74() {
        (handler)!!.postDelayed({
            try {
                var cm: ClipboardManager? = ((getSystemService(Context.CLIPBOARD_SERVICE)) as ClipboardManager?)
                var label: CharSequence? = (cm)!!.primaryClipDescription?.label
                if (label != null && (label.toString().startsWith("icyng"))) {
                    if (android.os.Build.VERSION.SDK_INT >= 28) {
                        (cm)!!.clearPrimaryClip()
                    } else {
                        (cm)!!.setPrimaryClip(ClipData.newPlainText("", ""))
                    }
                }
            } catch (ignored: Throwable) {
            }
        }, 60000L)
    }
    internal open fun copy(s: String?): Boolean {
        if ((Looper.myLooper() != Looper.getMainLooper())) {
            (handler)!!.post({ copy(s) })
            return true
        }
        // Config links carry credentials: sensitive flag on every
        // copy, not only backup (audit v2.38). Success is shown
        // only after the clip is really set (audit 7fac59ce).
        if ((s.isNullOrBlank())) {
            android.util.Log.w("IcyNG-QR", "clipboard copy refused: empty text")
            toast(getString(R.string.clipboard_empty))
            return false
        }
        if (!(copyable(s))) {
            toast(getString(R.string.copy_failed, "too large"))
            return false
        }
        try {
            var clip: ClipData? = ClipData.newPlainText("icyng", s)
            if ((android.os.Build.VERSION.SDK_INT >= 33)) {
                var extras: android.os.PersistableBundle? = android.os.PersistableBundle()
                (extras)!!.putBoolean("android.content.extra.IS_SENSITIVE", true)
                ((clip)!!.getDescription())!!.setExtras(extras)
            }
            var cm: ClipboardManager? = ((getSystemService(Context.CLIPBOARD_SERVICE)) as ClipboardManager?)
            if ((cm == null)) {
                throw IllegalStateException("no clipboard")
            }
            (cm)!!.setPrimaryClip((clip)!!)
            scheduleClipboardClear74()
            toast(getString(R.string.copied))
            return true
        } catch (e: Throwable) {
            android.util.Log.e("IcyNG-QR", "clipboard copy failed", e)
            toast(getString(R.string.copy_failed, (if (((e)!!.message.isNullOrBlank())) e.javaClass.simpleName else (e)!!.message!!)))
            return false
        }
    }
    /** Link actually shared: raw link or generated from fields
         *  (manual/JSON profiles), with transient allowInsecure
         *  consent scrubbed — sharing must never export it. */
    internal open fun shareLink(p: Profile?): String? {
        var generated: String? = ""
        try {
            generated = (p)!!.toLink()
        } catch (ignored: Exception) {
        }
        var link: String? = StoreData.scrubScanFreshFromLink(Profile.scrubUserAllowFromLink(Health.shareableLink((p)!!.rawLink, generated)))
        if (((link)!!.trim { it <= ' ' })!!.isEmpty()) {
            // Custom/JSON profiles have no link form: share the
            // real same config as JSON instead of empty contents
            // (QR "Found empty contents" bug).
            link = StoreData.profileJson(p)
        }
        return link
    }
    /** Share a config as link / JSON via the system share sheet. */
    internal open fun shareText(title: String?, text: String?): Boolean {
        if (((text == null) || ((text)!!.trim { it <= ' ' })!!.isEmpty())) {
            toast(getString(R.string.copy_failed, "empty"))
            return false
        }
        try {
            var i: Intent? = Intent(Intent.ACTION_SEND)
            (i)!!.setType("text/plain")
            (i)!!.putExtra(Intent.EXTRA_SUBJECT, (title)!!)
            (i)!!.putExtra(Intent.EXTRA_TEXT, (text)!!)
            startActivity((Intent.createChooser(i, getString(R.string.share_config)))!!)
            return true
        } catch (e: Throwable) {
            toast(getString(R.string.copy_failed, java.lang.String.valueOf((e)!!.message)))
            return false
        }
    }
    /** Share a config as a QR code image (real ZXing encoding of the
         *  config link; shown full-size and shareable as PNG). */
    internal open fun shareQr(p: Profile?) {
        shareQrContent(shareLink(p))
    }
    /** Real QR of any content (config or subscription link).
         *  Subscription links are sensitive: shared only on the
         *  user's explicit tap, never logged.
         *  Audit f95122aa: UTF-8 hint and the 2300-byte cap are
         *  enforced in QrDecode (empty/too-big are explicit errors,
         *  content is never truncated into an incomplete QR), and
         *  encoding + bitmap fill happen off the UI thread with a
         *  single setPixels — no pixel-by-pixel loop on
         *  the UI thread. Only the dialog is shown on the UI. */
    internal open fun shareQrContent(content: String?) {
        var error: String? = QrDecode.qrShareError(content)
        if (("empty".equals(error))) {
            android.util.Log.w("IcyNG-QR", "QR share refused: empty content")
            toast(getString(R.string.qr_empty))
            return
        }
        if (("too_big".equals(error))) {
            android.util.Log.w("IcyNG-QR", "QR share refused: over " + QrDecode.QR_MAX_UTF8_BYTES + " UTF-8 bytes")
            toast(getString(R.string.qr_too_big))
            return
        }
        val qrContent: String = (content)!!
        Thread({
            try {
                // Density-correct QR size (batch3-5): 280dp,
                // capped by the smaller screen side.
                var qrPx: Int = Math.max(240, Math.min(dp(280),
                    Math.min((resources.displayMetrics).widthPixels,
                        (resources.displayMetrics).heightPixels) - dp(48)))
                var pixels: IntArray = QrDecode.encodeQrPixels(qrContent, qrPx)
                var bmp: android.graphics.Bitmap = android.graphics.Bitmap.createBitmap(qrPx, qrPx, android.graphics.Bitmap.Config.ARGB_8888)
                (bmp).setPixels(pixels, 0, qrPx, 0, 0, qrPx, qrPx)
                (handler)!!.post({
                    if (!(alive())) {
                        android.util.Log.w("IcyNG-QR", "QR share dialog dropped: activity not alive")
                        return@post
                    }
                    // Owner: QR share shows only the QR code, nothing else.
                    var iv: android.widget.ImageView? = android.widget.ImageView(this)
                    (iv)!!.setImageBitmap(bmp)
                    (iv)!!.setAdjustViewBounds(true)
                    (iv)!!.setContentDescription(getString(R.string.share_qr))
                    var pad: Int = dp(16)
                    (iv)!!.setPadding(pad, pad, pad, pad)
                    // Shareable as a real PNG (item 75), via
                    // the existing share provider.
                    (android.app.AlertDialog.Builder(this).setView(iv).setOnDismissListener({ try { (bmp).recycle() } catch (ignored: Throwable) { } })
                        .setPositiveButton(getString(R.string.share_link)) { _, _ ->
                            // Copy first (reaudit 33): dismiss
                            // recycles bmp, the share thread must
                            // never compress a recycled bitmap.
                            var bmpCopy: android.graphics.Bitmap? =
                                try { (bmp).copy(
                                    android.graphics.Bitmap.Config.ARGB_8888,
                                    false) } catch (ignored: Throwable) { null }
                            Thread({
                                try {
                                    if (bmpCopy == null) {
                                        throw IllegalStateException("qr copy")
                                    }
                                    var dir75 = java.io.File(getCacheDir(), "share")
                                    (dir75).mkdirs()
                                    // Unique name + revoke/delete
                                    // every previous QR share, like
                                    // the log share: an old grant
                                    // must never read the next QR.
                                    var oldQr: Array<java.io.File>? =
                                        (dir75).listFiles()
                                    if (oldQr != null) {
                                        for (old75 in oldQr) {
                                            var oldName75: String =
                                                (old75).getName()
                                            if (oldName75.startsWith("icyng-qr")
                                                && oldName75.endsWith(".png")) {
                                                try {
                                                    revokeUriPermission(
                                                        android.net.Uri.parse(
                                                            "content://com.ali.icyng.share/" + oldName75),
                                                        Intent.FLAG_GRANT_READ_URI_PERMISSION)
                                                } catch (ignored: Throwable) { }
                                                try { (old75).delete() }
                                                catch (ignored: Throwable) { }
                                            }
                                        }
                                    }
                                    var qrName75: String = "icyng-qr-" +
                                        java.util.UUID.randomUUID().toString() + ".png"
                                    var f75 = java.io.File(dir75, qrName75)
                                    java.io.FileOutputStream(f75).use { out75 ->
                                        (bmpCopy).compress(
                                            android.graphics.Bitmap.CompressFormat.PNG,
                                            100, out75)
                                    }
                                    var uri75 = android.net.Uri.parse(
                                        "content://com.ali.icyng.share/" + qrName75)
                                    var i75 = Intent(Intent.ACTION_SEND)
                                    (i75).setType("image/png")
                                    (i75).putExtra(Intent.EXTRA_STREAM, uri75)
                                    (i75).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                                    (i75).setClipData(ClipData.newUri(
                                        getContentResolver(),
                                        "icyng-qr", uri75))
                                    startActivity(Intent.createChooser(
                                        i75, getString(R.string.share_qr)))
                                } catch (e: Exception) {
                                    (handler)!!.post({ toast(getString(R.string.qr_failed)) })
                                } finally {
                                    try { bmpCopy?.recycle() }
                                    catch (ignored: Throwable) { }
                                }
                            }, "qr-png-share").start()
                        })!!.show()
                })
            } catch (e: com.google.zxing.WriterException) {
                // Payload still exceeds QR capacity: that is the
                // too-big case, said explicitly — no partial QR.
                android.util.Log.e("IcyNG-QR", "QR share encode failed: data too big", e)
                (handler)!!.post({ toast(getString(R.string.qr_too_big)) })
            } catch (e: IllegalArgumentException) {
                android.util.Log.e("IcyNG-QR", "QR share refused: " + (e)!!.message, e)
                (handler)!!.post({
                    toast(getString((if (("too_big".equals((e)!!.message))) R.string.qr_too_big else R.string.qr_failed)))
                })
            } catch (e: Exception) {
                android.util.Log.e("IcyNG-QR", "QR share failed", e)
                (handler)!!.post({ toast(getString(R.string.qr_failed)) })
            }
        }, "qr-share").start()
    }
    internal open fun toast(s: String?) {
        // Never show an empty toast, and never toast off the UI
        // thread (Toast needs a Looper; background callers used to
        // risk a crash). Audit f95122aa.
        if ((s.isNullOrBlank())) {
            android.util.Log.w("IcyNG-QR", "empty toast suppressed")
            return
        }
        if ((Looper.myLooper() != Looper.getMainLooper())) {
            (handler)!!.post({ toast(s) })
            return
        }
        (Toast.makeText(getApplicationContext(), s, Toast.LENGTH_SHORT))!!.show()
    }
    internal open fun currentVersion(): String? {
        try {
            return ((getPackageManager())!!.getPackageInfo(getPackageName(), 0))!!.versionName
        } catch (e: Exception) {
            return ""
        }
    }
    internal open fun fmtDate(epochMs: Long): String? {
        if ((epochMs <= (0).toLong())) {
            return "—"
        }
        // Owner: numbers/dates always English digits, even in Persian.
        var df: java.text.DateFormat? = java.text.DateFormat.getDateTimeInstance(java.text.DateFormat.MEDIUM, java.text.DateFormat.SHORT, java.util.Locale.US)
        return (df)!!.format(java.util.Date(epochMs))
    }
    internal open fun fmtBytes(raw: Long): String? {
        return localizeDigits(L10n.bytes(this, raw))
    }
    internal open fun fmtDur(rawSec: Long): String? {
        return localizeDigits(L10n.duration(this, if (rawSec < 0L) 0L else rawSec))
    }
    companion object {
        @Volatile var startupRan9: Boolean = false
        internal @JvmStatic fun encodeFragment(s: String?): String? {
            try {
                return (java.net.URLEncoder.encode(s, "UTF-8"))!!.replace("+", "%20")
            } catch (e: Exception) {
                return s
            }
        }
        internal @JvmStatic fun waitExit(proc: Process?, timeoutMs: Long): Boolean {
            var end: Long = (System.currentTimeMillis() + timeoutMs)
            __loop423@ while ((System.currentTimeMillis() < end)) {
                try {
                    (proc)!!.exitValue()
                    return true
                } catch (e: IllegalThreadStateException) {
                    try {
                        Thread.sleep((100).toLong())
                    } catch (ie: InterruptedException) {
                        return false
                    }
                }
            }
            return false
        }
        internal @JvmStatic fun writeFileAtomic(f: java.io.File?, content: String?) {
            var tmp: java.io.File? = java.io.File((f)!!.getParentFile(), (java.lang.String.valueOf((f)!!.getName()) + ".tmp"))
            val fos: java.io.FileOutputStream? = java.io.FileOutputStream(tmp)
            var __ex424: Throwable? = null
            try {
                (fos)!!.write(((content)!!.toByteArray(java.nio.charset.StandardCharsets.UTF_8))!!)
                (fos)!!.flush()
                (fos)!!.getFD()!!.sync()
            } catch (__t: Throwable) { __ex424 = __t; throw __t } finally {
                try { fos?.close() } catch (__ce: Throwable) { if (__ex424 == null) throw __ce else __ex424!!.addSuppressed(__ce) }
            }
            if (!((tmp)!!.renameTo(f))) {
                val fos: java.io.FileOutputStream? = java.io.FileOutputStream(f)
                var __ex425: Throwable? = null
                try {
                    (fos)!!.write(((content)!!.toByteArray(java.nio.charset.StandardCharsets.UTF_8))!!)
                } catch (__t: Throwable) { __ex425 = __t; throw __t } finally {
                    try { fos?.close() } catch (__ce: Throwable) { if (__ex425 == null) throw __ce else __ex425!!.addSuppressed(__ce) }
                }
                (tmp)!!.delete()
            }
        }
        internal @JvmStatic fun copyFile(src: java.io.File?, dst: java.io.File?) {
            val `in`: java.io.InputStream? = java.io.FileInputStream(src)
            val `out`: java.io.OutputStream? = java.io.FileOutputStream(dst)
            var __ex426: Throwable? = null
            try {
                var __ex427: Throwable? = null
                try {
                    var buf: ByteArray? = ByteArray(8192)
                    var n: Int = 0
                    __loop428@ while (((run { n = (`in`)!!.read(buf); n }) > 0)) {
                        (`out`)!!.write((buf)!!, 0, n)
                    }
                } catch (__t: Throwable) { __ex427 = __t; throw __t } finally {
                    try { `out`?.close() } catch (__ce: Throwable) { if (__ex427 == null) throw __ce else __ex427!!.addSuppressed(__ce) }
                }
            } catch (__t: Throwable) { __ex426 = __t; throw __t } finally {
                try { `in`?.close() } catch (__ce: Throwable) { if (__ex426 == null) throw __ce else __ex426!!.addSuppressed(__ce) }
            }
        }
        internal @JvmStatic fun sleepScan(session: AetherEngine.ScanSession?, ms: Long) {
            var end: Long = (System.currentTimeMillis() + ms)
            __loop429@ while ((!((session)!!.isCancelled()) && (System.currentTimeMillis() < end))) {
                try {
                    Thread.sleep(Math.min((25).toLong(), Math.max((1).toLong(), (end - System.currentTimeMillis()))))
                } catch (e: InterruptedException) {
                    (Thread.currentThread())!!.interrupt()
                    return
                }
            }
        }
        internal @JvmStatic fun joinStr(sep: String?, parts: Iterable<String?>?): String? {
            var sb: StringBuilder? = StringBuilder()
            __loop430@ for (part in (parts)!!) {
                if (((sb)!!.length > 0)) {
                    (sb)!!.append(sep)
                }
                (sb)!!.append(part)
            }
            return (sb)!!.toString()
        }
        internal @JvmStatic fun stageProgress(stage: String?, status: Int): Float {
            if ((status == IcyVpnService.ST_CONNECTED)) {
                return 1f
            }
            if ((status != IcyVpnService.ST_CONNECTING)) {
                return 0f
            }
            if ("core-init".equals(stage)) {
                return 0.2f
            }
            if ("config".equals(stage)) {
                return 0.4f
            }
            if ("tun".equals(stage)) {
                return 0.55f
            }
            if ("core-start".equals(stage)) {
                return 0.75f
            }
            if ("probe".equals(stage)) {
                return 0.9f
            }
            return 0.1f
        }
        /** Permits for in-flight DNS resolutions; a permit is
         *  held by the resolver thread until getAllByName
         *  returns, so stuck resolvers cannot pile up past 16
         *  however wide the ping pool is. */
        internal val dnsPermits: java.util.concurrent.Semaphore =
            java.util.concurrent.Semaphore(16)
        internal @JvmStatic fun resolvePublic(host: String?): java.net.InetAddress? {
            var all: MutableList<java.net.InetAddress?>? = resolvePublicAll(host)
            return if (all == null || (all)!!.isEmpty()) null else (all)!![0]
        }
        /** resolvePublicAll with a hard caller deadline; the
         *  abandoned resolver thread is daemon, quarantined
         *  by its permit, and its late result is discarded. */
        internal @JvmStatic fun resolvePublicAllTimed(host: String?,
                timeoutMs: Long): MutableList<java.net.InetAddress?>? {
            if (timeoutMs <= 0L) return null
            return resolvePublicAll(host, timeoutMs)
        }
        /** Bounded public-only resolution: getAllByName has no
         *  timeout and socket close cannot interrupt it, so it runs
         *  on a daemon thread joined for at most 3s. Any private
         *  answer poisons the whole result (rebinding guard);
         *  otherwise ALL validated addresses return so the caller
         *  can try the next family instead of faking -1. */
        internal @JvmStatic fun resolvePublicAll(host: String?):
                MutableList<java.net.InetAddress?>? {
            return resolvePublicAll(host, 3000L)
        }
        internal @JvmStatic fun resolvePublicAll(host: String?,
                timeoutMs: Long):
                MutableList<java.net.InetAddress?>? {
            if (timeoutMs <= 0L) return null
            var box: Array<Any?> = arrayOfNulls<Any>(1)
            var th: Thread = Thread({
                var held: Boolean = false
                try {
                    // Permit held by this thread until the
                    // resolver actually returns (quarantine).
                    dnsPermits.acquire()
                    held = true
                    box[0] = java.net.InetAddress.getAllByName(
                        (host)!!.trim { it <= ' ' })
                } catch (e: Throwable) { box[0] = null }
                finally { if (held) dnsPermits.release() }
            })
            th.isDaemon = true
            th.start()
            try { th.join(timeoutMs) } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                return null
            }
            if (th.isAlive) return null
            var all: Array<java.net.InetAddress?>? =
                box[0] as Array<java.net.InetAddress?>?
            if (all == null || (all)!!.size == 0) return null
            var out: MutableList<java.net.InetAddress?> = ArrayList()
            for (a in (all)!!) {
                if (a == null) return null
                var h: String? = (a)!!.getHostAddress()
                if ((((((a)!!.isLoopbackAddress() || (a)!!.isLinkLocalAddress()) || (a)!!.isSiteLocalAddress()) || (a)!!.isAnyLocalAddress()) || Routing.isPrivateIp((if ((h == null)) "" else h)))) {
                    return null
                }
                out.add(a)
            }
            return out
        }
        internal @JvmStatic fun providerUrl(raw: String?): String? {
            if ((raw == null)) {
                return ""
            }
            var t: String = (raw)!!.trim { it <= ' ' }
            if (((t)!!.isEmpty() || ((t)!!.length > 2048))) {
                return ""
            }
            var i____loop432: Int = 0
            __loop432@ while ((i____loop432 < (t)!!.length)) {
                var ch: Char = (t)!![i____loop432]
                if (((ch <= ' ') || ((ch).toInt() == 0x7f))) {
                    return ""
                }
                i____loop432++
            }
            try {
                var uri: java.net.URI? = java.net.URI(t)
                if (!("https".equals((uri)!!.getScheme(), true))) {
                    return ""
                }
                if (((uri)!!.getUserInfo() != null)) {
                    return ""
                }
                var host: String? = (uri)!!.getHost()
                if (((host == null) || (host)!!.isEmpty())) {
                    return ""
                }
                var port: Int = (uri)!!.getPort()
                if (((port == 0) || (port > 65535))) {
                    return ""
                }
                var `out`: StringBuilder? = StringBuilder("https://")
                var h: String? = (host)!!.lowercase(java.util.Locale.ROOT)
                if (((h)!!.startsWith("[") && (h)!!.endsWith("]"))) {
                    (`out`)!!.append(h)
                } else if ((h)!!.contains(":")) {
                    (((`out`)!!.append('['))!!.append(h))!!.append(']')
                } else {
                    (`out`)!!.append(h)
                }
                if (((port > 0) && (port != 443))) {
                    ((`out`)!!.append(':'))!!.append(port)
                }
                var path: String? = (uri)!!.getRawPath()
                if (((path != null) && !((path)!!.isEmpty()))) {
                    (`out`)!!.append(path)
                }
                var query: String? = (uri)!!.getRawQuery()
                if (((query != null) && !((query)!!.isEmpty()))) {
                    ((`out`)!!.append('?'))!!.append(query)
                }
                return (`out`)!!.toString()
            } catch (e: Exception) {
                return ""
            }
        }
        internal @JvmStatic fun providerHost(raw: String?): String? {
            var url: String? = providerUrl(raw)
            if ((url)!!.isEmpty()) {
                return ""
            }
            try {
                var host: String? = java.net.URI(url).getHost()
                return (if ((host == null)) "" else host)
            } catch (e: Exception) {
                return ""
            }
        }
        private @JvmStatic fun aeIdx(values: Array<String?>?, v: String?): Int {
            var i____loop433: Int = 0
            __loop433@ while ((i____loop433 < (values)!!.size)) {
                if (((values)!![i____loop433])!!.equals(v)) {
                    return i____loop433
                }
                i____loop433++
            }
            return 0
        }
        private @JvmStatic fun chooserValues(values: Array<String?>?, cur: String?): Array<String?>? {
            if (((cur == null) || (cur)!!.isEmpty())) {
                return values
            }
            __loop434@ for (v in (values)!!) {
                if ((v)!!.equals(cur)) {
                    return values
                }
            }
            var `out`: Array<String?>? = arrayOfNulls<String>(((values)!!.size + 1))
            (`out`)!![0] = cur
            System.arraycopy(values, 0, `out`, 1, (values)!!.size)
            return `out`
        }
        internal @JvmStatic fun rollbackWarpIdentity(dir: java.io.File?, moved: MutableList<Array<java.io.File?>?>?, backup: java.io.File?): Boolean {
            var now: Array<java.io.File?>? = (dir)!!.listFiles()
            if ((now != null)) {
                __loop435@ for (`file` in (now)!!) {
                    if (((`file`)!!.isFile() && AetherEngine.isIdentityFile((`file`)!!.getName()))) {
                        (`file`)!!.delete()
                    }
                }
            }
            var all: Boolean = true
            __loop436@ for (pair in (moved)!!) {
                if ((((pair)!![1])!!.exists() && !(((pair)!![1])!!.renameTo((pair)!![0])))) {
                    all = false
                }
                if ((!(((pair)!![0])!!.exists()) || (((pair)!![0])!!.length() == (0).toLong()))) {
                    all = false
                }
            }
            if ((!(all) && (backup != null))) {
                try {
                    java.io.File(backup, ".restore-failed").createNewFile()
                } catch (ignored: Exception) {
                }
                IcyVpnService.log("log_aether_line", "WARP rollback restore failed; backup kept")
            }
            return all
        }
        internal @JvmStatic fun pruneWarpKeyBackups(dir: java.io.File?, keep: java.io.File?) {
            var files: Array<java.io.File?>? = (dir)!!.listFiles()
            if ((files == null)) {
                return
            }
            __loop437@ for (`file` in (files)!!) {
                if (((((`file`)!!.isDirectory() && ((`file`)!!.getName())!!.startsWith("keys-backup-")) && !((`file`)!!.equals(keep))) && !(java.io.File(`file`, ".restore-failed").exists()))) {
                    deleteRecursive(`file`)
                }
            }
        }
        internal @JvmStatic fun deleteRecursive(`file`: java.io.File?) {
            if (((`file` == null) || !((`file`)!!.exists()))) {
                return
            }
            var kids: Array<java.io.File?>? = (`file`)!!.listFiles()
            if ((kids != null)) {
                __loop438@ for (k in (kids)!!) {
                    deleteRecursive(k)
                }
            }
            (`file`)!!.delete()
        }
        private @JvmStatic fun textOf(f: MutableMap<String?, EditText?>?, key: String?): String? {
            var e: EditText? = (f)!!.`get`(key)
            return (if ((e == null)) "" else ((e)!!.getText())!!.toString())
        }
        internal @JvmStatic fun nonSessionSetting(key: String?): Boolean {
            return ((Health.nonSessionToggle(key) || "autoTestAfterUpdate".equals(key)) || "concurrentTests".equals(key))
        }
        /** All signer cert hashes incl. rotation history
         *  (SigningInfo.signingCertificateHistory, API 28+). */
        internal @JvmStatic fun signerCertHexes(
                info: android.content.pm.PackageInfo?): MutableList<String?>? {
            var out: MutableList<String?>? = ArrayList<String?>()
            try {
                if (info == null) return out
                if ((android.os.Build.VERSION.SDK_INT >= 28)
                        && ((info)!!.signingInfo != null)) {
                    var hist: Array<android.content.pm.Signature?>? =
                        ((info)!!.signingInfo)!!.signingCertificateHistory
                    if (hist != null) for (s in hist) {
                        if (s != null) (out)!!.add(
                            Updater.certSha256Hex(s.toByteArray()))
                    }
                    var sigs: Array<android.content.pm.Signature?>? =
                        ((info)!!.signingInfo)!!.getApkContentsSigners()
                    if (sigs != null) for (s in sigs) {
                        if (s != null) (out)!!.add(
                            Updater.certSha256Hex(s.toByteArray()))
                    }
                }
                if (((info)!!.signatures != null)) {
                    for (s in ((info)!!.signatures)!!) {
                        if (s != null) (out)!!.add(
                            Updater.certSha256Hex(s.toByteArray()))
                    }
                }
            } catch (ignored: Exception) {
            }
            return out
        }
        internal @JvmStatic fun firstSigner(info: android.content.pm.PackageInfo?): ByteArray? {
            try {
                if (((android.os.Build.VERSION.SDK_INT >= 28) && ((info)!!.signingInfo != null))) {
                    var sigs: Array<android.content.pm.Signature?>? = ((info)!!.signingInfo)!!.getApkContentsSigners()
                    if (((sigs != null) && ((sigs)!!.size > 0))) {
                        return ((sigs)!![0])!!.toByteArray()
                    }
                }
                if ((((info)!!.signatures != null) && (((info)!!.signatures)!!.size > 0))) {
                    return (((info)!!.signatures)!![0])!!.toByteArray()
                }
            } catch (ignored: Exception) {
            }
            return null
        }
        internal const val COPY_MAX_CHARS: Int = 200000
        internal @JvmStatic fun copyable(s: String?): Boolean {
            // Blank is empty (audit f95122aa): spaces are not a
            // successful copy.
            return ((!(s.isNullOrBlank())) && ((s)!!.length <= COPY_MAX_CHARS))
        }
    }
}
