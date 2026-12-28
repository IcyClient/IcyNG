package com.ali.icyng;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.os.PowerManager;
import libv2ray.CoreCallbackHandler;
import libv2ray.CoreController;
import libv2ray.Libv2ray;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.List;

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
public class IcyVpnService extends VpnService {
    public static final String ACTION_START = "com.ali.icyng.START";
    public static final String ACTION_STOP = "com.ali.icyng.STOP";
    public static final String ACTION_TOGGLE = "com.ali.icyng.TOGGLE";
    public static final String ACTION_RESTART = "com.ali.icyng.RESTART";
    public static final String ACTION_REFRESH = "com.ali.icyng.REFRESH";

    public static volatile boolean running = false;
    public static final int ST_DISCONNECTED = 0, ST_CONNECTING = 1, ST_CONNECTED = 2, ST_ERROR = 3;
    public static volatile int statusCode = ST_DISCONNECTED;
    public static volatile String statusArg = "";
    public static volatile String activeName = "";
    public static volatile String activeId = "";
    /** Live session ping: Health.PING_UNKNOWN (-2, UI "—") until this
     *  session's probe through the tunnel succeeds; never the stored
     *  profile ping and never -1 (that means a probe really failed). */
    public static volatile long activePingMs = Health.PING_UNKNOWN;
    private volatile boolean livePingBusy = false;
    public static volatile String exitIp = "";
    public static volatile String exitCountry = "";
    public static volatile String exitCity = "";
    public static volatile long startedAt = 0;
    public static volatile long upBytes = 0, downBytes = 0;
    public static volatile long upSpeed = 0, downSpeed = 0;
    /** Real direct-outbound speed (core stats "direct" tag). */
    public static volatile long directUpSpeed = 0, directDownSpeed = 0;
    /** Direct-outbound session bytes (health load verdict only;
     *  upBytes/downBytes stay the proxy totals the UI shows). */
    static volatile long directUpBytes = 0, directDownBytes = 0;
    /** Last successful stats read (epoch ms, 0 = none this
     *  session): health must know when its byte counters are
     *  stale instead of restarting on frozen numbers. */
    private static volatile long lastStatsOkAtMs = 0;
    /** Session loopback proxy credentials (audit v2.44A): user
     *  proxy credentials when configured, else ephemeral. Never
     *  logged; cleared on teardown. Internal fetchers/probes
     *  authenticate with them; other apps cannot ride the
     *  loopback SOCKS/HTTP unauthenticated. */
    public static volatile String sessionLoopbackUser = "";
    public static volatile String sessionLoopbackPass = "";
    public static volatile boolean proxyOnlyActive = false;
    public static volatile boolean pingApplicableActive = true;
    /** Actual SOCKS port of the live session (dynamicPort-safe). */
    public static volatile int sessionSocksPort = 10808;
    /** Log entries {stringResName|"raw", arg1, arg2}; args are redacted. */
    public static final List<String[]> logs = new ArrayList<>();

    private ParcelFileDescriptor tun;
    private volatile int tunOwnerGen = -1;
    private final AetherEngine aetherEngine = new AetherEngine();
    public static volatile boolean aetherActive = false;
    private final SingBoxEngine singBoxEngine = new SingBoxEngine();
    public static volatile boolean singBoxActive = false;
    public static volatile String currentStage = "";
    private CoreController core;
    private Thread statsThread;
    private Thread healthThread;
    private volatile String lastProfileId = "";
    // Static: state is static, so generation must survive
    // destroy/recreate or a stale instance teardown can clear
    // a newer session (audit v2.54).
    private static final java.util.concurrent.atomic.AtomicInteger generation =
            new java.util.concurrent.atomic.AtomicInteger(0);
    private volatile AetherEngine trialEngineRef = null;
    // Anti-flapping: bounded automatic restarts, debounced network events.
    private final java.util.ArrayDeque<Long> autoRestartTimes =
            new java.util.ArrayDeque<>();
    private volatile long lastNetworkEventMs = 0;
    private volatile boolean autoRestartInFlight = false;
    // Lifecycle ownership: teardown/publish decisions are made
    // under this lock with the generation rechecked inside, so a
    // stale recovery/health thread can never kill a newer
    // session (audit v2.33). Long start work stays outside it.
    private static final Object lifecycleLock = new Object();
    private int coreOwnerGen = -1;

    /** At most 2 automatic restarts in any 10 minutes; beyond that the
     *  connection stops once with a clear error instead of flapping. */
    synchronized boolean claimAutoRestart() {
        long now = System.currentTimeMillis();
        while (!autoRestartTimes.isEmpty()
                && now - autoRestartTimes.peekFirst() > 600_000L) {
            autoRestartTimes.pollFirst();
        }
        if (autoRestartInFlight || autoRestartTimes.size() >= 2) return false;
        autoRestartTimes.addLast(now);
        autoRestartInFlight = true;
        return true;
    }

    public static void log(String resName, String... args) {
        synchronized (logs) {
            String[] e = new String[3];
            e[0] = resName;
            e[1] = args.length > 0 ? Health.redact(args[0]) : "";
            e[2] = args.length > 1 ? Health.redact(args[1]) : "";
            logs.add(e);
            while (logs.size() > 300) logs.remove(0);
        }
    }
    public static void logRaw(String s) { log("raw", s); }

    /** Engine log lines arrive already redacted by the engine's
     *  log thread; running the 11-regex redactor a second time
     *  per line is pure CPU under heavy traffic (audit v2.42). */
    static void logRawRedacted(String s) {
        synchronized (logs) {
            String[] e = new String[3];
            e[0] = "raw";
            e[1] = s == null ? "" : s;
            e[2] = "";
            logs.add(e);
            while (logs.size() > 300) logs.remove(0);
        }
    }

    @Override
    protected void attachBaseContext(Context base) {
        super.attachBaseContext(L10n.wrap(base));
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        try {
            return onStartCommandInner(intent, flags, startId);
        } catch (Throwable e) {
            // Stored data / native load must never crash the service
            // on start (always-on VPN restarts it after an update).
            log("log_stage_failed", "start",
                    Health.redact(String.valueOf(e.getMessage())));
            running = false;
            statusCode = ST_ERROR;
            statusArg = Health.redact(String.valueOf(e.getMessage()));
            // Teardown off the main thread (audit v2.52 ANR):
            // engine stop can wait seconds.
            try { stopAllAsync(generation.get()); }
            catch (Throwable ignored) {}
            try { stopForeground(true); } catch (Throwable ignored) {}
            stopSelf();
            try { refreshSurfaces(); } catch (Throwable ignored) {}
            return START_NOT_STICKY;
        }
    }

    private int onStartCommandInner(Intent intent, int flags, int startId) {
        String action = intent == null ? "" : String.valueOf(intent.getAction());
        // Every FGS start must call startForeground promptly, even
        // stop/invalid paths (audit v2.18: Android 12+ crash).
        try { startForegroundWith(activeName); } catch (Throwable ignored) {}
        if (intent == null || "android.net.VpnService".equals(action)) {
            // Always-on VPN / sticky restart: connect selected profile.
            Profile sel = selectedProfile();
            if (sel == null) { stopForeground(true); stopSelf(); return START_NOT_STICKY; }
            if (!running && statusCode != ST_CONNECTING) startProfile(sel);
            return START_STICKY;
        }
        if (ACTION_REFRESH.equals(action)) {
            // Language/theme change: re-render notification + widget
            // in the new locale without touching the connection.
            if (running || statusCode == ST_CONNECTING) updateNotification();
            refreshSurfaces();
            if (!running && statusCode != ST_CONNECTING) {
                stopForeground(true); stopSelf();
            }
            return START_NOT_STICKY;
        }
        if (ACTION_STOP.equals(action)) {
            persistWasConnected(false, "");
            int stopGen = generation.incrementAndGet();
            generationSnapshot = stopGen;
            stopAllAsync(stopGen);
            return START_NOT_STICKY;
        }
        if (ACTION_RESTART.equals(action)) {
            boolean wasRunning = running;
            statusCode = ST_CONNECTING;
            syncFetchGate();
            if (AetherEngine.SCAN_ACTIVE.get()) {
                // Scan owns the engine ports: keep a healthy live
                // session untouched instead of showing ERROR while
                // traffic still flows (audit v2.28).
                statusCode = wasRunning ? ST_CONNECTED : ST_DISCONNECTED;
                statusArg = "";
                syncFetchGate();
                refreshSurfaces();
                return START_NOT_STICKY;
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
            String pid = intent == null ? ""
                    : intent.getStringExtra("profileId");
            Profile p = (pid != null && !pid.isEmpty())
                    ? profileById(pid) : profileById(lastProfileId);
            // Restart means THIS profile: if it was deleted/replaced
            // while connected, silently connecting the selected
            // other server is wrong (audit v2.29). Only a restart
            // with no recorded profile may use the selection.
            if (p == null && (pid == null || pid.isEmpty())
                    && (lastProfileId == null
                    || lastProfileId.isEmpty())) p = selectedProfile();
            if (p != null) lastProfileId = p.id;
            if (p == null) {
                if (wasRunning) {
                    // Invalid restart must not kill a healthy
                    // session (audit v2.39).
                    statusCode = ST_CONNECTED; statusArg = "";
                    syncFetchGate(); refreshSurfaces();
                    return START_NOT_STICKY;
                }
                statusCode = ST_ERROR;
                statusArg = getString(R.string.log_invalid_config);
                log("log_invalid_config");
                refreshSurfaces();
                stopForeground(true); stopSelf();
                return START_NOT_STICKY;
            }
            final Profile target = p;
            final int gen = generation.incrementAndGet(); generationSnapshot = gen;
            log("log_restarting");
            startForegroundWith(target.name);
            new Thread(() -> runRecovery(target, gen)).start();
            return START_STICKY;
        }
        if (ACTION_TOGGLE.equals(action)) {
            if (running || statusCode == ST_CONNECTING) {
                persistWasConnected(false, "");
                int stopGen = generation.incrementAndGet();
                generationSnapshot = stopGen;
                stopAllAsync(stopGen);
                return START_NOT_STICKY;
            }
            Profile sel = selectedProfile();
            if (sel == null) { log("log_invalid_config"); stopForeground(true); stopSelf(); return START_NOT_STICKY; }
            startProfile(sel);
            return START_STICKY;
        }
        // ACTION_START: profileId preferred, link kept for compatibility.
        Profile p = null;
        String pid = intent == null ? "" : intent.getStringExtra("profileId");
        if (pid != null && !pid.isEmpty()) p = profileById(pid);
        if (p == null) {
            String link = intent == null ? "" : intent.getStringExtra("link");
            List<Profile> parsed = Profile.parseImport(link == null ? "" : link);
            if (!parsed.isEmpty()) {
                p = parsed.get(0);
                Profile stored = profileById(p.id);
                if (stored != null) p = stored;
            }
        }
        // Bare ACTION_START (connect-after-boot sends no profileId/
        // link) falls back to the selected profile, like toggle/
        // always-on already did (audit v2.23: boot never connected).
        // An explicit id/link that no longer resolves must NOT
        // silently connect a different selected server.
        boolean explicit = (pid != null && !pid.isEmpty())
                || (intent != null
                    && intent.getStringExtra("link") != null
                    && !intent.getStringExtra("link").isEmpty());
        if (p == null && !explicit) p = selectedProfile();
        if (p == null && running) {
            // Stale/invalid start intent must not destroy a
            // healthy live session (audit v2.39).
            log("log_invalid_config"); refreshSurfaces();
            return START_NOT_STICKY;
        }
        if (p == null && explicit) {
            statusCode = ST_ERROR;
            statusArg = getString(R.string.log_invalid_config);
            log("log_invalid_config");
            refreshSurfaces();
        }
        if (p == null) { log("log_invalid_config"); stopForeground(true); stopSelf(); return START_NOT_STICKY; }
        startProfile(p);
        return START_STICKY;
    }

    static void syncFetchGate() {
        // Any CONNECTING state blocks direct fetch, even while the
        // old session is still tearing down (audit v2.39): the old
        // SOCKS is dying, so neither direct nor stale-proxy fetch
        // is proven safe.
        Updater.fetchBlockedConnecting = statusCode == ST_CONNECTING;
        if (Updater.fetchBlockedConnecting) {
            // Idle-started direct fetches must not keep leaking
            // real IP/DNS into the connecting window (v2.51).
            Health.cancelDirectFetches();
        }
    }
    /** Persist was-connected (v2.56): an app update kills the
     *  process and TUN; BootReceiver reconnects on
     *  MY_PACKAGE_REPLACED only when this flag says the VPN was
     *  actually connected, regardless of connectAfterBoot.
     *  Commit, not apply: the process may die immediately. */
    void persistWasConnected(boolean connected, String profileId) {
        try {
            Store st = new Store(this);
            st.setBoolCommit("wasConnected", connected);
            st.setStrCommit("wasConnectedProfileId",
                    connected && profileId != null ? profileId : "");
        } catch (Throwable ignored) {}
    }

    /** Zero ALL speeds incl. direct: several paths zeroed only
     *  proxy speed, so direct speed stayed stale after
     *  disconnect/restart (audit v2.44A). */
    static void zeroSpeeds() {
        upSpeed = 0; downSpeed = 0;
        directUpSpeed = 0; directDownSpeed = 0;
    }

    private static long totalSpeedNow() {
        return Health.totalSpeedBytesPerSec(
                upSpeed, downSpeed, directUpSpeed, directDownSpeed);
    }

    private static long totalBytesForHealth() {
        // Proxy bytes only (audit v2.46): heavy direct (Iran/LAN)
        // traffic must not prove a dead proxy alive. Total speed
        // still feeds the saturation/inconclusive side, since a
        // saturated link starves the probe either way.
        return upBytes + downBytes;
    }

    private static long statsAgeMs() {
        long at = lastStatsOkAtMs;
        return at <= 0 ? -1 : System.currentTimeMillis() - at;
    }

    /** Install the session credentials for HttpURLConnection
     *  SOCKS users (updater/subscription/exit-IP UI). Only ever
     *  answered for the loopback session port, never for a
     *  remote server's 401 challenge. The critical connect
     *  probe does not rely on this (Health.httpsGetViaSocks). */
    private static void installLoopbackAuthenticator() {
        final String user = sessionLoopbackUser;
        final String pass = sessionLoopbackPass;
        final int port = sessionSocksPort;
        if (!Health.loopbackCredsUsable(user, pass)) return;
        java.net.Authenticator.setDefault(new java.net.Authenticator() {
            @Override protected java.net.PasswordAuthentication
                    getPasswordAuthentication() {
                if ("127.0.0.1".equals(getRequestingHost())
                        && getRequestingPort() == port) {
                    return new java.net.PasswordAuthentication(
                            user, pass.toCharArray());
                }
                return null;
            }
        });
    }

    private static void clearLoopbackCreds() {
        sessionLoopbackUser = "";
        sessionLoopbackPass = "";
        try { java.net.Authenticator.setDefault(null); }
        catch (Throwable ignored) {}
    }

    private void startProfile(Profile p) {
        // Write-then-read ordering with scan claim (CAS + recheck):
        // either scan sees CONNECTING or we see SCAN_ACTIVE.
        boolean wasRunning = running;
        statusCode = ST_CONNECTING;
        if (AetherEngine.SCAN_ACTIVE.get()) {
            log("log_invalid_config");
            // Never kill a healthy live session because a scan is
            // running; only an idle service stops itself.
            statusCode = wasRunning ? ST_CONNECTED : ST_DISCONNECTED;
            statusArg = "";
            syncFetchGate();
            if (!wasRunning) { stopForeground(true); stopSelf(); }
            refreshSurfaces();
            return;
        }
        autoRestartInFlight = false;
        lastProfileId = p.id;
        // Not p.pingMs: that stored value is stale and would be shown
        // as if it were this session's live ping before any probe ran.
        activePingMs = Health.PING_UNKNOWN;
        exitIp = ""; exitCountry = ""; exitCity = "";
        startedAt = 0;
        upBytes = 0; downBytes = 0;
        directUpBytes = 0; directDownBytes = 0;
        zeroSpeeds();
        lastStatsOkAtMs = 0;
        livePingBusy = false;
        clearLoopbackCreds();
        statusCode = ST_CONNECTING;
        syncFetchGate();
        final int gen = generation.incrementAndGet(); generationSnapshot = gen;
        startForegroundWith(p.name);
        new Thread(() -> runRecovery(p, gen)).start();
    }

    private Profile selectedProfile() {
        Store store = new Store(this);
        StoreData.Data data = store.loadData();
        List<Profile> list = data.profiles;
        String sel = store.getSelectedId();
        for (Profile p : list) if (p.id.equals(sel)) return p;
        for (Profile p : list) if (p.id.equals(data.selectedId)) return p;
        // A set-but-missing selection must not silently connect a
        // different server (boot/widget/tile, audit v2.26). First
        // profile only when nothing was ever selected.
        boolean everSelected = (sel != null && !sel.isEmpty())
                || (data.selectedId != null && !data.selectedId.isEmpty());
        return everSelected || list.isEmpty() ? null : list.get(0);
    }

    /** Recovery thread body: a native/Error failure must surface as
     *  ST_ERROR, never a dead thread stuck on Connecting. */
    private void runRecovery(Profile p, int gen) {
        try {
            // A stale recovery thread must not stop the core/TUN
            // of a newer session (audit v2.28 ownership race).
            // Claim CONNECTING + teardown atomically for THIS
            // generation only: a stale thread must not stop the
            // core/TUN of a newer session (audit v2.33).
            synchronized (lifecycleLock) {
                if (gen != generation.get()) return;
                statusCode = ST_CONNECTING;
                // Switch/restart: hold the TUN (routes stay up,
                // traffic blackholes) until the new core's
                // establish replaces it: no direct leak window.
                stopCoreOnlyLocked(true);
                // No coreOwnerGen claim here: ownership is claimed
                // atomically at each resource start (claimResources),
                // so a stale start still in flight keeps owning its
                // engine/core until its own cleanup runs.
            }
            startWithRecovery(p, gen);
        } catch (Throwable e) {
            if (gen != generation.get()) { stopCoreOnlyOwned(gen); return; }
            log("log_stage_failed", currentStage,
                    Health.redact(String.valueOf(e.getMessage())));
            autoRestartInFlight = false;
            running = false;
            statusCode = ST_ERROR;
            statusArg = Health.redact(String.valueOf(e.getMessage()));
            try { if (!stopAllIfCurrent(gen)) return; }
            catch (Throwable ignored) {}
            try { stopForeground(true); } catch (Throwable ignored) {}
            stopSelf();
            try { refreshSurfaces(); } catch (Throwable ignored) {}
        }
    }

    /** Bounded small-file read (cert/key PEM), "" on any failure. */
    private static String readSmallFile(java.io.File f) {
        try {
            if (f == null || !f.isFile() || f.length() > 65_536) return "";
            byte[] data = new byte[(int) f.length()];
            try (java.io.FileInputStream in =
                    new java.io.FileInputStream(f)) {
                int off = 0, n;
                while (off < data.length
                        && (n = in.read(data, off, data.length - off)) >= 0) {
                    off += n;
                }
                if (off != data.length) return "";
            }
            return new String(data, java.nio.charset.StandardCharsets.UTF_8);
        } catch (Exception e) {
            return "";
        }
    }

    private Profile profileById(String id) {
        if (id == null || id.isEmpty()) return null;
        for (Profile p : new Store(this).loadProfiles()) if (p.id.equals(id)) return p;
        return null;
    }

    public static int currentGeneration() { return generationSnapshot; }
    private static volatile int generationSnapshot = 0;
    void refreshSurfaces() {
        IcyWidgetProvider.refreshAll(this);
        IcyTileService.requestUpdate(this);
    }

    /** Extract geoip/geosite from APK assets to filesDir (core
     *  asset path). Returns true only when BOTH files are really
     *  usable afterwards (audit v2.44A): extraction failures and
     *  truncated files previously only logged, then the core
     *  started with missing geo data and routing broke inside
     *  it. A user-updated file (hash-verified at install) wins
     *  over the bundled copy; a corrupt/empty updated file falls
     *  back to the bundled copy instead of being kept. */
    public static boolean extractGeoAssets(Context ctx) {
        File dir = ctx.getFilesDir();
        GeoUpdate.recoverGeoSet(dir);
        boolean allOk = true;
        for (String name : new String[]{"geoip.dat", "geosite.dat"}) {
            File out = new File(dir, name);
            boolean userUpdated = GeoUpdate.isGeoUpdated(dir, name);
            if (userUpdated && Health.geoAssetUsable(
                    out.exists(), out.length(), -1, true)) {
                continue;
            }
            try (InputStream in = ctx.getAssets().open(name)) {
                long assetSize = in.available();
                if (!userUpdated && Health.geoAssetUsable(
                        out.exists(), out.length(), assetSize, false)) {
                    continue;
                }
                File tmp = new File(dir, name + ".tmp");
                try (FileOutputStream fos = new FileOutputStream(tmp)) {
                    byte[] buf = new byte[65536];
                    int n;
                    while ((n = in.read(buf)) >= 0) fos.write(buf, 0, n);
                }
                if (!Health.geoAssetUsable(tmp.exists(), tmp.length(),
                        assetSize, false)) {
                    tmp.delete();
                    log("log_geo_extract_failed", name);
                    allOk = false;
                    continue;
                }
                if (!tmp.renameTo(out)) {
                    // Fallback: direct copy over, then verify.
                    try (InputStream in2 = ctx.getAssets().open(name);
                         FileOutputStream fos = new FileOutputStream(out)) {
                        byte[] buf = new byte[65536];
                        int n;
                        while ((n = in2.read(buf)) >= 0) {
                            fos.write(buf, 0, n);
                        }
                    }
                    tmp.delete();
                }
                if (!Health.geoAssetUsable(out.exists(), out.length(),
                        assetSize, false)) {
                    log("log_geo_extract_failed", name);
                    allOk = false;
                }
            } catch (Throwable e) {
                // Asset itself unavailable (broken APK): an
                // existing non-empty file from a previous install
                // is still usable; nothing usable = fail closed.
                if (!Health.geoAssetUsable(out.exists(), out.length(),
                        -1, userUpdated)) {
                    log("log_geo_extract_failed", name);
                    allOk = false;
                }
            }
        }
        return allOk;
    }

    private static volatile boolean coreInited = false;
    /** Idempotent + synchronized: geo extract/init once per process
     *  AFTER success. A failed native init is not latched: the next
     *  connect retries it instead of every later start failing (or
     *  crashing) on an uninitialized core. Returns success. */
    public static synchronized boolean initCore(Context ctx) {
        // Geo guard on EVERY connect (audit v2.44A): a geo file
        // deleted/corrupted after the first init was never
        // re-extracted because coreInited latched. The native
        // env init itself still runs only once, after success.
        if (!extractGeoAssets(ctx)) {
            log("log_core_init_failed", "geo assets unavailable");
            return false;
        }
        if (coreInited) return true;
        try {
            Libv2ray.initCoreEnv(ctx.getFilesDir().getAbsolutePath(), "");
            coreInited = true;
            return true;
        } catch (Throwable e) {
            log("log_core_init_failed",
                    Health.redact(String.valueOf(e.getMessage())));
            return false;
        }
    }

    
    /** Start with probe verification + same-profile auto-reconnect. */
    private void startWithRecovery(Profile first, int gen) {
        // No overall connect cap (owner/QA): a slow-but-alive
        // config with ping must not be killed by a 45/200s wall.
        // Each attempt stays bounded (probe/engine timeouts) and
        // retries stay bounded by maxRetries; invalid config
        // (NR:) still fails immediately.
        Store store = new Store(this);
        boolean autoReconnect = store.getBool("autoReconnect", true);
        // Clamp a stored retry count: an old/corrupt value must not
        // turn recovery into an unbounded flap loop.
        int configuredRetries = Math.max(0,
                Math.min(5, store.getInt("maxRetries", 3)));
        int maxRetries = Health.maxRetriesFor(XrayConfig.needsEngine(first),
                configuredRetries);
        Profile current = first;
        boolean storedFirst = profileById(first.id) != null;
        int failures = 0;
        while (gen == generation.get()) {
            if (failures > 0 && storedFirst) {
                // Deleted/edited during backoff: never retry the
                // stale captured credential (audit v2.38).
                Profile fresh = profileById(current.id);
                if (fresh == null) {
                    autoRestartInFlight = false;
                    running = false;
                    statusCode = ST_ERROR;
                    statusArg = getString(R.string.log_invalid_config);
                    if (!stopAllIfCurrent(gen)) return;
                    stopForeground(true);
                    stopSelf();
                    refreshSurfaces();
                    return;
                }
                current = fresh;
            }
            String error = startCoreOnce(current, gen);
            if (error == null) {
                autoRestartInFlight = false;
                // Verified connected.
                startHealthMonitor(current, gen);
                return;
            }
            if (gen != generation.get() || "cancelled".equals(error)) {
                // Superseded/stopped: never overwrite the new state,
                // and never leave this session's engine/core/TUN
                // alive behind the newer one (start-after-stop).
                stopCoreOnlyOwned(gen);
                autoRestartInFlight = false;
                return;
            }
            failures++;
            if (!stopCoreOnlyIfCurrent(gen)) {
                autoRestartInFlight = false;
                return;
            }
            // Non-retryable errors carry an internal NR: prefix
            // (bad config/profile/per-app/native init): retrying the
            // same thing cannot fix them.
            boolean nonRetryable = error.startsWith("NR:");
            if (nonRetryable) error = error.substring(3);
            if (nonRetryable) failures = maxRetries + 1;
            boolean giveUpNow = nonRetryable;
            Health.Decision decision = giveUpNow ? Health.Decision.GIVE_UP
                    : Health.decide(failures, maxRetries, autoReconnect);
            if (decision == Health.Decision.GIVE_UP) {
                autoRestartInFlight = false;
                running = false;
                statusCode = ST_ERROR;
                statusArg = error;
                log("log_connection_error", error);
                // Atomic: a fresh user start in this window owns
                // the service and must not be stopSelf-ed.
                if (!stopAllIfCurrent(gen)) return;
                stopForeground(true);
                stopSelf();
                refreshSurfaces();
                return;
            }
            long wait = Health.backoffMs(failures - 1);
            log("log_reconnecting", current.name, String.valueOf(wait / 1000));
            statusCode = ST_CONNECTING;
            statusArg = "";
            refreshSurfaces();
            try { Thread.sleep(wait); } catch (InterruptedException e) {
                autoRestartInFlight = false; return;
            }
        }
        autoRestartInFlight = false;
    }

    /** Re-apply transient consent after a toLink/parse round-trip
     *  (toLink scrubs it; audit v2.27 Aether exit/best-country). */
    static Profile reapplyConsent(Profile p, boolean allowInsecure) {
        return reapplyConsent(p, allowInsecure, false);
    }
    static Profile reapplyConsent(Profile p, boolean allowInsecure,
                                  boolean userChoseDnsOutside) {
        if (p != null) {
            p.stripUserAllowInsecure();
            if (allowInsecure && !p.hasValidPin())
                p.params.put("user_allow_insecure", "1");
            // toLink/parse scrubs the dns-outside provenance marker
            // (it must never travel in a link); restore it only
            // from the original profile's explicit UI choice.
            p.stripUserDnsOutside();
            if (userChoseDnsOutside && p.dnsOutsideRequested())
                p.params.put(Profile.USER_DNS_OUTSIDE_KEY, "1");
        }
        return p;
    }

    /**
     * One start attempt. Returns null only after the post-start probe
     * through the tunnel succeeds; otherwise an error string.
     */
    private synchronized String startCoreOnce(Profile profile, int gen) {
        String result = startCoreOnceInner(profile, gen);
        if (result != null && gen != generation.get()) {
            // Every error/cancel path of a superseded session
            // cleans up the resources IT started (engine/core/TUN
            // may have come up after stopAll already ran); a newer
            // session's resources are never touched. Current-gen
            // errors are torn down by the recovery loop, which
            // holds the TUN across retries (no leak window).
            stopCoreOnlyOwned(gen);
        }
        return result;
    }

    /** Atomically claim resource ownership for gen, or fail if a
     *  stop/newer start already superseded it. Called immediately
     *  before each irreversible start (engine, TUN, core loop) so
     *  stopAllAsync/stopCoreOnlyOwned always know whose resources
     *  are live (start-after-stop). */
    private boolean claimResources(int gen) {
        synchronized (lifecycleLock) {
            if (gen != generation.get()) return false;
            coreOwnerGen = gen;
            return true;
        }
    }

    private String startCoreOnceInner(Profile profile, int gen) {
        if (gen != generation.get()) return "cancelled";
        String stage = "profile";
        currentStage = stage;
        // Work on a copy: transient user consent below must never
        // mutate the stored/shared profile (it could be saved back).
        Profile p = profile.copy();
        p.stripUserAllowInsecure();
        try {
            boolean allowInsecure = new Store(this)
                    .getBool("allowInsecureUser", false);
            boolean hasPin = p.hasValidPin();
            // Consent is recorded even when the main profile is
            // pinned: the detour hop may still need it, and every
            // builder keeps pin winning over insecure (audit v2.30).
            if (allowInsecure) {
                p.params.put("user_allow_insecure", "1");
                // Scope is explicit in the log: global user setting,
                // this connect only, certificate check skipped.
                if (!hasPin) logRaw(
                        "allowInsecure applied by user setting for "
                        + p.name + " (certificate check skipped)");
            }
            if (!p.isConnectable()) {
                return "NR:" + getString(R.string.log_unsupported_profile,
                        p.connectability());
            }
            // MITM/Serverless guards enforced in the service, so
            // widget/tile/boot/reconnect cannot bypass them. The
            // personal CA pair is really validated (parse, validity
            // window, CA constraints, self-signature, key match),
            // not just file existence: a corrupt/expired/mismatched
            // pair fails here with a clear code instead of breaking
            // traffic inside the core (audit v2.42).
            if (p.isCustomKind("mitm")) {
                String certStatus = Profile.mitmCertStatus(
                        readSmallFile(new java.io.File(
                                getFilesDir(), "mycert.crt")),
                        readSmallFile(new java.io.File(
                                getFilesDir(), "mycert.key")),
                        System.currentTimeMillis());
                if (!"ok".equals(certStatus)) {
                    logRaw("mitm cert not usable: " + certStatus);
                    return "NR:" + getString(R.string.mitm_cert_missing)
                            + " (" + certStatus + ")";
                }
            }
            pingApplicableActive = p.pingApplicable();
            statusCode = ST_CONNECTING; statusArg = "";
            // Restart/reconnect retries bypass startProfile: clear the
            // previous session's ping/speed here too, so nothing stale
            // is displayed while this attempt is still connecting.
            activePingMs = Health.PING_UNKNOWN;
            zeroSpeeds();
            activeName = p.name;
            activeId = p.id;
            refreshSurfaces();
            Store store = new Store(this);
            XrayConfig.Options o = store.options();
            if (o.chainMissing) {
                return "NR:" + getString(R.string.log_chain_unsupported);
            }
            // Consent/connectability apply to chain and pool too, not
            // only the main profile (audit v2.25).
            if (o.chainProfile != null) {
                Profile chain = o.chainProfile.copy();
                chain.stripUserAllowInsecure();
                if (allowInsecure && !chain.hasValidPin())
                    chain.params.put("user_allow_insecure", "1");
                if (!chain.isConnectable()) {
                    return "NR:" + getString(
                            R.string.log_unsupported_profile,
                            chain.connectability());
                }
                o.chainProfile = chain;
            }
            if (o.pool != null) {
                java.util.List<Profile> pool = new ArrayList<>();
                for (Profile member : o.pool) {
                    Profile m = member.copy();
                    m.stripUserAllowInsecure();
                    if (allowInsecure && !m.hasValidPin())
                        m.params.put("user_allow_insecure", "1");
                    pool.add(m);
                }
                o.pool = pool;
            }
            if (p.isCustomKind("serverless")) o.socksPort = 10808;
            XrayConfig.clampOptions(o);
            // Loopback proxy auth for this attempt (audit
            // v2.44A): the user's proxy credentials when set (so
            // their own apps can use the local proxy with them),
            // else an ephemeral pair only internal probes know.
            // Assigned before ANY config is built below.
            // Local proxy OFF must really be off (audit v2.46):
            // the internal SOCKS stays for probes, but only with
            // an ephemeral pair — never the user's known proxy
            // credentials other apps could ride.
            if (o.localProxy
                    && Health.loopbackCredsUsable(o.proxyUser, o.proxyPass)) {
                o.loopbackUser = o.proxyUser;
                o.loopbackPass = o.proxyPass;
            } else {
                byte[] rnd = new byte[18];
                new java.security.SecureRandom().nextBytes(rnd);
                StringBuilder hex = new StringBuilder();
                for (byte b : rnd) {
                    hex.append(String.format("%02x", b & 0xff));
                }
                o.loopbackUser = "icyng";
                o.loopbackPass = hex.toString();
            }
            sessionLoopbackUser = o.loopbackUser;
            sessionLoopbackPass = o.loopbackPass;
            // Effective TUN MTU in [1280,1500] BEFORE any config is
            // built, so Builder and core tun-in agree: >1500
            // blackholes/fragments under heavy transfer on a 1500
            // link, <1280 breaks IPv6 PMTU. No rate limit involved.
            int clampedMtu = Profile.clampTunMtu(o.mtu, o.proxyOnly);
            if (clampedMtu != o.mtu) {
                logRaw("TUN MTU " + o.mtu + " -> " + clampedMtu
                        + " (PMTU-safe range)");
                o.mtu = clampedMtu;
            }
            sessionSocksPort = o.socksPort;
            installLoopbackAuthenticator();
            proxyOnlyActive = o.proxyOnly;
            stage = "core-init"; currentStage = stage;
            log("log_stage_core_init", p.name);
            if (!initCore(this)) {
                return "NR:" + getString(R.string.log_stage_error,
                        stage, "core init failed");
            }
            for (String w : XrayConfig.dnsWarnings(o)) {
                logRaw("dns/mode warning: " + w);
            }
            if (store.getBool("killSwitch", false) && o.proxyOnly) {
                logRaw("kill switch has no effect in proxy-only mode");
            }
            // Validate the direct-Xray config BEFORE establishing TUN:
            // a bad config must fail without touching the user's internet
            // (establishing/tearing down TUN per retry = visible flapping).
            String prebuiltConfig = null;
            // Chain hop through the engine must NOT prebuild: the
            // random session port is allocated at engine start, so
            // a prebuilt config dials the dead fixed port (v2.50).
            if (!SingBoxEngine.isSingBoxProtocol(p.protocol)
                    && !XrayConfig.needsAetherEngine(p)
                    && !XrayConfig.needsEngine(o.chainProfile)
                    && !"psiphon".equals(p.protocol)) {
                prebuiltConfig = XrayConfig.build(p, o);
                try {
                    MiniJson.parseObject(prebuiltConfig);
                } catch (Exception bad) {
                    String msg = getString(R.string.log_config_invalid,
                            String.valueOf(bad.getMessage()));
                    log("log_stage_failed", "config", msg);
                    return "NR:" + msg;
                }
            }
            core = Libv2ray.newCoreController(new CoreCallbackHandler() {
                public long startup() { log("log_core_started"); return 0; }
                public long shutdown() { log("log_core_stopped"); return 0; }
                public long onEmitStatus(long code, String msg) { logRaw(msg); return 0; }
            });
            stage = "config"; currentStage = stage;
            log("log_stage_config", p.badge());
            String config;
            // Configured chain that cannot be applied must fail
            // clearly, never silently connect without the first hop
            // (audit v2.23): sing-box/custom mains ignore chainProfile,
            // and Xray cannot dial sing-box/custom chain hops.
            if (o.chainProfile != null
                    && (SingBoxEngine.isSingBoxProtocol(p.protocol)
                    || "custom".equals(p.protocol)
                    || SingBoxEngine.isSingBoxProtocol(o.chainProfile.protocol)
                    || "custom".equals(o.chainProfile.protocol))) {
                return "NR:" + getString(R.string.log_chain_unsupported);
            }
            if (SingBoxEngine.isSingBoxProtocol(p.protocol)) {
                String nativeDir = getApplicationInfo().nativeLibraryDir;
                if (!SingBoxEngine.available(nativeDir)) {
                    return "NR:" + getString(R.string.log_singbox_unavailable);
                }
                log("log_singbox_starting", p.name);
                if (!claimResources(gen)) return "cancelled";
                // sing-box loopback SOCKS requires the session
                // credentials; the Xray hop presents them.
                o.engineSocksUser = o.loopbackUser;
                o.engineSocksPass = o.loopbackPass;
                // Random session port (v2.56) must never take a
                // user inbound port.
                AetherEngine.avoidPorts = new java.util.HashSet<>(
                        java.util.Arrays.asList(o.socksPort,
                        o.httpPort, o.lanSocksPort, o.lanHttpPort));
                singBoxEngine.start(p, nativeDir,
                        new java.io.File(getFilesDir(), "singbox"),
                        line -> logRawRedacted(line),
                        o.loopbackUser, o.loopbackPass);
                singBoxActive = true;
                if (gen != generation.get()) { stopCoreOnlyOwned(gen); return "cancelled"; }
                boolean socksReady = singBoxEngine.waitSocks(0); // no cap: cancel/engine-death only (v2.46)
                if (gen != generation.get()) { stopCoreOnlyOwned(gen); return "cancelled"; }
                if (!socksReady) {
                    singBoxEngine.stop();
                    singBoxActive = false;
                    return getString(R.string.log_singbox_timeout);
                }
                config = XrayConfig.buildSocksHop(
                        singBoxEngine.socksPort(), o);
            } else if (XrayConfig.needsEngine(p)
                    || XrayConfig.needsEngine(o.chainProfile)) {
                // Aether/Psiphon engine: as the main profile, or as the
                // first hop under the user's own config (chainProfile).
                // The engine starts BEFORE TUN is established, so a slow
                // scan/handshake or a failure never flaps the user's net.
                Profile engineProfile = XrayConfig.needsEngine(p) ? p : o.chainProfile;
                String nativeDir = getApplicationInfo().nativeLibraryDir;
                if (!AetherEngine.available(nativeDir)) {
                    return "NR:" + getString(R.string.log_aether_unavailable);
                }
                // Exit country must really exit there (owner: every
                // country gave US IP). WARP/MASQUE anycast cannot
                // guarantee country (--exit-loc is only a hint and
                // Cloudflare often exits US), so a chosen exit
                // country routes through Psiphon egress of that
                // country, which really exits there.
                String exitLoc = engineProfile.paramAny(
                        "exit_loc", "exitLoc", "exit-loc", "exit_country")
                        .trim().toUpperCase(java.util.Locale.ROOT);
                if (!exitLoc.isEmpty()
                        && !"psiphon".equals(engineProfile.protocol)) {
                    String shape0 = engineProfile.paramAny(
                            "psiphon", "psiphon_shape")
                            .toLowerCase(java.util.Locale.ROOT);
                    String region0 = engineProfile.paramAny(
                            "region", "psiphon_region", "psiphon-region");
                    if (shape0.isEmpty() || shape0.equals("off")) {
                        engineProfile = reapplyConsent(Profile.parse(engineProfile.toLink()), allowInsecure,
                                engineProfile.userChoseDnsOutside());
                        engineProfile.params.put("psiphon", "chain");
                        engineProfile.params.put("psiphon_region", exitLoc);
                        engineProfile.params.put("region", exitLoc);
                        logRaw("exit-country via psiphon " + exitLoc);
                    } else if (region0.trim().isEmpty()
                            && AetherEngine.psiphonRegionFromExitLoc(shape0)) {
                        engineProfile = reapplyConsent(Profile.parse(engineProfile.toLink()), allowInsecure,
                                engineProfile.userChoseDnsOutside());
                        engineProfile.params.put("psiphon_region", exitLoc);
                        engineProfile.params.put("region", exitLoc);
                    } else if (shape0.equals("reverse")) {
                        // Reverse: Psiphon only carries the WARP
                        // tunnel, the exit is the WARP side. Never
                        // derive the carrier region from the chosen
                        // exit country or claim that exit; the real
                        // exit country is measured after connect
                        // (or shown unknown) (audit v2.47).
                        logRaw("exit-country reverse: warp exit,"
                                + " measured after connect");
                    }
                }
                // Lowest-ping country (owner): Psiphon country on Any
                // -> really test candidate countries through the
                // engine, connect the lowest-ping one.
                String psiRegion = engineProfile.paramAny(
                        "region", "psiphon_region", "psiphon-region");
                String psiShape = engineProfile.paramAny(
                        "psiphon", "psiphon_shape").toLowerCase(java.util.Locale.ROOT);
                if (psiRegion.trim().isEmpty()
                        && ("psiphon".equals(engineProfile.protocol)
                            || psiShape.equals("only")
                            || psiShape.equals("chain"))) {
                    // Internal country TRIAL only (audit v2.48):
                    // bounded per candidate so selection cannot
                    // hang; the real connection after selection
                    // waits uncapped (waitSocks 0 below) and a
                    // slow healthy config is never cut by these.
                    // Cached winner (30 min) skips re-trials on
                    // reconnect/health restart; a clearly good
                    // ping early-accepts.
                    java.util.Map<String, Long> pings =
                            new java.util.LinkedHashMap<>();
                    // Cache is keyed by profile+shape (audit
                    // v2.51): a winner measured for another
                    // profile/network must not be reused blind,
                    // and a dead cached winner falls back to a
                    // full trial instead of connecting anyway.
                    String cacheKey = engineProfile.id + "|"
                            + engineProfile.protocol + "|" + psiShape;
                    String cachedCc = "";
                    try {
                        Store cs = new Store(this);
                        long cacheAge = System.currentTimeMillis()
                                - cs.getLong("bestCountryAtMs", 0);
                        if (cacheAge >= 0
                                && cacheAge < 30L * 60_000L
                                && cacheKey.equals(cs.getStr(
                                        "bestCountryKey", ""))) {
                            cachedCc = cs.getStr("bestCountryCc", "");
                        }
                    } catch (Exception ignored) {}
                    String[] trialOrder = cachedCc.isEmpty()
                            ? AetherEngine.BEST_COUNTRY_CANDIDATES
                            : Health.trialOrderWithCachedFirst(
                                    cachedCc,
                                    AetherEngine.BEST_COUNTRY_CANDIDATES);
                    for (String cc : trialOrder) {
                        if (gen != generation.get()) break;
                        Profile trial = reapplyConsent(Profile.parse(engineProfile.toLink()), allowInsecure,
                                engineProfile.userChoseDnsOutside());
                        trial.params.put("region", cc);
                        trial.params.put("psiphon_region", cc);
                        AetherEngine trialEngine = new AetherEngine();
                        trialEngineRef = trialEngine;
                        try {
                            trialEngine.start(trial, nativeDir,
                                    new java.io.File(getFilesDir(), "aether"),
                                    line -> {});
                            int tp = AetherEngine.socksPortFor(trial);
                            long ms = trialEngine.waitSocks(tp, 25_000)
                                    ? trialEngine.probeSocks(tp, 15_000) : -1;
                            pings.put(cc, ms);
                            logRaw("best-country " + cc + " " + ms + "ms");
                            if (ms > 0 && ms <= 300) break;
                        } catch (Exception e) {
                            pings.put(cc, -1L);
                        } finally {
                            if (trialEngineRef == trialEngine) {
                                trialEngineRef = null;
                            }
                            try { trialEngine.stop(); } catch (Exception ignored) {}
                        }
                    }
                    String best = AetherEngine.chooseLowestPingCountry(pings);
                    if (!best.isEmpty()) {
                        try {
                            Store cs = new Store(this);
                            cs.setStr("bestCountryCc", best);
                            cs.setStr("bestCountryKey", cacheKey);
                            cs.setLong("bestCountryAtMs",
                                    System.currentTimeMillis());
                        } catch (Exception ignored) {}
                    }
                    if (!best.isEmpty()) {
                        engineProfile = reapplyConsent(Profile.parse(engineProfile.toLink()), allowInsecure,
                                engineProfile.userChoseDnsOutside());
                        engineProfile.params.put("region", best);
                        engineProfile.params.put("psiphon_region", best);
                        logRaw("best-country chosen " + best);
                    }
                }
                if (gen != generation.get()) { stopCoreOnlyOwned(gen); return "cancelled"; }
                log("log_aether_starting", engineProfile.name);
                stage = "engine"; currentStage = stage;
                if (!claimResources(gen)) return "cancelled";
                AetherEngine.avoidPorts = new java.util.HashSet<>(
                        java.util.Arrays.asList(o.socksPort,
                        o.httpPort, o.lanSocksPort, o.lanHttpPort));
                try {
                    aetherEngine.start(engineProfile, nativeDir,
                            new java.io.File(getFilesDir(), "aether"),
                            line -> logRawRedacted(line));
                } catch (IllegalStateException e) {
                    if ("NO_ENDPOINT_SAVED".equals(e.getMessage())) {
                        // Suggest the manual scan; never replace
                        // the endpoint silently (owner v2.56).
                        return "NR:" + getString(
                                R.string.ae_no_endpoint_manual);
                    }
                    throw e;
                }
                aetherActive = true;
                // Stop may have landed during engine.start: tear
                // down now instead of orphaning the engine until
                // the post-probe check (audit v2.40).
                if (gen != generation.get()) { stopCoreOnlyOwned(gen); return "cancelled"; }
                // Chain shapes exit on their own SOCKS bind
                // (Psiphon 1821), not the WARP bind.
                int enginePort = AetherEngine.socksPortFor(engineProfile);
                // Registration/scan/handshake can take a while, and
                // the SOCKS listener can accept TCP long before the
                // tunnel carries traffic. Wait for the listener, then
                // prove real traffic through it BEFORE establishing
                // TUN: no false Connected, no TUN flapping on failure.
                boolean socksReady = aetherEngine.waitSocks(enginePort, 0); // no cap (v2.46)
                if (gen != generation.get()) { stopCoreOnlyOwned(gen); return "cancelled"; }
                if (!socksReady) {
                    String last = aetherEngine.lastLog();
                    aetherEngine.stop();
                    aetherActive = false;
                    return getString(R.string.log_aether_probe_failed,
                            last.isEmpty()
                                    ? getString(R.string.log_aether_timeout)
                                    : last);
                }
                stage = "engine-probe"; currentStage = stage;
                long engineProbeMs = aetherEngine.probeSocks(enginePort, 0); // no cap (v2.46)
                if (gen != generation.get()) { stopCoreOnlyOwned(gen); return "cancelled"; }
                if (engineProbeMs < 0) {
                    String last = aetherEngine.lastLog();
                    aetherEngine.stop();
                    aetherActive = false;
                    return getString(R.string.log_aether_probe_failed,
                            last.isEmpty()
                                    ? getString(R.string.log_aether_timeout)
                                    : last);
                }
                log("log_stage_probe_ok", String.valueOf(engineProbeMs));
                if (XrayConfig.needsEngine(p)) {
                    // Other settings + exit node (freedom or user config).
                    // dns_inside=0 is honored ONLY as an explicit
                    // editor-UI choice (provenance marker, stripped
                    // by every import path). Paste/free/backup/
                    // subscription values return DNS inside the
                    // tunnel; manual/subscriptionId are not
                    // provenance (audit v2.42).
                    o.dnsInsideTunnel = engineProfile.effectiveDnsInside();
                    if (engineProfile.dnsOutsideRequested()
                            && o.dnsInsideTunnel) {
                        logRaw("dns/mode warning: imported "
                                + "dns_inside=0 ignored, DNS stays "
                                + "inside tunnel");
                    }
                    if (!o.dnsInsideTunnel) {
                        logRaw("dns/mode warning: dns-outside-tunnel");
                    }
                    o.targetStrategy = engineProfile.paramAny(
                            "target_strategy", "targetStrategy");
                    Profile exitProfile = null;
                    String exitNode = engineProfile.paramAny(
                            "exit_node", "exitNode", "exit").trim();
                    if (!exitNode.isEmpty()
                            && !exitNode.equalsIgnoreCase("freedom")) {
                        exitProfile = profileById(exitNode);
                        if (exitProfile != null) {
                            exitProfile = exitProfile.copy();
                            exitProfile.stripUserAllowInsecure();
                            if (allowInsecure && !exitProfile.hasValidPin())
                                exitProfile.params.put(
                                        "user_allow_insecure", "1");
                        }
                        if (exitProfile == null
                                || "custom".equals(exitProfile.protocol)
                                || !exitProfile.param("detour_protocol").isEmpty()
                                || XrayConfig.needsEngine(exitProfile)
                                || SingBoxEngine.isSingBoxProtocol(
                                        exitProfile.protocol)
                                || !exitProfile.isConnectable()) {
                            aetherEngine.stop();
                            aetherActive = false;
                            return "NR:" + getString(
                                    R.string.log_exit_node_invalid, exitNode);
                        }
                        log("log_exit_node", exitProfile.name);
                    }
                    config = XrayConfig.buildSocksHop(enginePort,
                            o, engineProfile, exitProfile);
                } else {
                    // User config is main; engine is its first hop (the
                    // prebuilt config dials through the engine SOCKS).
                    config = prebuiltConfig != null ? prebuiltConfig
                            : XrayConfig.build(p, o);
                }
            } else {
                config = prebuiltConfig != null ? prebuiltConfig
                        : XrayConfig.build(p, o);
            }
            // Never hand the core a malformed config silently: parse it
            // first so a builder bug is reported as a config-stage error
            // instead of a mysterious probe failure. Config content (which
            // contains credentials) is never logged.
            try {
                MiniJson.parseObject(config);
            } catch (Exception bad) {
                String msg = getString(R.string.log_config_invalid,
                        String.valueOf(bad.getMessage()));
                log("log_stage_failed", stage, msg);
                return "NR:" + msg;
            }
            log("log_stage_config_ready", p.badge());
            if (gen != generation.get()) return "cancelled";
            int tunFd = 0;
            String perAppIssue = Routing.perAppIssue(
                    store.loadPerApp(), o.proxyOnly, getPackageName());
            if (!perAppIssue.isEmpty()) {
                String msg = getString("perapp-proxy-only".equals(perAppIssue)
                        ? R.string.perapp_proxy_only : R.string.perapp_empty_allow);
                log("log_stage_failed", "per-app", msg);
                return "NR:" + msg;
            }
            if (gen != generation.get()) return "cancelled";
            if (o.proxyOnly && tun != null) {
                // Switching to proxy-only: release the held TUN.
                // (Gen checked above: a stale session must not
                // close the TUN a newer switch is holding.)
                try { tun.close(); } catch (Throwable ignored) {}
                tun = null; tunOwnerGen = -1;
            }
            if (!o.proxyOnly) {
                stage = "tun"; currentStage = stage;
                log("log_stage_tun");
                Builder b = new Builder();
                b.setSession("IcyNG");
                b.setMtu(o.mtu); // already PMTU-clamped above
                // Single source: Options.tunAddrV4 (clamped in
                // Store.options) is also what the custom-config
                // source guard judged against (v2.43).
                String iface = o.tunAddrV4;
                b.addAddress(iface.trim(), 30);
                b.addRoute("0.0.0.0", 0);
                // IPv6 always routed into TUN (leak guard): the ipv6 pref
                // only controls DNS query strategy, never v6 bypass.
                b.addAddress("fdfe:dcba:9876::1", 126);
                b.addRoute("::", 0);
                if (store.getBool("killSwitch", false)) {
                    if (Build.VERSION.SDK_INT >= 29) {
                        b.setBlocking(true);
                    } else {
                        // setBlocking is Android 10+; on older SDKs
                        // say so instead of silently not blocking.
                        logRaw("kill switch blocking unavailable on "
                                + "Android <10 (SDK "
                                + Build.VERSION.SDK_INT + ")");
                    }
                }
                if (XrayConfig.tunDnsFallback(o.dnsServer)) {
                    logRaw("TUN DNS fallback 1.1.1.1 (chosen resolver "
                            + "is not an IP literal)");
                }
                b.addDnsServer(XrayConfig.tunDnsServer(o.dnsServer));
                String perAppError = applyPerApp(b, store.loadPerApp());
                if (perAppError != null) {
                    log("log_stage_failed", stage, perAppError);
                    return "NR:" + perAppError;
                }
                if (Build.VERSION.SDK_INT >= 29) {
                    // Metered follows the physical network
                    // (v2.56): unconditional false hid mobile
                    // data metering from apps.
                    boolean notMetered = true;
                    try {
                        android.net.ConnectivityManager cmM =
                                getSystemService(android.net
                                        .ConnectivityManager.class);
                        android.net.Network act = cmM == null
                                ? null : cmM.getActiveNetwork();
                        android.net.NetworkCapabilities caps =
                                act == null ? null : cmM
                                        .getNetworkCapabilities(act);
                        if (caps != null && caps.hasCapability(
                                android.net.NetworkCapabilities
                                        .NET_CAPABILITY_NOT_VPN)) {
                            notMetered = caps.hasCapability(
                                    android.net.NetworkCapabilities
                                            .NET_CAPABILITY_NOT_METERED);
                        }
                    } catch (Throwable ignored) {}
                    b.setMetered(!notMetered);
                }
                if (!claimResources(gen)) return "cancelled";
                // Physical network BEFORE establish replaces the
                // default with our own TUN (v2.56).
                android.net.Network physical = null;
                try {
                    android.net.ConnectivityManager cm0 =
                            getSystemService(android.net
                                    .ConnectivityManager.class);
                    android.net.Network active = cm0 == null
                            ? null : cm0.getActiveNetwork();
                    if (isUnderlyingCandidate(cm0, active)) {
                        physical = active;
                    }
                } catch (Throwable ignored) {}
                android.os.ParcelFileDescriptor oldTun = tun;
                android.os.ParcelFileDescriptor newTun;
                try {
                    newTun = b.establish();
                } catch (Throwable e) {
                    newTun = null;
                }
                if (newTun == null) {
                    // Previous TUN kept + NR fail-closed (audit
                    // v2.52): closing oldTun then retrying with
                    // backoff left a direct-leak window with no
                    // TUN while Connecting.
                    log("log_stage_failed", stage,
                            getString(R.string.log_tun_failed));
                    return "NR:" + getString(R.string.log_tun_failed);
                }
                tun = newTun;
                tunOwnerGen = gen;
                applyUnderlyingNetworks(physical);
                if (oldTun != null && oldTun != tun) {
                    try { oldTun.close(); } catch (Throwable ignored) {}
                }
                tunFd = tun.getFd();
                if (gen != generation.get()) { stopCoreOnlyOwned(gen); return "cancelled"; }
                log("log_stage_tun_ready");
            }
            stage = "core-start"; currentStage = stage;
            log("log_starting_core", p.name + " [" + p.badge() + "]");
            try {
                if (!p.paramAny("browserDialer", "browser_dialer").isEmpty()) {
                    Libv2ray.reconcileBrowserDialer(config);
                }
            } catch (Throwable ignored) {}
            if (!claimResources(gen)) return "cancelled";
            core.startLoop(config, tunFd);
            if (gen != generation.get()) { stopCoreOnlyOwned(gen); return "cancelled"; }
            // NOT running/connected yet: only after the probe through
            // the tunnel succeeds (false-connected bug fix).
            // Duration is the user session, not each recovery
            // attempt (audit v2.48): explicit start zeroes it in
            // startProfile; recovery keeps the original start.
            if (startedAt == 0) startedAt = System.currentTimeMillis();
            // Session totals survive auto-reconnect/health restart:
            // zeroing them here made upload/download visibly drop
            // to 0 mid-transfer. Explicit start/stop still zero.
            exitIp = ""; exitCountry = ""; exitCity = "";
            // Probe before claiming CONNECTED (audit fix).
            stage = "probe"; currentStage = stage;
            log("log_stage_probe", String.valueOf(o.socksPort));
            // MITM/Serverless with TUN: ping is not a criterion
            // (upstream), TUN up is the signal. In proxy-only mode
            // there is no TUN, so a real probe through the local
            // SOCKS inbound is required before claiming Connected
            // (audit: proxy-only MITM/Serverless was unprobed).
            boolean needProbe = Health.probeRequired(
                    p.pingApplicable(), o.proxyOnly);
            // No overall probe cap (v2.46): a slow-but-healthy
            // config keeps probing (each attempt bounded) until
            // traffic answers, the user cancels (generation), or
            // the engine/core demonstrably died (engine process
            // gone, or loopback SOCKS listener absent across
            // consecutive checks after a full probe round).
            long probeMs = Health.PING_UNKNOWN;
            if (needProbe) {
                int listenerMisses = 0;
                while (gen == generation.get()) {
                    probeMs = probeThroughTunnel(o.socksPort, 9000, gen);
                    if (probeMs >= 0 || gen != generation.get()) break;
                    if ((singBoxActive && !singBoxEngine.isRunning())
                            || (aetherActive && !aetherEngine.isRunning())) {
                        probeMs = Health.PING_FAILED;
                        break;
                    }
                    if (socksListening(o.socksPort)) {
                        listenerMisses = 0;
                    } else if (++listenerMisses >= 3) {
                        probeMs = Health.PING_FAILED;
                        break;
                    }
                    try { Thread.sleep(500); }
                    catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        probeMs = Health.PING_FAILED;
                        break;
                    }
                }
            }
            if (gen != generation.get()) { stopCoreOnlyOwned(gen); return "cancelled"; }
            if (needProbe && probeMs < 0) {
                String msg = getString(R.string.log_probe_failed_detail,
                        String.valueOf(o.socksPort));
                log("log_stage_failed", stage, msg);
                return msg;
            }
            log("log_stage_probe_ok", String.valueOf(probeMs));
            // Probe result is a ping only when ping applies; for
            // proxy-only MITM/Serverless it proves traffic but the
            // displayed ping stays N/A (unknown), never relabelled.
            activePingMs = p.pingApplicable()
                    ? probeMs : Health.PING_UNKNOWN;
            if (!Health.canClaimConnected(true, tun != null, o.proxyOnly,
                    !needProbe || probeMs >= 0)) {
                return getString(R.string.log_probe_failed_detail,
                        String.valueOf(o.socksPort));
            }
            synchronized (lifecycleLock) {
                if (gen != generation.get()) {
                    // handled below outside the lock
                } else {
                    running = true;
                    statusCode = ST_CONNECTED; statusArg = "";
                    persistWasConnected(true, activeId);
                    syncFetchGate();
                    Updater.sessionSocksPort = o.socksPort;
                    Updater.sessionSocksUser = sessionLoopbackUser;
                    Updater.sessionSocksPass = sessionLoopbackPass;
                }
            }
            if (gen != generation.get() || !running) {
                stopCoreOnlyOwned(gen);
                return "cancelled";
            }
            // Stop landing in the publish window must not resurrect
            // the VPN (audit v2.23 race): stopAll bumps generation,
            // so re-check after publishing and tear down if stale.
            if (gen != generation.get()) {
                stopCoreOnlyOwned(gen);
                return "cancelled";
            }
            watchNetwork();
            log("log_connected", p.name);
            updateNotification();
            refreshSurfaces();
            startStats(gen);
            // Exit-IP auto-check toggle (v2.56): off means no
            // third-party trace/ipapi call on connect; the Home
            // row stays and a manual tap still checks.
            if (store.getBool("exitIpAuto", true)) {
                fetchExitIp(o.socksPort);
            }
            return null;
        } catch (Throwable e) {
            // Native core/engine failures surface as Error
            // (UnsatisfiedLinkError etc.), not Exception: catching
            // only Exception killed the recovery thread and left
            // the UI stuck on Connecting.
            String msg = e.getMessage() == null
                    ? e.getClass().getSimpleName() : e.getMessage();
            log("log_stage_failed", stage, Health.redact(msg));
            boolean fatal = e instanceof Error
                    || e instanceof IllegalArgumentException;
            return (fatal ? "NR:" : "")
                    + getString(R.string.log_stage_error, stage,
                            Health.redact(msg));
        }
    }

    /** Apply per-app rules to the TUN builder. Returns an explicit
     *  error string when the selection cannot be applied (never a
     *  silent fall-back to all-apps), or null on success. */
    private String applyPerApp(Builder b, Routing.PerApp perApp) {
        try {
            String mode = Routing.normalizePerAppMode(perApp.mode);
            java.util.List<String> candidates = Routing.perAppCandidates(
                    perApp, getPackageName());
            if (Routing.PER_APP_ALLOW.equals(mode)) {
                int applied = 0;
                java.util.List<String> missing = new ArrayList<>();
                for (String pkg : candidates) {
                    try { b.addAllowedApplication(pkg); applied++; }
                    catch (PackageManager.NameNotFoundException e) {
                        // Deleted app: skip it with a visible warning;
                        // the remaining selected apps still apply.
                        // Only zero applied is a hard error (that
                        // would silently mean all-apps or no-apps).
                        missing.add(pkg);
                        log("log_perapp_failed", pkg);
                    }
                }
                if (applied == 0) return getString(R.string.perapp_empty_allow);
                if (!missing.isEmpty()) {
                    // A selected app that is gone (deleted/renamed)
                    // would silently go direct in allow mode while
                    // Connected is claimed (audit v2.32): fail
                    // explicitly with the package name.
                    logRaw("per-app allow missing: " + missing);
                    return getString(R.string.perapp_empty_allow)
                            + ": " + missing.get(0);
                }
                log("log_perapp_applied", "allow", String.valueOf(applied));
                return null;
            }
            try { b.addDisallowedApplication(getPackageName()); }
            catch (PackageManager.NameNotFoundException ignored) {}
            if (!Routing.PER_APP_DISALLOW.equals(mode)
                    && !Routing.PER_APP_OFF.equals(mode)) {
                return getString(R.string.perapp_empty_allow)
                        + ": invalid mode " + perApp.mode;
            }
            if (Routing.PER_APP_DISALLOW.equals(mode)) {
                int applied = 0;
                java.util.List<String> missing = new ArrayList<>();
                for (String pkg : candidates) {
                    try { b.addDisallowedApplication(pkg); applied++; }
                    catch (PackageManager.NameNotFoundException e) {
                        missing.add(pkg);
                        log("log_perapp_failed", pkg);
                    }
                }
                if (!missing.isEmpty()) {
                    logRaw("per-app bypass partial: " + applied + "/"
                            + candidates.size() + " applied, missing "
                            + missing);
                }
                log("log_perapp_applied", "bypass", String.valueOf(applied));
            }
            return null;
        } catch (Throwable e) {
            log("log_perapp_failed", String.valueOf(e.getMessage()));
            return getString(R.string.perapp_empty_allow);
        }
    }

    /** Loopback SOCKS listener presence: distinguishes a dead
     *  core (listener gone = engine error, fail) from a slow
     *  healthy tunnel (listener up, probe retrying, no cap). */
    static boolean socksListening(int socksPort) {
        try (java.net.Socket s = new java.net.Socket()) {
            s.connect(new java.net.InetSocketAddress(
                    "127.0.0.1", socksPort), 400);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    /** Real probe via core SOCKS inbound; returns ms or -1. */
    static long probeThroughTunnel(int socksPort, int timeoutMs) {
        return probeThroughTunnel(socksPort, timeoutMs, -1);
    }
    /** Generation-cancelled probe: a stop/newer start between
     *  attempts aborts at once instead of probing the next
     *  session's SOCKS and crediting the old session. */
    private static volatile int lastProbeUrlIndex = 0;
    static long probeThroughTunnel(int socksPort, int timeoutMs, int gen) {
        // Not Google-only: a blocked probe host must not tear down a
        // working tunnel. Any endpoint answering 2xx/3xx proves traffic.
        String[] urls = {
            "https://www.google.com/generate_204",
            "https://connectivitycheck.gstatic.com/generate_204",
            "https://www.cloudflare.com/cdn-cgi/trace"
        };
        int perTry = Math.max(2000, timeoutMs / urls.length);
        long[] durationsMs = new long[urls.length];
        boolean[] succeeded = new boolean[urls.length];
        // Last host that answered goes first (audit v2.48): where
        // Google is blocked, every probe paid its full timeout.
        int startIdx = Math.floorMod(lastProbeUrlIndex, urls.length);
        for (int k = 0; k < urls.length; k++) {
            int i = (startIdx + k) % urls.length;
            if (gen >= 0 && gen != currentGeneration()) {
                return Health.PING_FAILED;
            }
            // Time THIS attempt only. Timing from before the loop added
            // every failed endpoint's timeout to the successful one and
            // reported e.g. 4375ms for a tunnel answering in ~200ms.
            long t0 = System.nanoTime();
            try {
                // Authenticated SOCKS probe (audit v2.44A): the
                // loopback inbound requires the session pair.
                Health.HttpsResult r = Health.httpsGetViaSocks(
                        socksPort, sessionLoopbackUser,
                        sessionLoopbackPass, urls[i], perTry);
                succeeded[i] = r.status >= 200 && r.status < 400;
            } catch (Exception ignored) { /* try next endpoint */ }
            finally {
                durationsMs[i] = Health.pingMsFromNanos(System.nanoTime() - t0);
            }
            if (succeeded[i]) {
                lastProbeUrlIndex = i;
                return Health.firstSuccessfulAttemptMs(durationsMs, succeeded);
            }
        }
        return Health.PING_FAILED;
    }

    private volatile boolean storedAtConnect = false;
    private void startHealthMonitor(Profile p, int gen) {
        storedAtConnect = profileById(p.id) != null;
        // MITM/Serverless: ping is N/A, but they still need a
        // death watchdog — previously this returned at once and
        // a dead core showed fake Connected forever (v2.44A).
        final boolean watchdogOnly = !p.pingApplicable();
        // Monitor always lives for the session and re-reads
        // settings every tick: enabling autoReconnect or
        // changing the interval mid-session takes effect
        // without reconnecting (audit v2.33).
        // Lifecycle: a monitor from an older generation must not linger
        // (it would probe a dead/new tunnel and fight recovery).
        if (healthThread != null && healthThread.isAlive()
                && healthThread != Thread.currentThread()) {
            healthThread.interrupt();
        }
        final Thread[] self = new Thread[1];
        healthThread = new Thread(() -> {
            int failures = 0;
            int inconclusive = 0;
            int socksFailures = 0;
            while (running && gen == generation.get()
                    && healthThread == Thread.currentThread()) {
                Store st0 = new Store(IcyVpnService.this);
                int intervalSec = st0.getInt("healthIntervalSec", 60);
                int healthIntervalSec = watchdogOnly ? 15
                        : Math.max(30, Math.min(3600,
                                intervalSec <= 0 ? 60 : intervalSec));
                // Sleep in slices so a settings change is seen
                // promptly instead of after the old interval.
                long slept = 0;
                while (slept < healthIntervalSec * 1000L) {
                    try { Thread.sleep(5000L); }
                    catch (InterruptedException e) { return; }
                    slept += 5000L;
                    if (!running || gen != generation.get()
                            || healthThread != Thread.currentThread())
                        return;
                }
                if (!running || gen != generation.get()
                        || healthThread != Thread.currentThread()) return;
                if (watchdogOnly) {
                    boolean coreRunning = false;
                    try {
                        CoreController c = core;
                        coreRunning = c != null && c.getIsRunning();
                    } catch (Throwable ignored) { coreRunning = false; }
                    boolean socksReachable = false;
                    if (coreRunning) {
                        try (java.net.Socket sock =
                                new java.net.Socket()) {
                            sock.connect(new InetSocketAddress(
                                    "127.0.0.1", sessionSocksPort),
                                    1500);
                            socksReachable = true;
                        } catch (Exception ignored) {}
                    }
                    socksFailures = socksReachable ? 0
                            : socksFailures + 1;
                    boolean autoReconnect = new Store(
                            IcyVpnService.this)
                            .getBool("autoReconnect", true);
                    Health.WatchdogAction act = Health.watchdogAction(
                            coreRunning, socksReachable,
                            socksFailures, autoReconnect);
                    if (act == Health.WatchdogAction.NONE) continue;
                    logRaw("watchdog: coreRunning=" + coreRunning
                            + " socksReachable=" + socksReachable);
                    if (act == Health.WatchdogAction.STOP_ERROR) {
                        running = false;
                        statusCode = ST_ERROR;
                        statusArg = getString(
                                R.string.log_connection_error,
                                "core stopped");
                        if (!stopAllIfCurrent(gen)) return;
                        stopForeground(true);
                        stopSelf();
                        refreshSurfaces();
                        return;
                    }
                    failures = 3; // shared restart path below
                } else {
                    if (!new Store(IcyVpnService.this)
                            .getBool("autoReconnect", true)
                            || new Store(IcyVpnService.this)
                                    .getInt("healthIntervalSec", 60)
                                    <= 0) {
                        failures = 0;
                        inconclusive = 0;
                        continue;
                    }
                    int socksPort = sessionSocksPort;
                    long bytesBeforeProbe = totalBytesForHealth();
                    long speedBefore = totalSpeedNow();
                    boolean probeOk = probeThroughTunnel(
                            socksPort, 9000, gen) >= 0;
                    // Verdict, not raw byte dependence (v2.44A):
                    // byte advance proves alive; stale stats or
                    // a saturated link make a failed probe
                    // inconclusive (capped, so a dead tunnel
                    // still restarts) instead of cutting a
                    // working transfer on frozen counters.
                    Health.ProbeVerdict verdict =
                            Health.healthProbeVerdict(probeOk,
                                    totalBytesForHealth()
                                            - bytesBeforeProbe,
                                    statsAgeMs(),
                                    Math.max(speedBefore,
                                            totalSpeedNow()));
                    if (verdict == Health.ProbeVerdict.ALIVE) {
                        failures = 0;
                        inconclusive = 0;
                        continue;
                    }
                    if (verdict
                            == Health.ProbeVerdict.INCONCLUSIVE
                            && ++inconclusive < 3) {
                        continue;
                    }
                    inconclusive = 0;
                    failures++;
                    log("log_health_failed",
                            String.valueOf(failures));
                }
                if (failures >= 3) {
                    // Turning autoReconnect off mid-session stops
                    // the monitor (audit v2.30).
                    if (!new Store(IcyVpnService.this)
                            .getBool("autoReconnect", true)) return;
                    // Re-validate AFTER the probe: the user may have
                    // stopped and connected another profile (or a
                    // scan started) while the probe was in flight.
                    Health.HealthAction act = Health.healthAction(
                            gen == generation.get()
                                    && healthThread == Thread.currentThread(),
                            running, failures,
                            AetherEngine.SCAN_ACTIVE.get());
                    if (act == Health.HealthAction.NONE) return;
                    if (act == Health.HealthAction.WAIT_SCAN) {
                        failures = 2; // stay alive, claim not consumed
                        continue;
                    }
                    if (!claimAutoRestart()) {
                        if (gen != generation.get() || !running) return;
                        log("log_flap_guard");
                        running = false;
                        statusCode = ST_ERROR;
                        statusArg = getString(R.string.log_flap_guard);
                        if (!stopAllIfCurrent(gen)) return;
                        stopForeground(true);
                        stopSelf();
                        refreshSurfaces();
                        return;
                    }
                    if (AetherEngine.SCAN_ACTIVE.get()) {
                        autoRestartInFlight = false;
                        failures = 2;
                        continue;
                    }
                    // Deleted/edited profile must not be revived
                    // from the captured object (audit v2.38): only
                    // reconnect the stored current version; a
                    // profile that was never stored (explicit
                    // link) keeps its captured object.
                    Profile fresh = profileById(p.id);
                    if (fresh == null && storedAtConnect) {
                        autoRestartInFlight = false;
                        running = false;
                        statusCode = ST_ERROR;
                        statusArg = getString(R.string.log_invalid_config);
                        if (!stopAllIfCurrent(gen)) return;
                        stopForeground(true);
                        stopSelf();
                        refreshSurfaces();
                        return;
                    }
                    // Stop/newer start during the checks above must
                    // not be overridden by a health reconnect
                    // (start-after-stop).
                    if (gen != generation.get() || !running) {
                        autoRestartInFlight = false;
                        return;
                    }
                    // Hand over to the recovery loop with a fresh generation.
                    final int newGen = generation.incrementAndGet(); generationSnapshot = newGen;
                    runRecovery(fresh != null ? fresh : p, newGen);
                    return;
                }
            }
        });
        self[0] = healthThread;
        healthThread.setDaemon(true);
        healthThread.start();
    }


    /** Exit IP + country from the real check-service response through
     *  the tunnel; country stays empty when the service omits it. */
    private void fetchExitIp(int socksPort) {
        final int gen = generation.get();
        final String user = sessionLoopbackUser;
        final String pass = sessionLoopbackPass;
        new Thread(() -> {
            try {
                Thread.sleep(1200);
                if (!running || gen != generation.get()) return;
                // User connInfoUrl really applies (v2.56: it was
                // only read by the dead manual path); status is
                // checked before parsing an error body.
                String infoUrl = new Store(this).getStr(
                        "connInfoUrl",
                        "https://www.cloudflare.com/cdn-cgi/trace");
                if (infoUrl == null
                        || !infoUrl.startsWith("https://")) {
                    infoUrl =
                        "https://www.cloudflare.com/cdn-cgi/trace";
                }
                boolean customInfoUrl = !infoUrl.equals(
                        "https://www.cloudflare.com/cdn-cgi/trace");
                Health.HttpsResult r = Health.httpsGetViaSocks(
                        socksPort, user, pass, infoUrl, 10000);
                ExitInfo.Result info = r.status == 200
                        ? ExitInfo.parse(r.body)
                        : ExitInfo.parse("");
                // Measured city/country through the same tunnel
                // (country selection is country-level only; the
                // real city is shown, never promised).
                try {
                    // Custom connInfoUrl is the user's chosen
                    // source: no extra third party (audit v2.56).
                    if (!customInfoUrl) {
                    Health.HttpsResult r2 = Health.httpsGetViaSocks(
                            socksPort, user, pass,
                            "https://ipapi.co/json/", 10000);
                    ExitInfo.Result second = r2.status == 200
                            ? ExitInfo.parse(r2.body)
                            : ExitInfo.parse("");
                    if (second.hasIp()) info = second;
                    }
                } catch (Exception ignored) { /* trace result stands */ }
                if (info.hasIp() && running && gen == generation.get()) {
                    exitIp = info.ip;
                    exitCountry = info.country;
                    exitCity = info.city;
                    updateNotification();
                    refreshSurfaces(); // widget exit line now
                }
            } catch (Exception ignored) { /* stays unknown, never faked */ }
        }).start();
    }

    /** Screen on / user present. Defaults true on any failure so
     *  stats/notification behavior never silently stalls. */
    private boolean isInteractive() {
        try {
            PowerManager pm = (PowerManager)
                    getSystemService(Context.POWER_SERVICE);
            return pm == null || pm.isInteractive();
        } catch (Throwable e) {
            return true;
        }
    }

    private void startStats(final int gen) {
        if (statsThread != null && statsThread.isAlive()
                && statsThread != Thread.currentThread()) {
            statsThread.interrupt();
        }
        // Capture this session's core: reading the field per tick could
        // hit a nulled/replaced core mid-stop and kill the loop.
        final CoreController statsCore = core;
        if (statsCore == null) return;
        livePingBusy = false;
        final Thread[] self = new Thread[1];
        statsThread = new Thread(() -> {
            int tick = 0;
            int failures = 0;      // consecutive query/refresh errors
            int emptyStreak = 0;   // consecutive reads with no proxy tag
            boolean emptyLogged = false;
            // Speed divides by the real time since the last successful
            // read, not an assumed exactly-1s tick.
            long lastReadNanos = System.nanoTime();
            long lastGoodNanos = System.nanoTime();
            boolean firstRead = true;
            // Generation + owner guard on every publish (v2.44A):
            // a stale thread returning from a slow query after a
            // restart must not overwrite/zero the new session's
            // speeds or byte totals.
            while (Health.statsPublishAllowed(gen, generation.get(),
                    running, statsThread == self[0])) {
                try {
                    String raw = statsCore.queryAllOutboundTrafficStats();
                    long nowNanos = System.nanoTime();
                    if (!Health.statsPublishAllowed(gen,
                            generation.get(), running,
                            statsThread == self[0])) break;
                    if (!Health.statsHasProxyTag(raw)
                            && !Health.statsHasDirectTag(raw)) {
                        // Transient empty reads under heavy load
                        // must not flash speed to 0 while traffic
                        // flows: hold the last real speed up to
                        // 3s, then zero honestly. The query DID
                        // succeed (core counters reset), so the
                        // next delta spans only since this read.
                        lastReadNanos = nowNanos;
                        // Hold last real speed up to 10s: core
                        // stats starving under heavy load is not
                        // zero traffic (audit v2.45).
                        if (nowNanos - lastGoodNanos > 10_000_000_000L) {
                            zeroSpeeds();
                        }
                        if (++emptyStreak >= 5 && !emptyLogged) {
                            emptyLogged = true;
                            logRaw("stats: no proxy outbound in core stats"
                                    + " (empty=" + (raw == null
                                            || raw.trim().isEmpty()) + ")");
                        }
                    } else {
                        emptyStreak = 0;
                        emptyLogged = false;
                        failures = 0;
                        long elapsedMs = (nowNanos - lastReadNanos) / 1_000_000L;
                        lastReadNanos = nowNanos;
                        lastGoodNanos = nowNanos;
                        lastStatsOkAtMs = System.currentTimeMillis();
                        long[] delta = Health.sumProxyStats(raw);
                        upBytes += delta[0];
                        downBytes += delta[1];
                        // First read includes traffic since core
                        // start (probe etc.) over ~0 elapsed: count
                        // bytes, but speed baseline is 0, no spike.
                        boolean wasFirst = firstRead;
                        firstRead = false;
                        upSpeed = wasFirst ? 0 : Health.smoothSpeed(
                                upSpeed, Health.speedBytesPerSec(
                                        delta[0], elapsedMs));
                        downSpeed = wasFirst ? 0 : Health.smoothSpeed(
                                downSpeed, Health.speedBytesPerSec(
                                        delta[1], elapsedMs));
                        long[] direct = XrayConfig.statsDeltaForTag(
                                raw, "direct");
                        directUpBytes += Math.max(0, direct[0]);
                        directDownBytes += Math.max(0, direct[1]);
                        directUpSpeed = wasFirst ? 0 : Health.smoothSpeed(
                                directUpSpeed, Health.speedBytesPerSec(
                                        direct[0], elapsedMs));
                        directDownSpeed = wasFirst ? 0
                                : Health.smoothSpeed(directDownSpeed,
                                        Health.speedBytesPerSec(
                                                direct[1], elapsedMs));
                    }
                    // Battery: with the screen off nobody sees the
                    // notification/widget and a live-ping HTTPS probe
                    // only wakes the radio. Counters keep accumulating
                    // (speed divides by real elapsed time); surface
                    // refresh and live ping pause until interactive.
                    boolean interactive = isInteractive();
                    tick += interactive ? 1 : 5;
                    if (interactive && tick % 2 == 0) updateNotification();
                    if (interactive && tick % 5 == 0) refreshSurfaces();
                    // No live-ping probe under heavy transfer
                    // (proxy + direct, v2.44A): it competes with
                    // the user's traffic and only measures loaded
                    // latency. The result is also discarded if
                    // load spiked during the probe or it failed,
                    // so the last real ping is never overwritten
                    // with an inflated/-1 value.
                    final long speedBefore = totalSpeedNow();
                    if (interactive && tick % 30 == 0
                            && statusCode == ST_CONNECTED
                            && Health.livePingShouldStart(speedBefore)
                            && pingApplicableActive && !livePingBusy) {
                        livePingBusy = true;
                        final int sp = sessionSocksPort;
                        new Thread(() -> {
                            long ms = probeThroughTunnel(sp, 9000, gen);
                            if (running && gen == generation.get()
                                    && statusCode == ST_CONNECTED
                                    && Health.livePingAccept(ms,
                                            speedBefore,
                                            totalSpeedNow())) {
                                activePingMs = ms;
                                refreshSurfaces();
                            }
                            // Only this generation clears the flag;
                            // a stale ping must not clear the new
                            // session's busy state (startStats of
                            // the new session resets it).
                            if (gen == generation.get()) {
                                livePingBusy = false;
                            }
                        }, "live-ping").start();
                    }
                    Thread.sleep(interactive ? 1000 : 5000);
                } catch (InterruptedException e) {
                    // Stop/replace interrupts us; the loop condition is
                    // the authority on whether to actually exit.
                    if (!Health.statsPublishAllowed(gen,
                            generation.get(), running,
                            statsThread == self[0])) break;
                } catch (Exception e) {
                    // One bad tick must not kill stats for the whole
                    // session (that left download pinned at 0). Log the
                    // first failure and every 30th, back off briefly,
                    // and keep going; lastReadNanos is untouched so the
                    // next delta is averaged over the full gap.
                    if (!Health.statsPublishAllowed(gen,
                            generation.get(), running,
                            statsThread == self[0])) break;
                    failures++;
                    if (failures == 1 || failures % 30 == 0) {
                        logRaw("stats: query failed x" + failures + ": "
                                + Health.redact(e.getClass().getSimpleName()
                                        + " " + String.valueOf(e.getMessage())));
                    }
                    if (failures >= 3
                            && System.nanoTime() - lastGoodNanos
                                    > 10_000_000_000L) {
                        zeroSpeeds();
                        // Widget/notification kept showing the
                        // last nonzero speeds forever (v2.50).
                        refreshSurfaces();
                    }
                    try { Thread.sleep(1000); }
                    catch (InterruptedException ie) {
                        if (!Health.statsPublishAllowed(gen,
                                generation.get(), running,
                                statsThread == self[0])) break;
                    }
                }
            }
            // Zero on exit only while still the owning thread: a
            // replaced stale thread zeroing here was wiping the
            // new session's live speeds (audit v2.44A). On plain
            // disconnect the teardown paths already zeroed.
            if (statsThread == self[0]) zeroSpeeds();
        });
        self[0] = statsThread;
        statsThread.setDaemon(true);
        statsThread.start();
    }

    /** Interrupt monitor threads (never the calling thread itself). */

    
    private void stopMonitorThreads() {
        Thread cur = Thread.currentThread();
        if (healthThread != null && healthThread != cur) healthThread.interrupt();
        if (statsThread != null && statsThread != cur) statsThread.interrupt();
        if (healthThread != cur) healthThread = null;
        if (statsThread != cur) statsThread = null;
    }

    private void stopCoreOnly() {
        synchronized (lifecycleLock) { stopCoreOnlyLocked(); }
    }
    /** Tear down only if gen is still the current generation. */
    private boolean stopCoreOnlyIfCurrent(int gen) {
        synchronized (lifecycleLock) {
            if (gen != generation.get()) return false;
            stopCoreOnlyLocked(true); // retry: hold TUN, no leak
            coreOwnerGen = gen;
            return true;
        }
    }
    /** Tear down only the resources this generation started; a
     *  newer session's engine/core/TUN is never touched, and an
     *  old session never leaves its own alive (start-after-stop,
     *  audit v2.42). Ownership is claimed at each resource start
     *  (claimResources), and startCoreOnce is synchronized, so a
     *  newer session cannot have claimed resources while this
     *  cleanup runs from the old start thread. */
    private void stopCoreOnlyOwned(int gen) {
        synchronized (lifecycleLock) {
            if (coreOwnerGen == gen) {
                // A newer generation may already hold/replace the
                // TUN for a switch: never close its interface.
                stopCoreOnlyLocked(tunOwnerGen > gen);
                return;
            }
            if (coreOwnerGen > gen) {
                // A newer session owns the live resources (incl.
                // any trial engine): touch nothing.
                return;
            }
            // Nobody owns the core (coreOwnerGen < 0) and this
            // generation is stale: its engine/core/TUN may have
            // come up after stopAll already ran. Stop them all;
            // the TUN is closed only when no newer session is
            // connecting/connected holding it for a switch
            // (closing it then would open a direct-leak window),
            // or when it is this generation's own interface.
            if (gen != generation.get()) {
                boolean newerActive = statusCode == ST_CONNECTING
                        || statusCode == ST_CONNECTED;
                stopCoreOnlyLocked(newerActive && tunOwnerGen != gen);
            }
        }
    }
    private void stopCoreOnlyLocked() { stopCoreOnlyLocked(false); }
    private void stopCoreOnlyLocked(boolean keepTun) {
        coreOwnerGen = -1;
        running = false;
        Updater.sessionSocksPort = 0;
        Updater.sessionSocksUser = "";
        Updater.sessionSocksPass = "";
        syncFetchGate();
        stopMonitorThreads();
        // Each stop is guarded separately: a native Error from one
        // engine must not leave the TUN/core running behind it.
        try { aetherEngine.stop(); } catch (Throwable ignored) {}
        AetherEngine te = trialEngineRef;
        if (te != null) {
            try { te.stop(); } catch (Throwable ignored) {}
        }
        aetherActive = false;
        try { singBoxEngine.stop(); } catch (Throwable ignored) {}
        singBoxActive = false;
        try { if (core != null) core.stopLoop(); } catch (Throwable ignored) {}
        core = null;
        if (!keepTun) {
            try { if (tun != null) tun.close(); } catch (Throwable ignored) {}
            tun = null;
            tunOwnerGen = -1;
        }
        zeroSpeeds();
        lastStatsOkAtMs = 0;
        clearLoopbackCreds();
    }

    private android.net.ConnectivityManager.NetworkCallback netCallback;
    private android.net.ConnectivityManager.NetworkCallback
            underlyingCallback;
    private volatile android.net.Network underlyingNetwork;

    /** True for a real (non-VPN) network with internet. */
    private boolean isUnderlyingCandidate(
            android.net.ConnectivityManager cm,
            android.net.Network n) {
        if (cm == null || n == null) return false;
        try {
            android.net.NetworkCapabilities caps =
                    cm.getNetworkCapabilities(n);
            return caps != null
                    && caps.hasCapability(android.net
                            .NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    && caps.hasCapability(android.net
                            .NetworkCapabilities.NET_CAPABILITY_NOT_VPN);
        } catch (Throwable e) {
            return false;
        }
    }

    /** Tell Android which physical network carries the VPN
     *  (v2.56): without setUnderlyingNetworks the system cannot
     *  attribute meteredness/roaming correctly and may keep
     *  sockets bound to a dead Wi-Fi after a switch. Null
     *  restores system default selection. */
    private void applyUnderlyingNetworks(
            android.net.Network n) {
        underlyingNetwork = n;
        try {
            setUnderlyingNetworks(n == null ? null
                    : new android.net.Network[]{n});
        } catch (Throwable ignored) {}
    }
    private void watchNetwork() {
        try {
            android.net.ConnectivityManager cm = getSystemService(
                    android.net.ConnectivityManager.class);
            if (cm == null || netCallback != null) return;
            netCallback = new android.net.ConnectivityManager.NetworkCallback() {
                @Override public void onLost(android.net.Network network) {
                    // Network GONE is not network-available (audit
                    // v2.48): probing/restarting into a dead network
                    // burned the flap budget and debounced away the
                    // real onAvailable. Only clear the debounce so
                    // the genuine return is handled at once; the
                    // health monitor covers a permanent loss.
                    lastNetworkEventMs = 0;
                }
                @Override public void onAvailable(android.net.Network network) {
                    // The VPN itself becomes the default network, so this
                    // callback fires for our own TUN too. Ignore events in
                    // the first 15s after connect and debounce bursts;
                    // otherwise probe-fail -> restart -> callback loops
                    // and the internet flaps on/off.
                    long now = System.currentTimeMillis();
                    if (!running || statusCode != ST_CONNECTED) return;
                    if (now - startedAt < 15_000L) return;
                    if (now - lastNetworkEventMs < 10_000L) return;
                    lastNetworkEventMs = now;
                    final int genAtEvent = generation.get();
                    new Thread(() -> {
                        if (genAtEvent != generation.get()) return;
                        Store st = new Store(IcyVpnService.this);
                        // MITM/Serverless: ping N/A; the watchdog
                        // in startHealthMonitor covers core death.
                        if (!pingApplicableActive) return;
                        if (!st.getBool("autoReconnect", true)) return;
                        // Two failed probes 5s apart before any restart:
                        // a single transient failure must not tear down TUN.
                        long bytesBeforeProbe = totalBytesForHealth();
                        long speedBefore = totalSpeedNow();
                        if (probeThroughTunnel(sessionSocksPort, 6000,
                                genAtEvent) >= 0) return;
                        try { Thread.sleep(5000); } catch (InterruptedException e) { return; }
                        if (!running || statusCode != ST_CONNECTED
                                || genAtEvent != generation.get()) return;
                        if (probeThroughTunnel(sessionSocksPort, 6000,
                                genAtEvent) >= 0) return;
                        // Heavy transfer in flight / stale stats:
                        // only a DEAD verdict may restart; byte
                        // advance proves alive and frozen counters
                        // prove nothing (audit v2.42/v2.44A).
                        if (Health.healthProbeVerdict(false,
                                totalBytesForHealth() - bytesBeforeProbe,
                                statsAgeMs(),
                                Math.max(speedBefore, totalSpeedNow()))
                                != Health.ProbeVerdict.DEAD) return;
                        if (genAtEvent != generation.get()) return;
                        if (AetherEngine.SCAN_ACTIVE.get()) return;
                        if (!claimAutoRestart()) {
                            // Dead verdict + no restart budget:
                            // never stay fake-Connected (v2.52).
                            log("log_flap_guard");
                            running = false;
                            statusCode = ST_ERROR;
                            statusArg = getString(
                                    R.string.log_flap_guard);
                            if (!stopAllIfCurrent(genAtEvent))
                                return;
                            stopForeground(true);
                            stopSelf();
                            refreshSurfaces();
                            return;
                        }
                        if (AetherEngine.SCAN_ACTIVE.get()
                                || genAtEvent != generation.get()
                                || !running) {
                            autoRestartInFlight = false;
                            return;
                        }
                        // Lookup BEFORE bumping generation
                        // (audit v2.52): a deleted profile left
                        // running/ST_CONNECTED with the health
                        // monitor generation-invalidated — a
                        // dead fake-Connected. Mirror health.
                        Profile cur = findProfile(activeId);
                        if (cur == null) {
                            autoRestartInFlight = false;
                            running = false;
                            statusCode = ST_ERROR;
                            statusArg = getString(
                                    R.string.log_invalid_config);
                            if (!stopAllIfCurrent(genAtEvent))
                                return;
                            stopForeground(true);
                            stopSelf();
                            refreshSurfaces();
                            return;
                        }
                        log("log_network_changed");
                        int gen = generation.incrementAndGet();
                        generationSnapshot = gen;
                        runRecovery(cur, gen);
                    }).start();
                }
            };
            cm.registerDefaultNetworkCallback(netCallback);
            // Track the PHYSICAL network separately: once the VPN
            // is default, underlying Wi-Fi<->mobile switches do
            // not fire the default callback (v2.56).
            if (underlyingCallback == null) {
                underlyingCallback = new android.net
                        .ConnectivityManager.NetworkCallback() {
                    @Override public void onAvailable(
                            android.net.Network network) {
                        android.net.ConnectivityManager cm2 =
                                getSystemService(android.net
                                        .ConnectivityManager.class);
                        if (running && tun != null
                                && isUnderlyingCandidate(
                                        cm2, network)) {
                            applyUnderlyingNetworks(network);
                        }
                    }
                    @Override public void onLost(
                            android.net.Network network) {
                        if (network != null
                                && network.equals(
                                        underlyingNetwork)) {
                            applyUnderlyingNetworks(null);
                        }
                    }
                    @Override public void onCapabilitiesChanged(
                            android.net.Network network,
                            android.net.NetworkCapabilities caps) {
                        if (running && tun != null && caps != null
                                && caps.hasCapability(android.net
                                        .NetworkCapabilities
                                        .NET_CAPABILITY_NOT_VPN)
                                && caps.hasCapability(android.net
                                        .NetworkCapabilities
                                        .NET_CAPABILITY_INTERNET)) {
                            applyUnderlyingNetworks(network);
                        }
                    }
                };
                android.net.NetworkRequest req =
                        new android.net.NetworkRequest.Builder()
                        .addCapability(android.net
                                .NetworkCapabilities
                                .NET_CAPABILITY_INTERNET)
                        .addCapability(android.net
                                .NetworkCapabilities
                                .NET_CAPABILITY_NOT_VPN)
                        .build();
                cm.registerNetworkCallback(req,
                        underlyingCallback);
            }
        } catch (Exception ignored) {}
    }
    private Profile findProfile(String id) {
        for (Profile p : new Store(this).loadProfiles()) {
            if (p.id.equals(id)) return p;
        }
        return null;
    }

    /** stopAll only if gen still owns the service. */
    private boolean stopAllIfCurrent(int gen) {
        synchronized (lifecycleLock) {
            if (gen != generation.get()) return false;
            stopAllLocked();
            return true;
        }
    }
    private void stopAll() {
        synchronized (lifecycleLock) { stopAllLocked(); }
    }
    /** Stop teardown (engine waitExit up to seconds) off the main
     *  thread (audit v2.38): publish Disconnected first, tear down
     *  in background; a newer session's core is never touched. */
    private void stopAllAsync(int stopGen) {
        running = false;
        // No stale session data on Home while teardown runs
        // (audit v2.48): exit IP/totals clear now, not seconds
        // later in stopAllLocked.
        exitIp = ""; exitCountry = ""; exitCity = "";
        activePingMs = Health.PING_UNKNOWN;
        upBytes = 0; downBytes = 0;
        directUpBytes = 0; directDownBytes = 0;
        zeroSpeeds();
        if (statusCode != ST_ERROR) {
            statusCode = ST_DISCONNECTED; statusArg = "";
        }
        syncFetchGate();
        try { stopForeground(true); } catch (Throwable ignored) {}
        try {
            NotificationManager nm =
                    getSystemService(NotificationManager.class);
            if (nm != null) nm.cancel(1);
        } catch (Throwable ignored) {}
        refreshSurfaces();
        new Thread(() -> {
            synchronized (lifecycleLock) {
                // Newer start already claimed the core: its own
                // recovery teardown handled the old engines.
                if (coreOwnerGen > stopGen) return;
                if (generation.get() == stopGen) {
                    stopAllLocked(false);
                } else if (coreOwnerGen >= 0 && coreOwnerGen < stopGen) {
                    stopCoreOnlyLocked();
                }
            }
            if (generation.get() == stopGen) stopSelf();
        }).start();
    }
    private void stopAllLocked() { stopAllLocked(true); }
    private void stopAllLocked(boolean bump) {
        // Terminal error: never resurrect after update (v2.56).
        // A plain teardown while CONNECTED (update kill) keeps
        // the flag.
        if (statusCode == ST_ERROR) persistWasConnected(false, "");
        // Every stop invalidates in-flight starts/recovery loops,
        // whichever caller forgot to bump generation (audit v2.23).
        if (bump) generationSnapshot = generation.incrementAndGet();
        autoRestartInFlight = false;
        stopCoreOnlyLocked();
        // Preserve a just-set error state for the UI instead of
        // overwriting it with plain Disconnected.
        if (statusCode != ST_ERROR) {
            statusCode = ST_DISCONNECTED; statusArg = "";
        }
        activeName = "";
        activeId = "";
        activePingMs = Health.PING_UNKNOWN;
        exitIp = "";
        exitCountry = "";
        exitCity = "";
        upBytes = 0; downBytes = 0;
        directUpBytes = 0; directDownBytes = 0;
        zeroSpeeds();
        proxyOnlyActive = false;
        log("log_disconnected");
    }

    @Override
    public void onRevoke() {
        persistWasConnected(false, "");
        int gen = generation.incrementAndGet();
        generationSnapshot = gen;
        // Async teardown: onRevoke runs on the main thread and
        // engine stop can wait seconds (audit v2.52 ANR).
        stopAllAsync(gen);
        stopForeground(true); refreshSurfaces(); super.onRevoke();
    }

    @Override
    public void onDestroy() {
        int gen = generation.incrementAndGet();
        generationSnapshot = gen;
        stopAllAsync(gen); // main-thread ANR guard (v2.52)
        if (netCallback != null) {
            try {
                android.net.ConnectivityManager cm = getSystemService(
                        android.net.ConnectivityManager.class);
                if (cm != null) cm.unregisterNetworkCallback(netCallback);
            } catch (Exception ignored) {}
            netCallback = null;
        }
        if (underlyingCallback != null) {
            try {
                android.net.ConnectivityManager cm =
                        getSystemService(android.net
                                .ConnectivityManager.class);
                if (cm != null) cm.unregisterNetworkCallback(
                        underlyingCallback);
            } catch (Exception ignored) {}
            underlyingCallback = null;
        }
        refreshSurfaces();
        super.onDestroy();
    }

    // ---------- Notification (designed, localized, live speed) ----------
    private void startForegroundWith(String name) {
        Notification n = buildNotification(name);
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(1, n, android.content.pm.ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else {
            startForeground(1, n);
        }
    }

    private void updateNotification() {
        // A stats/exit thread racing Stop must not resurrect the
        // ongoing notification after stopForeground (audit v2.38).
        if (!running && statusCode != ST_CONNECTING) return;
        int genAtBuild = generation.get();
        try {
            NotificationManager nm = getSystemService(NotificationManager.class);
            android.app.Notification n = buildNotification(activeName);
            // Stop during build bumps generation: never resurrect.
            if (genAtBuild != generation.get()
                    || (!running && statusCode != ST_CONNECTING)) return;
            if (nm != null) nm.notify(1, n);
        } catch (Throwable ignored) {}
    }

    private Notification buildNotification(String name) {
        // Resolve strings fresh in the chosen language: the
        // service base context is wrapped once at attach, so a
        // language change/import while running froze the old
        // locale in every later notification (audit v2.54).
        android.content.Context lc = L10n.wrap(this);
        String channelId = "icyng-vpn";
        NotificationManager nm = getSystemService(NotificationManager.class);
        if (nm != null && Build.VERSION.SDK_INT >= 26) {
            nm.createNotificationChannel(new NotificationChannel(channelId,
                    lc.getString(R.string.notif_channel), NotificationManager.IMPORTANCE_LOW));
        }
        int flags = PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE;
        PendingIntent openPi = PendingIntent.getActivity(lc, 0,
                new Intent(lc, MainActivity.class), flags);
        // Foreground-service PendingIntents (owner: restart button
        // did nothing): plain getService cannot start the FGS on
        // Android 12+ background restrictions.
        PendingIntent stopPi = Build.VERSION.SDK_INT >= 26
                ? PendingIntent.getForegroundService(lc, 1,
                        new Intent(lc, IcyVpnService.class)
                                .setAction(ACTION_STOP), flags)
                : PendingIntent.getService(lc, 1,
                        new Intent(lc, IcyVpnService.class)
                                .setAction(ACTION_STOP), flags);
        PendingIntent restartPi = Build.VERSION.SDK_INT >= 26
                ? PendingIntent.getForegroundService(lc, 2,
                        new Intent(lc, IcyVpnService.class)
                                .setAction(ACTION_RESTART), flags)
                : PendingIntent.getService(lc, 2,
                        new Intent(lc, IcyVpnService.class)
                                .setAction(ACTION_RESTART), flags);

        // Tidy notification (owner): status + speed only.
        boolean showSpeed = new Store(this).getBool("notifSpeed", true);
        // Owner screenshot: proxy and direct UNDER each other, one
        // line each, nothing extra. Both speeds are measured from
        // core outbound stats (proxy-* and direct tags) with English
        // digits, never invented; direct is a real 0 when no direct
        // traffic flowed, not a placeholder dash.
        String proxyLine = lc.getString(R.string.notif_proxy) + " \u2193" + L10n.speed(this, downSpeed)
                + " \u2191" + L10n.speed(this, upSpeed);
        String directLine = lc.getString(R.string.notif_direct) + " \u2193"
                + L10n.speed(this, directDownSpeed)
                + " \u2191" + L10n.speed(this, directUpSpeed);
        String speedText = proxyLine + "\n" + directLine;

        Notification.Builder nb = Build.VERSION.SDK_INT >= 26
                ? new Notification.Builder(lc, channelId) : new Notification.Builder(lc);
        if (showSpeed) {
            // BigText so both lines are really shown, not clipped
            // to the single collapsed line.
            nb.setStyle(new Notification.BigTextStyle()
                    .bigText(speedText));
        }
        return nb
                .setContentTitle(lc.getString(
                        running && statusCode == ST_CONNECTED
                        ? R.string.notif_connected_title
                        : R.string.notif_connecting_title)
                        + (name.isEmpty() ? "" : " — " + name))
                .setContentText(showSpeed ? speedText
                        : lc.getString(running
                                && statusCode == ST_CONNECTED
                                ? R.string.notif_connected_title
                                : R.string.notif_connecting_title))
                .setSmallIcon(R.drawable.ic_stat_orbit)
                .setContentIntent(openPi)
                .addAction(new Notification.Action.Builder(null, lc.getString(R.string.notif_stop), stopPi).build())
                .addAction(new Notification.Action.Builder(null, lc.getString(R.string.notif_restart), restartPi).build())
                .setColor(notificationAccent())
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .build();
    }

    /** Notification accent follows the chosen theme/appearance and,
     *  when enabled, the system dynamic color (same rule as UI). */
    private int notificationAccent() {
        try {
            Store st = new Store(this);
            int night = getResources().getConfiguration().uiMode
                    & android.content.res.Configuration.UI_MODE_NIGHT_MASK;
            boolean dark = Theme.isDark(
                    st.getStr("appearance", Theme.APPEARANCE_SYSTEM),
                    night == android.content.res.Configuration
                            .UI_MODE_NIGHT_YES);
            if (st.getBool("dynamicColor", false)
                    && Build.VERSION.SDK_INT >= 31) {
                return getColor(dark
                        ? android.R.color.system_accent1_200
                        : android.R.color.system_accent1_600);
            }
            return Theme.palette(st.getStr("theme", "blue"), dark).primary;
        } catch (Throwable e) {
            return Theme.palette("blue", true).primary;
        }
    }
}
