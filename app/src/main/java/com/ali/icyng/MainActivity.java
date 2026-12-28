package com.ali.icyng;

import android.app.Activity;
import android.app.Dialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.VpnService;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.ImageView;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;
import libv2ray.Libv2ray;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.URL;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * IcyNG - original UI in the PattNG/PattN feature scope: grouped config
 * list, orbit connect ring, live status/log, tools and settings cards.
 * Original blue-black identity, fully localized fa (RTL) / en (LTR).
 * No layout/asset/code copied from any other client.
 */
public class MainActivity extends Activity {
    /** API-24-safe process wait (Process.waitFor(timeout) is API 26+). */
    static boolean waitExit(Process proc, long timeoutMs) {
        long end = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < end) {
            try { proc.exitValue(); return true; }
            catch (IllegalThreadStateException e) {
                try { Thread.sleep(100); }
                catch (InterruptedException ie) { return false; }
            }
        }
        return false;
    }
    /** API-24-safe atomic write (Files.write is API 26+). */
    static void writeFileAtomic(java.io.File f, String content)
            throws java.io.IOException {
        java.io.File tmp = new java.io.File(f.getParentFile(),
                f.getName() + ".tmp");
        try (java.io.FileOutputStream fos = new java.io.FileOutputStream(tmp)) {
            fos.write(content.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        }
        if (!tmp.renameTo(f)) {
            try (java.io.FileOutputStream fos = new java.io.FileOutputStream(f)) {
                fos.write(content.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            }
            tmp.delete();
        }
    }

    /** API-24-safe file copy (Files.copy is API 26+; minSdk 24). */
    static void copyFile(java.io.File src, java.io.File dst)
            throws java.io.IOException {
        try (java.io.InputStream in = new java.io.FileInputStream(src);
             java.io.OutputStream out = new java.io.FileOutputStream(dst)) {
            byte[] buf = new byte[8192]; int n;
            while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
        }
    }

    Theme.Palette P;
    boolean darkMode = true;

    Store store;
    List<Profile> profiles = new ArrayList<>();
    Profile selected;
    LinearLayout content;
    ScrollView mainScroll;
    View selectedRow;
    TextView statusView, exitView;
    TextView[] statValues;
    TextView statPingLabel;
    TextView statusPill;
    int lastSvcStatus = -1;
    OrbitView orbit;
    int tab = 0;
    String serverGroupMode = "subscription";
    final Handler handler = new Handler(Looper.getMainLooper());
    boolean connecting = false;
    float connectProgress = 0f;
    String serverQuery = "";
    String serverSort = "ping";
    int serverLimit = 50;
    int lastAnimatedTab = -1;
    int savedScrollY = 0;
    boolean tickerRunning = false;
    boolean safeStart = false;
    Dialog openSheet;
    final java.util.Deque<Dialog> sheetStack = new java.util.ArrayDeque<>();
    java.util.Set<String> favCache;
    String lastPillText = "";
    final java.util.Set<Integer> helpOpen = new java.util.HashSet<>();
    volatile boolean pingBusy = false;
    volatile boolean pingCancel = false;
    volatile long pingEpochAtStart;
    volatile java.net.Socket activePingSocket;
    volatile boolean subBusy = false;
    // Free-config discovery page state (separate cache, see FreeConfigs).
    boolean freePage = false;
    boolean subsPage = false;
    boolean freeExpanded = false, mitmExpanded = false,
            serverlessExpanded = false;
    volatile boolean freeBusy = false;
    String freeQuery = "";
    int freeLimit = 50;
    final java.util.Set<String> freeSelected = new java.util.HashSet<>();
    TextView scanBanner;
    android.widget.ProgressBar scanBar;
    Button pingCancelBtn;
    String scanLabel = "";
    int scanDots = 0;
    final Runnable scanAnim = new Runnable() {
        public void run() {
            if (!pingBusy || scanBanner == null) return;
            if (!Health.scanAnimating(true, animatorScale())) {
                // Reduced motion: one static label, no dot/alpha
                // animation and no repeating timer while it runs.
                scanBanner.setText(scanLabel);
                scanBanner.setAlpha(1f);
                return;
            }
            scanDots = (scanDots + 1) % 4;
            StringBuilder dots = new StringBuilder();
            for (int i = 0; i < scanDots; i++) dots.append('.');
            scanBanner.setText(scanLabel + dots);
            scanBanner.setAlpha(0.65f);
            scanBanner.animate().alpha(1f).setDuration(dur(280)).start();
            handler.postDelayed(this, 320);
        }
    };
    /** Visible scanning state: animated banner + progress bar, only
     *  while a scan is really running; removed when it ends. */
    void setScanning(boolean on, String label) {
        scanLabel = label == null ? "" : label;
        if (scanBanner != null) {
            scanBanner.setVisibility(on ? View.VISIBLE : View.GONE);
            scanBanner.setText(scanLabel);
            if (!on) { scanBanner.animate().cancel(); scanBanner.setAlpha(1f); }
        }
        if (scanBar != null) {
            scanBar.setVisibility(on ? View.VISIBLE : View.GONE);
        }
        // Real cancel for ping tests, visible only while one runs.
        if (pingCancelBtn != null) {
            pingCancelBtn.setVisibility(on ? View.VISIBLE : View.GONE);
        }
        handler.removeCallbacks(scanAnim);
        if (on) handler.post(scanAnim);
    }

    /** Sleep in short slices so a scan cancel lands promptly
     *  instead of after the whole pause. Scan thread only. */
    static void sleepScan(AetherEngine.ScanSession session, long ms) {
        long end = System.currentTimeMillis() + ms;
        while (!session.isCancelled()
                && System.currentTimeMillis() < end) {
            try {
                Thread.sleep(Math.min(25,
                        Math.max(1, end - System.currentTimeMillis())));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
        }
    }

    boolean alive() { return !isFinishing() && !isDestroyed(); }
    /** String.join is API 26+; minSdk is 24. */
    static String joinStr(String sep, Iterable<String> parts) {
        StringBuilder sb = new StringBuilder();
        for (String part : parts) {
            if (sb.length() > 0) sb.append(sep);
            sb.append(part);
        }
        return sb.toString();
    }

    @Override
    protected void attachBaseContext(Context base) {
        // Never let locale wrapping (stored 2.12 prefs) kill the
        // process before onCreate even runs.
        try { super.attachBaseContext(L10n.wrap(base)); }
        catch (Throwable e) { super.attachBaseContext(base); }
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        // Predictive back (targetSdk 36): onBackPressed is not
        // called on Android 13+/16 with the invoked callback
        // enabled, so back exited the whole app from separate
        // pages (owner). Register the real callback; it routes
        // through the same handleBack() as legacy back.
        if (android.os.Build.VERSION.SDK_INT >= 33) {
            getOnBackInvokedDispatcher().registerOnBackInvokedCallback(
                    android.window.OnBackInvokedDispatcher
                            .PRIORITY_DEFAULT,
                    () -> { if (!handleBack()) finish(); });
        }
        // Whole startup guarded: any failure with stored data from an
        // older version shows a recovery screen with the error,
        // never an Android "app has a bug" crash on open.
        try { onCreateInner(savedInstanceState); }
        catch (Throwable e) { showRecovery(e); }
    }

    volatile boolean recoveryShown = false;
    void showRecovery(Throwable e) {
        recoveryShown = true;
        try {
            LinearLayout root = new LinearLayout(this);
            root.setOrientation(LinearLayout.VERTICAL);
            root.setBackgroundColor(0xFF0A1220);
            root.setPadding(dp(20), dp(48), dp(20), dp(20));
            TextView t = new TextView(this);
            t.setText("IcyNG");
            t.setTextColor(0xFFF2F6FF); t.setTextSize(24);
            root.addView(t);
            TextView err = new TextView(this);
            // Friendly message only; raw exception stays in log.
            IcyVpnService.logRaw("startup: " + e);
            err.setText("برنامه با داده قبلی باز نشد. دوباره تلاش کنید؛ "
                    + "داده‌های شما حذف نشده‌اند.\n"
                    + "The app could not start with previous data. "
                    + "Please retry; your data was not deleted.");
            err.setTextColor(0xFFB9C6DE); err.setTextSize(13);
            err.setPadding(0, dp(12), 0, dp(12));
            root.addView(err);
            Button retry = new Button(this);
            retry.setText("Retry / تلاش مجدد");
            retry.setOnClickListener(v -> {
                // Safe start: fresh activity, no saved state, no
                // background refresh/update/auto-connect, user data
                // untouched. Without safeStart this retry looped on
                // exactly the state that just failed.
                Intent i = new Intent(this, MainActivity.class);
                i.putExtra("safeStart", true);
                i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK
                        | Intent.FLAG_ACTIVITY_CLEAR_TASK);
                startActivity(i);
                finish();
            });
            root.addView(retry);
            setContentView(root);
        } catch (Throwable ignored) {}
    }

    void onCreateInner(Bundle savedInstanceState) {
        safeStart = getIntent() != null
                && getIntent().getBooleanExtra("safeStart", false);
        if (savedInstanceState != null && !safeStart) {
            tab = Math.max(0, Math.min(5, savedInstanceState.getInt("tab", 0))); // 6 tabs incl. Update (v2.51)
            String q = savedInstanceState.getString("serverQuery", "");
            serverQuery = q == null ? ""
                    : q.substring(0, Math.min(q.length(), 200));
            String sort = savedInstanceState.getString("serverSort", "ping");
            serverSort = ("ping".equals(sort) || "name".equals(sort)
                    || "protocol".equals(sort)) ? sort : "ping";
            serverLimit = Math.max(10, Math.min(500,
                    savedInstanceState.getInt("serverLimit", 50)));
            savedScrollY = Math.max(0, Math.min(100000,
                    savedInstanceState.getInt("scrollY", 0)));
        }
        if (safeStart) {
            tab = 0; serverQuery = ""; serverSort = "ping";
            serverLimit = 50; savedScrollY = 0;
        }
        store = new Store(this);
        initTheme();
        profiles = store.loadProfiles();
        String selId = store.getSelectedId();
        for (Profile p : profiles) if (p.id.equals(selId)) selected = p;
        // Same rule as service/widget: a set-but-missing selection
        // must not silently show/connect a different server.
        if (selected == null && !profiles.isEmpty()
                && (selId == null || selId.isEmpty()))
            selected = profiles.get(0);
        // Geo extraction + core env init are disk work: never on main thread.
        // Auto-refresh due subscriptions on open + re-arm alarms.
        if (!safeStart) new Thread(() -> {
            // Startup background work must never kill the process:
            // an uncaught exception in this thread crashes the app
            // on open (seen on the 2.12 -> 2.15 update path).
            // Native core (libgojni) is NOT loaded on open: a native
            // fault there kills the process and cannot be caught.
            // initCore runs lazily on connect/ping instead.
            try { SubscriptionFetcher.refreshDue(this); } catch (Throwable ignored) {}
            try { SubscriptionFetcher.scheduleAll(this); } catch (Throwable ignored) {}
            // Free-config cache: daily auto-refresh, cache only —
            // nothing is added to the user's list automatically.
            try { FreeConfigFetcher.refreshIfDue(this); } catch (Throwable ignored) {}
            // Scheduled app-release check at the user-set interval
            // (quiet unless a newer release exists).
            try {
                if (Updater.isDue(store.getLong("lastUpdateCheckMs", 0),
                        System.currentTimeMillis(),
                        store.getLong("updateIntervalHours", 24))) {
                    handler.post(() -> { try {
                        checkUpdate(true);
                    } catch (Throwable ignored2) {} });
                }
            } catch (Throwable ignored) {}
            handler.post(() -> {
              try {
                if (isFinishing() || isDestroyed() || recoveryShown) return;
                profiles = store.loadProfiles();
                String sid = selected != null ? selected.id : store.getSelectedId();
                selected = null;
                for (Profile pr : profiles) if (pr.id.equals(sid)) selected = pr;
                // Only a never-selected install gets the first
                // profile; a vanished selection must not silently
                // become another server (audit v2.32).
                if (selected == null && !profiles.isEmpty()
                        && (sid == null || sid.isEmpty()))
                    selected = profiles.get(0);
                buildShell();
              } catch (Throwable ignored) {}
            });
        }).start();
        buildShell();
        startTicker();
        if (!safeStart) {
            requestNotifPermission();
            maybeShowFirstRunGuide();
        }
        // autoConnect comes only from our own widget/tile when VPN
        // consent is still missing; ignore it otherwise so another
        // app launching this exported activity cannot trigger a
        // connection (the system consent dialog still gates it).
        if (!safeStart && getIntent() != null && getIntent().getBooleanExtra("autoConnect", false)
                && android.net.VpnService.prepare(this) != null) {
            handler.postDelayed(() -> confirmSheet(
                    getString(R.string.orbit_connect),
                    getString(R.string.svc_connecting),
                    getString(R.string.orbit_connect),
                    this::toggleConnect), 300);
        }
    }

    /** First run: three plain steps, then straight to Servers. */
    void maybeShowFirstRunGuide() {
        if (store.getBool("firstRunGuideSeen", false) || !profiles.isEmpty()) return;
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(0, dp(8), 0, 0);
        box.addView(tv(getString(R.string.firstrun_body), 15, P.muted, false));
        final Dialog[] holder = new Dialog[1];
        Button start = btn(getString(R.string.firstrun_start), P.primary, P.onPrimary);
        start.setOnClickListener(v -> {
            if (holder[0] != null) holder[0].dismiss();
            tab = 1; buildShell();
        });
        box.addView(start);
        holder[0] = sheet(getString(R.string.firstrun_title), box, null, false);
        if (holder[0] != null && holder[0].isShowing()) {
            store.setBool("firstRunGuideSeen", true);
        }
    }

    void requestNotifPermission() {
        if (store.getBool("notifPermAsked", false)) return;
        if (android.os.Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS)
                        != android.content.pm.PackageManager.PERMISSION_GRANTED) {
            store.setBool("notifPermAsked", true);
            requestPermissions(new String[]{android.Manifest.permission.POST_NOTIFICATIONS}, 177);
        }
    }

    @Override
    public void onRequestPermissionsResult(int req, String[] perms, int[] results) {
        super.onRequestPermissionsResult(req, perms, results);
        if (req == 177 && (results.length == 0
                || results[0] != android.content.pm.PackageManager.PERMISSION_GRANTED)) {
            toast(getString(R.string.notif_perm_denied));
        }
        if (req == 79) {
            if (results.length > 0 && results[0]
                    == android.content.pm.PackageManager.PERMISSION_GRANTED) {
                startActivityForResult(new Intent(this, QrScanActivity.class), 77);
            } else {
                toast(getString(R.string.qr_permission_denied));
            }
        }
    }

    @Override
    protected void onSaveInstanceState(Bundle out) {
        super.onSaveInstanceState(out);
        out.putInt("tab", tab);
        out.putString("serverQuery", serverQuery);
        out.putString("serverSort", serverSort);
        out.putInt("serverLimit", serverLimit);
        out.putInt("scrollY", mainScroll != null ? mainScroll.getScrollY() : 0);
    }

    void initTheme() {
        int night = android.content.res.Resources.getSystem().getConfiguration().uiMode
                & android.content.res.Configuration.UI_MODE_NIGHT_MASK;
        darkMode = Theme.isDark(store.getStr("appearance", Theme.APPEARANCE_SYSTEM),
                night == android.content.res.Configuration.UI_MODE_NIGHT_YES);
        P = Theme.palette(store.getStr("theme", store.getStr("themeId", "blue")), darkMode);
        if (store.getBool("dynamicColor", false)
                && android.os.Build.VERSION.SDK_INT >= 31) {
            try {
                int dyn = getColor(darkMode
                        ? android.R.color.system_accent1_200
                        : android.R.color.system_accent1_600);
                P.primary = dyn;
                P.primaryLight = dyn;
                // Dark-mode dynamic accent is a light pastel: white
                // text on it is unreadable (audit v2.26).
                P.onPrimary = Theme.onColorFor(dyn);
                P.teal = getColor(darkMode
                        ? android.R.color.system_accent2_200
                        : android.R.color.system_accent2_600);
            } catch (Exception ignored) {}
        }
        // targetSdk 35+/36: edge-to-edge is enforced and the old
        // status/navigation bar color + SYSTEM_UI_FLAG APIs are
        // no-ops; insets padding (buildShell) keeps content clear
        // and WindowInsetsController sets light/dark bar icons.
        if (android.os.Build.VERSION.SDK_INT >= 30) {
            // DecorView may not exist yet before setContentView:
            // getInsetsController() NPEs inside DecorView then
            // (owner screenshot v2.17). Defer + guard.
            try {
                getWindow().getDecorView().post(() -> {
                    try {
                        android.view.WindowInsetsController c =
                                getWindow().getInsetsController();
                        if (c != null) {
                            int mask = android.view.WindowInsetsController
                                    .APPEARANCE_LIGHT_STATUS_BARS
                                    | android.view.WindowInsetsController
                                    .APPEARANCE_LIGHT_NAVIGATION_BARS;
                            c.setSystemBarsAppearance(darkMode ? 0 : mask, mask);
                        }
                    } catch (Throwable ignored) {}
                });
            } catch (Throwable ignored) {}
        } else {
            getWindow().setStatusBarColor(P.bg);
            getWindow().setNavigationBarColor(P.surface);
            int flags = getWindow().getDecorView().getSystemUiVisibility();
            if (!darkMode) flags |= View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR
                    | View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR;
            else flags &= ~(View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR
                    | View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR);
            getWindow().getDecorView().setSystemUiVisibility(flags);
        }
    }

    void startTicker() {
        if (tickerRunning) return;
        tickerRunning = true;
        handler.post(ticker);
    }

    void stopTicker() {
        tickerRunning = false;
        handler.removeCallbacks(ticker);
    }

    @Override
    protected void onResume() {
        super.onResume();
        try { startTicker(); refreshHome(); } catch (Throwable ignored) {}
    }

    @Override
    protected void onPause() {
        stopTicker();
        super.onPause();
    }

    @Override
    protected void onDestroy() {
        AetherEngine.cancelActiveScan();
        stopTicker();
        handler.removeCallbacksAndMessages(null);
        for (Dialog d : new java.util.ArrayList<>(sheetStack)) d.dismiss();
        sheetStack.clear(); openSheet = null;
        super.onDestroy();
    }

    final Runnable ticker = new Runnable() {
        public void run() {
          try { tick(); } catch (Throwable ignored) {}
          if (tickerRunning) handler.postDelayed(this, 1000);
        }
        void tick() {
            // Progress reflects the service stage, never a fake timer.
            connectProgress = stageProgress(IcyVpnService.currentStage,
                    IcyVpnService.statusCode);
            if (IcyVpnService.statusCode == IcyVpnService.ST_CONNECTED) connecting = false;
            if (IcyVpnService.statusCode == IcyVpnService.ST_ERROR) connecting = false;
            if (tab == 0 && IcyVpnService.statusCode != lastSvcStatus
                    && (IcyVpnService.statusCode == IcyVpnService.ST_ERROR
                        || lastSvcStatus == IcyVpnService.ST_ERROR)) {
                lastSvcStatus = IcyVpnService.statusCode;
                buildShell();
            } else {
                lastSvcStatus = IcyVpnService.statusCode;
                refreshHome();
            }
        }
    };

    static float stageProgress(String stage, int status) {
        if (status == IcyVpnService.ST_CONNECTED) return 1f;
        if (status != IcyVpnService.ST_CONNECTING) return 0f;
        if ("core-init".equals(stage)) return 0.2f;
        if ("config".equals(stage)) return 0.4f;
        if ("tun".equals(stage)) return 0.55f;
        if ("core-start".equals(stage)) return 0.75f;
        if ("probe".equals(stage)) return 0.9f;
        return 0.1f;
    }

    private Typeface fontRegular, fontBold;
    int dp(int v) { return (int) (v * getResources().getDisplayMetrics().density); }

    /** Chosen font family (Vazirmatn default) + size scale, persisted. */
    float fontScale() {
        if (store == null) return 1f;
        switch (store.getStr("fontSize", "normal")) {
            case "small": return 0.9f;
            case "large": return 1.12f;
            case "xlarge": return 1.25f;
            default: return 1f;
        }
    }
    Typeface font(boolean bold) {
        Typeface cached = bold ? fontBold : fontRegular;
        if (cached != null) return cached;
        String family = store == null ? "vazirmatn"
                : store.getStr("fontFamily", "vazirmatn");
        Typeface tf;
        switch (family) {
            case "system":
                tf = bold ? Typeface.DEFAULT_BOLD : Typeface.DEFAULT;
                break;
            case "serif":
                tf = Typeface.create(Typeface.SERIF,
                        bold ? Typeface.BOLD : Typeface.NORMAL);
                break;
            case "mono":
                tf = Typeface.create(Typeface.MONOSPACE,
                        bold ? Typeface.BOLD : Typeface.NORMAL);
                break;
            default:
                tf = bold ? Typeface.DEFAULT_BOLD : Typeface.DEFAULT;
                if (android.os.Build.VERSION.SDK_INT >= 26) {
                    try {
                        tf = getResources().getFont(bold
                                ? R.font.vazirmatn_bold : R.font.vazirmatn_regular);
                    } catch (Exception ignored) {}
                }
        }
        if (bold) fontBold = tf; else fontRegular = tf;
        return tf;
    }

    TextView tv(String s, int size, int color, boolean bold) {
        TextView t = new TextView(this);
        t.setText(s); t.setTextSize(size * fontScale()); t.setTextColor(color);
        t.setTypeface(font(bold));
        return t;
    }

    GradientDrawable rounded(int bg, int stroke) {
        return rounded(bg, stroke, 20);
    }

    GradientDrawable rounded(int bg, int stroke, int radiusDp) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(bg); d.setCornerRadius(dp(radiusDp));
        if (stroke != 0) d.setStroke(dp(1), stroke);
        return d;
    }

    /** System animator scale; 0 = reduced motion (no animation). */
    float animatorScale() {
        try {
            return android.provider.Settings.Global.getFloat(
                    getContentResolver(),
                    android.provider.Settings.Global.ANIMATOR_DURATION_SCALE, 1f);
        } catch (Exception e) { return 1f; }
    }

    long dur(long base) {
        float scale = animatorScale();
        return scale <= 0f ? 0 : Math.max(1, Math.round(base * scale));
    }

    /** Press feedback: gentle scale dip, GPU-composited, no layout. */
    void pressFeedback(View v) {
        v.setOnTouchListener((view, ev) -> {
            if (animatorScale() > 0f) {
                if (ev.getAction() == android.view.MotionEvent.ACTION_DOWN) {
                    view.animate().scaleX(0.975f).scaleY(0.975f)
                            .setDuration(dur(110)).start();
                } else if (ev.getAction() == android.view.MotionEvent.ACTION_UP
                        || ev.getAction() == android.view.MotionEvent.ACTION_CANCEL) {
                    view.animate().scaleX(1f).scaleY(1f)
                            .setDuration(dur(140)).start();
                }
            }
            return false;
        });
    }

    /** Ripple foreground in the identity colour (API 23+; minSdk 24). */
    void ripple(View v, int radiusDp) {
        try {
            int tint = (P.primaryLight & 0x00FFFFFF) | 0x33000000;
            android.graphics.drawable.RippleDrawable rd =
                    new android.graphics.drawable.RippleDrawable(
                            android.content.res.ColorStateList.valueOf(tint),
                            null, rounded(0xFFFFFFFF, 0, radiusDp));
            v.setForeground(rd);
        } catch (Exception ignored) {}
    }

    /** Staggered fade+rise for the first children of a fresh page. */
    void staggerIn(android.view.ViewGroup parent, int maxItems) {
        if (animatorScale() <= 0f || parent == null) return;
        int n = Math.min(parent.getChildCount(), maxItems);
        for (int i = 0; i < n; i++) {
            View child = parent.getChildAt(i);
            child.setAlpha(0f);
            child.setTranslationY(dp(14));
            child.animate().alpha(1f).translationY(0f)
                    .setStartDelay(dur(i * 34L))
                    .setDuration(dur(230))
                    .setInterpolator(new android.view.animation.DecelerateInterpolator(1.6f))
                    .start();
        }
    }

    Button btn(String s, int bg, int fg) {
        Button b = new Button(this);
        b.setText(s); b.setTextColor(fg);
        boolean filled = bg == P.primary || bg == P.teal || bg == P.amber;
        b.setBackground(rounded(bg, filled ? 0 : P.border, 14));
        b.setTypeface(font(true));
        b.setTextSize(14 * fontScale());
        b.setAllCaps(false);
        b.setMinWidth(0);
        b.setMinHeight(dp(46));
        b.setPadding(dp(14), dp(9), dp(14), dp(9));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, dp(4), 0, dp(4));
        b.setLayoutParams(lp);
        ripple(b, 14);
        pressFeedback(b);
        return b;
    }

    LinearLayout card() {
        LinearLayout c = new LinearLayout(this);
        c.setOrientation(LinearLayout.VERTICAL);
        c.setBackground(rounded(P.surface, P.border, 20));
        c.setPadding(dp(10), dp(7), dp(10), dp(7)); // compact tidy (owner)
        c.setElevation(dp(2));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, dp(3), 0, dp(3));
        c.setLayoutParams(lp);
        return c;
    }

    /** Small pill chip (type = orange, ping = status colour). */
    /** Row button that never wraps its label onto a second line. */
    Button compactBtn(Button b, int textSize) {
        b.setTextSize(textSize * fontScale());
        b.setSingleLine(true);
        b.setEllipsize(android.text.TextUtils.TruncateAt.END);
        b.setMinWidth(0);
        b.setMinHeight(dp(44));
        b.setPadding(dp(8), dp(6), dp(8), dp(6));
        return b;
    }

    /** setText only on a real change, so a 1s tick causes no relayout. */
    void setTextIfChanged(TextView t, String s) {
        if (t != null && !s.equals(t.getText().toString())) t.setText(s);
    }

    TextView chip(String text, int bg, int fg) {
        TextView t = tv(text, 12, fg, true);
        t.setSingleLine(true);
        t.setEllipsize(android.text.TextUtils.TruncateAt.END);
        t.setBackground(rounded(bg, 0, 999));
        t.setPadding(dp(8), dp(2), dp(8), dp(2));
        t.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, dp(2), 0, dp(2));
        lp.setMarginEnd(dp(6));
        t.setLayoutParams(lp);
        return t;
    }

    int pingColor(long pingMs) {
        if (pingMs <= 0) return P.muted;
        if (pingMs < 300) return P.green;
        if (pingMs < 800) return P.amber;
        return P.red;
    }

    String pingText(long pingMs) {
        if (pingMs > 0) return getString(R.string.ping_value, fmtNum(pingMs));
        // Failed (or a legacy stored 0, which measured nothing):
        // exactly -1 ms, never a display 0.
        if (pingMs == -1 || pingMs == 0) return getString(R.string.ping_failed);
        return "—"; // untested
    }
    TextView pingChip(long pingMs) {
        return chip(pingText(pingMs), P.surface2, pingColor(pingMs));
    }
    /** Only the last test type stays on the card (Ali): after TCPing
     *  the earlier real-delay result is no longer shown, and the
     *  reverse. No answer shows exactly -1 ms. */
    TextView lastPingChip(Profile pr) {
        long v = pr.displayedPingMs();
        // Owner: no "TCP —" badge; show only after a real/TCP ping
        // was actually taken (-1 ms after a failed test stays).
        TextView c = chip("", P.surface2, pingColor(v));
        if (v == -2) { c.setVisibility(View.GONE); return c; }
        int label = "tcp".equals(pr.displayedPingKind())
                ? R.string.ping_tcp : R.string.ping_real;
        c.setText(getString(label, pingText(v)));
        return c;
    }


    /** Styled text input matching the app cards (no default grey field). */
    EditText styledInput(EditText e) {
        e.setTextColor(P.text);
        e.setHintTextColor(P.muted);
        e.setTypeface(font(false));
        e.setTextSize(14 * fontScale());
        e.setBackground(rounded(P.surface2, P.border, 14));
        e.setPadding(dp(14), dp(12), dp(14), dp(12));
        e.setMinHeight(dp(46));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, dp(4), 0, dp(8));
        e.setLayoutParams(lp);
        return e;
    }

    TextView fieldLabel(String label) {
        TextView t = tv(label, 14, P.text, true);
        t.setPadding(0, dp(10), 0, 0);
        return t;
    }

    /**
     * App-styled sheet dialog: blue-black card, title row with close and
     * an optional check-save button. Replaces every default grey dialog
     * (add menu, subscription, paste, manual/Aether editors, prompts).
     * onSave returns true to dismiss.
     */
    Dialog sheet(String title, View body,
                 java.util.function.BooleanSupplier onSave, boolean tall) {
        // Async completions can post after destroy (backup
        // decrypt): showing then crashes BadToken (audit v2.50).
        if (!alive()) return null;
        Dialog dialog = new Dialog(this);
        dialog.requestWindowFeature(android.view.Window.FEATURE_NO_TITLE);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackground(rounded(P.surface, P.border, 24));
        root.setPadding(dp(18), dp(14), dp(18), dp(16));
        root.setLayoutDirection(L10n.isRtl(this)
                ? View.LAYOUT_DIRECTION_RTL : View.LAYOUT_DIRECTION_LTR);
        LinearLayout head = new LinearLayout(this);
        head.setOrientation(LinearLayout.HORIZONTAL);
        head.setGravity(Gravity.CENTER_VERTICAL);
        TextView t = tv(title, 19, P.text, true);
        head.addView(t, new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        if (onSave != null) {
            Button save = btn("✓", P.primary, P.onPrimary);
            save.setMinHeight(dp(44));
            save.setMinWidth(dp(52));
            save.setTextSize(18);
            save.setContentDescription(getString(R.string.ae_save));
            LinearLayout.LayoutParams slp = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT, dp(44));
            slp.setMargins(dp(6), 0, dp(6), 0);
            save.setLayoutParams(slp);
            save.setOnClickListener(v -> { if (onSave.getAsBoolean()) dialog.dismiss(); });
            head.addView(save);
        }
        Button close = btn("✕", P.surface2, P.muted);
        close.setMinHeight(dp(44));
        close.setMinWidth(dp(52));
        close.setContentDescription(getString(R.string.cancel));
        LinearLayout.LayoutParams clp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, dp(44));
        clp.setMargins(0, 0, 0, 0);
        close.setLayoutParams(clp);
        close.setOnClickListener(v -> dialog.dismiss());
        head.addView(close);
        root.addView(head);
        ScrollView scroll = new ScrollView(this);
        scroll.addView(body);
        if (tall) {
            int h = (int) (getResources().getDisplayMetrics().heightPixels * 0.82f);
            root.addView(scroll, new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT, h));
        } else {
            root.addView(scroll);
        }
        dialog.setContentView(root);
        if (dialog.getWindow() != null) {
            dialog.getWindow().setBackgroundDrawable(
                    new android.graphics.drawable.ColorDrawable(Color.TRANSPARENT));
            int w = getResources().getDisplayMetrics().widthPixels - dp(24);
            dialog.getWindow().setLayout(w,
                    android.view.WindowManager.LayoutParams.WRAP_CONTENT);
        }
        if (dialog.getWindow() != null) {
            dialog.getWindow().setSoftInputMode(
                    android.view.WindowManager.LayoutParams
                            .SOFT_INPUT_ADJUST_RESIZE);
            dialog.getWindow().setDimAmount(0.55f);
        }
        dialog.setOnDismissListener(d -> {
            sheetStack.remove(dialog);
            openSheet = sheetStack.peekLast();
            // Only closing the LAST sheet (the editor itself)
            // cancels a scan; closing a nested chooser/log over
            // the editor must not kill it silently (audit v2.58).
            // With no time cap an orphaned scan would lock
            // connect forever with no cancel button (v2.45).
            if (sheetStack.isEmpty() && AetherEngine.SCAN_ACTIVE.get())
                AetherEngine.cancelActiveScan();
        });
        sheetStack.addLast(dialog);
        openSheet = dialog;
        dialog.show();
        if (animatorScale() > 0f) {
            root.setAlpha(0f);
            root.setTranslationY(dp(28));
            root.setScaleX(0.98f);
            root.setScaleY(0.98f);
            root.animate().alpha(1f).translationY(0f).scaleX(1f).scaleY(1f)
                    .setDuration(dur(210))
                    .setInterpolator(new android.view.animation.DecelerateInterpolator(1.6f))
                    .start();
            // Menu/editor rows rise in sequence inside the sheet.
            if (body instanceof android.view.ViewGroup) {
                staggerIn((android.view.ViewGroup) body, 10);
            }
        }
        return dialog;
    }

    /** One tappable menu row: icon circle + short label + chevron. */
    LinearLayout menuRow(int iconRes, String monogram, String label,
                         Runnable action) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setBackground(rounded(P.surface2, P.border, 16));
        row.setPadding(dp(10), dp(8), dp(10), dp(8));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, dp(4), 0, dp(4));
        row.setLayoutParams(lp);
        LinearLayout circle = new LinearLayout(this);
        circle.setGravity(Gravity.CENTER);
        circle.setBackground(rounded(P.surface, P.border, 999));
        if (iconRes != 0) {
            ImageView icon = new ImageView(this);
            icon.setImageResource(iconRes);
            icon.setColorFilter(P.primaryLight);
            circle.addView(icon, new LinearLayout.LayoutParams(dp(22), dp(22)));
        } else {
            TextView m = tv(monogram, 13, P.amber, true);
            m.setGravity(Gravity.CENTER);
            circle.addView(m);
        }
        LinearLayout.LayoutParams clp = new LinearLayout.LayoutParams(dp(36), dp(36));
        clp.setMargins(0, 0, 0, 0);
        clp.setMarginEnd(dp(12));
        circle.setLayoutParams(clp);
        row.addView(circle);
        TextView t = tv(label, 15, P.text, true);
        t.setSingleLine(true);
        t.setEllipsize(android.text.TextUtils.TruncateAt.END);
        row.addView(t, new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        row.addView(tv(L10n.isRtl(this) ? "‹" : "›", 22, P.muted, false));
        row.setContentDescription(label);
        ripple(row, 16);
        pressFeedback(row);
        row.setOnClickListener(v -> action.run());
        return row;
    }

    /** Option picker sheet (dropdown behaviour, app graphics). */
    void optionSheet(String title, String[] labels, int selectedIdx,
                     java.util.function.IntConsumer pick) {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(0, dp(8), 0, 0);
        final Dialog[] holder = new Dialog[1];
        for (int i = 0; i < labels.length; i++) {
            final int idx = i;
            LinearLayout row = menuRow(0, i == selectedIdx ? "✓" : "·",
                    labels[i], () -> {
                        pick.accept(idx);
                        if (holder[0] != null) holder[0].dismiss();
                    });
            if (i == selectedIdx) {
                row.setBackground(rounded(P.surface2, P.primary, 16));
            }
            box.addView(row);
        }
        holder[0] = sheet(title, box, null, labels.length > 7);
    }

    /** Confirm sheet with a short message and one action button. */
    void confirmSheet(String title, String message, String actionLabel,
                      Runnable action) {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(0, dp(8), 0, 0);
        TextView m = tv(message, 15, P.muted, false);
        m.setPadding(0, 0, 0, dp(10));
        box.addView(m);
        final Dialog[] holder = new Dialog[1];
        Button b = btn(actionLabel, P.primary, P.onPrimary);
        b.setOnClickListener(v -> {
            if (holder[0] != null) holder[0].dismiss();
            action.run();
        });
        box.addView(b);
        holder[0] = sheet(title, box, null, false);
    }

    /** Empty state: icon circle + title + description + optional action. */
    LinearLayout emptyState(int iconRes, int titleRes, int descRes,
                            int actionRes, Runnable action) {
        LinearLayout c = card();
        c.setGravity(Gravity.CENTER_HORIZONTAL);
        LinearLayout circle = new LinearLayout(this);
        circle.setGravity(Gravity.CENTER);
        circle.setBackground(rounded(P.surface2, P.border, 999));
        ImageView icon = new ImageView(this);
        icon.setImageResource(iconRes);
        icon.setColorFilter(P.primaryLight);
        circle.addView(icon, new LinearLayout.LayoutParams(dp(26), dp(26)));
        LinearLayout.LayoutParams clp = new LinearLayout.LayoutParams(dp(64), dp(64));
        clp.gravity = Gravity.CENTER_HORIZONTAL;
        clp.setMargins(0, dp(8), 0, dp(8));
        circle.setLayoutParams(clp);
        c.addView(circle);
        TextView title = tv(getString(titleRes), 17, P.text, true);
        title.setGravity(Gravity.CENTER);
        c.addView(title);
        TextView desc = tv(getString(descRes), 14, P.muted, false);
        desc.setGravity(Gravity.CENTER);
        desc.setPadding(0, dp(4), 0, dp(8));
        c.addView(desc);
        if (action != null) {
            Button b = btn(getString(actionRes), P.primary, P.onPrimary);
            b.setOnClickListener(v -> action.run());
            c.addView(b);
        }
        return c;
    }

    /** Back leaves only the current inner section, never the app
     *  from inside one (owner): free configs -> servers, expanded
     *  help -> help list, any other tab -> home. Only home exits.
     *  Editor sheets are dialogs and QR is its own activity; the
     *  system back already closes just those. */
    boolean handleBack() {
        switch (Health.backAction(
                openSheet != null && openSheet.isShowing(),
                freePage, subsPage, !helpOpen.isEmpty(), tab)) {
            case 1:
                openSheet.dismiss();
                return true;
            case 2:
                freePage = false;
                buildShell();
                return true;
            case 3:
                subsPage = false;
                buildShell();
                return true;
            case 4:
                helpOpen.clear();
                buildShell();
                return true;
            case 5:
                tab = 0;
                savedScrollY = 0;
                buildShell();
                return true;
            default:
                return false;
        }
    }
    @Override public void onBackPressed() {
        if (!handleBack()) super.onBackPressed();
    }

    void buildShell() {
        favCache = null;
        try {
            buildShellInner();
        } catch (Throwable e) {
            // Never crash on open: a stored profile/setting from an
            // older version must not brick the app. Show a minimal
            // recovery screen; user data is left untouched.
            try {
                LinearLayout root = new LinearLayout(this);
                root.setOrientation(LinearLayout.VERTICAL);
                root.setBackgroundColor(P != null ? P.bg : 0xFF0A1220);
                root.setPadding(dp(20), dp(40), dp(20), dp(20));
                IcyVpnService.logRaw("startup: " + e);
                TextView t = new TextView(this);
                t.setText(getString(R.string.app_name));
                t.setTextColor(0xFFF2F6FF); t.setTextSize(22);
                root.addView(t);
                Button retry = new Button(this);
                retry.setText(getString(R.string.home_retry));
                retry.setOnClickListener(v -> {
                    // Reset to a known-safe state instead of
                    // rebuilding the exact page that just failed.
                    safeStart = true;
                    tab = 0; selected = null;
                    serverQuery = ""; serverSort = "ping";
                    serverLimit = 50; savedScrollY = 0;
                    try {
                        profiles = store.loadProfiles();
                        if (!profiles.isEmpty()) selected = profiles.get(0);
                    } catch (Throwable ignored) {}
                    buildShell();
                });
                root.addView(retry);
                setContentView(root);
            } catch (Throwable ignored) {}
        }
    }

    void buildShellInner() {
        final int keepScroll = mainScroll != null ? mainScroll.getScrollY() : savedScrollY;
        final boolean tabChanged = tab != lastAnimatedTab;
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(P.bg);
        root.setLayoutDirection(L10n.isRtl(this) ? View.LAYOUT_DIRECTION_RTL : View.LAYOUT_DIRECTION_LTR);
        // targetSdk 36: edge-to-edge is enforced on Android 15+; keep
        // header/nav clear of the status and navigation bars.
        root.setOnApplyWindowInsetsListener((v, insets) -> {
            v.setPadding(insets.getSystemWindowInsetLeft(),
                    insets.getSystemWindowInsetTop(),
                    insets.getSystemWindowInsetRight(),
                    insets.getSystemWindowInsetBottom());
            return insets;
        });

        // Top bar: original logo mark + name + slogan.
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        header.setPadding(dp(16), dp(14), dp(16), dp(8));
        ImageView logo = new ImageView(this);
        logo.setImageResource(R.mipmap.ic_launcher);
        logo.setContentDescription(getString(R.string.app_name));
        LinearLayout.LayoutParams logoLp = new LinearLayout.LayoutParams(dp(42), dp(42));
        logoLp.setMargins(0, 0, 0, 0);
        logoLp.setMarginEnd(dp(10));
        logo.setLayoutParams(logoLp);
        header.addView(logo);
        header.addView(tv(getString(R.string.app_name), 24, P.text, true));
        View spacer = new View(this);
        header.addView(spacer, new LinearLayout.LayoutParams(0, 1, 1f));
        // Owner-supplied Telegram logo, opposite the app name.
        ImageView tg = new ImageView(this);
        tg.setImageResource(R.drawable.ic_telegram);
        tg.setContentDescription(getString(R.string.telegram_channel));
        tg.setOnClickListener(v -> openTelegram());
        header.addView(tg, new LinearLayout.LayoutParams(dp(40), dp(40)));
        root.addView(header);

        content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(dp(12), dp(2), dp(12), dp(10)); // tidy: no wasted space
        // Scrollable home (owner): the whole page, traffic card
        // included, scrolls vertically so every value is fully
        // reachable on any phone size / font scale. fillViewport
        // keeps short content filling the page when it fits.
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        mainScroll = scroll;
        scroll.addView(content);
        root.addView(scroll, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f));

        // Bottom navigation: floating rounded pill bar (modern
        // Android / One UI / iOS style), icon + label per tab,
        // selected tab on a filled coloured pill. The bar sits in
        // the layout flow with side/bottom margins, so it floats
        // visually without ever covering page content.
        LinearLayout tabs = new LinearLayout(this);
        tabs.setOrientation(LinearLayout.HORIZONTAL);
        tabs.setBackground(rounded(P.surface, P.border, 999));
        tabs.setElevation(dp(6));
        tabs.setPadding(dp(6), dp(6), dp(6), dp(6));
        int[] icons = {R.drawable.ic_nav_home, R.drawable.ic_nav_servers,
                R.drawable.ic_nav_apps, R.drawable.ic_nav_settings,
                R.drawable.ic_nav_help, R.drawable.ic_nav_tools};
        int[] labels = {R.string.tab_home, R.string.tab_servers,
                R.string.tab_perapp, R.string.tab_settings,
                R.string.tab_help, R.string.tab_update};
        for (int i = 0; i < labels.length; i++) {
            final int idx = i;
            boolean active = i == tab;
            LinearLayout item = new LinearLayout(this);
            item.setOrientation(LinearLayout.VERTICAL);
            item.setGravity(Gravity.CENTER);
            item.setPadding(dp(4), dp(7), dp(4), dp(7));
            if (active) item.setBackground(rounded(P.primary, 0, 999));
            item.setContentDescription(getString(labels[i]));
            ImageView icon = new ImageView(this);
            icon.setImageResource(icons[i]);
            icon.setColorFilter(active ? P.onPrimary : P.muted);
            item.addView(icon, new LinearLayout.LayoutParams(dp(24), dp(24)));
            TextView label = tv(getString(labels[i]), 12,
                    active ? P.onPrimary : P.muted, active);
            label.setGravity(Gravity.CENTER);
            // Graphic scale intact (owner): equal-weight tabs,
            // one line, autoshrink long labels (Apps & Routing)
            // instead of wrapping/clipping or resizing the bar.
            label.setSingleLine(true);
            label.setEllipsize(android.text.TextUtils.TruncateAt.END);
            label.setLayoutParams(new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT));
            if (android.os.Build.VERSION.SDK_INT >= 26) {
                label.setAutoSizeTextTypeUniformWithConfiguration(
                        8, 12, 1,
                        android.util.TypedValue.COMPLEX_UNIT_SP);
            }
            item.addView(label);
            ripple(item, 999);
            pressFeedback(item);
            if (active && tabChanged && animatorScale() > 0f) {
                icon.setScaleX(0.7f); icon.setScaleY(0.7f);
                icon.animate().scaleX(1f).scaleY(1f).setDuration(dur(220))
                        .setInterpolator(new android.view.animation.OvershootInterpolator(2.2f))
                        .start();
            }
            item.setOnClickListener(v -> {
                if (tab == idx) {
                    if (mainScroll != null) mainScroll.smoothScrollTo(0, 0);
                    return;
                }
                savedScrollY = 0;
                tab = idx; buildShell();
            });
            LinearLayout.LayoutParams ilp = new LinearLayout.LayoutParams(
                    0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
            ilp.setMargins(dp(2), 0, dp(2), 0);
            tabs.addView(item, ilp);
        }
        LinearLayout.LayoutParams tabsLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        tabsLp.setMargins(dp(16), dp(4), dp(16), dp(12));
        root.addView(tabs, tabsLp);
        setContentView(root);
        if (tab < 0 || tab > 5) tab = 0;
        if (tab == 0) showHome();
        else if (tab == 1) showServers();
        else if (tab == 2) showPerApp();
        else if (tab == 3) showSettings();
        else if (tab == 5) showUpdate();
        else showHelp();
        if (tabChanged) {
            lastAnimatedTab = tab;
            // Home scrolls (owner) but keeps no page-in/stagger
            // entry animation; only the user's scroll moves it.
            if (tab != 0) {
                animatePageIn();
                staggerIn(content, 9);
            }
            if (savedScrollY > 0 && scroll != null) {
                final int y = savedScrollY;
                savedScrollY = 0;
                final ScrollView sc = scroll;
                sc.post(() -> sc.scrollTo(0, y));
            }
        } else if (keepScroll > 0 && scroll != null) {
            final ScrollView sc = scroll;
            sc.post(() -> sc.scrollTo(0, keepScroll));
        }
    }

    // ---------- Page / section headers (clear categorization) ----------
    boolean animationsEnabled() { return animatorScale() > 0f; }

    void animatePageIn() {
        if (!animationsEnabled() || content == null) return;
        content.setAlpha(0f);
        content.setTranslationY(dp(10));
        content.animate().alpha(1f).translationY(0f).setDuration(dur(190))
                .setInterpolator(new android.view.animation.DecelerateInterpolator(1.6f))
                .start();
    }

    void pageHeader(int title) {
        TextView t = tv(getString(title), 22, P.text, true);
        t.setPadding(0, dp(8), 0, dp(10));
        content.addView(t);
    }

    /** Section header: accent bar + title only. */
    void sectionHeader(int title) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        View bar = new View(this);
        bar.setBackground(rounded(P.primary, 0, 999));
        LinearLayout.LayoutParams blp = new LinearLayout.LayoutParams(dp(4), dp(22));
        blp.setMargins(0, 0, 0, 0);
        blp.setMarginEnd(dp(8));
        bar.setLayoutParams(blp);
        row.addView(bar);
        row.addView(tv(getString(title), 18, P.text, true));
        LinearLayout.LayoutParams rlp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        rlp.setMargins(0, dp(16), 0, 0);
        row.setLayoutParams(rlp);
        content.addView(row);
    }

    // ---------- Home: one power ring, status pill, server, stats ----------
    void showHome() {
        statValues = null; exitView = null; statusPill = null; orbit = null;
        lastPillText = "";
        String storageStatus = store.encryptionStatus();
        if (!"keystore".equals(storageStatus)
                && !"unknown".equals(storageStatus)) {
            LinearLayout warn = card();
            warn.setBackground(rounded(P.surface, P.amber, 20));
            warn.addView(tv(storageStatusText(), 14, P.text, false));
            content.addView(warn);
        }
        if (IcyVpnService.statusCode == IcyVpnService.ST_ERROR
                && !IcyVpnService.statusArg.isEmpty()) {
            LinearLayout err = card();
            err.setBackground(rounded(P.surface, P.red, 20));
            err.addView(tv(getString(R.string.home_error_title), 16, P.red, true));
            TextView arg = tv(IcyVpnService.statusArg, 14, P.text, false);
            arg.setPadding(0, dp(4), 0, dp(4));
            err.addView(arg);
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            Button retry = btn(getString(R.string.home_retry), P.primary, P.onPrimary);
            retry.setOnClickListener(v -> toggleConnect());
            LinearLayout.LayoutParams rlp = new LinearLayout.LayoutParams(
                    0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
            rlp.setMargins(0, 0, dp(6), 0);
            retry.setLayoutParams(rlp);
            row.addView(retry);
            Button logBtn = btn(getString(R.string.home_view_log),
                    P.surface2, P.primaryLight);
            logBtn.setOnClickListener(v -> { tab = 3; buildShell(); });
            LinearLayout.LayoutParams llp = new LinearLayout.LayoutParams(
                    0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
            llp.setMargins(dp(6), 0, 0, 0);
            logBtn.setLayoutParams(llp);
            row.addView(logBtn);
            err.addView(row);
            content.addView(err);
        }

        // Selected server: small tidy two-row card, no empty space:
        // [name ping chevron] / [badge address].
        LinearLayout serverCard = card();
        serverCard.setPadding(dp(12), dp(8), dp(12), dp(8));
        if (selected == null) {
            serverCard.addView(tv(getString(R.string.home_no_server),
                    15, P.text, true));
        } else {
            LinearLayout top = new LinearLayout(this);
            top.setOrientation(LinearLayout.HORIZONTAL);
            top.setGravity(Gravity.CENTER_VERTICAL);
            TextView name = tv(selected.name, 15, P.text, true);
            name.setSingleLine(true);
            name.setEllipsize(android.text.TextUtils.TruncateAt.END);
            top.addView(name, new LinearLayout.LayoutParams(
                    0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
            top.addView(pingChip(selected.displayedPingMs()));
            top.addView(tv(L10n.isRtl(this) ? "‹" : "›", 22, P.muted, false));
            serverCard.addView(top);
            LinearLayout second = new LinearLayout(this);
            second.setOrientation(LinearLayout.HORIZONTAL);
            second.setGravity(Gravity.CENTER_VERTICAL);
            second.setPadding(0, dp(2), 0, 0);
            second.addView(chip(selected.badge(), P.amber,
                    darkMode ? Color.BLACK : Color.WHITE));
            TextView addr = tv(selected.address + ":" + selected.port,
                    12, P.muted, false);
            addr.setSingleLine(true);
            addr.setEllipsize(android.text.TextUtils.TruncateAt.MIDDLE);
            addr.setTextDirection(View.TEXT_DIRECTION_LTR);
            addr.setGravity(Gravity.START);
            addr.setTypeface(Typeface.MONOSPACE);
            second.addView(addr, new LinearLayout.LayoutParams(
                    0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
            serverCard.addView(second);
        }
        serverCard.setContentDescription(getString(R.string.home_change_server));
        serverCard.setOnClickListener(v -> { tab = 1; buildShell(); });

        // Hero card: the one connection display (ring + single status).
        LinearLayout hero = card();
        hero.setBackground(rounded(P.surface2, P.primary, 28));
        hero.setPadding(dp(12), dp(2), dp(12), dp(6));
        // The power ring IS the connect/disconnect control.
        orbit = new OrbitView(this, P);
        orbit.animate = animationsEnabled();
        LinearLayout.LayoutParams olp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        olp.gravity = Gravity.CENTER_HORIZONTAL;
        olp.setMargins(0, dp(6), 0, dp(2));
        orbit.setLayoutParams(olp);
        pressFeedback(orbit);
        orbit.setOnClickListener(v -> toggleConnect());
        hero.addView(orbit);

        statusPill = chip("", P.surface2, P.muted);
        statusPill.setTextSize(14);
        statusPill.setPadding(dp(16), dp(5), dp(16), dp(5));
        LinearLayout.LayoutParams plp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        plp.gravity = Gravity.CENTER_HORIZONTAL;
        plp.setMargins(0, dp(2), 0, dp(4));
        statusPill.setLayoutParams(plp);
        hero.addView(statusPill);
        content.addView(hero);
        content.addView(serverCard);
        statusView = statusPill;
        // Update banner leads to the update tab (owner).
        String pendingUpdate = validPendingUpdateTag();
        if (!pendingUpdate.isEmpty()) {
            Button banner = btn(getString(R.string.update_available,
                    pendingUpdate), P.teal, Color.WHITE);
            banner.setOnClickListener(v -> { tab = 5; buildShell(); });
            content.addView(banner);
        }
        // All configs on Home (owner): horizontal chip row, tap
        // selects; tap while connected switches (disconnect old,
        // connect new) exactly like the Servers list.
        if (!profiles.isEmpty()) {
            android.widget.HorizontalScrollView hs =
                    new android.widget.HorizontalScrollView(this);
            hs.setHorizontalScrollBarEnabled(false);
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setPadding(dp(2), dp(4), dp(2), dp(4));
            // Cap home chips (audit v2.53): thousands of views
            // janked Home; selected always included, rest in Servers.
            // Dedupe by id (audit v2.54): duplicate ids showed
            // twin chips and inflated the +N count.
            java.util.List<Profile> uniqueProfiles = new ArrayList<>();
            java.util.Set<String> seenChipIds = new java.util.HashSet<>();
            for (Profile pr : profiles)
                if (seenChipIds.add(pr.id)) uniqueProfiles.add(pr);
            java.util.List<Profile> chipProfiles = new ArrayList<>();
            for (Profile pr : uniqueProfiles) {
                if (chipProfiles.size() < 50) chipProfiles.add(pr);
                else if (selected != null && selected.id.equals(pr.id))
                    chipProfiles.add(pr);
            }
            for (Profile pr : chipProfiles) {
                boolean sel = selected != null
                        && selected.id.equals(pr.id);
                Button chipBtn = compactBtn(btn(pr.name,
                        sel ? P.primary : P.surface2,
                        sel ? P.onPrimary : P.primaryLight), 13);
                chipBtn.setSingleLine(true);
                chipBtn.setMaxWidth(dp(180));
                chipBtn.setEllipsize(
                        android.text.TextUtils.TruncateAt.END);
                LinearLayout.LayoutParams clp =
                        new LinearLayout.LayoutParams(
                                LinearLayout.LayoutParams.WRAP_CONTENT,
                                dp(40));
                clp.setMargins(dp(3), 0, dp(3), 0);
                chipBtn.setLayoutParams(clp);
                chipBtn.setOnClickListener(v -> {
                    boolean wasSelected = selected != null
                            && selected.id.equals(pr.id);
                    selected = pr; store.setSelectedId(pr.id);
                    if (!wasSelected && Health.switchOnTap(
                            IcyVpnService.running, connecting
                                    || IcyVpnService.statusCode
                                            == IcyVpnService.ST_CONNECTING,
                            IcyVpnService.activeId, pr.id)) {
                        connecting = true;
                        doConnect();
                    }
                    buildShell();
                });
                row.addView(chipBtn);
            }
            if (uniqueProfiles.size() > chipProfiles.size()) {
                Button more = compactBtn(btn("+" + fmtNum(
                        uniqueProfiles.size() - chipProfiles.size()),
                        P.surface2, P.teal), 13);
                more.setLayoutParams(new LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.WRAP_CONTENT, dp(40)));
                more.setOnClickListener(v -> { tab = 1; buildShell(); });
                row.addView(more);
            }
            hs.addView(row);
            content.addView(hs);
        }

        if (profiles.isEmpty()) {
            content.addView(emptyState(R.drawable.ic_nav_servers,
                    R.string.no_station_title, R.string.no_station_body,
                    R.string.add_sub_config, () -> { tab = 1; buildShell(); }));
            refreshHome();
            return;
        }

        // Stats: compact 3x2 grid, exit-IP check as a small header action.
        LinearLayout stats = card();
        LinearLayout head = new LinearLayout(this);
        head.setOrientation(LinearLayout.HORIZONTAL);
        head.setGravity(Gravity.CENTER_VERTICAL);
        head.addView(tv(getString(R.string.stat_traffic), 15, P.text, true),
                new LinearLayout.LayoutParams(
                        0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        // Exit-IP button removed (owner); exit line below stays.
        stats.addView(head);
        int[] statLabels = {R.string.stat_duration, R.string.stat_ping,
                R.string.stat_download, R.string.stat_upload,
                R.string.stat_traffic};
        statValues = new TextView[statLabels.length];
        // Like before (owner): duration|ping|download,
        // upload|traffic (traffic wider, weight 1.4), then the
        // full-width exit-IP row below. All six values complete
        // and readable (autosize shrink, never ellipsize); the
        // home page scrolls so the whole card stays reachable.
        int[][] statRows = {{0, 1, 2}, {3, 4}};
        for (int[] statRow : statRows) {
            LinearLayout r = new LinearLayout(this);
            r.setOrientation(LinearLayout.HORIZONTAL);
            for (int i : statRow) {
                LinearLayout cell = new LinearLayout(this);
                cell.setOrientation(LinearLayout.VERTICAL);
                cell.setBackground(rounded(P.surface2, P.border, 14));
                cell.setPadding(dp(8), dp(6), dp(8), dp(6));
                TextView statLabel = tv(getString(statLabels[i]), 11, P.muted, true);
                if (i == 1) statPingLabel = statLabel;
                statLabel.setGravity(Gravity.CENTER);
                statLabel.setSingleLine(true);
                statLabel.setEllipsize(android.text.TextUtils.TruncateAt.END);
                cell.addView(statLabel);
                statValues[i] = tv("—", 15, P.text, true);
                statValues[i].setTextDirection(View.TEXT_DIRECTION_LTR);
                statValues[i].setSingleLine(true);
                statValues[i].setGravity(Gravity.CENTER);
                // Shrink to fit instead of cutting the value
                // (autosize is API 26+; minSdk is 24).
                if (android.os.Build.VERSION.SDK_INT >= 26)
                    statValues[i]
                            .setAutoSizeTextTypeUniformWithConfiguration(
                                    10, 15, 1,
                                    android.util.TypedValue
                                            .COMPLEX_UNIT_SP);
                else statValues[i].setTextSize(13);
                cell.addView(statValues[i]);
                if (i == 1) {
                    // Tap the ping stat: measure a fresh real delay now.
                    cell.setContentDescription(
                            getString(R.string.stat_ping));
                    ripple(cell, 14);
                    cell.setOnClickListener(v -> measureHomePing());
                }
                LinearLayout.LayoutParams clp = new LinearLayout.LayoutParams(
                        0, LinearLayout.LayoutParams.WRAP_CONTENT,
                        i == 4 ? 1.4f : 1f);
                clp.setMargins(dp(3), dp(3), dp(3), dp(3));
                r.addView(cell, clp);
            }
            stats.addView(r);
        }
        // Exit IP + country: one full-width line, never broken mid-IP.
        LinearLayout exitRow = new LinearLayout(this);
        exitRow.setOrientation(LinearLayout.HORIZONTAL);
        exitRow.setGravity(Gravity.CENTER_VERTICAL);
        exitRow.setBackground(rounded(P.surface2, P.border, 14));
        exitRow.setPadding(dp(10), dp(7), dp(10), dp(7));
        LinearLayout.LayoutParams erlp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        erlp.setMargins(dp(3), dp(3), dp(3), dp(3));
        exitRow.setLayoutParams(erlp);
        exitRow.addView(tv(getString(R.string.stat_exit), 12, P.muted, true));
        exitView = tv("—", 15, P.text, true);
        // Complete exit info (owner v2.56): full IP plus city
        // and country, variable size, wrapping to a second line
        // instead of shrinking/clipping.
        exitView.setSingleLine(false);
        exitView.setMaxLines(2);
        // Full IP always visible (owner): shrink, never ellipsize.
        if (android.os.Build.VERSION.SDK_INT >= 26)
            exitView.setAutoSizeTextTypeUniformWithConfiguration(
                    9, 15, 1,
                    android.util.TypedValue.COMPLEX_UNIT_SP);
        else exitView.setTextSize(12);
        exitView.setTextDirection(View.TEXT_DIRECTION_LTR);
        exitView.setTypeface(Typeface.MONOSPACE);
        exitView.setGravity(Gravity.END);
        exitRow.addView(exitView, new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        // Manual exit-IP check on tap (v2.56: checkExitIp had
        // no caller; explicit tap works even with auto off).
        exitRow.setOnClickListener(v -> checkExitIp());
        stats.addView(exitRow);
        content.addView(stats);
        refreshHome();
    }

    void refreshHome() {
        if (tab != 0 || statusView == null) return;
        boolean running = IcyVpnService.running
                && IcyVpnService.statusCode == IcyVpnService.ST_CONNECTED;
        boolean busy = connecting
                || IcyVpnService.statusCode == IcyVpnService.ST_CONNECTING;
        boolean error = !running && !busy
                && IcyVpnService.statusCode == IcyVpnService.ST_ERROR;
        if (orbit != null) {
            int newState = running ? 2 : (busy ? 1 : (error ? 3 : 0));
            // Redraw only on a real change; the 1s ticker must not
            // repaint a settled ring forever (battery). While
            // connecting, OrbitView drives its own vsync frames.
            boolean changed = orbit.state != newState
                    || orbit.progress != connectProgress;
            orbit.state = newState;
            orbit.progress = connectProgress;
            orbit.setContentDescription(getString(running
                    ? R.string.orbit_disconnect
                    : busy ? R.string.orbit_connecting : R.string.orbit_connect));
            if (changed) orbit.invalidate();
        }
        if (statusPill != null) {
            String pill = running ? "● " + getString(R.string.svc_connected)
                    : busy ? "● " + getString(R.string.svc_connecting)
                    : error ? "● " + getString(R.string.home_error_title)
                    : "○ " + getString(R.string.svc_disconnected);
            if (!pill.equals(lastPillText)) {
                boolean first = lastPillText.isEmpty();
                lastPillText = pill;
                statusPill.setText(pill);
                statusPill.setTextColor(running ? P.teal : busy ? P.amber : error ? P.red : P.muted);
                statusPill.setBackground(rounded(P.surface2,
                        running ? P.teal : busy ? P.amber : error ? P.red : P.border, 999));
                if (!first && animatorScale() > 0f) {
                    statusPill.setAlpha(0.25f);
                    statusPill.setScaleX(0.94f); statusPill.setScaleY(0.94f);
                    statusPill.animate().alpha(1f).scaleX(1f).scaleY(1f)
                            .setDuration(dur(220)).start();
                }
            }
        }
        if (statValues != null) {
            long dur = running
                    ? (System.currentTimeMillis() - IcyVpnService.startedAt) / 1000 : 0;
            setTextIfChanged(statValues[0], fmtDur(dur));
            long ping = running || busy ? IcyVpnService.activePingMs
                    : (selected == null ? -2 : selected.displayedPingMs());
            setTextIfChanged(statValues[1], pingText(ping));
            // Label the measurement kind honestly: live/real delay
            // vs a stored TCPing result are never conflated.
            if (statPingLabel != null) {
                String kind = (running || busy) ? "real"
                        : selected == null ? ""
                        : selected.displayedPingKind();
                String lbl = getString(R.string.stat_ping)
                        + ("tcp".equals(kind) ? " (TCP)"
                        : "real".equals(kind) && ping != -2 ? " (Real)" : "");
                if (!lbl.equals(statPingLabel.getText().toString())) {
                    statPingLabel.setText(lbl);
                }
            }
            if (statValues[1].getCurrentTextColor() != pingColor(ping)) {
                statValues[1].setTextColor(pingColor(ping));
            }
            setTextIfChanged(statValues[2], running
                    ? L10n.speed(this, Health.displaySpeed(
                            IcyVpnService.downSpeed,
                            IcyVpnService.directDownSpeed)) : "—");
            setTextIfChanged(statValues[3], running
                    ? L10n.speed(this, Health.displaySpeed(
                            IcyVpnService.upSpeed,
                            IcyVpnService.directUpSpeed)) : "—");
            // Traffic is the total of the download/upload cells
            // above it (proxy + direct, same basis as the speeds).
            setTextIfChanged(statValues[4], "↓" + fmtBytes(
                    IcyVpnService.downBytes
                            + IcyVpnService.directDownBytes)
                    + " ↑" + fmtBytes(IcyVpnService.upBytes
                            + IcyVpnService.directUpBytes));
            if (exitView != null) {
                // Real measured exit only: when the check service
                // gave an IP but no place, say unknown honestly
                // instead of implying the chosen country (v2.47).
                setTextIfChanged(exitView, IcyVpnService.exitIp.isEmpty() ? "—"
                        : (IcyVpnService.exitCity.isEmpty()
                                && IcyVpnService.exitCountry.isEmpty()
                                ? IcyVpnService.exitIp + " ("
                                        + getString(R.string.unknown) + ")"
                                : ExitInfo.display(IcyVpnService.exitIp,
                                        IcyVpnService.exitCity,
                                        IcyVpnService.exitCountry)));
            }
        }
    }

    volatile boolean homePingBusy = false;
    /** Fresh real-delay measurement from the home ping stat. */
    void measureHomePing() {
        if (homePingBusy) return;
        boolean connected = IcyVpnService.running
                && IcyVpnService.statusCode == IcyVpnService.ST_CONNECTED;
        if (!connected) {
            if (selected != null) testRealDelay(selected);
            return;
        }
        if (!IcyVpnService.pingApplicableActive) return; // MITM/Serverless N/A
        homePingBusy = true;
        final TextView pv = statValues != null ? statValues[1] : null;
        Runnable[] dotsAnim = new Runnable[1];
        int[] dots = {0};
        dotsAnim[0] = () -> {
            if (!homePingBusy) return;
            if (!Health.scanAnimating(true, animatorScale())) {
                // Reduced motion: static ellipsis, no timer loop.
                if (pv != null) { pv.setText("…"); pv.setAlpha(1f); }
                return;
            }
            dots[0] = (dots[0] + 1) % 4;
            if (pv != null) {
                StringBuilder sb = new StringBuilder("…");
                for (int i = 0; i < dots[0]; i++) sb.append('.');
                pv.setText(sb.toString());
                pv.setAlpha(0.55f);
                pv.animate().alpha(1f).setDuration(dur(280)).start();
            }
            handler.postDelayed(dotsAnim[0], 320);
        };
        handler.post(dotsAnim[0]);
        final int pingGen = IcyVpnService.currentGeneration();
        new Thread(() -> {
            long ms = IcyVpnService.probeThroughTunnel(
                    IcyVpnService.sessionSocksPort, 9000);
            // Stale result / failed probe must not overwrite the
            // live session ping (audit v2.45).
            if (ms > 0 && pingGen == IcyVpnService.currentGeneration()
                    && IcyVpnService.running)
                IcyVpnService.activePingMs =
                        Health.normalizeMeasuredPing(ms);
            homePingBusy = false;
            handler.post(() -> { if (alive()) refreshHome(); });
        }, "home-ping").start();
    }

    void toggleConnect() {
        if (Health.connectBusy(IcyVpnService.running, connecting,
                IcyVpnService.statusCode
                        == IcyVpnService.ST_CONNECTING)) {
            startService(new Intent(this, IcyVpnService.class).setAction(IcyVpnService.ACTION_STOP));
            connecting = false;
            // Owner: disconnect shows the same moment, connected
            // or still connecting; never wait for the 1s ticker.
            IcyVpnService.statusCode = IcyVpnService.ST_DISCONNECTED;
            IcyVpnService.running = false;
            refreshHome();
            buildShell();
            toast(getString(R.string.disconnecting));
            return;
        }
        if (selected == null) { toast(getString(R.string.select_station_first)); tab = 1; buildShell(); return; }
        if (selected.isCustomKind("mitm")
                && !(new java.io.File(getFilesDir(), "mycert.crt").exists()
                && new java.io.File(getFilesDir(), "mycert.key").exists())) {
            toast(getString(R.string.mitm_cert_missing));
            tab = 3; buildShell();
            return;
        }
        if (selected.isCustomKind("serverless")) {
            if (store.getInt("socksPort", 10808) != 10808) {
                store.setInt("socksPort", 10808);
                toast(getString(R.string.serverless_port_fixed));
            }
            if (!store.getBool("ipv6", true)) {
                toast(getString(R.string.serverless_ipv6_note));
            }
        }
        Intent prep = VpnService.prepare(this);
        if (prep != null) {
            startActivityForResult(prep, 42);
        } else {
            doConnect();
        }
    }

    @Override
    protected void onActivityResult(int req, int res, Intent data) {
        super.onActivityResult(req, res, data);
        if (req == 42 && res == RESULT_OK) {
            doConnect();
        } else if (req == 42) {
            toast(getString(R.string.vpn_permission_denied));
        } else if (req == 77 && res == RESULT_OK && data != null) {
            importText(data.getStringExtra("SCAN_RESULT"));
        } else if (req == 80 && res == RESULT_OK && data != null
                && data.getData() != null) {
            // Export ONLY the public .crt for CA installation; the
            // private key is never exported or shared.
            final android.net.Uri uri = data.getData();
            new Thread(() -> {
                try (java.io.InputStream in = new java.io.FileInputStream(
                        new java.io.File(getFilesDir(), "mycert.crt"));
                     java.io.OutputStream out = getContentResolver()
                             .openOutputStream(uri)) {
                    byte[] buf = new byte[8192]; int n;
                    while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
                } catch (Exception ignored) {}
            }).start();
        } else if (req == 79 && res == RESULT_OK && data != null
                && data.getData() != null) {
            if (serviceBusy()) {
                toast(getString(R.string.asset_busy_disconnect));
                return;
            }
            final android.net.Uri uri = data.getData();
            new Thread(() -> {
                String name = "asset.bin";
                try (android.database.Cursor cur = getContentResolver()
                        .query(uri, null, null, null, null)) {
                    if (cur != null && cur.moveToFirst()) {
                        int idx = cur.getColumnIndex(
                                android.provider.OpenableColumns.DISPLAY_NAME);
                        if (idx >= 0 && cur.getString(idx) != null) {
                            name = cur.getString(idx);
                        }
                    }
                } catch (Exception ignored) {}
                name = name.replaceAll("[^A-Za-z0-9._-]", "_");
                if (name.isEmpty() || name.startsWith(".")) name = "asset.bin";
                java.io.File dest = new java.io.File(getFilesDir(), name);
                // Atomic replace: write temp, rename over dest only
                // on full success; failure keeps the previous file.
                java.io.File tmpDest = new java.io.File(getFilesDir(),
                        name + ".import-tmp");
                boolean ok = false;
                try (java.io.InputStream in = getContentResolver()
                        .openInputStream(uri);
                     java.io.OutputStream out =
                             new java.io.FileOutputStream(tmpDest)) {
                    byte[] buf = new byte[8192]; int n; long total = 0;
                    while ((n = in.read(buf)) > 0) {
                        total += n;
                        if (total > 50L * 1024 * 1024) {
                            throw new java.io.IOException("too large");
                        }
                        out.write(buf, 0, n);
                    }
                    ok = total > 0 && tmpDest.renameTo(dest);
                    if (!ok) tmpDest.delete();
                } catch (Exception e) {
                    //noinspection ResultOfMethodCallIgnored
                    tmpDest.delete();
                }
                final boolean done = ok;
                final String shown = name;
                handler.post(() -> {
                    if (isFinishing() || isDestroyed() || recoveryShown) return;
                    toast(done ? getString(R.string.asset_imported, shown)
                            : getString(R.string.asset_import_failed));
                    buildShell();
                });
            }).start();
        } else if (req == 81 && res == RESULT_OK && data != null
                && data.getData() != null) {
            final android.net.Uri uri = data.getData();
            final String env = pendingBackupEnv;
            pendingBackupEnv = null;
            backupExportInFlight.set(false);
            new Thread(() -> {
                boolean ok = false;
                try (java.io.OutputStream out = getContentResolver()
                        .openOutputStream(uri)) {
                    if (env != null && out != null) {
                        out.write(env.getBytes(
                                java.nio.charset.StandardCharsets.UTF_8));
                        ok = true;
                    }
                } catch (Exception ignored) {}
                final boolean done = ok;
                handler.post(() -> toast(done
                        ? getString(R.string.backup_exported)
                        : getString(R.string.backup_failed, "write")));
            }).start();
        } else if (req == 81) {
            // User cancelled the file picker: cancel means
            // cancel. The sensitive envelope is dropped, never
            // copied to the clipboard (audit v2.56).
            pendingBackupEnv = null;
            backupExportInFlight.set(false);
            toast(getString(R.string.backup_cancelled));
        } else if (req == 82 && res == RESULT_OK && data != null
                && data.getData() != null) {
            final android.net.Uri uri = data.getData();
            new Thread(() -> {
                try (java.io.InputStream in = getContentResolver()
                        .openInputStream(uri)) {
                    java.io.ByteArrayOutputStream bos =
                            new java.io.ByteArrayOutputStream();
                    byte[] buf = new byte[8192]; int n;
                    while ((n = in.read(buf)) > 0) {
                        bos.write(buf, 0, n);
                        if (bos.size() > 8 * 1024 * 1024)
                            throw new java.io.IOException("too large");
                    }
                    String text = new String(bos.toByteArray(),
                            java.nio.charset.StandardCharsets.UTF_8).trim();
                    if (text.isEmpty())
                        throw new java.io.IOException("empty backup file");
                    handler.post(() -> promptText(R.string.backup_import,
                            R.string.backup_password_hint, "", true,
                            pass -> new Thread(() -> {
                                try {
                                    String payload = Backup.decrypt(
                                            pass, text,
                                            System.currentTimeMillis());
                                    if (StoreData.isCorrupt(payload))
                                        throw new Exception("corrupt backup");
                                    StoreData.Data incoming =
                                            StoreData.decode(payload);
                                    if (StoreData.isEmptyBackup(incoming))
                                        throw new Exception("empty backup");
                                    final StoreData.Data incomingF = incoming;
                                    handler.post(() -> confirmSheet(
                                            getString(R.string.backup_import),
                                            getString(R.string.backup_preview,
                                                    fmtNum(incomingF.profiles.size()),
                                                    fmtNum(incomingF.subscriptions.size()),
                                                    fmtNum(incomingF.rules.size()))
                                                    + backupPreviewMore(incomingF)
                                                    + (incomingF.droppedRecords > 0
                                                            ? "\n" + getString(
                                                                    R.string.backup_preview_dropped,
                                                                    fmtNum(incomingF.droppedRecords))
                                                            : ""),
                                            getString(R.string.backup_import),
                                            () -> new Thread(() -> {
                                                try {
                                                    applyBackupImport(incomingF);
                                                } catch (Exception e) {
                                                    handler.post(() -> toast(
                                                            getString(R.string.backup_failed,
                                                                    String.valueOf(e.getMessage()))));
                                                }
                                            }).start()));
                                } catch (Exception e) {
                                    handler.post(() -> toast(getString(
                                            R.string.backup_failed,
                                            String.valueOf(e.getMessage()))));
                                }
                            }).start()));
                } catch (Exception e) {
                    handler.post(() -> toast(getString(
                            R.string.backup_failed,
                            String.valueOf(e.getMessage()))));
                }
            }).start();
        } else if (req == 78 && res == RESULT_OK && data != null
                && data.getData() != null) {
            final android.net.Uri uri = data.getData();
            new Thread(() -> {
                try (java.io.InputStream in = getContentResolver()
                        .openInputStream(uri)) {
                    java.io.ByteArrayOutputStream bos =
                            new java.io.ByteArrayOutputStream();
                    byte[] buf = new byte[8192]; int n;
                    while ((n = in.read(buf)) > 0) {
                        bos.write(buf, 0, n);
                        if (bos.size() > 8 * 1024 * 1024) {
                            throw new java.io.IOException("file too large");
                        }
                    }
                    String text = new String(bos.toByteArray(),
                            java.nio.charset.StandardCharsets.UTF_8);
                    handler.post(() -> {
                        if (!isFinishing() && !isDestroyed()) importText(text);
                    });
                } catch (Exception e) {
                    handler.post(() -> {
                        if (!isFinishing() && !isDestroyed()) {
                            toast(getString(R.string.invalid_link));
                        }
                    });
                }
            }).start();
        }
    }

    void doConnect() {
        if (selected == null) {
            connecting = false;
            toast(getString(R.string.select_station_first));
            return;
        }
        connecting = true; connectProgress = 0.1f;
        Intent i = new Intent(this, IcyVpnService.class)
                .setAction(IcyVpnService.ACTION_START)
                .putExtra("profileId", selected.id)
                .putExtra("link", selected.rawLink);
        if (android.os.Build.VERSION.SDK_INT >= 26) startForegroundService(i); else startService(i);
        refreshHome();
    }

    long measure(Profile profile) {
        Profile p = profile.copy();
        p.stripUserAllowInsecure();
        if (store.getBool("allowInsecureUser", false)) {
            p.params.put("user_allow_insecure", "1");
        }
        if (!p.isConnectable()) return -1;
        try {
            String cfg = XrayConfig.buildProbe(p, store.options(),
                    store.getBool("allowInsecureUser", false));
            if (!IcyVpnService.initCore(this)) return -1;
            // Real delay through the outbound to the internet. A
            // core result of 0/negative measured nothing: exactly
            // -1, never a display 0 ms.
            return Health.normalizeMeasuredPing(
                    Libv2ray.measureOutboundDelay(cfg,
                            Health.realDelayUrl(store.getStr(
                                    "realDelayUrl",
                                    Health.REAL_DELAY_URL_DEFAULT))));
        } catch (Throwable e) {
            IcyVpnService.log("log_ping_failed", p.name, String.valueOf(e.getMessage()));
            return -1;
        }
    }

    void checkExitIp() {
        if (!IcyVpnService.running) { toast(getString(R.string.exit_ip_first_connect)); return; }
        if (exitView != null) exitView.setText(getString(R.string.exit_ip_checking));
        final int exitGen = IcyVpnService.currentGeneration();
        final String exitId = IcyVpnService.activeId;
        new Thread(() -> {
            String result;
            try {
                int exitPort = IcyVpnService.sessionSocksPort > 0
                        ? IcyVpnService.sessionSocksPort
                        : store.getInt("socksPort", 10808);
                // Domain-form SOCKS + ephemeral pair (audit
                // v2.49): no local DNS for the exit-IP host.
                Health.SocksHttpResponse er = Health.fetchViaSocks(
                        exitPort,
                        IcyVpnService.sessionLoopbackUser,
                        IcyVpnService.sessionLoopbackPass,
                        store.getStr("connInfoUrl",
                        "https://www.cloudflare.com/cdn-cgi/trace"),
                        null, 10000, 65536);
                if (er.status < 200 || er.status >= 300) {
                    throw new Exception("HTTP " + er.status);
                }
                StringBuilder body = new StringBuilder(
                        new String(er.body, "UTF-8"));
                ExitInfo.Result info = ExitInfo.parse(body.toString());
                if (!info.hasIp()) throw new Exception("no exit IP in response");
                try {
                    Health.SocksHttpResponse er2 =
                            Health.fetchViaSocks(exitPort,
                            IcyVpnService.sessionLoopbackUser,
                            IcyVpnService.sessionLoopbackPass,
                            "https://ipapi.co/json/",
                            null, 10000, 65536);
                    StringBuilder b2 = new StringBuilder(
                            new String(er2.body, "UTF-8"));
                    ExitInfo.Result second = ExitInfo.parse(b2.toString());
                    if (second.hasIp()) info = second;
                } catch (Exception ignored) { /* trace result stands */ }
                // Stale check must not stamp the previous
                // session's exit onto a new session (v2.33).
                if (IcyVpnService.running
                        && exitGen == IcyVpnService.currentGeneration()
                        && exitId.equals(IcyVpnService.activeId)) {
                    IcyVpnService.exitIp = info.ip;
                    IcyVpnService.exitCountry = info.country;
                    IcyVpnService.exitCity = info.city;
                }
                result = info.display();
            } catch (Exception e) {
                result = getString(R.string.exit_ip_failed, String.valueOf(e.getMessage()));
            }
            final String res = result;
            handler.post(() -> { if (!isDestroyed() && exitView != null) exitView.setText(res); });
        }).start();
    }

    /** Generic proxy chain picker: first hop under my config.
     *  Real profiles only; "none" clears the chain. */
    void chainPicker() {
        java.util.List<Profile> options = new java.util.ArrayList<>();
        for (Profile pr : profiles) {
            if (pr.isConnectable()) options.add(pr);
        }
        String[] labels = new String[options.size() + 1];
        labels[0] = getString(R.string.chain_none);
        int current = 0;
        String curId = store.getStr("chainProfileId", "");
        for (int i = 0; i < options.size(); i++) {
            labels[i + 1] = options.get(i).name + " (" + options.get(i).badge() + ")";
            if (options.get(i).id.equals(curId)) current = i + 1;
        }
        optionSheet(getString(R.string.chain_first_hop, chainName()), labels,
                current, which -> {
                    store.setStr("chainProfileId",
                            which == 0 ? "" : options.get(which - 1).id);
                    buildShell();
                });
    }

    String chainName() {
        String id = store.getStr("chainProfileId", "");
        for (Profile pr : profiles) if (pr.id.equals(id)) return pr.name;
        return getString(R.string.chain_none);
    }


    // ---------- Servers overflow menu (PattNG items, IcyNG graphics) ----------
    void showServersMenu() {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(0, dp(6), 0, 0);
        final Dialog[] holder = new Dialog[1];
        Runnable close = () -> { if (holder[0] != null) holder[0].dismiss(); };
        box.addView(menuRow(0, "↻", getString(R.string.restart_service),
                () -> { close.run(); restartService(); }));
        box.addView(menuRow(0, "✕", getString(R.string.delete_configs),
                () -> { close.run(); deleteAllConfigs(); }));
        box.addView(menuRow(0, "⧉", getString(R.string.delete_duplicates),
                () -> { close.run(); deletePlanned(true); }));
        box.addView(menuRow(0, "!", getString(R.string.delete_invalid),
                () -> { close.run(); deletePlanned(false); }));
        box.addView(menuRow(R.drawable.ic_add_clipboard, null,
                getString(R.string.export_clipboard), () -> {
                    close.run();
                    StringBuilder sb = new StringBuilder();
                    int exported = 0;
                    for (Profile pr : profiles) {
                        String link = shareLink(pr);
                        if (!link.isEmpty()) {
                            sb.append(link).append('\n');
                            exported++;
                        }
                    }
                    if (sb.length() == 0) {
                        toast(getString(R.string.no_station_title));
                    } else {
                        copy(sb.toString().trim());
                        toast(getString(R.string.export_done,
                                fmtNum(exported)));
                    }
                }));
        box.addView(menuRow(0, "◎", getString(R.string.find_selected),
                () -> { close.run(); findSelected(); }));
        box.addView(menuRow(0, "⇅", getString(R.string.sort_by_results),
                () -> {
                    close.run();
                    serverSort = "ping";
                    buildShell();
                }));
        box.addView(menuRow(0, "TCP", getString(R.string.test_tcping),
                () -> { close.run(); testTcping(); }));
        box.addView(menuRow(0, "◉", getString(R.string.test_real_delay),
                () -> { close.run(); testAll(); }));
        box.addView(menuRow(R.drawable.ic_add_sub, null,
                getString(R.string.update_sub), () -> {
                    close.run();
                    updateAllSubscriptions();
                }));
        box.addView(menuRow(0, "⋯", getString(R.string.update_sub_more),
                () -> { close.run(); updateSubscriptionMore(); }));
        holder[0] = sheet(getString(R.string.menu_more), box, null, true);
    }

    private String pendingReconnectProfileId = "";
    private final Runnable reconnectRunnable = () -> {
        if (!alive()) return;
        if (IcyVpnService.running || connecting
                || IcyVpnService.statusCode
                        == IcyVpnService.ST_CONNECTING) {
            Intent restart = new Intent(this, IcyVpnService.class)
                    .setAction(IcyVpnService.ACTION_RESTART);
            // Edited config: its id changed, so carry it or the
            // service cannot find lastProfileId and silently
            // keeps the old config (audit v2.46).
            if (!pendingReconnectProfileId.isEmpty())
                restart.putExtra("profileId",
                        pendingReconnectProfileId);
            pendingReconnectProfileId = "";
            if (android.os.Build.VERSION.SDK_INT >= 26)
                startForegroundService(restart);
            else startService(restart);
        }
    };

    /** Owner: after applying general or config settings the
     *  connected config reconnects (same config, debounced so a
     *  burst of setting changes restarts once). */
    void reconnectAfterSettings(String profileId) {
        if (profileId != null && !profileId.isEmpty())
            pendingReconnectProfileId = profileId;
        reconnectAfterSettings();
    }

    void reconnectAfterSettings() {
        if (!IcyVpnService.running && !connecting
                && IcyVpnService.statusCode
                        != IcyVpnService.ST_CONNECTING) return;
        handler.removeCallbacks(reconnectRunnable);
        handler.postDelayed(reconnectRunnable, 800);
    }

    void restartService() {
        // Restart the ACTIVE session through the service (audit
        // v2.46): stop + fixed 900ms + connect-selected restarted
        // the wrong server when selection != active, raced
        // teardown, and killed a healthy session during scan.
        if (Health.connectBusy(IcyVpnService.running, connecting,
                IcyVpnService.statusCode
                        == IcyVpnService.ST_CONNECTING)) {
            Intent restart = new Intent(this, IcyVpnService.class)
                    .setAction(IcyVpnService.ACTION_RESTART);
            if (android.os.Build.VERSION.SDK_INT >= 26)
                startForegroundService(restart);
            else startService(restart);
            toast(getString(R.string.restart_service));
        } else {
            toggleConnect();
        }
    }

    /** Reload profiles after an atomic edit and rebind the
     *  selection by stored id (never by stale instance). */
    void reloadProfilesKeepingSelection() {
        profiles = store.loadProfiles();
        String sid = store.getSelectedId();
        selected = null;
        for (Profile pr : profiles) {
            if (pr.id.equals(sid)) { selected = pr; break; }
        }
        if (selected == null && !profiles.isEmpty()
                && (sid == null || sid.isEmpty())) {
            selected = profiles.get(0);
        }
    }

    void deleteAllConfigs() {
        if (profiles.isEmpty()) {
            toast(getString(R.string.cleanup_none));
            return;
        }
        // Capture the confirmed ids: a profile added while the
        // confirm sheet was open is not part of "delete all".
        java.util.Set<String> confirmedIds = new java.util.HashSet<>();
        for (Profile pr : profiles) confirmedIds.add(pr.id);
        confirmSheet(getString(R.string.delete_configs),
                getString(R.string.cleanup_confirm, fmtNum(profiles.size())),
                getString(R.string.delete), () -> {
                    boolean ok = store.updateData(d -> {
                        Organize.removeByIds(d.profiles, confirmedIds);
                        if (confirmedIds.contains(store.getSelectedId())) {
                            d.selectedId = d.profiles.isEmpty()
                                    ? "" : d.profiles.get(0).id;
                            store.setSelectedId(d.selectedId);
                        }
                        return true;
                    });
                    if (!ok) { toastSaveFailed(); return; }
                    reloadProfilesKeepingSelection();
                    buildShell();
                });
    }

    /** Delete only duplicates or only invalid configs (real plan). */
    void deletePlanned(boolean duplicates) {
        Organize.CleanupPlan plan = Organize.planCleanup(profiles);
        List<Profile> targets = duplicates ? plan.duplicates : plan.invalid;
        if (targets.isEmpty()) {
            toast(getString(R.string.cleanup_none));
            return;
        }
        String title = getString(duplicates
                ? R.string.delete_duplicates : R.string.delete_invalid);
        // Only the confirmed subset (duplicates OR invalid),
        // applied to fresh data inside the store lock.
        Organize.CleanupPlan subset = new Organize.CleanupPlan();
        for (Organize.CleanupEntry e : plan.entries) {
            boolean isDup = e.reason.contains("duplicate");
            boolean isInv = e.reason.contains("invalid");
            if (duplicates ? isDup : isInv) subset.entries.add(e);
        }
        confirmSheet(title,
                getString(R.string.cleanup_confirm, fmtNum(targets.size())),
                getString(R.string.delete), () -> {
                    int[] removed = {0};
                    boolean ok = store.updateData(d -> {
                        removed[0] = Organize.applyCleanupFresh(
                                d.profiles, subset);
                        boolean selAlive = false;
                        for (Profile pr : d.profiles) {
                            if (pr.id.equals(store.getSelectedId())) selAlive = true;
                        }
                        if (!selAlive) {
                            d.selectedId = d.profiles.isEmpty()
                                    ? "" : d.profiles.get(0).id;
                            store.setSelectedId(d.selectedId);
                        }
                        return true;
                    });
                    if (!ok) { toastSaveFailed(); return; }
                    reloadProfilesKeepingSelection();
                    toast(getString(R.string.cleanup_done,
                            fmtNum(removed[0])));
                    buildShell();
                });
    }

    void findSelected() {
        if (selected == null) {
            toast(getString(R.string.select_station_first));
            return;
        }
        serverQuery = "";
        int selIdx = profiles.indexOf(selected);
        serverLimit = Math.max(serverLimit, Math.min(profiles.size(),
                (selIdx < 0 ? 50 : selIdx + 50)));
        tab = 1;
        buildShell();
        handler.postDelayed(() -> {
            if (!alive()) return;
            if (mainScroll != null && selectedRow != null) {
                mainScroll.smoothScrollTo(0,
                        Math.max(0, selectedRow.getTop() - dp(80)));
            }
            if (selected != null)
                toast(getString(R.string.selected_station, selected.name));
        }, 120);
    }

    /** Merge fresh ping results by profile id into the current store,
     *  touching only the tested field (TCP vs real stay separate) and
     *  never overwriting configs added/edited during the test. */
    void mergePingResults(java.util.Map<String, Long> results, boolean tcp) {
        mergePingResults(results, tcp, pingEpochAtStart);
    }
    void mergePingResults(java.util.Map<String, Long> results, boolean tcp,
                          long epochAtStart) {
        if (Health.pingResultStale(epochAtStart)) {
            // Refresh cleared ping mid-test: late results dropped.
            handler.post(() -> { setScanning(false, ""); if (alive()) buildShell(); });
            return;
        }
        List<Profile> current = store.loadProfiles();
        for (Profile pr : current) {
            Long v = results.get(pr.id);
            if (v == null) continue;
            if (tcp) { pr.tcpPingMs = v; pr.lastPingKind = "tcp"; }
            else { pr.pingMs = v; pr.lastPingKind = "real"; }
        }
        if (store.getBool("autoDeleteInvalid", false)) {
            String keepId = store.getSelectedId();
            current.removeIf(pr -> {
                Long v = results.get(pr.id);
                // Never auto-delete the selected or a manual config
                // on one failed ping (audit v2.24).
                return v != null && v < 0 && !pr.manual
                        && pr.pingApplicable()
                        && !XrayConfig.needsEngine(pr)
                        && !SingBoxEngine.isSingBoxProtocol(pr.protocol)
                        && !pr.id.equals(keepId);
            });
        }
        if (!store.saveProfiles(current)) {
            handler.post(this::toastSaveFailed);
        }
        if (store.getBool("autoSort", false)) {
            store.setStr("serverSort", "ping");
            serverSort = "ping";
        }
        handler.post(() -> {
            setScanning(false, "");
            if (!alive()) return;
            profiles = store.loadProfiles();
            String sid = selected != null ? selected.id : "";
            for (Profile pr : profiles) if (pr.id.equals(sid)) selected = pr;
            toast(getString(R.string.test_done));
            buildShell();
        });
    }

    /** Test TCP delays (TCPing) only: timed TCP connect per config,
     *  result beside that same config, -1 when it does not answer.
     *  Real-delay results are not touched. */
    void testTcping() { testTcping(null); }
    /** Ping only one subscription's configs (owner: subscriptions
     *  are separate sections, each pingable on its own). */
    void testTcpingSubscription(Subscription sub) {
        List<Profile> mine = new ArrayList<>();
        for (Profile pr : profiles)
            if (sub.id.equals(pr.subscriptionId)) mine.add(pr);
        testTcpingList(mine);
    }
    void testTcping(Profile only) {
        testTcpingList(only != null
                ? new ArrayList<>(java.util.Collections.singletonList(only))
                : new ArrayList<>(profiles), only != null);
    }
    void testTcpingList(List<Profile> list) { testTcpingList(list, false); }
    void testTcpingList(List<Profile> list, boolean single) {
        if (pingBusy) { toast(getString(R.string.testing_ping)); return; }
        List<Profile> snapshot = new ArrayList<>(list);
        // Engine profiles need the engine running: N/A, not -1.
        snapshot.removeIf(pr -> !pr.pingApplicable()
                || XrayConfig.needsEngine(pr));
        if (snapshot.isEmpty()) {
            toast(getString(single ? R.string.ping_not_applicable
                    : R.string.no_station_title));
            return;
        }
        pingBusy = true;
        pingCancel = false;
        pingEpochAtStart = Health.PING_EPOCH.get();
        toast(getString(R.string.testing_ping));
        setScanning(true, getString(R.string.test_tcping));
        new Thread(() -> {
            java.util.Map<String, Long> results =
                    new java.util.concurrent.ConcurrentHashMap<>();
            java.util.concurrent.ExecutorService pool =
                    java.util.concurrent.Executors.newFixedThreadPool(Math.max(1,Math.min(64,store.getInt("concurrentTests",16))));
            List<java.util.concurrent.Future<?>> futures = new ArrayList<>();
            for (Profile pr : snapshot) {
                futures.add(pool.submit(() -> {
                    // A result measured across a cancel (socket
                    // closed under it -> fake -1) is never recorded:
                    // it used to merge and auto-delete configs
                    // (audit v2.32).
                    if (!pingCancel) {
                        long v = tcpPing(pr);
                        if (!pingCancel) results.put(pr.id, v);
                    }
                    return null;
                }));
            }
            for (java.util.concurrent.Future<?> f : futures) {
                if (pingCancel) { pool.shutdownNow(); break; }
                try { f.get(); } catch (Exception ignored) {}
            }
            pool.shutdownNow();
            if (!pingCancel) {
                // Every tested config gets a fresh value, -1 included.
                for (Profile pr : snapshot) results.putIfAbsent(pr.id, -1L);
            }
            // Cancelled: only really-measured configs are merged;
            // untested ones keep their old value, never a fake -1.
            mergePingResults(results, true);
            pingBusy = false;
            pingCancel = false;
        }).start();
    }

    /** TCPing only: the real TCP connect time to the server on the
     *  internet. DNS is resolved first, untimed, so the number is
     *  the connect RTT itself (real delay, measured separately
     *  through the outbound, includes TLS/HTTP). Rounded up to
     *  whole ms, never below the elapsed time; any failure is
     *  exactly -1. */
    final java.util.Set<java.net.Socket> activeTcpPingSockets =
            java.util.concurrent.ConcurrentHashMap.newKeySet();
    /** Resolve and refuse private/loopback results: TCPing is
     *  direct (own package bypasses TUN) and must never probe the
     *  LAN, incl. via DNS rebinding (audit v2.38). */
    static java.net.InetAddress resolvePublic(String host) throws Exception {
        java.net.InetAddress[] all =
                java.net.InetAddress.getAllByName(host.trim());
        if (all.length == 0) return null;
        for (java.net.InetAddress a : all) {
            String h = a.getHostAddress();
            if (a.isLoopbackAddress() || a.isLinkLocalAddress()
                    || a.isSiteLocalAddress() || a.isAnyLocalAddress()
                    || Routing.isPrivateIp(h == null ? "" : h))
                return null;
        }
        return all[0];
    }
    long tcpPing(Profile pr) {
        if (pr.address == null || pr.address.isEmpty()
                || pr.port < 1 || pr.port > 65535) return -1;
        java.net.Socket socket = new java.net.Socket();
        activeTcpPingSockets.add(socket);
        try {
            java.net.InetAddress ip = resolvePublic(pr.address);
            if (ip == null) return -1;
            if (pingCancel) return -1;
            long start = System.nanoTime();
            socket.connect(new InetSocketAddress(ip, pr.port), 3000);
            return Health.pingMsFromNanos(System.nanoTime() - start);
        } catch (Exception e) {
            return -1;
        } finally {
            activeTcpPingSockets.remove(socket);
            try { socket.close(); } catch (Exception ignored) {}
        }
    }

    void updateAllSubscriptions() {
        if (subBusy) { toast(getString(R.string.fetching_sub)); return; }
        List<Subscription> subs = store.loadSubscriptions();
        if (subs.isEmpty()) {
            promptSubscription();
            return;
        }
        subBusy = true;
        toast(getString(R.string.fetching_sub));
        new Thread(() -> {
            int ok = 0;
            for (Subscription sub : subs) {
                try {
                    SubscriptionFetcher.refresh(this, sub);
                    ok++;
                } catch (Exception ignored) {}
            }
            final int done = ok;
            subBusy = false;
            handler.post(() -> {
                if (!alive()) return;
                profiles = store.loadProfiles();
                selected = null;
                for (Profile pr : profiles) {
                    if (pr.id.equals(store.getSelectedId())) selected = pr;
                }
                if (selected == null && !profiles.isEmpty()
                        && store.getSelectedId().isEmpty()) {
                    selected = profiles.get(0);
                }
                toast(done > 0 ? getString(R.string.test_done)
                        : getString(R.string.sub_fetch_failed, ""));
                buildShell();
            });
        }).start();
    }

    void updateSubscriptionMore() {
        optionSheet(getString(R.string.update_sub_more),
                new String[]{getString(R.string.update_sub),
                        getString(R.string.sub_auto_all_on),
                        getString(R.string.sub_auto_all_off)},
                -1, w -> {
                    if (w == 0) {
                        updateAllSubscriptions();
                        return;
                    }
                    // One atomic batch (audit v2.53), off the UI
                    // thread (audit v2.54): updateData rewrites
                    // the whole blob and scheduleAll touches
                    // alarms; empty list is honest, not "done".
                    if (store.loadSubscriptions().isEmpty()) {
                        toast(getString(
                                R.string.servers_no_subscriptions));
                        return;
                    }
                    new Thread(() -> {
                        boolean okBatch = store.updateData(d -> {
                            for (Subscription sub : d.subscriptions)
                                sub.autoUpdate = w == 1;
                            return true;
                        });
                        if (okBatch) {
                            try {
                                SubscriptionFetcher.scheduleAll(this);
                            } catch (Throwable ignored) {}
                        }
                        handler.post(() -> {
                            if (!alive()) return;
                            if (!okBatch) { toastSaveFailed(); return; }
                            toast(getString(R.string.test_done));
                            buildShell();
                        });
                    }).start();
                });
    }

    // ---------- Servers ----------
    void showServers() {
        if (freePage) { showFreeConfigs(); return; }
        if (subsPage) { showSubscriptionsPage(); return; }
        selectedRow = null;
        serverGroupMode = store.getStr("serverGroupMode", "subscription");
        serverSort = store.getStr("serverSort", serverSort);
        LinearLayout titleRow = new LinearLayout(this);
        titleRow.setOrientation(LinearLayout.HORIZONTAL);
        titleRow.setGravity(Gravity.CENTER_VERTICAL);
        TextView pageTitle = tv(getString(R.string.page_servers_title), 22, P.text, true);
        pageTitle.setSingleLine(true);
        pageTitle.setEllipsize(android.text.TextUtils.TruncateAt.END);
        pageTitle.setPadding(0, dp(6), 0, dp(6));
        titleRow.addView(pageTitle, new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        Button moreBtn = compactBtn(btn("⋮", P.surface2, P.primaryLight), 20);
        moreBtn.setPadding(0, 0, 0, 0);
        moreBtn.setContentDescription(getString(R.string.menu_more));
        LinearLayout.LayoutParams mlp0 = new LinearLayout.LayoutParams(dp(44), dp(44));
        moreBtn.setLayoutParams(mlp0);
        moreBtn.setOnClickListener(v -> showServersMenu());
        titleRow.addView(moreBtn);
        content.addView(titleRow);
        LinearLayout addRow = new LinearLayout(this);
        addRow.setOrientation(LinearLayout.HORIZONTAL);
        // Subscriptions: only the show-subscriptions button on
        // this tab (owner); adding lives on the subs page.
        Button addMenu = compactBtn(btn(getString(R.string.add_menu),
                P.primary, P.onPrimary), 14);
        addMenu.setOnClickListener(v -> showAddMenu());
        LinearLayout.LayoutParams alp2 = new LinearLayout.LayoutParams(
                0, dp(44), 1f);
        alp2.setMargins(dp(3), dp(4), dp(3), dp(4));
        addMenu.setLayoutParams(alp2);
        addRow.addView(addMenu);
        // Add-subscription beside add-config too (owner); the
        // subscriptions page keeps its own button as well.
        Button addSub = compactBtn(btn(getString(R.string.add_update_sub),
                P.surface2, P.primaryLight), 14);
        addSub.setOnClickListener(v -> promptSubscription());
        LinearLayout.LayoutParams alp3 = new LinearLayout.LayoutParams(
                0, dp(44), 1f);
        alp3.setMargins(dp(3), dp(4), dp(3), dp(4));
        addSub.setLayoutParams(alp3);
        addRow.addView(addSub);
        content.addView(addRow);
        addFreeSectionCard();
        // MITM/Serverless beside Free (owner), same collapsible
        // card size/graphics as the free section.
        content.addView(officialSubCard(true));
        content.addView(officialSubCard(false));

        sectionHeader(R.string.servers_manage_section);
        EditText search = styledInput(new EditText(this));
        search.setHint(R.string.servers_search_hint);
        search.setText(serverQuery);
        search.setImeOptions(android.view.inputmethod.EditorInfo.IME_ACTION_SEARCH);
        search.setOnEditorActionListener((v, actionId, event) -> {
            serverQuery = search.getText().toString(); buildShell(); return true;
        });
        content.addView(search);
        // 2x2 grid: four buttons in one row broke their labels.
        LinearLayout manageRow = new LinearLayout(this);
        manageRow.setOrientation(LinearLayout.VERTICAL);
        Button testTcp = compactBtn(btn(getString(R.string.test_tcping),
                P.surface2, P.teal), 13);
        testTcp.setOnClickListener(v -> testTcping());
        Button testAll = compactBtn(btn(getString(R.string.test_real_delay),
                P.surface2, P.teal), 13);
        testAll.setOnClickListener(v -> testAll());
        String sortName = getString("name".equals(serverSort) ? R.string.sort_name
                : "protocol".equals(serverSort) ? R.string.sort_protocol : R.string.sort_ping);
        Button sortBtn = compactBtn(btn(getString(R.string.servers_sort, sortName),
                P.surface2, P.teal), 13);
        sortBtn.setOnClickListener(v -> optionSheet(
                getString(R.string.servers_sort, sortName),
                new String[]{getString(R.string.sort_ping),
                        getString(R.string.sort_name),
                        getString(R.string.sort_protocol)},
                "name".equals(serverSort) ? 1 : "protocol".equals(serverSort) ? 2 : 0,
                pick -> {
                    serverSort = pick == 1 ? "name" : pick == 2 ? "protocol" : "ping";
                    store.setStr("serverSort", serverSort);
                    if ("ping".equals(serverSort)
                            && !Organize.anyMeasured(profiles)) {
                        toast(getString(R.string.sort_ping_none));
                    }
                    buildShell();
                }));
        Button cleanup = compactBtn(btn(getString(R.string.servers_cleanup),
                P.surface2, P.amber), 13);
        cleanup.setOnClickListener(v -> {
            Organize.CleanupPlan plan = Organize.planCleanup(profiles);
            if (plan.isEmpty()) { toast(getString(R.string.cleanup_none)); return; }
            confirmSheet(getString(R.string.servers_cleanup),
                    getString(R.string.cleanup_confirm_detail,
                            fmtNum(plan.duplicates.size()),
                            fmtNum(plan.invalid.size())),
                    getString(R.string.delete), () -> {
                        int[] removed = {0};
                        boolean ok = store.updateData(d -> {
                            removed[0] = Organize.applyCleanupFresh(
                                    d.profiles, plan);
                            boolean selAlive = false;
                            for (Profile pr : d.profiles) {
                                if (pr.id.equals(store.getSelectedId())) {
                                    selAlive = true;
                                }
                            }
                            if (!selAlive) {
                                d.selectedId = d.profiles.isEmpty()
                                        ? "" : d.profiles.get(0).id;
                                store.setSelectedId(d.selectedId);
                            }
                            return true;
                        });
                        if (!ok) { toastSaveFailed(); return; }
                        reloadProfilesKeepingSelection();
                        toast(removed[0] > 0 ? getString(R.string.cleanup_done, fmtNum(removed[0]))
                                : getString(R.string.cleanup_none));
                        buildShell();
                    });
        });
        Button[] manageBtns = {testTcp, testAll, sortBtn, cleanup};
        for (int r = 0; r < 2; r++) {
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            for (int c = 0; c < 2; c++) {
                Button b = manageBtns[r * 2 + c];
                LinearLayout.LayoutParams mlp = new LinearLayout.LayoutParams(
                        0, dp(44), 1f);
                mlp.setMargins(dp(3), dp(3), dp(3), dp(3));
                b.setLayoutParams(mlp);
                row.addView(b);
            }
            manageRow.addView(row);
        }
        content.addView(manageRow);
        TextView groupLabel = tv(getString(R.string.servers_group_label),
                13, P.muted, true);
        groupLabel.setPadding(dp(4), dp(10), dp(4), 0);
        content.addView(groupLabel);
        LinearLayout groupRow = new LinearLayout(this);
        groupRow.setOrientation(LinearLayout.HORIZONTAL);
        java.util.List<String[]> gmList = new ArrayList<>();
        if (store.getBool("allGroupTab", true)) {
            gmList.add(new String[]{"all", getString(R.string.set_all_group)});
        }
        gmList.add(new String[]{"subscription", getString(R.string.group_by_subscription)});
        gmList.add(new String[]{"protocol", getString(R.string.group_by_protocol)});
        gmList.add(new String[]{"favorites", getString(R.string.group_by_favorites)});
        String[][] groupModes = gmList.toArray(new String[0][]);
        for (String[] gm : groupModes) {
            boolean active = gm[0].equals(serverGroupMode);
            Button gb = compactBtn(btn(gm[1], active ? P.primary : P.surface2,
                    active ? P.onPrimary : P.primaryLight), 12);
            gb.setPadding(dp(4), dp(6), dp(4), dp(6));
            LinearLayout.LayoutParams glp = new LinearLayout.LayoutParams(
                    0, dp(44), 1f);
            glp.setMargins(dp(3), dp(6), dp(3), dp(2));
            gb.setLayoutParams(glp);
            gb.setOnClickListener(v -> {
                serverGroupMode = gm[0];
                store.setStr("serverGroupMode", gm[0]);
                toast(getString("protocol".equals(gm[0])
                        ? R.string.group_applied_protocol
                        : "favorites".equals(gm[0])
                        ? R.string.group_applied_favorites
                        : R.string.group_applied_subscription));
                buildShell();
            });
            groupRow.addView(gb);
        }
        content.addView(groupRow);
        scanBanner = tv("", 14, P.amber, true);
        scanBanner.setGravity(Gravity.CENTER);
        scanBanner.setPadding(0, dp(8), 0, dp(2));
        scanBanner.setVisibility(pingBusy ? View.VISIBLE : View.GONE);
        content.addView(scanBanner);
        scanBar = new android.widget.ProgressBar(this, null,
                android.R.attr.progressBarStyleHorizontal);
        scanBar.setIndeterminate(true);
        scanBar.setVisibility(pingBusy ? View.VISIBLE : View.GONE);
        content.addView(scanBar);
        pingCancelBtn = compactBtn(btn(getString(R.string.cancel),
                P.surface2, P.red), 14);
        pingCancelBtn.setVisibility(pingBusy ? View.VISIBLE : View.GONE);
        pingCancelBtn.setOnClickListener(v -> cancelPingNow());
        content.addView(pingCancelBtn);
        if (pingBusy) setScanning(true, scanLabel);

        // Subscriptions live on their own closed page; Servers tab
        // shows only the button that opens it (owner instruction).
        Button showSubs = compactBtn(btn(getString(
                R.string.servers_show_subscriptions,
                fmtNum(store.loadSubscriptions().size())),
                P.surface2, P.primaryLight), 14);
        showSubs.setOnClickListener(v -> { subsPage = true; buildShell(); });
        LinearLayout.LayoutParams sslp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(48));
        sslp.setMargins(dp(3), dp(6), dp(3), dp(6));
        showSubs.setLayoutParams(sslp);
        content.addView(showSubs);
        sectionHeader(R.string.servers_list_section);

        if (profiles.isEmpty()) {
            content.addView(emptyState(R.drawable.ic_nav_servers,
                    R.string.no_station_title, R.string.no_station_body,
                    R.string.add_sub_config, this::promptSubscription));
            return;
        }
        List<Profile> sorted = Organize.sortProfiles(
                Organize.searchProfiles(profiles, serverQuery), serverSort);
        if (sorted.isEmpty()) {
            content.addView(emptyState(R.drawable.ic_nav_servers,
                    R.string.servers_no_match, R.string.servers_list_desc,
                    0, null));
            return;
        }
        // Grouped config list (PattNG pattern): one group per
        // subscription, then Default for manual configs, each with a
        // counter; sort order is kept inside each group.
        List<Subscription> subs = store.loadSubscriptions();
        java.util.Map<String, String> subTitles = new java.util.HashMap<>();
        for (Subscription subItem : subs) {
            subTitles.put(subItem.id, subItem.displayTitle());
        }
        java.util.Set<String> favIds = favoriteIds();
        java.util.List<String> subIds = new ArrayList<>();
        for (Subscription subItem : subs) subIds.add(subItem.id);
        java.util.Map<String, List<Profile>> groups = "all".equals(serverGroupMode)
                ? java.util.Collections.singletonMap("", sorted)
                : Organize.groupProfiles(sorted, serverGroupMode, favIds, subIds);
        int shown = 0;
        for (java.util.Map.Entry<String, List<Profile>> e : groups.entrySet()) {
            if (e.getValue().isEmpty() || shown >= serverLimit) continue;
            String title = "__fav".equals(e.getKey())
                    ? getString(R.string.group_favorites)
                    : "protocol".equals(serverGroupMode) ? e.getKey()
                    : e.getKey().isEmpty()
                    ? getString(R.string.group_default)
                    : subTitles.getOrDefault(e.getKey(), getString(R.string.group_subscription));
            LinearLayout headerRow = new LinearLayout(this);
            headerRow.setOrientation(LinearLayout.HORIZONTAL);
            headerRow.setGravity(Gravity.CENTER_VERTICAL);
            headerRow.setBackground(rounded(P.surface2, P.border, 14));
            headerRow.setPadding(dp(14), dp(8), dp(14), dp(8));
            LinearLayout.LayoutParams hlp = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT);
            hlp.setMargins(0, dp(14), 0, dp(4));
            headerRow.setLayoutParams(hlp);
            TextView groupTitle = tv(title, 15, P.primaryLight, true);
            groupTitle.setSingleLine(true);
            groupTitle.setEllipsize(android.text.TextUtils.TruncateAt.END);
            headerRow.addView(groupTitle, new LinearLayout.LayoutParams(
                    0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
            headerRow.addView(chip(fmtNum(e.getValue().size()), P.primary, P.onPrimary));
            // Collapsible group: header tap opens/closes, state is
            // persisted per group mode + key, counter always stays.
            String collapseKey = serverGroupMode + ":" + e.getKey();
            java.util.Set<String> collapsed = new java.util.HashSet<>(
                    java.util.Arrays.asList(store.getStr(
                            "collapsedGroups", "").split("\n")));
            boolean isCollapsed = collapsed.contains(collapseKey);
            TextView chevron = tv(isCollapsed ? "\u2304" : "\u2303",
                    16, P.muted, true);
            chevron.setPadding(dp(8), 0, 0, 0);
            headerRow.addView(chevron);
            content.addView(headerRow);
            LinearLayout groupBody = new LinearLayout(this);
            groupBody.setOrientation(LinearLayout.VERTICAL);
            groupBody.setVisibility(isCollapsed
                    ? View.GONE : View.VISIBLE);
            content.addView(groupBody);
            headerRow.setOnClickListener(v -> {
                if (isCollapsed) {
                    // Rows were never built (audit v2.58 ANR):
                    // expanding rebuilds the page with them.
                    java.util.Set<String> now2 = new java.util.HashSet<>(
                            java.util.Arrays.asList(store.getStr(
                                    "collapsedGroups", "").split("\n")));
                    now2.remove(collapseKey);
                    store.setStr("collapsedGroups", joinStr("\n", now2));
                    buildShell();
                    return;
                }
                boolean show = groupBody.getVisibility() != View.VISIBLE;
                groupBody.setVisibility(show ? View.VISIBLE : View.GONE);
                chevron.setText(show ? "\u2303" : "\u2304");
                if (show && animatorScale() > 0f) {
                    groupBody.setAlpha(0f);
                    groupBody.setTranslationY(-dp(6));
                    groupBody.animate().alpha(1f).translationY(0f)
                            .setDuration(dur(180)).start();
                }
                java.util.Set<String> now = new java.util.HashSet<>(
                        java.util.Arrays.asList(store.getStr(
                                "collapsedGroups", "").split("\n")));
                now.remove("");
                if (show) now.remove(collapseKey);
                else now.add(collapseKey);
                store.setStr("collapsedGroups", joinStr("\n", now));
            });
            boolean twoCol = store.getBool("twoColumn", false);
            LinearLayout pairRow = null;
            for (Profile p : e.getValue()) {
                // Collapsed: build no rows at all (audit v2.58:
                // thousands of invisible Views froze Servers).
                if (isCollapsed) break;
                if (shown >= serverLimit) break;
                shown++;
                View rowView = configRow(p);
                if (!twoCol) { groupBody.addView(rowView); continue; }
                if (pairRow == null) {
                    pairRow = new LinearLayout(this);
                    pairRow.setOrientation(LinearLayout.HORIZONTAL);
                    groupBody.addView(pairRow);
                }
                LinearLayout.LayoutParams pairLp =
                        new LinearLayout.LayoutParams(0,
                                LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
                pairLp.setMargins(dp(3), dp(3), dp(3), dp(3));
                rowView.setLayoutParams(pairLp);
                pairRow.addView(rowView);
                if (pairRow.getChildCount() == 2) pairRow = null;
            }
            if (pairRow != null && pairRow.getChildCount() == 1) {
                // Odd last config keeps half width (true two-column).
                View spacer = new View(this);
                spacer.setLayoutParams(new LinearLayout.LayoutParams(
                        0, 1, 1f));
                pairRow.addView(spacer);
            }
        }
        if (sorted.size() > serverLimit) {
            Button more = btn(getString(R.string.servers_show_more,
                    fmtNum(Math.min(serverLimit, sorted.size())), fmtNum(sorted.size())),
                    P.surface2, P.primaryLight);
            more.setOnClickListener(v -> { serverLimit += 50; buildShell(); });
            content.addView(more);
        }
    }

    // ---------- Free configs + MITM/Serverless (Servers) ----------
    /** Long card text: one line by default, tap to expand/collapse. */
    TextView collapsibleText(TextView t) {
        t.setMaxLines(1);
        t.setEllipsize(android.text.TextUtils.TruncateAt.END);
        t.setOnClickListener(v -> t.setMaxLines(
                t.getMaxLines() == 1 ? 10 : 1));
        return t;
    }
    Button smallCardBtn(Button b) {
        compactBtn(b, 12);
        b.setMinHeight(dp(38));
        b.setPadding(dp(6), dp(4), dp(6), dp(4));
        return b;
    }

    /** Collapsible section card (owner): normally only the name
     *  with an info mark; tapping opens description + options. */
    LinearLayout collapsibleCard(String title, boolean expanded,
                                 java.util.function.Consumer<Boolean> onToggle,
                                 LinearLayout body) {
        LinearLayout c = card();
        c.setPadding(dp(12), dp(8), dp(12), dp(8));
        LinearLayout.LayoutParams clp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        clp.setMargins(0, dp(3), 0, dp(3));
        c.setLayoutParams(clp);
        LinearLayout head = new LinearLayout(this);
        head.setOrientation(LinearLayout.HORIZONTAL);
        head.setGravity(Gravity.CENTER_VERTICAL);
        head.setMinimumHeight(dp(44));
        TextView name = tv(title, 15, P.text, true);
        name.setSingleLine(true);
        name.setEllipsize(android.text.TextUtils.TruncateAt.END);
        head.addView(name, new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        TextView info = tv("\u24d8", 16, P.primaryLight, true);
        info.setPadding(dp(8), 0, dp(4), 0);
        head.addView(info);
        TextView chevron = tv(expanded ? "\u2303" : "\u2304",
                16, P.muted, true);
        chevron.setPadding(dp(4), 0, 0, 0);
        head.addView(chevron);
        body.setVisibility(expanded ? View.VISIBLE : View.GONE);
        head.setOnClickListener(v -> {
            boolean show = body.getVisibility() != View.VISIBLE;
            body.setVisibility(show ? View.VISIBLE : View.GONE);
            chevron.setText(show ? "\u2303" : "\u2304");
            onToggle.accept(show);
            if (show && animatorScale() > 0f) {
                body.setAlpha(0f);
                body.animate().alpha(1f).setDuration(dur(180)).start();
            }
        });
        c.addView(head);
        c.addView(body);
        return c;
    }

    void addFreeSectionCard() {
        LinearLayout c = new LinearLayout(this);
        c.setOrientation(LinearLayout.VERTICAL);
        StoreData.Data d = store.loadData();
        c.addView(tv(getString(R.string.free_warning),
                12, P.amber, false));
        TextView count = tv(d.freeProfiles.isEmpty()
                ? getString(R.string.free_never)
                : getString(R.string.free_count, fmtNum(d.freeProfiles.size()))
                + " · " + (d.freeUpdatedAt > 0
                ? getString(R.string.free_updated, fmtDate(d.freeUpdatedAt))
                : getString(R.string.free_never)), 12, P.teal, false);
        count.setSingleLine(true);
        count.setEllipsize(android.text.TextUtils.TruncateAt.END);
        c.addView(count);
        if (!d.freeLastError.isEmpty()) {
            c.addView(collapsibleText(tv(d.freeLastError, 11, P.red, false)));
        }
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        Button open = smallCardBtn(btn(getString(R.string.free_open),
                P.primary, P.onPrimary));
        open.setOnClickListener(v -> { freePage = true; buildShell(); });
        LinearLayout.LayoutParams lp1 = new LinearLayout.LayoutParams(
                0, dp(38), 1f);
        lp1.setMargins(dp(2), dp(5), dp(2), dp(1));
        open.setLayoutParams(lp1);
        row.addView(open);
        Button refresh = smallCardBtn(btn(getString(R.string.free_refresh),
                P.surface2, P.primaryLight));
        refresh.setOnClickListener(v -> refreshFree());
        LinearLayout.LayoutParams lp2 = new LinearLayout.LayoutParams(
                0, dp(38), 1f);
        lp2.setMargins(dp(2), dp(5), dp(2), dp(1));
        refresh.setLayoutParams(lp2);
        row.addView(refresh);
        c.addView(row);
        content.addView(collapsibleCard(
                getString(R.string.free_section), freeExpanded,
                show -> freeExpanded = show, c));
    }

    /** Official patterniha MITM / Serverless subscription card. */
    LinearLayout officialSubCard(boolean mitm) {
        LinearLayout c = new LinearLayout(this);
        c.setOrientation(LinearLayout.VERTICAL);
        c.addView(tv(getString(mitm ? R.string.mitm_desc
                : R.string.serverless_desc), 12, P.muted, false));
        if (mitm) {
            boolean hasCert = new java.io.File(getFilesDir(), "mycert.crt").exists()
                    && new java.io.File(getFilesDir(), "mycert.key").exists();
            TextView cert = tv(getString(hasCert ? R.string.mitm_cert_exists
                    : R.string.mitm_cert_missing), 12,
                    hasCert ? P.teal : P.amber, false);
            cert.setSingleLine(true);
            cert.setEllipsize(android.text.TextUtils.TruncateAt.END);
            c.addView(cert);
        }
        Button add = smallCardBtn(btn(getString(mitm ? R.string.mitm_add
                : R.string.serverless_add), P.surface2, P.primaryLight));
        add.setOnClickListener(v -> addOfficialSubscription(mitm));
        LinearLayout.LayoutParams alp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(44));
        alp.setMargins(0, dp(5), 0, dp(1));
        add.setLayoutParams(alp);
        c.addView(add);
        return collapsibleCard(
                getString(mitm ? R.string.mitm_title
                        : R.string.serverless_title),
                mitm ? mitmExpanded : serverlessExpanded,
                show -> {
                    if (mitm) mitmExpanded = show;
                    else serverlessExpanded = show;
                }, c);
    }

    void addOfficialSubscription(boolean mitm) {
        if (subBusy) { toast(getString(R.string.fetching_sub)); return; }
        String url = mitm
                ? "https://raw.githubusercontent.com/patterniha/MITM-DomainFronting/refs/heads/main/Subscription/MITM-DomainFronting.json#Patterniha-M"
                : "https://raw.githubusercontent.com/patterniha/Serverless-for-Iran/refs/heads/main/Subscription/Serverless-for-Iran.json#Patterniha-S";
        subBusy = true;
        toast(getString(R.string.fetching_sub));
        new Thread(() -> {
            try {
                Subscription sub = new Subscription(url);
                sub.title = mitm ? "MITM-DomainFronting" : "Serverless-for-Iran";
                // Refresh merge requires the record to exist;
                // a brand-new subscription must be stored first
                // or it always fails as "deleted" (v2.35).
                boolean known = false;
                for (Subscription e : store.loadSubscriptions())
                    if (e.id.equals(sub.id)) known = true;
                if (!known && !store.upsertSubscription(sub))
                    throw new Exception("subscription save failed");
                Subscription.MergeResult merged =
                        SubscriptionFetcher.refresh(this, sub);
                subBusy = false;
                handler.post(() -> {
                    if (!alive()) return;
                    profiles = store.loadProfiles();
                    for (Profile pr : profiles) {
                        if (pr.id.equals(store.getSelectedId())) selected = pr;
                    }
                    toast(getString(R.string.official_sub_added,
                            fmtNum(merged.added + merged.kept)));
                    buildShell();
                });
            } catch (Exception e) {
                subBusy = false;
                handler.post(() -> {
                    if (alive()) toast(getString(R.string.sub_fetch_failed,
                            String.valueOf(e.getMessage())));
                });
            }
        }).start();
    }

    void refreshFree() {
        if (freeBusy) { toast(getString(R.string.free_refreshing)); return; }
        freeBusy = true;
        toast(getString(R.string.free_refreshing));
        new Thread(() -> {
            try {
                FreeConfigFetcher.refresh(this);
                freePingCache = null; // pings cleared by refresh
                freeBusy = false;
                handler.post(() -> { if (alive()) buildShell(); });
            } catch (Exception e) {
                freeBusy = false;
                handler.post(() -> {
                    if (!alive()) return;
                    toast(getString(R.string.free_refresh_failed,
                            String.valueOf(e.getMessage())));
                    buildShell();
                });
            }
        }).start();
    }

    void showSubscriptionsPage() {
        pageHeader(R.string.servers_subscriptions_section);
        Button back = compactBtn(btn(getString(R.string.free_back),
                P.surface2, P.primaryLight), 13);
        back.setOnClickListener(v -> { subsPage = false; buildShell(); });
        content.addView(back);
        Button add = compactBtn(btn(getString(R.string.add_update_sub),
                P.primary, P.onPrimary), 14);
        add.setOnClickListener(v -> promptSubscription());
        content.addView(add);
        List<Subscription> subs = store.loadSubscriptions();
        if (subs.isEmpty()) {
            content.addView(tv(getString(R.string.servers_no_subscriptions),
                    14, P.muted, false));
        }
        for (Subscription subItem : subs) {
            content.addView(subscriptionCard(subItem));
        }
        // MITM/Serverless cards sit beside Free on the Servers
        // tab (owner), not duplicated here.
    }

    void showFreeConfigs() {
        pageHeader(R.string.free_title);
        Button back = compactBtn(btn(getString(R.string.free_back),
                P.surface2, P.primaryLight), 13);
        back.setOnClickListener(v -> { freePage = false; buildShell(); });
        content.addView(back);
        LinearLayout warn = card();
        warn.setBackground(rounded(P.surface, P.amber, 20));
        warn.addView(tv(getString(R.string.free_warning), 13, P.amber, false));
        warn.addView(tv(getString(R.string.free_auto_note), 13, P.muted, false));
        StoreData.Data d = store.loadData();
        warn.addView(tv(d.freeUpdatedAt > 0
                ? getString(R.string.free_updated, fmtDate(d.freeUpdatedAt))
                : getString(R.string.free_never), 13, P.teal, false));
        if (!d.freeLastError.isEmpty()) {
            warn.addView(tv(d.freeLastError, 12, P.red, false));
        }
        content.addView(warn);

        // Source picker: verified sources only, user enables/disables.
        sectionHeader(R.string.free_sources);
        java.util.List<FreeConfigs.Source> enabled = FreeConfigs.enabledSources(
                store.getStr("freeSources", ""));
        for (FreeConfigs.Source src : FreeConfigs.SOURCES) {
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(Gravity.CENTER_VERTICAL);
            row.setPadding(dp(6), dp(4), dp(6), dp(4));
            TextView label = tv(getString(R.string.free_source_line,
                    src.name, src.license, src.updateNote), 13, P.text, false);
            label.setTextDirection(View.TEXT_DIRECTION_FIRST_STRONG);
            row.addView(label, new LinearLayout.LayoutParams(
                    0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
            Switch sw = new Switch(this);
            sw.setChecked(enabled.contains(src));
            sw.setContentDescription(src.name);
            sw.setOnCheckedChangeListener((b, checked) -> {
                java.util.List<FreeConfigs.Source> now =
                        new ArrayList<>(FreeConfigs.enabledSources(
                                store.getStr("freeSources", "")));
                if (checked && !now.contains(src)) now.add(src);
                if (!checked) now.remove(src);
                store.setStr("freeSources", FreeConfigs.enabledCsv(now));
                refreshFree();
            });
            row.addView(sw);
            content.addView(row);
        }

        EditText search = styledInput(new EditText(this));
        search.setHint(R.string.free_search_hint);
        search.setText(freeQuery);
        search.setImeOptions(android.view.inputmethod.EditorInfo.IME_ACTION_SEARCH);
        search.setOnEditorActionListener((v, actionId, event) -> {
            freeQuery = search.getText().toString();
            freeLimit = 50;
            buildShell();
            return true;
        });
        content.addView(search);
        content.addView(tv(getString(R.string.free_select_hint),
                12, P.muted, false));

        LinearLayout actions = new LinearLayout(this);
        actions.setOrientation(LinearLayout.VERTICAL);
        Button[] btns = new Button[4];
        btns[0] = compactBtn(btn(getString(R.string.free_refresh),
                P.surface2, P.primaryLight), 13);
        btns[0].setOnClickListener(v -> refreshFree());
        btns[1] = compactBtn(btn(getString(R.string.test_tcping),
                P.surface2, P.teal), 13);
        btns[1].setOnClickListener(v -> testFree(true));
        btns[2] = compactBtn(btn(getString(R.string.test_real_delay),
                P.surface2, P.teal), 13);
        btns[2].setOnClickListener(v -> testFree(false));
        btns[3] = compactBtn(btn(getString(R.string.free_add_all),
                P.surface2, P.primaryLight), 13);
        btns[3].setOnClickListener(v -> {
            java.util.List<Profile> all = store.loadFreeProfiles();
            java.util.List<Profile> safe = new ArrayList<>();
            int skipped = 0;
            for (Profile p : all) {
                if (p.isConnectable() && !p.isUnsafe()) safe.add(p);
                else skipped++;
            }
            confirmSheet(getString(R.string.free_add_all),
                    getString(R.string.free_add_all_confirm,
                            fmtNum(safe.size()), fmtNum(skipped)),
                    getString(R.string.free_add_all),
                    () -> addFree(safe));
        });
        for (int r = 0; r < 2; r++) {
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            for (int col = 0; col < 2; col++) {
                Button b = btns[r * 2 + col];
                LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                        0, dp(44), 1f);
                lp.setMargins(dp(3), dp(3), dp(3), dp(3));
                b.setLayoutParams(lp);
                row.addView(b);
            }
            actions.addView(row);
        }
        content.addView(actions);
        if (pingBusy) {
            Button cancelPing = btn(getString(R.string.cancel),
                    P.surface2, P.red);
            cancelPing.setOnClickListener(v -> cancelPingNow());
            content.addView(cancelPing);
        }
        Button addSel = btn(getString(R.string.free_add_selected,
                fmtNum(freeSelected.size())), P.primary, P.onPrimary);
        addSel.setOnClickListener(v -> {
            java.util.List<Profile> chosen = new ArrayList<>();
            for (Profile p : store.loadFreeProfiles()) {
                if (freeSelected.contains(p.id)) chosen.add(p);
            }
            if (chosen.isEmpty()) {
                toast(getString(R.string.free_none_selected));
                return;
            }
            addFree(chosen);
        });
        content.addView(addSel);
        scanBanner = tv("", 14, P.amber, true);
        scanBanner.setGravity(Gravity.CENTER);
        scanBanner.setVisibility(pingBusy ? View.VISIBLE : View.GONE);
        content.addView(scanBanner);
        scanBar = new android.widget.ProgressBar(this, null,
                android.R.attr.progressBarStyleHorizontal);
        scanBar.setIndeterminate(true);
        scanBar.setVisibility(pingBusy ? View.VISIBLE : View.GONE);
        content.addView(scanBar);
        if (pingBusy) setScanning(true, scanLabel);

        java.util.List<Profile> free = Organize.sortProfiles(
                Organize.searchProfiles(store.loadFreeProfiles(), freeQuery),
                "ping");
        if (free.isEmpty()) {
            content.addView(emptyState(R.drawable.ic_nav_servers,
                    R.string.free_empty, R.string.free_auto_note,
                    R.string.free_refresh, this::refreshFree));
            return;
        }
        java.util.Set<String> already = FreeConfigs.alreadyAddedIds(profiles);
        int shown = 0;
        for (Profile p : free) {
            if (shown++ >= freeLimit) break;
            content.addView(freeRow(p, already.contains(p.id)));
        }
        if (free.size() > freeLimit) {
            Button more = btn(getString(R.string.servers_show_more,
                    fmtNum(Math.min(freeLimit, free.size())), fmtNum(free.size())),
                    P.surface2, P.primaryLight);
            more.setOnClickListener(v -> { freeLimit += 50; buildShell(); });
            content.addView(more);
        }
    }

    LinearLayout freeRow(Profile p, boolean alreadyAdded) {
        LinearLayout c = card();
        c.setPadding(dp(12), dp(9), dp(12), dp(9));
        LinearLayout.LayoutParams clp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        clp.setMargins(0, dp(4), 0, dp(4));
        c.setLayoutParams(clp);
        boolean sel = freeSelected.contains(p.id);
        c.setBackground(rounded(sel ? P.surface2 : P.surface,
                sel ? P.primary : P.border, 20));
        LinearLayout top = new LinearLayout(this);
        top.setOrientation(LinearLayout.HORIZONTAL);
        top.setGravity(Gravity.CENTER_VERTICAL);
        CheckBox check = new CheckBox(this);
        check.setChecked(sel);
        check.setContentDescription(p.name);
        check.setOnCheckedChangeListener((b, checked) -> {
            if (checked) freeSelected.add(p.id);
            else freeSelected.remove(p.id);
            buildShell();
        });
        top.addView(check);
        TextView name = tv(p.name, 15, P.text, true);
        name.setSingleLine(true);
        name.setEllipsize(android.text.TextUtils.TruncateAt.END);
        top.addView(name, new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        c.addView(top);
        LinearLayout chips = new LinearLayout(this);
        chips.setOrientation(LinearLayout.HORIZONTAL);
        chips.setGravity(Gravity.CENTER_VERTICAL);
        chips.setPadding(0, dp(4), 0, 0);
        chips.addView(chip(p.badge(), P.amber,
                darkMode ? Color.BLACK : Color.WHITE));
        chips.addView(lastPingChip(p));
        chips.addView(chip(FreeConfigs.sourceNameForLabel(p.subscription),
                P.surface2, P.primaryLight));
        c.addView(chips);
        String also = p.param("freeAlsoIn");
        if (!also.isEmpty()) {
            c.addView(tv(getString(R.string.free_also_in, also),
                    12, P.muted, false));
        }
        TextView addr = tv(p.address + ":" + p.port, 12, P.muted, false);
        addr.setSingleLine(true);
        addr.setEllipsize(android.text.TextUtils.TruncateAt.MIDDLE);
        addr.setTextDirection(View.TEXT_DIRECTION_LTR);
        addr.setGravity(Gravity.START);
        addr.setTypeface(Typeface.MONOSPACE);
        c.addView(addr);
        if (alreadyAdded) {
            c.addView(tv(getString(R.string.free_already), 12, P.teal, false));
        }
        if (p.isUnsafe()) {
            c.addView(tv(getString(R.string.unsafe_badge,
                    joinStr(",", p.unsafeReasons())), 12, P.amber, false));
        }
        ripple(c, 20);
        pressFeedback(c);
        c.setOnClickListener(v -> {
            if (!freeSelected.remove(p.id)) freeSelected.add(p.id);
            buildShell();
        });
        return c;
    }

    /** Add user-chosen free configs to the main list (dedupe). */
    void addFree(java.util.List<Profile> chosen) {
        if (chosen.isEmpty()) {
            toast(getString(R.string.free_none_selected));
            return;
        }
        // Atomic on fresh data: a delete/refresh/edit landing
        // between load and save is never overwritten.
        FreeConfigs.AddResult[] box = new FreeConfigs.AddResult[1];
        boolean ok = store.updateData(d -> {
            box[0] = FreeConfigs.addChosen(d.profiles, chosen);
            if (store.getSelectedId().isEmpty()
                    && !d.profiles.isEmpty()) {
                d.selectedId = d.profiles.get(0).id;
                store.setSelectedId(d.selectedId);
            }
            return true;
        });
        if (!ok || box[0] == null) { toastSaveFailed(); return; }
        FreeConfigs.AddResult r = box[0];
        reloadProfilesKeepingSelection();
        freeSelected.clear();
        toast(getString(R.string.free_added_done,
                fmtNum(r.added), fmtNum(r.duplicates)));
        buildShell();
    }

    /** Ping tests for the free cache only: TCPing and real delay stay
     *  separate, only the last result shows, no answer is -1 ms.
     *  Results are saved into the cache, never the main list. */
    private long lastFreeSortUiMs = 0;
    private java.util.List<Profile> freePingCache;
    /** Immediate cancel: flag + close the in-flight TCP socket so
     *  the current TCPing aborts now, scanning UI stops now, and no
     *  next profile starts. A native real-delay call cannot be
     *  interrupted safely; its result is discarded on return and
     *  pingBusy stays set until then so nothing runs in parallel. */
    void cancelPingNow() {
        pingCancel = true;
        java.net.Socket sock = activePingSocket;
        if (sock != null) {
            try { sock.close(); } catch (Exception ignored) {}
        }
        for (java.net.Socket s2 : activeTcpPingSockets) {
            try { s2.close(); } catch (Exception ignored) {}
        }
        setScanning(false, "");
        toast(getString(R.string.cancel));
        if (freePage && alive()) buildShell();
    }
    /** TCPing that cancelPingNow can abort by closing the socket. */
    long tcpPingCancellable(Profile pr) {
        if (pr.address == null || pr.address.isEmpty()
                || pr.port < 1 || pr.port > 65535) return -1;
        java.net.Socket socket = new java.net.Socket();
        activePingSocket = socket;
        try {
            java.net.InetAddress ip = resolvePublic(pr.address);
            if (ip == null) return -1;
            if (pingCancel) return -1;
            long start = System.nanoTime();
            socket.connect(new InetSocketAddress(ip, pr.port), 3000);
            return Health.pingMsFromNanos(System.nanoTime() - start);
        } catch (Exception e) {
            return -1;
        } finally {
            if (activePingSocket == socket) activePingSocket = null;
            try { socket.close(); } catch (Exception ignored) {}
        }
    }
    /** Live sort with batched persistence: each result updates the
     *  in-memory cache at once; the encrypted store is written at
     *  most every 700ms (and once at the end), then the free list
     *  rebuilds sorted lowest-ping first, -1 last. */
    synchronized void saveFreeResult(String id, long v, boolean tcp) {
        if (Health.pingResultStale(pingEpochAtStart)) return;
        if (freePingCache == null) {
            freePingCache = store.loadFreeProfiles();
        }
        for (Profile pr : freePingCache) {
            if (!pr.id.equals(id)) continue;
            if (tcp) { pr.tcpPingMs = v; pr.lastPingKind = "tcp"; }
            else { pr.pingMs = v; pr.lastPingKind = "real"; }
        }
        flushFreeResults(false);
    }
    synchronized void flushFreeResults(boolean force) {
        if (freePingCache == null) return;
        if (Health.pingResultStale(pingEpochAtStart)) return;
        long now = System.currentTimeMillis();
        if (!force && now - lastFreeSortUiMs < 700) return;
        lastFreeSortUiMs = now;
        // Merge ping fields by id into the CURRENT cache so a
        // concurrent free refresh is never overwritten wholesale.
        java.util.List<Profile> current = store.loadFreeProfiles();
        java.util.Map<String, Profile> byId = new java.util.HashMap<>();
        for (Profile pr : freePingCache) byId.put(pr.id, pr);
        boolean any = false;
        for (Profile pr : current) {
            Profile src = byId.get(pr.id);
            if (src == null) continue;
            pr.pingMs = src.pingMs;
            pr.tcpPingMs = src.tcpPingMs;
            pr.lastPingKind = src.lastPingKind;
            any = true;
        }
        store.saveFreeProfiles(any ? current : freePingCache);
        handler.post(() -> { if (alive() && freePage) buildShell(); });
    }

    void testFree(boolean tcp) {
        if (pingBusy) { toast(getString(R.string.testing_ping)); return; }
        java.util.List<Profile> snapshot =
                new ArrayList<>(store.loadFreeProfiles());
        if (snapshot.isEmpty()) {
            toast(getString(R.string.free_empty));
            return;
        }
        pingBusy = true;
        pingCancel = false;
        pingEpochAtStart = Health.PING_EPOCH.get();
        freePingCache = snapshot;
        lastFreeSortUiMs = 0;
        toast(getString(R.string.testing_ping));
        setScanning(true, getString(tcp ? R.string.test_tcping
                : R.string.test_real_delay));
        new Thread(() -> {
            // Owner: real ping, one by one, never all at once.
            // TCPing and real delay stay separate; only the last
            // result shows; no answer is -1; untested profiles keep
            // their old value (cancel never writes a fake -1).
            FreeConfigs.testSequentially(snapshot,
                    pr -> tcp ? tcpPingCancellable(pr) : measure(pr),
                    () -> pingCancel,
                    (pr, v) -> saveFreeResult(pr.id, v, tcp));
            boolean cancelled = pingCancel;
            flushFreeResults(true);
            freePingCache = null;
            pingBusy = false;
            pingCancel = false;
            handler.post(() -> {
                setScanning(false, "");
                if (!alive()) return;
                if (!cancelled) toast(getString(R.string.test_done));
                buildShell();
            });
        }).start();
    }

    java.util.Set<String> favoriteIds() {
        java.util.Set<String> out = new java.util.HashSet<>();
        for (String id : store.getStr("favoriteIds", "").split(",")) {
            if (!id.trim().isEmpty()) out.add(id.trim());
        }
        return out;
    }
    void toggleFavorite(Profile p) {
        java.util.Set<String> ids = favoriteIds();
        if (!ids.remove(p.id)) ids.add(p.id);
        store.setStr("favoriteIds", joinStr(",", ids));
    }

    /** One config row: name, orange type chip, ping chip, address. */
    LinearLayout configRow(Profile p) {
        LinearLayout c = card();
        // Owner: config card small and tidy, no empty space.
        // Two rows only: [avatar name ping star] / [badge address].
        c.setPadding(dp(10), dp(5), dp(10), dp(5));
        LinearLayout.LayoutParams clp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        clp.setMargins(0, dp(3), 0, dp(3));
        c.setLayoutParams(clp);
        boolean isSel = selected != null && p.id.equals(selected.id);
        if (isSel) selectedRow = c;
        c.setBackground(rounded(isSel ? P.surface2 : P.surface,
                isSel ? P.primary : P.border, 16));
        LinearLayout top = new LinearLayout(this);
        top.setOrientation(LinearLayout.HORIZONTAL);
        top.setGravity(Gravity.CENTER_VERTICAL);
        TextView avatar = tv(p.badge().substring(0, Math.min(2, p.badge().length()))
                .toUpperCase(java.util.Locale.ROOT), 11,
                darkMode ? Color.BLACK : Color.WHITE, true);
        avatar.setGravity(Gravity.CENTER);
        avatar.setBackground(rounded(P.amber, P.amber, 999));
        LinearLayout.LayoutParams avlp = new LinearLayout.LayoutParams(dp(30), dp(30));
        avlp.setMarginEnd(dp(8));
        avatar.setLayoutParams(avlp);
        top.addView(avatar);
        TextView name = tv(p.name, 13, P.text, true);
        name.setSingleLine(true);
        name.setEllipsize(android.text.TextUtils.TruncateAt.END);
        top.addView(name, new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        top.addView(lastPingChip(p));
        if (favCache == null) favCache = favoriteIds();
        boolean fav = favCache.contains(p.id);
        TextView star = tv(fav ? "★" : "☆", 18, fav ? P.amber : P.muted, true);
        star.setPadding(dp(6), dp(1), dp(1), dp(1));
        star.setContentDescription(getString(fav
                ? R.string.favorite_remove : R.string.favorite_add));
        star.setOnClickListener(v -> { toggleFavorite(p); buildShell(); });
        top.addView(star);
        if (isSel) {
            TextView check = tv("✓", 16, P.teal, true);
            check.setPadding(dp(4), 0, 0, 0);
            check.setContentDescription(getString(R.string.selected_station, p.name));
            top.addView(check);
        }
        c.addView(top);
        LinearLayout second = new LinearLayout(this);
        second.setOrientation(LinearLayout.HORIZONTAL);
        second.setGravity(Gravity.CENTER_VERTICAL);
        second.setPadding(dp(34), dp(1), 0, 0);
        second.addView(chip(p.badge(), P.amber,
                darkMode ? Color.BLACK : Color.WHITE));
        TextView addr = tv(p.address + ":" + p.port, 11, P.muted, false);
        addr.setSingleLine(true);
        addr.setEllipsize(android.text.TextUtils.TruncateAt.MIDDLE);
        addr.setTextDirection(View.TEXT_DIRECTION_LTR);
        addr.setGravity(Gravity.START);
        addr.setTypeface(Typeface.MONOSPACE);
        second.addView(addr, new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        c.addView(second);
        if (!p.isConnectable()) {
            TextView warn = tv(getString(R.string.unsupported_badge,
                    p.connectability()), 12, P.red, false);
            warn.setPadding(dp(38), dp(2), 0, 0);
            c.addView(warn);
        }
        if (p.isUnsafe()) {
            TextView warn = tv(getString(R.string.unsafe_badge,
                    joinStr(",", p.unsafeReasons())), 12, P.amber, false);
            warn.setPadding(dp(38), dp(2), 0, 0);
            c.addView(warn);
        }
        ripple(c, 16);
        pressFeedback(c);
        c.setOnClickListener(v -> {
            boolean wasSelected = selected != null
                    && selected.id.equals(p.id);
            selected = p; store.setSelectedId(p.id);
            IcyWidgetProvider.refreshAll(this);
            if (!wasSelected && Health.switchOnTap(
                    IcyVpnService.running, connecting
                            || IcyVpnService.statusCode
                                    == IcyVpnService.ST_CONNECTING,
                    IcyVpnService.activeId, p.id)) {
                // Owner: disconnect old, connect new right now.
                connecting = true;
                doConnect();
            }
            buildShell();
        });
        c.setOnLongClickListener(v -> { profileMenu(p); return true; });
        return c;
    }

    /** Subscription quota/expiry/announce card (real header data only;
     *  unknown fields are labelled, never invented). */
    LinearLayout subscriptionCard(Subscription sub) {
        LinearLayout c = card();
        c.setPadding(dp(12), dp(7), dp(12), dp(7));
        LinearLayout.LayoutParams sclp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        sclp.setMargins(0, dp(3), 0, dp(3));
        c.setLayoutParams(sclp);
        TextView subTitle = tv(sub.displayTitle(), 14, P.text, true);
        subTitle.setSingleLine(true);
        subTitle.setEllipsize(android.text.TextUtils.TruncateAt.END);
        c.addView(subTitle);
        int count = 0;
        for (Profile pr : profiles) if (sub.id.equals(pr.subscriptionId)) count++;
        c.addView(tv(getString(R.string.sub_stations_count, fmtNum(count)), 12, P.muted, false));
        if (sub.quotaPercent() >= 0) {
            c.addView(tv(getString(R.string.sub_quota_used,
                    fmtBytes(sub.usedBytes()), fmtBytes(sub.totalBytes),
                    fmtNum(sub.quotaPercent())), 12, sub.isQuotaLow() ? P.amber : P.teal, false));
            c.addView(tv(getString(R.string.sub_remaining,
                    fmtBytes(sub.remainingBytes())), 12, P.muted, false));
        }
        long nowSec = System.currentTimeMillis() / 1000;
        if (sub.expireAtSec > 0 && sub.isExpired(nowSec)) {
            c.addView(tv(getString(R.string.sub_expired,
                    fmtDate(sub.expireAtSec * 1000)), 12, P.red, false));
        } else if (sub.expireAtSec > 0) {
            c.addView(tv(getString(R.string.sub_expires,
                    fmtDate(sub.expireAtSec * 1000), fmtNum((int) sub.daysLeft(nowSec))),
                    12, sub.isExpiringSoon(nowSec) ? P.amber : P.muted, false));
        }
        if (!sub.quotaPeriod.isEmpty())
            c.addView(tv(getString(R.string.sub_quota_period, sub.quotaPeriod),
                    12, P.muted, false));
        if (sub.deviceLimit > 0)
            c.addView(tv(getString(R.string.sub_device_limit, fmtNum(sub.deviceLimit)),
                    12, P.muted, false));
        if (!sub.announce.isEmpty())
            c.addView(collapsibleText(tv(getString(R.string.sub_announce,
                    sub.announce), 12, P.primaryLight, false)));
        if (!sub.supportUrl.isEmpty()) {
            String portal = providerUrl(sub.supportUrl);
            if (!portal.isEmpty()) {
                Button support = compactBtn(btn(getString(R.string.sub_support_open),
                        P.surface2, P.primaryLight), 13);
                support.setOnClickListener(v -> confirmOpenProvider(portal));
                c.addView(support);
            } else {
                c.addView(tv(getString(R.string.sub_support_invalid),
                        12, P.amber, false));
            }
        }
        if (!sub.lastError.isEmpty())
            c.addView(tv(sub.lastError, 12, P.red, false));

        LinearLayout autoRow = new LinearLayout(this);
        autoRow.setOrientation(LinearLayout.HORIZONTAL);
        autoRow.setGravity(Gravity.CENTER_VERTICAL);
        TextView autoLabel = tv(getString(R.string.sub_auto_update), 12, P.text, false);
        autoRow.addView(autoLabel, new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        Switch autoSw = new Switch(this);
        autoSw.setChecked(sub.autoUpdate);
        autoSw.setOnCheckedChangeListener((b, checked) -> {
            sub.autoUpdate = checked;
            store.upsertSubscription(sub);
            SubscriptionFetcher.scheduleAll(this);
        });
        autoRow.addView(autoSw);
        c.addView(autoRow);

        LinearLayout btnRow = new LinearLayout(this);
        btnRow.setOrientation(LinearLayout.HORIZONTAL);
        Button refresh = compactBtn(btn(getString(R.string.sub_refresh),
                P.surface2, P.primaryLight), 13);
        refresh.setOnClickListener(v -> fetchSubscription(sub.url));
        LinearLayout.LayoutParams rlp = new LinearLayout.LayoutParams(
                0, dp(36), 1f);
        rlp.setMargins(dp(3), dp(3), dp(3), dp(1));
        refresh.setLayoutParams(rlp);
        btnRow.addView(refresh);
        Button pingSub = compactBtn(btn(getString(R.string.sub_ping),
                P.surface2, P.teal), 13);
        pingSub.setOnClickListener(v -> testTcpingSubscription(sub));
        LinearLayout.LayoutParams plp = new LinearLayout.LayoutParams(
                0, dp(36), 1f);
        plp.setMargins(dp(3), dp(3), dp(3), dp(1));
        pingSub.setLayoutParams(plp);
        btnRow.addView(pingSub);
        Button editSub = compactBtn(btn(getString(R.string.sub_edit),
                P.surface2, P.primaryLight), 13);
        editSub.setOnClickListener(v -> promptEditSubscription(sub));
        LinearLayout.LayoutParams elp = new LinearLayout.LayoutParams(
                0, dp(36), 1f);
        elp.setMargins(dp(3), dp(3), dp(3), dp(1));
        editSub.setLayoutParams(elp);
        btnRow.addView(editSub);
        // Share subscription (owner): explicit tap only — copy
        // link (sensitive clipboard) or show its real QR.
        Button shareSub = compactBtn(btn(getString(R.string.sub_share),
                P.surface2, P.primaryLight), 13);
        shareSub.setOnClickListener(v -> {
            String[] opts = {getString(R.string.share_link),
                    getString(R.string.share_qr)};
            optionSheet(getString(R.string.sub_share), opts, -1,
                    pick -> {
                        if (pick == 0) copy(sub.url);
                        else shareQrContent(sub.url);
                    });
        });
        LinearLayout.LayoutParams slp2 = new LinearLayout.LayoutParams(
                0, dp(36), 1f);
        slp2.setMargins(dp(3), dp(3), dp(3), dp(1));
        shareSub.setLayoutParams(slp2);
        btnRow.addView(shareSub);
        Button delete = compactBtn(btn(getString(R.string.sub_delete),
                P.surface2, P.red), 13);
        // Respect deleteConfirm like profile delete (audit
        // v2.54); the confirm text still shows name + count.
        Runnable doDeleteSub = () -> {
            // One atomic update on fresh data (audit v2.40): the
            // old two saves on a stale snapshot could orphan the
            // subscription's profiles or lose a background merge.
            // The selected profile is kept, detached as manual so
            // it no longer points at a deleted subscription.
            final String selId = store.getSelectedId();
            boolean delOk = store.updateData(d -> {
                d.subscriptions.removeIf(x -> x.id.equals(sub.id));
                d.profiles.removeIf(pr -> sub.id.equals(pr.subscriptionId)
                        && !pr.id.equals(selId));
                for (Profile pr : d.profiles) {
                    if (pr.id.equals(selId)
                            && sub.id.equals(pr.subscriptionId)) {
                        pr.manual = true;
                        pr.subscriptionId = "";
                        pr.subscription = "";
                    }
                }
                return true;
            });
            if (!delOk) { toastSaveFailed(); return; }
            SubscriptionFetcher.cancel(this, sub);
            profiles = store.loadProfiles();
            // Prune dangling favorite/chain refs (audit v2.53).
            {
                java.util.Set<String> aliveIds =
                        new java.util.HashSet<>();
                for (Profile pr : profiles) aliveIds.add(pr.id);
                java.util.Set<String> favs = favoriteIds();
                if (favs.retainAll(aliveIds))
                    store.setStr("favoriteIds", joinStr(",", favs));
                String chain = store.getStr("chainProfileId", "");
                if (!chain.isEmpty() && !aliveIds.contains(chain))
                    store.setStr("chainProfileId", "");
            }
            selected = null;
            for (Profile pr : profiles) {
                if (pr.id.equals(selId)) selected = pr;
            }
            if (selected == null) {
                selected = profiles.isEmpty() ? null : profiles.get(0);
                store.setSelectedId(selected == null ? "" : selected.id);
            }
            toast(getString(R.string.sub_deleted));
            buildShell();
        };
        delete.setOnClickListener(v -> {
            if (store.getBool("deleteConfirm", true)) {
                confirmSheet(getString(R.string.sub_delete),
                        getString(R.string.sub_delete_confirm,
                                sub.displayTitle(),
                                fmtNum(countSubProfiles(sub.id))),
                        getString(R.string.sub_delete), doDeleteSub);
            } else {
                doDeleteSub.run();
            }
        });
        LinearLayout.LayoutParams dlp = new LinearLayout.LayoutParams(
                0, dp(36), 1f);
        dlp.setMargins(dp(3), dp(3), dp(3), dp(1));
        delete.setLayoutParams(dlp);
        btnRow.addView(delete);
        c.addView(btnRow);
        return c;
    }

    int countSubProfiles(String subId) {
        int n = 0;
        for (Profile pr : profiles)
            if (subId != null && subId.equals(pr.subscriptionId)) n++;
        return n;
    }

    /**
     * Normalizes a provider support URL, or "" when it must not be
     * offered. Only https with a real host is accepted; embedded
     * credentials, other schemes and whitespace/control characters are
     * rejected. The fragment is dropped.
     */
    static String providerUrl(String raw) {
        if (raw == null) return "";
        String t = raw.trim();
        if (t.isEmpty() || t.length() > 2048) return "";
        for (int i = 0; i < t.length(); i++) {
            char ch = t.charAt(i);
            if (ch <= ' ' || ch == 0x7f) return "";
        }
        try {
            java.net.URI uri = new java.net.URI(t);
            if (!"https".equalsIgnoreCase(uri.getScheme())) return "";
            if (uri.getUserInfo() != null) return "";
            String host = uri.getHost();
            if (host == null || host.isEmpty()) return "";
            int port = uri.getPort();
            if (port == 0 || port > 65535) return "";
            StringBuilder out = new StringBuilder("https://");
            String h = host.toLowerCase(java.util.Locale.ROOT);
            if (h.startsWith("[") && h.endsWith("]")) out.append(h);
            else if (h.contains(":")) out.append('[').append(h).append(']');
            else out.append(h);
            if (port > 0 && port != 443) out.append(':').append(port);
            String path = uri.getRawPath();
            if (path != null && !path.isEmpty()) out.append(path);
            String query = uri.getRawQuery();
            if (query != null && !query.isEmpty()) out.append('?').append(query);
            return out.toString();
        } catch (Exception e) {
            return "";
        }
    }

    /** Host shown to the user before opening a provider URL, or "". */
    static String providerHost(String raw) {
        String url = providerUrl(raw);
        if (url.isEmpty()) return "";
        try {
            String host = new java.net.URI(url).getHost();
            return host == null ? "" : host;
        } catch (Exception e) {
            return "";
        }
    }

    void profileMenu(Profile p) {
        if ("aether".equals(p.protocol)) {
            optionSheet(p.name, new String[]{getString(R.string.aether_edit),
                    getString(R.string.test_tcp_one),
                    getString(R.string.test_real_one),
                    getString(favoriteIds().contains(p.id)
                            ? R.string.favorite_remove : R.string.favorite_add),
                    getString(R.string.copy_config_link),
                    getString(R.string.share_qr),
                    getString(R.string.share_link),
                    getString(R.string.share_json),
                    getString(R.string.delete)},
                    -1, w -> {
                        if (w == 0) showAetherEditor(p);
                        else if (w == 1) testTcping(p);
                        else if (w == 2) testRealDelay(p);
                        else if (w == 3) { toggleFavorite(p); buildShell(); }
                        else if (w == 4) copy(shareLink(p));
                        else if (w == 5) shareQr(p);
                        else if (w == 6) copy(shareLink(p));
                        else if (w == 7) copy(StoreData.profileJson(p));
                        else deleteProfile(p);
                    });
            return;
        }
        optionSheet(p.name, new String[]{getString(R.string.profile_edit),
                getString(R.string.test_tcp_one),
                getString(R.string.test_real_one),
                getString(favoriteIds().contains(p.id)
                        ? R.string.favorite_remove : R.string.favorite_add),
                getString(R.string.copy_config_link),
                getString(R.string.copy_details),
                getString(R.string.profile_rename),
                getString(R.string.share_qr),
                getString(R.string.share_link),
                getString(R.string.share_json),
                getString(R.string.delete)}, -1, w -> {
            if (w == 0) {
                showManualEditor(p.protocol, p);
            } else if (w == 1) {
                testTcping(p);
            } else if (w == 2) {
                testRealDelay(p);
            } else if (w == 3) {
                toggleFavorite(p); buildShell();
            } else if (w == 4) {
                copy(shareLink(p));
            } else if (w == 5) {
                copy(p.name + "\n" + p.badge() + "\n" + p.address + ":" + p.port
                        + "\n" + getString(R.string.ping_label,
                                pingText(p.pingMs)));
            } else if (w == 6) {
                promptText(R.string.profile_rename, R.string.profile_rename_hint, p.name, false, v -> {
                    String clean = Profile.sanitizeName(v);
                    if (!clean.isEmpty()) {
                        // Id-based rename on fresh data: a background
                        // merge since this list loaded is not lost,
                        // and the rename survives subscription
                        // refresh (audit v2.40).
                        store.updateData(d -> {
                            for (Profile x : d.profiles) {
                                if (x.id.equals(p.id)) {
                                    x.name = clean;
                                    x.params.put("userName", "1");
                                }
                            }
                            return true;
                        });
                        p.name = clean;
                        profiles = store.loadProfiles();
                        buildShell();
                    }
                });
            } else if (w == 7) {
                shareQr(p);
            } else if (w == 8) {
                copy(shareLink(p));
            } else if (w == 9) {
                copy(StoreData.profileJson(p));
            } else {
                deleteProfile(p);
            }
        });
    }

    void deleteProfile(Profile p) {
        if (store.getBool("deleteConfirm", true)) {
            confirmSheet(getString(R.string.delete), p.name,
                    getString(R.string.delete), () -> doDeleteProfile(p));
            return;
        }
        doDeleteProfile(p);
    }

    void doDeleteProfile(Profile p) {
        // ID-based delete on fresh data: a background refresh
        // merged since this list loaded is not overwritten
        // (audit v2.38 load-to-save race).
        store.updateData(d -> {
            d.profiles.removeIf(x -> x.id.equals(p.id));
            return true;
        });
        profiles = store.loadProfiles();
        if (selected != null && selected.id.equals(p.id)) {
            selected = profiles.isEmpty() ? null : profiles.get(0);
            store.setSelectedId(selected == null ? "" : selected.id);
        }
        buildShell();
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
    private LinearLayout aeSection(LinearLayout box, int label) {
        // Container so callers can hide an orphan header when
        // every field under it is gone (audit v2.54).
        LinearLayout wrap = new LinearLayout(this);
        wrap.setOrientation(LinearLayout.VERTICAL);
        TextView head = tv(getString(label), 18, P.primaryLight, true);
        head.setSingleLine(true);
        head.setEllipsize(android.text.TextUtils.TruncateAt.END);
        head.setPadding(0, dp(18), 0, dp(2));
        wrap.addView(head);
        View line = new View(this);
        line.setBackgroundColor(P.border);
        LinearLayout.LayoutParams llp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(1));
        llp.setMargins(0, 0, 0, dp(4));
        line.setLayoutParams(llp);
        wrap.addView(line);
        box.addView(wrap);
        return wrap;
    }

    /** Vertical subgroup container inside the Aether form. */
    private LinearLayout aeGroup(LinearLayout box) {
        LinearLayout g = new LinearLayout(this);
        g.setOrientation(LinearLayout.VERTICAL);
        box.addView(g);
        return g;
    }

    /**
     * Collapsible subsection: header row toggles the content,
     * closed by default unless open=true. Values inside are kept
     * whether shown or hidden.
     */
    private LinearLayout aeCollapsible(LinearLayout box, String label,
                                       boolean open) {
        Button head = compactBtn(btn(label + (open ? "  \u2303" : "  \u2304"),
                P.surface2, P.primaryLight), 14);
        head.setGravity(Gravity.START | Gravity.CENTER_VERTICAL);
        box.addView(head);
        LinearLayout content = aeGroup(box);
        content.setVisibility(open ? View.VISIBLE : View.GONE);
        head.setOnClickListener(v -> {
            boolean show = content.getVisibility() != View.VISIBLE;
            content.setVisibility(show ? View.VISIBLE : View.GONE);
            head.setText(label + (show ? "  \u2303" : "  \u2304"));
        });
        return content;
    }

    private EditText aeInput(LinearLayout box, int label, int desc, String value,
                             boolean ltr) {
        box.addView(fieldLabel(getString(label)));
        if (desc == R.string.ae_sni_desc) {
            box.addView(tv(getString(desc), 12, P.muted, false));
        }
        EditText e = styledInput(new EditText(this));
        e.setText(value == null ? "" : value);
        if (ltr) e.setTextDirection(View.TEXT_DIRECTION_LTR);
        box.addView(e);
        return e;
    }

    /**
     * SNI field with selectable presets + manual entry. Picking a
     * preset writes it into the same editable field, so save/apply
     * and round-trip use exactly what is shown.
     */
    private EditText aeSniInput(LinearLayout box, int label, int desc,
                                String value, String[] presets) {
        box.addView(fieldLabel(getString(label)));
        if (desc == R.string.ae_sni_desc
                || desc == R.string.ae_decoy_sni_desc) {
            box.addView(tv(getString(desc), 12, P.muted, false));
        }
        // One merged control: the editable value and its preset
        // picker live in the same row/subsection, not two boxes.
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        EditText e = styledInput(new EditText(this));
        e.setText(value == null ? "" : value);
        e.setTextDirection(View.TEXT_DIRECTION_LTR);
        e.setHint(presets.length > 0 ? presets[0] : "");
        row.addView(e, new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        String[] labels = new String[presets.length + 1];
        System.arraycopy(presets, 0, labels, 0, presets.length);
        labels[presets.length] = getString(R.string.ae_sni_manual);
        Button pick = compactBtn(btn("\u2304", P.surface2,
                P.primaryLight), 16);
        pick.setContentDescription(getString(R.string.ae_sni_presets));
        pick.setOnClickListener(v -> optionSheet(
                getString(label), labels, -1, chosen -> {
                    if (chosen < presets.length) {
                        e.setText(presets[chosen]);
                        e.setSelection(e.getText().length());
                    } else {
                        e.requestFocus();
                        e.setSelection(e.getText().length());
                    }
                }));
        LinearLayout.LayoutParams plp = new LinearLayout.LayoutParams(
                dp(52), LinearLayout.LayoutParams.WRAP_CONTENT);
        plp.setMarginStart(dp(6));
        pick.setLayoutParams(plp);
        row.addView(pick);
        box.addView(row);
        return e;
    }

    /** Clear, actionable editor error text (never a bare code). */
    private String aeErrorText(java.util.List<String> errors) {
        java.util.List<String> msgs = new ArrayList<>();
        for (String code : errors) {
            if (code.equals("decoy-sni")) {
                msgs.add(getString(R.string.ae_err_decoy_sni));
            } else if (code.equals("dialmode")
                    || code.equals("dialmode-incomplete")) {
                msgs.add(getString(R.string.ae_err_dialmode));
            } else if (code.equals("sni")) {
                msgs.add(getString(R.string.ae_err_sni));
            } else if (code.equals("api-sni")) {
                msgs.add(getString(R.string.ae_err_api_sni));
            } else if (code.equals("psiphon-cdn-sni")) {
                msgs.add(getString(R.string.ae_err_cdn_sni));
            } else if (code.equals("dialmode-fragment")) {
                msgs.add(getString(R.string.ae_err_fragment_dialmode));
            } else if (code.startsWith("handshake-")) {
                msgs.add(getString(R.string.ae_err_handshake));
            } else if (code.equals("nat64")) {
                msgs.add(getString(R.string.ae_err_nat64));
            } else if (code.contains("hop")) {
                msgs.add(getString(R.string.ae_err_hop));
            } else if (code.startsWith("warp-")) {
                msgs.add(getString(R.string.ae_err_warp_key));
            } else if (code.equals("psiphon-bundled-off-unsupported")) {
                msgs.add(getString(R.string.ae_err_bundled));
            } else {
                msgs.add(getString(R.string.ae_err_generic)
                        + " (" + code + ")");
            }
        }
        return joinStr("\n", msgs);
    }

    private Button aeChooser(LinearLayout box, int label, int desc,
                             String[] values, String[] labels, int[] idx) {
        return aeChooser(box, label, desc, values, labels, idx, null);
    }

    private Button aeChooser(LinearLayout box, int label, int desc,
                             String[] values, String[] labels, int[] idx,
                             Runnable onPick) {
        box.addView(fieldLabel(getString(label)));
        if (desc == R.string.ae_opener_desc) {
            box.addView(tv(getString(desc), 12, P.muted, false));
        }
        Button b = compactBtn(btn(labels[idx[0]] + "  ⌄",
                P.surface2, P.primaryLight), 14);
        b.setGravity(Gravity.CENTER);
        b.setOnClickListener(v -> optionSheet(getString(label), labels, idx[0],
                pick -> {
                    idx[0] = pick;
                    b.setText(labels[idx[0]] + "  ⌄");
                    if (onPick != null) onPick.run();
                }));
        box.addView(b);
        return b;
    }

    private Switch aeSwitch(LinearLayout box, int label, int desc, boolean on) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setBackground(rounded(P.surface2, P.border, 14));
        row.setPadding(dp(14), dp(8), dp(14), dp(8));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, dp(10), 0, dp(4));
        row.setLayoutParams(lp);
        LinearLayout texts = new LinearLayout(this);
        texts.setOrientation(LinearLayout.VERTICAL);
        texts.addView(tv(getString(label), 15, P.text, true));
        if (desc == R.string.ae_ech_desc
                || desc == R.string.ae_handshake_psiphon_desc) {
            texts.addView(tv(getString(desc), 12, P.muted, false));
        }
        row.addView(texts, new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        Switch sw = new Switch(this);
        sw.setChecked(on);
        tintSwitch(sw);
        row.addView(sw);
        ripple(row, 14);
        row.setOnClickListener(v -> sw.setChecked(!sw.isChecked()));
        box.addView(row);
        return sw;
    }

    /** Country chooser: first entry (Any/Off) + country list, localized. */
    private String[] aeCountry(LinearLayout box, int label, String current) {
        return aeCountry(box, label, current, R.string.country_auto, null);
    }

    private String[] aeCountry(LinearLayout box, int label, String current,
                               int firstLabel,
                               java.util.function.Consumer<String> onPick) {
        // Owner country list only (Off/Any first + 28 countries).
        String[] iso = AetherEditor.COUNTRIES.clone();
        String[] codes = new String[iso.length + 1];
        codes[0] = "";
        System.arraycopy(iso, 0, codes, 1, iso.length);
        java.util.Locale loc = new java.util.Locale(L10n.effective(this));
        String[] labels = new String[codes.length];
        labels[0] = getString(firstLabel);
        int idx = 0;
        for (int i = 1; i < codes.length; i++) {
            labels[i] = new java.util.Locale("", codes[i])
                    .getDisplayCountry(loc) + " (" + codes[i] + ")";
            if (codes[i].equalsIgnoreCase(current)) idx = i;
        }
        String[] holder = {codes[idx]};
        int[] sel = {idx};
        box.addView(fieldLabel(getString(label)));
        Button b = compactBtn(btn(labels[idx] + "  ⌄",
                P.surface2, P.primaryLight), 14);
        b.setOnClickListener(v -> optionSheet(getString(label), labels, sel[0],
                pick -> {
                    sel[0] = pick;
                    holder[0] = codes[pick];
                    b.setText(labels[pick] + "  ⌄");
                    if (onPick != null) onPick.accept(codes[pick]);
                }));
        box.addView(b);
        return holder;
    }

    private static int aeIdx(String[] values, String v) {
        for (int i = 0; i < values.length; i++) if (values[i].equals(v)) return i;
        return 0;
    }

    void showAetherEditor(Profile existing) {
        AetherEditor.Fields f = existing != null
                ? AetherEditor.fromProfile(existing) : new AetherEditor.Fields();
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        // Bottom padding so the form end is reachable in the sheet scroll.
        box.setPadding(dp(14), dp(2), dp(14), dp(12)); // editor tidy

        // Get new WARP keys at the very top (PattNG order).
        Button warpKeys = compactBtn(btn(getString(R.string.ae_get_warp_keys),
                P.primary, P.onPrimary), 14);
        box.addView(warpKeys);
        Runnable[] updateVis = {null};

        EditText remarks = aeInput(box, R.string.ae_remarks, R.string.ae_remarks_desc, f.remarks, false);
        int[] proto = {aeIdx(AetherEditor.PROTOCOLS, f.protocol)};
        String[] protoLabels = {"MASQUE", "WireGuard", "WireGuard over MASQUE (gool)",
                "MASQUE-in-MASQUE (mim)", "WARP-in-WARP"};
        Button protoBtn = aeChooser(box, R.string.ae_protocol, R.string.ae_protocol_desc,
                AetherEditor.PROTOCOLS, protoLabels, proto,
                () -> { if (updateVis[0] != null) updateVis[0].run(); });
        // MASQUE-only groups, shown/hidden live per protocol+transport.
        LinearLayout gTransport = aeGroup(box);
        int[] transport = {aeIdx(AetherEditor.TRANSPORTS, f.transport)};
        Button transportBtn = aeChooser(gTransport, R.string.ae_transport, R.string.ae_transport_desc,
                AetherEditor.TRANSPORTS, new String[]{"HTTP/3", "HTTP/2"}, transport,
                () -> { if (updateVis[0] != null) updateVis[0].run(); });
        LinearLayout gSni = aeGroup(box); gSni.setVisibility(View.GONE);
        EditText sni = new EditText(this); sni.setText("auto");
        LinearLayout gEch = aeGroup(box);
        // ECH only in WARP-keys section (PattNG), not config.
        Switch ech = aeSwitch(gEch, R.string.ae_ech, R.string.ae_ech_desc, false);
        LinearLayout gFragment = aeGroup(box);
        Switch fragment = aeSwitch(gFragment, R.string.ae_fragment, R.string.ae_fragment_desc, f.fragment);
        int[] scan = {aeIdx(AetherEditor.SCAN_MODES, f.scan)};
        aeChooser(box, R.string.ae_scan, R.string.ae_scan_desc,
                AetherEditor.SCAN_MODES,
                new String[]{"Off", "Turbo", "Balanced", "Thorough", "Verified", "Ironclad"}, scan);
        int[] obf = {0}; // obfuscation deleted (PattNG-only)
        LinearLayout gFp = aeGroup(box);
        int[] fp = {aeIdx(AetherEditor.FINGERPRINTS, f.fingerprint)};
        aeChooser(gFp, R.string.ae_fingerprint, R.string.ae_fingerprint_desc,
                AetherEditor.FINGERPRINTS,
                new String[]{"Chrome", "Chrome120", "Firefox", "Semi-Python",
                        "Go", "Chrome shuffle", "Firefox shuffle", "Safari",
                        "Edge", "Random", "Unsafe", "None"}, fp);
        LinearLayout gOpener = aeGroup(box);
        int[] opener = {aeIdx(AetherEditor.OPENERS, f.opener)};
        aeChooser(gOpener, R.string.ae_opener, R.string.ae_opener_desc,
                AetherEditor.OPENERS,
                new String[]{"Automatic", "STUN", "QUIC v2", "Off"}, opener);
        // One handshake section only (in Psiphon group below).

        // Exit node (screenshot): freedom is the default, or a
        // usable user config as the exit hop. A stored id that no
        // longer resolves stays visible so it can be changed.
        aeSection(box, R.string.ae_section_exit);
        String[] exitValueArr = {"freedom"};
        int[] exitIdx = {0};
        EditText exitFm = aeInput(box, R.string.ae_exit_finalmask, R.string.ae_exit_finalmask_desc, f.exitFinalMask, true);
        String fmCurrent = AetherEditor.finalMaskPresetOf(f.exitFinalMask);
        boolean fmCustom = fmCurrent.equals("custom");
        String[] fmLabels = fmCustom
                ? new String[]{"default", "tlshello-0-len", "tlshello",
                        "udp-noise", "merge", "empty", "custom"}
                : AetherEditor.FINALMASK_PRESETS;
        String[] fmValues = fmCustom
                ? new String[]{"default", "tlshello-0-len", "tlshello",
                        "udp-noise", "merge", "empty", "custom"}
                : AetherEditor.FINALMASK_PRESETS;
        int[] fmPreset = {aeIdx(fmValues, fmCurrent)};
        Button fmBtn = aeChooser(box, R.string.ae_finalmask_preset, 0,
                fmValues, fmLabels, fmPreset);
        fmBtn.setOnClickListener(v -> optionSheet(
                getString(R.string.ae_finalmask_preset),
                AetherEditor.FINALMASK_PRESETS,
                Math.min(fmPreset[0],
                        AetherEditor.FINALMASK_PRESETS.length - 1),
                pick -> {
                    fmPreset[0] = pick;
                    fmBtn.setText(AetherEditor.FINALMASK_PRESETS[pick] + "  ⌄");
                    exitFm.setText(AetherEditor.finalMaskPresetJson(
                            AetherEditor.FINALMASK_PRESETS[pick]));
                }));
        EditText decoySni = new EditText(this);
        EditText exitDm = aeInput(box, R.string.ae_exit_dialmode, R.string.ae_exit_dialmode_desc, f.dialMode, true);
        int[] dmPreset = {aeIdx(AetherEditor.DIALMODE_PRESETS,
                f.dialMode.trim().isEmpty() ? "default" : f.dialMode.trim())};
        Button dmBtn = aeChooser(box, R.string.ae_dialmode_preset, 0,
                AetherEditor.DIALMODE_PRESETS,
                new String[]{"default", "oob.0", "oob.0,0", "ttl.10",
                        "Decoy222"}, dmPreset);
        dmBtn.setOnClickListener(v -> optionSheet(
                getString(R.string.ae_dialmode_preset),
                new String[]{"default", "oob.0", "oob.0,0", "ttl.10",
                        "Decoy222"}, dmPreset[0], pick -> {
                    dmPreset[0] = pick;
                    dmBtn.setText(AetherEditor.DIALMODE_PRESETS[pick] + "  ⌄");
                    if (pick == 0) {
                        exitDm.setText("");
                    } else if (AetherEditor.DIALMODE_PRESETS[pick]
                            .equals("Decoy222")) {
                        // Fill a valid decoy automatically: never
                        // dead-end on save with an empty Decoy SNI.
                        String decoy = decoySni.getText().toString().trim();
                        if (decoy.isEmpty()) {
                            decoy = AetherEditor.DEFAULT_DECOY_SNI;
                            decoySni.setText(decoy);
                        }
                        exitDm.setText("Decoy222.auto." + decoy);
                    } else {
                        exitDm.setText(AetherEditor.DIALMODE_PRESETS[pick]);
                    }
                }));

        // Psiphon: visible section (PattNG), never buried in Other.
        aeSection(box, R.string.ae_psiphon);
        Switch psiOn = aeSwitch(box, R.string.ae_psiphon_enable,
                R.string.ae_psiphon_desc, !"off".equals(f.psiphon));
        int[] psi = {aeIdx(AetherEditor.SHAPES, f.psiphon)};
        String[] shapeLabels = {getString(R.string.shape_off),
                getString(R.string.shape_warp_psiphon),
                getString(R.string.shape_psiphon_warp),
                getString(R.string.shape_psiphon_only)};
        Button psiShapeBtn = aeChooser(box, R.string.ae_psiphon,
                R.string.ae_psiphon_desc, AetherEditor.SHAPES, shapeLabels, psi,
                () -> {
                    // Reverse runs MASQUE over HTTP/2: show that
                    // visibly instead of a stale HTTP/3 (v2.47).
                    if ("reverse".equals(AetherEditor.SHAPES[psi[0]])) {
                        transport[0] = 1;
                        transportBtn.setText("HTTP/2  \u2304");
                    }
                    if (updateVis[0] != null) updateVis[0].run();
                });
        psiOn.setOnCheckedChangeListener((b, checked) -> {
            if (checked && psi[0] == 0) {
                psi[0] = 1;
                psiShapeBtn.setText(shapeLabels[1] + "  ⌄");
            } else if (!checked) {
                psi[0] = 0;
                psiShapeBtn.setText(shapeLabels[0] + "  ⌄");
            }
            psiShapeBtn.setAlpha(checked ? 1f : 0.45f);
            psiShapeBtn.setEnabled(checked);
            if (updateVis[0] != null) updateVis[0].run();
        });
        psiShapeBtn.setAlpha(psiOn.isChecked() ? 1f : 0.45f);
        psiShapeBtn.setEnabled(psiOn.isChecked());
        // Psiphon exit country: its own control, independent of the
        // handshake switch/country below.
        LinearLayout gPsiRegion = aeGroup(box);
        String[] psiphonRegion = aeCountry(gPsiRegion,
                R.string.ae_psiphon_region, f.psiphonRegion,
                R.string.country_any, null);
        // Handshake through Psiphon: separate subsection with its own
        // switch and country. It works with Psiphon off (handshake
        // US + Psiphon off), with Psiphon on, or off while Psiphon
        // is on; none of the three touches the others.
        LinearLayout gHandshake = aeGroup(box);
        Switch hsPsi = aeSwitch(gHandshake, R.string.ae_handshake_psiphon,
                R.string.ae_handshake_psiphon_desc, f.handshakePsiphon);
        LinearLayout gHsCountry = aeGroup(gHandshake);
        String[] handshakeRegion = aeCountry(gHsCountry,
                R.string.ae_handshake_region, f.handshakeRegion,
                R.string.country_any, null);
        // Country only when handshake switch is on (owner).
        gHsCountry.setVisibility(f.handshakePsiphon
                ? View.VISIBLE : View.GONE);
        LinearLayout gPsiDetails = aeGroup(box);
        int[] psiMode = {aeIdx(AetherEditor.PSIPHON_MODES, f.psiphonMode)};
        aeChooser(gPsiDetails, R.string.ae_psiphon_mode, 0, AetherEditor.PSIPHON_MODES,
                new String[]{"Automatic", "CDN fronting only", "Direct only"},
                psiMode);
        int[] tacticsMode = {0};
        EditText psiTactics = aeInput(gPsiDetails, R.string.ae_psiphon_tactics, 0,
                f.psiphonTactics, true);
        EditText psiCdnIps = aeInput(gPsiDetails, R.string.ae_psiphon_cdn_ips, 0,
                f.psiphonCdnIps, true);
        EditText psiCdnSni = aeSniInput(gPsiDetails, R.string.ae_psiphon_cdn_sni, 0,
                f.psiphonCdnSni, AetherEditor.CDN_SNI_PRESETS);
        // CDN edge lists: collapsible, one toggle per official set.
        LinearLayout cdnBox = aeCollapsible(gPsiDetails,
                getString(R.string.ae_psiphon_cdn_sets), false);
        String[] cdnLabels = {"Cloudflare", "Fastly", "CloudFront",
                "Akamai", "Bunny", "Vercel", "GitHub", "Curated", "Legacy"};
        java.util.Set<String> cdnOn = new java.util.HashSet<>();
        for (String part : f.psiphonCdnSets.split("[,\\s]+")) {
            if (!part.isEmpty()) cdnOn.add(part.trim().toLowerCase(
                    java.util.Locale.ROOT));
        }
        Switch[] cdnSwitches = new Switch[AetherEditor.CDN_SETS.length];
        for (int i = 0; i < AetherEditor.CDN_SETS.length; i++) {
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(Gravity.CENTER_VERTICAL);
            row.setPadding(dp(14), dp(4), dp(14), dp(4));
            TextView lab = tv(cdnLabels[i] + " (" + AetherEditor.CDN_SETS[i]
                    + ")", 14, P.text, false);
            lab.setSingleLine(true);
            lab.setEllipsize(android.text.TextUtils.TruncateAt.END);
            row.addView(lab, new LinearLayout.LayoutParams(
                    0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
            Switch sw = new Switch(this);
            sw.setChecked(cdnOn.contains(AetherEditor.CDN_SETS[i]));
            tintSwitch(sw);
            cdnSwitches[i] = sw;
            row.addView(sw);
            row.setOnClickListener(v -> sw.setChecked(!sw.isChecked()));
            cdnBox.addView(row);
        }
        // No dead switch (audit v2.58): bundled list is the
        // only supported source; show it as fixed text.
        Switch psiBundled = new Switch(this);
        psiBundled.setChecked(true);
        psiBundled.setEnabled(false);
        Button clearPsi = compactBtn(btn(getString(R.string.ae_clear_psiphon),
                P.surface2, P.teal), 14);
        gPsiDetails.addView(clearPsi);
        gPsiDetails.addView(tv(getString(R.string.ae_clear_psiphon_desc), 12, P.muted, false));
        clearPsi.setOnClickListener(v -> {
            if (serviceBusy()) {
                toast(getString(R.string.asset_busy_disconnect));
                return;
            }
            new Thread(() -> {
            deleteRecursive(new java.io.File(getFilesDir(), "aether/psiphon"));
            handler.post(() -> {
                if (alive()) toast(getString(R.string.ae_psiphon_cleared));
            });
            }).start();
        });

        // WARP keys + API: each in its own collapsible subsection,
        // closed by default; values preserved while hidden.
        aeSection(box, R.string.ae_section_keys);
        LinearLayout keysBox = aeCollapsible(box,
                getString(R.string.ae_keys_collapsible), false);
        EditText priv = aeInput(keysBox, R.string.ae_private_key, R.string.ae_keys_desc, f.privateKey, true);
        EditText pub = aeInput(keysBox, R.string.ae_public_key, R.string.ae_keys_desc, f.publicKey, true);
        LinearLayout apiAddrBox = aeCollapsible(box,
                getString(R.string.ae_api_address), false);
        EditText apiAddress = aeInput(apiAddrBox, R.string.ae_api_address, 0, f.apiAddress, true);
        apiAddress.setHint(getString(R.string.ae_api_default_hint,
                AetherEditor.API_HOST_DEFAULT + ":443"));
        LinearLayout apiSniBox = aeCollapsible(box,
                getString(R.string.ae_api_sni), false);
        EditText apiSni = aeSniInput(apiSniBox, R.string.ae_api_sni, 0, f.apiSni,
                AetherEditor.API_SNI_PRESETS);
        apiSni.setHint(getString(R.string.ae_api_default_hint,
                AetherEditor.API_HOST_DEFAULT));
        LinearLayout apiHostBox = aeCollapsible(box,
                getString(R.string.ae_api_host), false);
        EditText apiHost = aeInput(apiHostBox, R.string.ae_api_host, 0, f.apiHost, true);
        apiHost.setHint(getString(R.string.ae_api_default_hint,
                AetherEditor.API_HOST_DEFAULT));
        LinearLayout apiDomains = new LinearLayout(this);
        apiDomains.setOrientation(LinearLayout.HORIZONTAL);
        for (String domain : new String[]{AetherEditor.API_HOST_DEFAULT,
                AetherEditor.API_HOST_FALLBACK}) {
            Button db = compactBtn(btn(domain, P.surface2, P.primaryLight), 12);
            db.setOnClickListener(v -> {
                apiHost.setText(domain);
                apiSni.setText(domain);
            });
            LinearLayout.LayoutParams dlp = new LinearLayout.LayoutParams(
                    0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
            dlp.setMargins(dp(3), dp(2), dp(3), dp(2));
            db.setLayoutParams(dlp);
            apiDomains.addView(db);
        }
        apiHostBox.addView(apiDomains);

        aeSection(box, R.string.ae_section_network);
        LinearLayout gAddr = aeGroup(box);
        EditText address = aeInput(gAddr, R.string.ae_address, R.string.ae_address_desc, f.address, true);
        // Empty port = scan; show it empty, never as 0 or 443.
        EditText port = aeInput(gAddr, R.string.ae_port, R.string.ae_address_desc,
                f.port > 0 ? String.valueOf(f.port) : "", true);
        port.setInputType(InputType.TYPE_CLASS_NUMBER);
        LinearLayout gHops = aeGroup(box);
        EditText outerHop = aeInput(gHops, R.string.ae_outer_hop, 0,
                f.outerHop, true);
        EditText innerHop = aeInput(gHops, R.string.ae_inner_hop, 0,
                f.innerHop, true);
        LinearLayout gNat64 = aeGroup(box);
        EditText nat64 = aeSniInput(gNat64, R.string.ae_nat64,
                R.string.ae_nat64_desc, f.nat64,
                new String[]{"off", "NL", "GB", "FI", "US"});
        gNat64.addView(tv(getString(R.string.ae_nat64_desc), 12,
                P.muted, false));
        int[] ip = {aeIdx(AetherEditor.IP_VERSIONS, f.ipVersion)};
        Button ipBtn = aeChooser(box, R.string.ae_ip_version,
                R.string.ae_ip_version_desc,
                AetherEditor.IP_VERSIONS,
                new String[]{"IPv4+IPv6", "IPv4", "IPv6"}, ip);

        // Other settings: collapsible, closed by default.
        LinearLayout otherBox = aeCollapsible(box,
                getString(R.string.ae_other_settings), false);
        Switch dnsInside = new Switch(this);
        dnsInside.setChecked(true);
        int[] targetStrategy = {aeIdx(AetherEditor.TARGET_STRATEGIES,
                f.targetStrategy)};
        aeChooser(otherBox, R.string.ae_target_strategy, 0,
                AetherEditor.TARGET_STRATEGIES,
                new String[]{"Default", "ForceIPv4", "ForceIPv6",
                        "ForceIPv4v6", "ForceIPv6v4"}, targetStrategy);

        // Live field matrix: protocol/transport/psiphon/handshake
        // decide which groups exist on screen; hidden values are
        // kept but never applied (model + engine gate them too).
        int[] lastProto = {proto[0]};
        updateVis[0] = () -> {
            String pr = AetherEditor.PROTOCOLS[proto[0]];
            if (proto[0] != lastProto[0]) {
                // Owner: scanned address/port belongs to the old
                // protocol; clear it so the endpoint is re-scanned
                // for the newly chosen protocol.
                lastProto[0] = proto[0];
                address.setText("");
                port.setText("");
                outerHop.setText("");
                innerHop.setText("");
            }
            String tr = AetherEditor.TRANSPORTS[transport[0]];
            java.util.Set<String> vis = AetherEditor.visibleGroups(pr, tr,
                    psiOn.isChecked() ? AetherEditor.SHAPES[psi[0]] : "off",
                    hsPsi.isChecked());
            gTransport.setVisibility(vis.contains("transport")
                    ? View.VISIBLE : View.GONE);
            gSni.setVisibility(View.GONE);
            gEch.setVisibility(vis.contains("ech")
                    ? View.VISIBLE : View.GONE);
            gFragment.setVisibility(vis.contains("fragment")
                    ? View.VISIBLE : View.GONE);
            gFp.setVisibility(vis.contains("fingerprint")
                    ? View.VISIBLE : View.GONE);
            gOpener.setVisibility(vis.contains("opener")
                    ? View.VISIBLE : View.GONE);
            gHandshake.setVisibility(vis.contains("handshake")
                    ? View.VISIBLE : View.GONE);
            gPsiRegion.setVisibility(psiOn.isChecked()
                    ? View.VISIBLE : View.GONE);
            gPsiDetails.setVisibility(vis.contains("psiphonDetails")
                    ? View.VISIBLE : View.GONE);
            gAddr.setVisibility(vis.contains("addressPort")
                    ? View.VISIBLE : View.GONE);
            gHops.setVisibility(vis.contains("hops")
                    ? View.VISIBLE : View.GONE);
            gNat64.setVisibility(vis.contains("nat64")
                    ? View.VISIBLE : View.GONE);
        };
        hsPsi.setOnCheckedChangeListener((b, checked) -> {
            gHsCountry.setVisibility(checked ? View.VISIBLE : View.GONE);
            if (updateVis[0] != null) updateVis[0].run();
        });
        updateVis[0].run();

        java.util.function.Supplier<AetherEditor.Fields>[] collectRef =
                new java.util.function.Supplier[1];
        Button scanBtn = compactBtn(btn(getString(R.string.ae_scan_endpoint),
                P.surface2, P.teal), 14);
        box.addView(scanBtn);
        // Round-by-round endpoint scan with a real cancel: the same
        // button becomes Cancel while the scan is really running
        // (animated dots/alpha only then, static under reduced
        // motion), and rounds keep starting fresh until the engine
        // really connects through an endpoint or the user cancels.
        AetherEngine.ScanSession[] scanSession = {null};
        AetherEngine[] scanEngine = {null};
        boolean[] scanning = {false};
        Runnable[] scanBtnAnim = new Runnable[1];
        int[] scanBtnDots = {0};
        scanBtnAnim[0] = () -> {
            // Animate only while really scanning and on screen.
            if (!scanning[0] || !scanBtn.isAttachedToWindow()) return;
            int round = scanSession[0] != null ? scanSession[0].round() : 0;
            String label = getString(R.string.cancel)
                    + (round > 0 ? " \u2022 " + round : "")
                    + (scanSession[0] != null && scanSession[0].hasResult()
                            ? " \u2022 " + scanSession[0].bestPingMs() + " ms"
                            : "");
            if (!Health.scanAnimating(true, animatorScale())) {
                // Reduced motion: static cancel label (round still
                // updates), no dot/alpha animation, slow tick only.
                if (!label.equals(scanBtn.getText().toString())) {
                    scanBtn.setText(label);
                }
                scanBtn.setAlpha(1f);
                handler.postDelayed(scanBtnAnim[0], 1000);
                return;
            }
            scanBtnDots[0] = (scanBtnDots[0] + 1) % 4;
            StringBuilder sb = new StringBuilder(label);
            for (int i = 0; i < scanBtnDots[0]; i++) sb.append('.');
            scanBtn.setText(sb.toString());
            scanBtn.setAlpha(0.65f);
            scanBtn.animate().alpha(1f).setDuration(dur(280)).start();
            handler.postDelayed(scanBtnAnim[0], 320);
        };
        scanBtn.setOnClickListener(v -> {
            if (scanning[0]) {
                // Real cancel: flag the session and stop the engine
                // process off the UI thread (stop can wait seconds);
                // the scan thread then cleans up and resets the
                // button. Nothing is written to the editor.
                final AetherEngine.ScanSession cancelledSession =
                        scanSession[0];
                if (cancelledSession != null) cancelledSession.cancel();
                AetherEngine eng = scanEngine[0];
                if (eng != null) {
                    // Claim released ONLY by the scan thread's
                    // finally (audit v2.62): early release let a
                    // new scan/connect race the old thread on
                    // the same ports/state-dir.
                    new Thread(() -> {
                        try { eng.stop(); } catch (Exception ignored) {}
                    }, "aether-scan-cancel").start();
                }
                // Normal state right now, not after cleanup: the
                // scan thread's late finish is ignored by session
                // identity below and writes nothing (owner).
                scanning[0] = false;
                scanSession[0] = null;
                scanEngine[0] = null;
                handler.removeCallbacks(scanBtnAnim[0]);
                scanBtn.animate().cancel();
                scanBtn.setAlpha(1f);
                scanBtn.setText(getString(R.string.ae_scan_endpoint));
                toast(getString(R.string.cancel));
                return;
            }
            if (IcyVpnService.running
                    || IcyVpnService.statusCode
                            == IcyVpnService.ST_CONNECTING
                    || collectRef[0] == null) {
                toast(getString(R.string.ae_scan_disconnect_first));
                return;
            }
            // Psiphon-only has no WARP endpoint to scan: the
            // engine never logs a selected endpoint there, so a
            // no-cap scan would spin forever (audit v2.46).
            if (collectRef[0] != null) {
                AetherEditor.Fields cf = collectRef[0].get();
                if ("only".equals(cf.psiphon)
                        || "psiphon".equals(cf.protocol)) {
                    toast(getString(R.string.ae_endpoint_none));
                    return;
                }
            }
            final AetherEngine.ScanSession session =
                    new AetherEngine.ScanSession();
            final AetherEngine engine = new AetherEngine();
            if (!AetherEngine.claimScan(session)) {
                toast(getString(R.string.ae_scan_disconnect_first));
                return;
            }
            // Write-then-read ordering vs connect claim: connect sets
            // CONNECTING before checking SCAN_ACTIVE, so rechecking
            // here closes the scan/connect race (audit v2.27).
            if (IcyVpnService.running
                    || IcyVpnService.statusCode
                            == IcyVpnService.ST_CONNECTING) {
                AetherEngine.releaseScanClaim(session);
                toast(getString(R.string.ae_scan_disconnect_first));
                return;
            }
            // Capture editor fields on the UI thread; rounds reuse
            // them and never read EditTexts from the scan thread.
            final AetherEditor.Fields scanFields = collectRef[0].get();
            if ("off".equals(scanFields.scan)) scanFields.scan = "turbo";
            // IPv4+IPv6 both really active in the scan too (owner):
            // candidates from both families compete on real ping.
            scanFields.ipVersion = "both";
            scanSession[0] = session;
            scanEngine[0] = engine;
            AetherEngine.registerScan(session, engine);
            scanning[0] = true;
            scanBtnDots[0] = 0;
            handler.post(scanBtnAnim[0]);
            new Thread(() -> {
                // Real scan: the official engine itself scans on the
                // user's current network (operator/route/IPv4-IPv6),
                // round after round, until it really connects. An
                // endpoint counts only when the engine selected it
                // (data-plane log) AND real HTTPS traffic through
                // the engine SOCKS succeeded while that same
                // endpoint was active; its measured ping is recorded
                // and the first healthy endpoint wins (owner v2.56). A TCP-only
                // probe of random anycast IPs gave endpoints that
                // never connect, so it is never used here.
                String lastStartError = "";
                int sameStartErrors = 0;
                String lastDeadLog = "";
                int sameDeadRounds = 0;
                try {
                    while (!session.isCancelled() && !session.enoughCandidates(session.round())) {
                        int round = session.nextRound();
                        Profile tmp = AetherEditor.toProfile(
                                scanFields, existing);
                        tmp.address = ""; tmp.port = 0;
                        for (String k : new String[]{"outer_hop","outerHop",
                                "wiw_outer","mim_outer","gool_outer","inner_hop",
                                "innerHop","wiw_inner","mim_inner","gool_peer",
                                "gool_inner","peer","endpoint"})
                            tmp.params.remove(k);
                        tmp.manualScan = true; // transient, never saved
                        java.util.concurrent.atomic.AtomicReference<String>
                                ep = new java.util.concurrent.atomic
                                        .AtomicReference<>("");
                        try {
                            engine.start(tmp,
                                    getApplicationInfo().nativeLibraryDir,
                                    new java.io.File(getFilesDir(),
                                            "aether"),
                                    line -> {
                                        String e = AetherEngine
                                                .parseEndpointLog(line);
                                        if (!e.isEmpty()) ep.set(e);
                                    });
                        } catch (Exception e) {
                            // Deterministic start failure (no binary
                            // for this CPU, port squatted) must not
                            // spin forever with no message: 5 identical
                            // failures end the scan with the real
                            // error shown (audit v2.45). Transient
                            // failures still retry without a cap.
                            String err = String.valueOf(e.getMessage());
                            sameStartErrors = err.equals(lastStartError)
                                    ? sameStartErrors + 1 : 1;
                            lastStartError = err;
                            if (sameStartErrors >= 5) {
                                handler.post(() -> toast(err));
                                break;
                            }
                            sleepScan(session,
                                    AetherEngine.ScanSession.backoffMs(round));
                            continue;
                        }
                        sameStartErrors = 0;
                        lastStartError = "";
                        // Psiphon chain/reverse startup is slow:
                        // give the round extra time so the scan
                        // waits for the chain instead of giving up
                        // before the endpoint can appear.
                        boolean psiScan = !"off".equals(scanFields.psiphon)
                                || scanFields.handshakePsiphon;
                        long deadline = System.currentTimeMillis()
                                + AetherEngine.ScanSession.roundTimeoutMs(
                                        scanFields.scan, round)
                                + (psiScan ? 45000 : 0);
                        long settleDeadline = 0;
                        int attempt = 0;
                        int roundSamples = 0;
                        while (!session.isCancelled()
                                && System.currentTimeMillis() < deadline
                                && engine.isRunning()) {
                            String epBefore = ep.get();
                            long ms = engine.probeSocksOnce(
                                    AetherEngine.socksPortFor(tmp),
                                    (int) AetherEngine.ScanSession
                                            .probeTimeoutMs(psiScan, round),
                                    attempt++);
                            // Attribute the sample only when the same
                            // validated endpoint was active before
                            // and after the probe; an endpoint that
                            // appeared/changed mid-probe is measured
                            // again on the next probe, never guessed.
                            if (ms > 0 && !epBefore.isEmpty()
                                    && epBefore.equals(ep.get())
                                    && session.record(epBefore, ms)) {
                                roundSamples++;
                                // First healthy endpoint wins
                                // (owner v2.56): stop the scan
                                // now, no settle sampling and no
                                // lowest-ping hunt.
                                break;
                            }
                            // Settle only on THIS round's samples:
                            // hasResult() from an earlier round with
                            // settleDeadline==0 broke every later
                            // round after one probe (audit v2.24).
                            if (roundSamples > 0 && settleDeadline > 0
                                    && session.hasResult()
                                    && System.currentTimeMillis()
                                            >= settleDeadline) {
                                break;
                            }
                            sleepScan(session, AetherEngine.ScanSession
                                    .PROBE_INTERVAL_MS);
                        }
                        boolean engineDied = !engine.isRunning();
                        try { engine.stop(); } catch (Exception ignored) {}
                        if (session.enoughCandidates(round)
                                || session.isCancelled()) {
                            break;
                        }
                        // Engine process dying every round with the
                        // same log is a deterministic failure, not a
                        // slow network: 5 identical dead rounds end
                        // the scan with the real error instead of
                        // spinning forever under no-cap (v2.46).
                        if (engineDied && roundSamples == 0) {
                            String dl = engine.lastLog();
                            sameDeadRounds = dl.equals(lastDeadLog)
                                    ? sameDeadRounds + 1 : 1;
                            lastDeadLog = dl;
                            if (sameDeadRounds >= 5) {
                                final String msg = dl.isEmpty()
                                        ? getString(R.string.ae_endpoint_none)
                                        : dl;
                                handler.post(() -> toast(msg));
                                break;
                            }
                        } else {
                            sameDeadRounds = 0;
                            lastDeadLog = "";
                        }
                        // First healthy endpoint already broke
                        // out above; reaching here means none yet
                        // (or cancel, which writes nothing).
                        // No endpoint this round: pause (cancellable),
                        // then a fresh round. Never give up on our
                        // own; only success or the user's cancel ends
                        // the scan.
                        // A round that produced a candidate goes
                        // straight to the next round: the old
                        // backoff after success was pure dead time
                        // between best-ping candidates.
                        if (roundSamples == 0) {
                            sleepScan(session, AetherEngine.ScanSession
                                    .backoffMs(round));
                        }
                    }
                } finally {
                    try { engine.stop(); } catch (Exception ignored) {}
                    AetherEngine.unregisterScan(session);
                    // Owner-only: after a cancel the claim may
                    // already belong to a new scan/connect.
                    AetherEngine.releaseScanClaim(session);
                }
                boolean cancelled = session.isCancelled();
                String result = cancelled ? "" : session.bestEndpoint();
                long ms = cancelled ? -1 : session.bestPingMs();
                handler.post(() -> {
                    if (scanSession[0] != session) return; // cancelled
                    scanning[0] = false;
                    handler.removeCallbacks(scanBtnAnim[0]);
                    scanBtn.animate().cancel();
                    scanBtn.setAlpha(1f);
                    scanBtn.setText(getString(R.string.ae_scan_endpoint));
                    if (cancelled) {
                        toast(getString(R.string.cancel));
                    } else if (result.isEmpty() || ms <= 0) {
                        toast(getString(R.string.ae_endpoint_none));
                    } else if (collectRef[0] != null) {
                        AetherEditor.Fields now = collectRef[0].get();
                        if (AetherEditor.applyScannedEndpoint(
                                now, result, ms, scanFields.protocol)) {
                            if (AetherEditor.scannedEndpointIsOuterHop(
                                    now.protocol)) {
                                outerHop.setText(now.outerHop);
                                innerHop.setText(now.innerHop);
                            } else {
                                address.setText(now.address);
                                port.setText(String.valueOf(now.port));
                            }
                            // Scanned endpoint may be IPv6: the
                            // saved profile must keep both families
                            // or it can never reconnect (audit v2.45).
                            ip[0] = 0;
                            ipBtn.setText("IPv4+IPv6  \u2304");
                            toast(getString(R.string.ae_endpoint_found,
                                    result + " (" + ms + " ms)"));
                        } else {
                            toast(getString(R.string.ae_endpoint_none));
                        }
                    }
                });
            }, "aether").start();
        });

        View.OnClickListener warpPickListener = v -> {
            String[] labels = {"All", "WireGuard", "MASQUE", "WARP-in-WARP",
                    "MASQUE-in-MASQUE", "WireGuard over MASQUE"};
            optionSheet(getString(R.string.ae_warp_keys_mode), labels, -1, pick -> {
                String mode = AetherEngine.WARP_KEY_MODES[pick];
                String protoForMode = AetherEngine.warpKeyProtocol(mode);
                if (!protoForMode.isEmpty()) {
                    proto[0] = aeIdx(AetherEditor.PROTOCOLS, protoForMode);
                    protoBtn.setText(protoLabels[proto[0]] + "  \u2304");
                    if (updateVis[0] != null) updateVis[0].run();
                }
                warpRegCancelled = false; // before thread (race)
                CharSequence warpLabel = warpKeys.getText();
                warpKeys.setText(getString(R.string.cancel));
                warpKeys.setOnClickListener(cancelView -> {
                    cancelWarpRegistration();
                    warpKeys.setEnabled(false);
                });
                toast(getString(R.string.ae_keys_registering));
                // API fields ride along so registration uses them too.
                Profile apiSrc = new Profile();
                apiSrc.params.put("api_address", apiAddress.getText().toString().trim());
                apiSrc.params.put("api_sni", apiSni.getText().toString().trim());
                apiSrc.params.put("api_host", apiHost.getText().toString().trim());
                apiSrc.params.put("ech", ech.isChecked() ? "auto" : "off");
                if (fragment.isChecked()) apiSrc.params.put("fragment", "1");
                apiSrc.params.put("fingerprint",
                        AetherEditor.FINGERPRINTS[fp[0]]);
                apiSrc.params.put("exit_loc", f.exitCountry);
                apiSrc.params.put("finalMask",
                        exitFm.getText().toString().trim());
                apiSrc.params.put("dialMode",
                        exitDm.getText().toString().trim());
                new Thread(() -> {
                    boolean ok = registerWarpKeys(mode, apiSrc);
                    boolean cancelled = warpRegCancelled;
                    handler.post(() -> {
                        warpKeys.setEnabled(true);
                        warpKeys.setText(warpLabel);
                        // Restore the original pick listener by
                        // rebuilding is heavy; re-arm via tag
                        // listener installed below.
                        Object restore = warpKeys.getTag();
                        if (restore instanceof View.OnClickListener) {
                            warpKeys.setOnClickListener(
                                    (View.OnClickListener) restore);
                        }
                        if (alive()) toast(getString(cancelled
                                ? R.string.cancel
                                : ok ? R.string.ae_keys_registered
                                : R.string.ae_keys_failed));
                    });
                }).start();
            });
        };
        warpKeys.setTag(warpPickListener);
        warpKeys.setOnClickListener(warpPickListener);

        aeSection(box, R.string.ae_section_command);
        box.addView(fieldLabel(getString(R.string.ae_preview)));
        TextView preview = tv("", 11, P.muted, false);
        preview.setBackground(rounded(P.surface2, P.border, 14));
        preview.setPadding(dp(12), dp(10), dp(12), dp(10));
        preview.setTypeface(Typeface.MONOSPACE);
        preview.setTextDirection(View.TEXT_DIRECTION_LTR);
        box.addView(preview);

        java.util.function.Supplier<AetherEditor.Fields> collect = () -> {
            AetherEditor.Fields g = new AetherEditor.Fields();
            g.extra.putAll(f.extra);
            g.remarks = remarks.getText().toString();
            g.protocol = AetherEditor.PROTOCOLS[proto[0]];
            g.transport = AetherEditor.TRANSPORTS[transport[0]];
            g.sni = sni.getText().toString();
            g.ech = ech.isChecked();
            g.fragment = fragment.isChecked();
            g.scan = AetherEditor.SCAN_MODES[scan[0]];
            g.obfuscation = AetherEditor.OBFUSCATIONS[obf[0]];
            g.fingerprint = AetherEditor.FINGERPRINTS[fp[0]];
            g.opener = AetherEditor.OPENERS[opener[0]];
            g.handshake = ""; // merged into switch+country below
            g.exitCountry = f.exitCountry;
            g.psiphonRegion = psiOn.isChecked() ? psiphonRegion[0] : "";
            g.handshakeRegion = handshakeRegion[0];
            g.outerHop = outerHop.getText().toString();
            g.innerHop = innerHop.getText().toString();
            g.nat64 = nat64.getText().toString();
            g.apiAddress = apiAddress.getText().toString();
            g.apiSni = apiSni.getText().toString();
            g.apiHost = apiHost.getText().toString();
            g.psiphonMode = AetherEditor.PSIPHON_MODES[psiMode[0]];
            g.psiphonTacticsMode = AetherEditor.TACTICS_MODES[tacticsMode[0]];
            g.psiphonTactics = psiTactics.getText().toString();
            g.psiphonCdnIps = psiCdnIps.getText().toString();
            g.psiphonCdnSni = psiCdnSni.getText().toString();
            StringBuilder cdnSets = new StringBuilder();
            for (int i = 0; i < cdnSwitches.length; i++) {
                if (cdnSwitches[i].isChecked()) {
                    if (cdnSets.length() > 0) cdnSets.append(',');
                    cdnSets.append(AetherEditor.CDN_SETS[i]);
                }
            }
            g.psiphonCdnSets = cdnSets.toString();
            g.psiphonBundled = psiBundled.isChecked();
            g.dnsInside = dnsInside.isChecked();
            g.targetStrategy = AetherEditor.TARGET_STRATEGIES[targetStrategy[0]];
            g.exitNode = exitValueArr[exitIdx[0]];
            g.exitFinalMask = exitFm.getText().toString();
            g.dialMode = exitDm.getText().toString();
            g.decoySni = decoySni.getText().toString();
            g.psiphon = psiOn.isChecked() ? AetherEditor.SHAPES[psi[0]] : "off";
            g.handshakePsiphon = hsPsi.isChecked();
            g.privateKey = priv.getText().toString();
            g.publicKey = pub.getText().toString();
            g.address = address.getText().toString();
            String portText = port.getText().toString().trim();
            if (portText.isEmpty()) {
                g.port = 0; // empty = scan
            } else {
                try { g.port = Integer.parseInt(portText); }
                catch (Exception e) { g.port = -1; } // garbage != scan
            }
            g.ipVersion = AetherEditor.IP_VERSIONS[ip[0]];
            AetherEditor.normalizeDialMode(g);
            AetherEditor.normalizeHandshakeCombo(g);
            AetherEditor.normalizeReverseCombo(g);
            return g;
        };
        collectRef[0] = collect;
        preview.setText(AetherEditor.previewCommand(collect.get()));
        Button previewBtn = compactBtn(btn(getString(R.string.ae_preview),
                P.surface2, P.primaryLight), 14);
        previewBtn.setOnClickListener(v ->
                preview.setText(AetherEditor.previewCommand(collect.get())));
        box.addView(previewBtn);
        LinearLayout cmdRow = new LinearLayout(this);
        cmdRow.setOrientation(LinearLayout.HORIZONTAL);
        Button copyCmd = compactBtn(btn(getString(R.string.ae_command_copy),
                P.surface2, P.teal), 14);
        copyCmd.setOnClickListener(v -> {
            String cmd = AetherEditor.previewCommand(collect.get());
            preview.setText(cmd);
            copy(cmd);
            toast(getString(R.string.ae_command_copied));
        });
        Button logBtn = compactBtn(btn(getString(R.string.ae_command_log),
                P.surface2, P.teal), 14);
        logBtn.setOnClickListener(v -> {
            StringBuilder sb = new StringBuilder();
            synchronized (IcyVpnService.logs) {
                for (String[] e : IcyVpnService.logs) {
                    sb.append(renderLog(e)).append("\n");
                }
            }
            LinearLayout logBox = new LinearLayout(this);
            logBox.setOrientation(LinearLayout.VERTICAL);
            TextView logView = tv(sb.length() == 0 ? "—" : sb.toString(),
                    12, P.muted, false);
            logView.setTypeface(Typeface.MONOSPACE);
            logView.setTextDirection(View.TEXT_DIRECTION_FIRST_STRONG);
            logBox.addView(logView);
            Button copyLog = compactBtn(btn(
                    getString(R.string.ae_command_copy),
                    P.surface2, P.teal), 14);
            copyLog.setOnClickListener(v2 -> copy(sb.toString()));
            logBox.addView(copyLog);
            sheet(getString(R.string.ae_command_log), logBox, null, true);
        });
        for (Button b : new Button[]{copyCmd, logBtn}) {
            LinearLayout.LayoutParams blp = new LinearLayout.LayoutParams(
                    0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
            blp.setMargins(dp(3), dp(2), dp(3), dp(2));
            b.setLayoutParams(blp);
            cmdRow.addView(b);
        }
        box.addView(cmdRow);

        sheet(getString(R.string.aether_editor_title), box, () -> {
            AetherEditor.Fields g = collect.get();
            List<String> errors = AetherEditor.validate(g);
            if (!errors.isEmpty()) {
                toast(aeErrorText(errors));
                return false;
            }
            Profile saved = AetherEditor.toProfile(g, existing);
            // Atomic upsert on fresh data by pre-edit id: a
            // delete/cleanup/addFree/refresh that landed while
            // the editor was open is never overwritten, and a
            // deleted profile is not resurrected from the stale
            // in-memory list (it is re-added only as the explicit
            // save the user just confirmed).
            boolean[] selectSaved = {existing == null};
            boolean ok = store.updateData(d -> {
                if (existing != null
                        && existing.id.equals(store.getSelectedId())) {
                    selectSaved[0] = true;
                }
                Organize.upsertById(d.profiles, saved,
                        existing == null ? "" : existing.id);
                if (selectSaved[0]) {
                    d.selectedId = saved.id;
                    store.setSelectedId(saved.id);
                }
                return true;
            });
            if (!ok) { toastSaveFailed(); return false; }
            reloadProfilesKeepingSelection();
            toast(getString(R.string.ae_saved));
            IcyWidgetProvider.refreshAll(this);
            if (existing != null && (existing.id.equals(IcyVpnService.activeId)
                    || saved.id.equals(IcyVpnService.activeId)))
                reconnectAfterSettings(saved.id);
            buildShell();
            return true;
        }, true);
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
    volatile Process warpRegProc;
    volatile boolean warpRegCancelled;
    void cancelWarpRegistration() {
        warpRegCancelled = true;
        Process proc = warpRegProc;
        if (proc != null) {
            try { proc.destroy(); } catch (Throwable ignored) {}
        }
    }

    boolean registerWarpKeys(String mode, Profile apiSrc) {
        // Claim the shared engine ownership: registration moves
        // identity files for up to 180s, and a connect/scan/second
        // registration starting meanwhile could read a half-moved
        // identity or have its new keys deleted by our rollback
        // (audit v2.29). Connect/scan both honour SCAN_ACTIVE.
        Object claim = new Object();
        if (!AetherEngine.claimScan(claim))
            return false;
        try {
            return registerWarpKeysClaimed(mode, apiSrc);
        } finally {
            AetherEngine.releaseScanClaim(claim);
        }
    }

    private boolean registerWarpKeysClaimed(String mode, Profile apiSrc) {
        // Never move identity files under a live engine.
        if (IcyVpnService.running
                || IcyVpnService.statusCode
                        == IcyVpnService.ST_CONNECTING) return false;
        String nativeDir = getApplicationInfo().nativeLibraryDir;
        if (!AetherEngine.available(nativeDir)) return false;
        java.io.File dir = new java.io.File(getFilesDir(), "aether");
        dir.mkdirs();
        java.io.File backup = new java.io.File(dir,
                "keys-backup-" + System.currentTimeMillis());
        java.util.List<java.io.File[]> moved = new ArrayList<>();
        try {
            java.io.File[] files = dir.listFiles();
            if (files != null) {
                for (java.io.File file : files) {
                    if (file.isFile() && AetherEngine.isIdentityFile(file.getName())) {
                        backup.mkdirs();
                        java.io.File dest = new java.io.File(backup, file.getName());
                        if (!file.renameTo(dest)) {
                            // Never register over a half-archived
                            // identity: restore and abort.
                            for (java.io.File[] pair : moved) {
                                pair[1].renameTo(pair[0]);
                            }
                            return false;
                        }
                        moved.add(new java.io.File[]{file, dest});
                    }
                }
            }
            // Owner: WARP keys could not be obtained. Registration
            // API is DPI-sensitive: retry once with TLS fragment
            // when the plain attempt fails, and only call it
            // success when a real identity file was saved.
            boolean ok = false;
            for (int attempt = 0; attempt < 2 && !ok
                    && !warpRegCancelled; attempt++) {
                java.util.List<String> regArgs =
                        AetherEngine.registerArgs(mode, nativeDir, apiSrc);
                if (attempt == 1 && !regArgs.contains("--fragment"))
                    regArgs.add("--fragment");
                ProcessBuilder pb = new ProcessBuilder(regArgs);
                pb.directory(dir);
                pb.redirectErrorStream(true);
                pb.environment().clear();
                pb.environment().put("PATH", "/system/bin:/bin");
                pb.environment().put("HOME", dir.getAbsolutePath());
                pb.environment().put("AETHER_CONFIG",
                        new java.io.File(dir, "config").getAbsolutePath());
                Process proc = pb.start();
                warpRegProc = proc;
                if (warpRegCancelled) {
                    try { proc.destroy(); } catch (Throwable ignored) {}
                }
                Thread drain = new Thread(() -> {
                    try (BufferedReader r = new BufferedReader(
                            new InputStreamReader(proc.getInputStream()))) {
                        String line;
                        while ((line = Health.readBoundedLine(r, 4096)) != null) {
                            IcyVpnService.log("log_aether_line",
                                    Health.redact(line));
                        }
                    } catch (Exception ignored) {}
                });
                drain.setDaemon(true);
                drain.start();
                boolean done = waitExit(proc, 180_000L);
                if (warpRegProc == proc) warpRegProc = null;
                if (!done) {
                    // Kill and CONFIRM death before retry/rollback:
                    // a still-dying registration process writing
                    // identity files raced the fragment retry and
                    // the rollback (audit v2.46).
                    proc.destroy();
                    if (!waitExit(proc, 2000L)) {
                        try {
                            proc.getClass().getMethod("destroyForcibly")
                                    .invoke(proc);
                        } catch (Exception ignored) {}
                        if (!waitExit(proc, 2000L)) {
                            // Death unconfirmed (audit v2.52):
                            // no retry/delete/rollback while it
                            // may still write identity files.
                            // Backup is kept untouched.
                            return false;
                        }
                    }
                }
                boolean identitySaved = false;
                java.io.File[] after = dir.listFiles();
                if (after != null) for (java.io.File file : after)
                    if (file.isFile() && AetherEngine.isIdentityFile(file.getName())
                            && file.length() > 0) identitySaved = true;
                ok = done && proc.exitValue() == 0 && identitySaved;
                if (!ok && attempt == 0) {
                    // Clear partial identity before fragment retry.
                    if (after != null) for (java.io.File file : after)
                        if (file.isFile()
                                && AetherEngine.isIdentityFile(file.getName()))
                            file.delete();
                }
            }
            if (ok) pruneWarpKeyBackups(dir, backup);
            if (!ok) {
                // Remove partial new identities, restore the old ones.
                java.io.File[] now = dir.listFiles();
                if (now != null) {
                    for (java.io.File file : now) {
                        if (file.isFile() && AetherEngine.isIdentityFile(file.getName())) {
                            file.delete();
                        }
                    }
                }
                for (java.io.File[] pair : moved) pair[1].renameTo(pair[0]);
            }
            return ok;
        } catch (Exception e) {
            for (java.io.File[] pair : moved) {
                if (!pair[0].exists()) pair[1].renameTo(pair[0]);
            }
            return false;
        }
    }

    /** Identity backups hold private key material: keep only the
     *  newest one, delete older keys-backup-* dirs for real. */
    static void pruneWarpKeyBackups(java.io.File dir,
                                    java.io.File keep) {
        java.io.File[] files = dir.listFiles();
        if (files == null) return;
        for (java.io.File file : files) {
            if (file.isDirectory()
                    && file.getName().startsWith("keys-backup-")
                    && !file.equals(keep)) {
                deleteRecursive(file);
            }
        }
    }

    boolean serviceBusy() {
        return IcyVpnService.running
                || IcyVpnService.statusCode == IcyVpnService.ST_CONNECTING
                || AetherEngine.SCAN_ACTIVE.get();
    }
    static void deleteRecursive(java.io.File file) {
        if (file == null || !file.exists()) return;
        java.io.File[] kids = file.listFiles();
        if (kids != null) for (java.io.File k : kids) deleteRecursive(k);
        file.delete();
    }



    // ---------- Add menu (PattNG simple structure, original IcyNG) ----------
    void importText(String text) {
        if (text == null || text.trim().isEmpty()) {
            toast(getString(R.string.clipboard_empty)); return;
        }
        // Parse/merge/save off the UI thread (audit v2.38): a
        // multi-MB paste must not ANR; merge on fresh data.
        new Thread(() -> {
            List<Profile> found = Profile.parseImport(text);
            if (found.isEmpty()) {
                handler.post(() -> toast(getString(R.string.invalid_link)));
                return;
            }
            int[] addedBox = {0};
            boolean saved = store.updateData(d -> {
                addedBox[0] = Subscription.addManual(d.profiles, found);
                return true;
            });
            handler.post(() -> {
                if (!alive()) return;
                if (!saved) { toastSaveFailed(); return; }
                profiles = store.loadProfiles();
                int added = addedBox[0];
                if (added > 0) {
                    selected = found.get(0);
                    store.setSelectedId(selected.id);
                }
                toast(getString(R.string.configs_added, fmtNum(added)));
                if (profiles.size() >= StoreData.MAX_PROFILES
                        && added < found.size()) {
                    toast(getString(R.string.import_rejected,
                            fmtNum(found.size() - added)));
                }
                buildShell();
            });
        }).start();
    }

    /** Built-in QR scanner; camera permission only on this tap. */
    void openQrScanner() {
        if (checkSelfPermission(android.Manifest.permission.CAMERA)
                == android.content.pm.PackageManager.PERMISSION_GRANTED) {
            startActivityForResult(new Intent(this, QrScanActivity.class), 77);
        } else {
            requestPermissions(
                    new String[]{android.Manifest.permission.CAMERA}, 79);
        }
    }

    void showAddMenu() {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(0, dp(6), 0, 0);
        final Dialog[] holder = new Dialog[1];
        Runnable close = () -> { if (holder[0] != null) holder[0].dismiss(); };

        box.addView(menuRow(R.drawable.ic_add_qr, null,
                getString(R.string.add_qr), () -> {
                    close.run();
                    openQrScanner();
                }));
        box.addView(menuRow(R.drawable.ic_add_clipboard, null,
                getString(R.string.add_clipboard), () -> {
                    close.run();
                    ClipboardManager cm = (ClipboardManager)
                            getSystemService(CLIPBOARD_SERVICE);
                    CharSequence clip = cm != null && cm.hasPrimaryClip()
                            && cm.getPrimaryClip().getItemCount() > 0
                            ? cm.getPrimaryClip().getItemAt(0).coerceToText(this)
                            : null;
                    importText(clip == null ? "" : clip.toString());
                }));
        box.addView(menuRow(R.drawable.ic_add_file, null,
                getString(R.string.add_file), () -> {
                    close.run();
                    Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
                    i.setType("*/*");
                    i.addCategory(Intent.CATEGORY_OPENABLE);
                    startActivityForResult(i, 78);
                }));
        box.addView(menuRow(R.drawable.ic_add_policy, null,
                getString(R.string.add_policy), () -> {
                    close.run();
                    String[] strategies = {"", "leastPing", "roundRobin",
                            "random", "first", "sticky"};
                    optionSheet(getString(R.string.add_policy),
                            new String[]{getString(R.string.balancer_off),
                                    getString(R.string.balancer_least_ping),
                                    getString(R.string.balancer_round_robin),
                                    getString(R.string.balancer_random),
                                    getString(R.string.balancer_first),
                                    getString(R.string.balancer_sticky)},
                            -1, w2 -> {
                                store.setStr("balancerStrategy", strategies[w2]);
                                toast(getString(R.string.policy_saved, strategies[w2]));
                            });
                }));
        box.addView(menuRow(R.drawable.ic_add_chain, null,
                getString(R.string.add_chain), () -> {
                    close.run();
                    chainPicker();
                }));

        // Manual protocols: two-column grid of short monogram rows.
        String[][] protos = {
                {"vmess", "VMess", "VM"}, {"vless", "VLESS", "VL"},
                {"shadowsocks", "Shadowsocks", "SS"}, {"socks", "SOCKS", "SO"},
                {"http", "HTTP", "HT"}, {"trojan", "Trojan", "TR"},
                {"wireguard", "WireGuard", "WG"}, {"hysteria2", "Hysteria2", "HY"},
                {"masque", "MASQUE", "MQ"}};
        for (int r = 0; r < protos.length; r += 2) {
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            for (int c = 0; c < 2 && r + c < protos.length; c++) {
                final String proto = protos[r + c][0];
                LinearLayout item = new LinearLayout(this);
                item.setOrientation(LinearLayout.HORIZONTAL);
                item.setGravity(Gravity.CENTER_VERTICAL);
                item.setBackground(rounded(P.surface2, P.border, 14));
                item.setPadding(dp(8), dp(8), dp(8), dp(8));
                TextView mono = tv(protos[r + c][2], 11, P.amber, true);
                mono.setGravity(Gravity.CENTER);
                mono.setBackground(rounded(P.surface, P.border, 999));
                LinearLayout.LayoutParams mlp2 =
                        new LinearLayout.LayoutParams(dp(32), dp(32));
                mlp2.setMarginEnd(dp(8));
                mono.setLayoutParams(mlp2);
                item.addView(mono);
                TextView pname = tv(protos[r + c][1], 13, P.text, true);
                pname.setSingleLine(true);
                item.addView(pname, new LinearLayout.LayoutParams(
                        0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
                ripple(item, 14);
                pressFeedback(item);
                item.setContentDescription(protos[r + c][1]);
                item.setOnClickListener(v -> {
                    close.run();
                    showManualEditor(proto);
                });
                LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                        0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
                lp.setMargins(dp(3), dp(3), dp(3), dp(3));
                item.setLayoutParams(lp);
                row.addView(item);
            }
            box.addView(row);
        }
        box.addView(menuRow(R.drawable.ic_add_plus, null,
                getString(R.string.aether_add_manual), () -> {
                    close.run();
                    showAetherEditor(null);
                }));
        holder[0] = sheet(getString(R.string.add_menu), box, null, true);
    }

    /** Manual editor: field-by-field per protocol, explanation under
     *  every field, validated by ManualProfile before saving. */
    void showManualEditor(String proto) { showManualEditor(proto, null); }

    /** Create or edit any config field-by-field. Editing prefills
     *  every stored field and parameter; saving replaces the config
     *  in place (as a manual config, so subscription refresh cannot
     *  overwrite the edit) and keeps selection/favorite. */
    void showManualEditor(String proto, Profile existing) {
        showManualEditor(proto, existing, null);
    }

    void showManualEditor(String proto, Profile existing,
                          ManualProfile.Fields initOverride) {
        ManualProfile.Fields init = initOverride != null ? initOverride
                : existing != null
                ? ManualProfile.fromProfile(existing)
                : new ManualProfile.Fields();
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(16), dp(8), dp(16), dp(8));
        if (existing != null && !existing.manual) {
            TextView note = tv(getString(R.string.edit_detach_note),
                    13, P.muted, false);
            note.setPadding(0, dp(4), 0, dp(8));
            box.addView(note);
        }
        // Protocol at the top, PattNG-style: switching re-renders the
        // editor with the new protocol's sections, keeping the
        // shared name/address/port values.
        String[] manualProtos = {"vmess", "vless", "shadowsocks", "socks",
                "http", "trojan", "wireguard", "hysteria2", "masque",
                "tuic", "naive", "anytls", "shadowtls", "psiphon",
                "custom"};
        int[] protoIdx = {aeIdx(manualProtos, proto)};
        EditText[] common = new EditText[4];
        aeChooser(box, R.string.ae_protocol, 0, manualProtos,
                manualProtos, protoIdx, () -> {
                    String next = manualProtos[protoIdx[0]];
                    if (next.equals(proto)) return;
                    ManualProfile.Fields keep = init;
                    if (common[0] != null) {
                        keep.name = common[0].getText().toString();
                        keep.address = common[1].getText().toString();
                        keep.port = common[2].getText().toString();
                        if (common[3] != null) keep.credential =
                                common[3].getText().toString();
                    }
                    if (openSheet != null) openSheet.dismiss();
                    handler.post(() -> showManualEditor(next, existing, keep));
                });
        EditText name = aeInput(box, R.string.manual_name, R.string.ae_remarks_desc, init.name, false);
        // Custom is raw JSON only (audit v2.54): address/port are
        // ignored by build, so do not show dead fields. Inputs
        // still exist (empty) for the shared save path.
        boolean isCustom = proto.equals("custom");
        LinearLayout addrBox = isCustom ? new LinearLayout(this) : box;
        EditText address = aeInput(addrBox, R.string.manual_address, R.string.manual_address_desc, init.address, true);
        EditText port = aeInput(addrBox, R.string.manual_port, R.string.manual_port_desc,
                existing != null ? init.port : "443", true);
        port.setInputType(InputType.TYPE_CLASS_NUMBER);
        common[0] = name; common[1] = address; common[2] = port;
        java.util.Map<String, EditText> f = new java.util.LinkedHashMap<>();
        java.util.Map<String, LinearLayout> groups =
                new java.util.LinkedHashMap<>();
        Runnable[] updateManualVis = {null};
        int[] transportIdx = {aeIdx(ManualProfile.TRANSPORTS,
                init.transport.isEmpty() ? "tcp" : init.transport)};
        int[] securityIdx = {aeIdx(ManualProfile.SECURITIES,
                init.security.isEmpty()
                        ? (proto.equals("trojan") ? "tls" : "none")
                        : init.security)};
        boolean vmessVless = proto.equals("vmess") || proto.equals("vless");
        boolean transportProto = vmessVless || proto.equals("trojan");
        if (vmessVless) {
            f.put("uuid", aeInput(box, R.string.manual_uuid, R.string.manual_uuid_desc, init.uuid, true));
            if (proto.equals("vless")) {
                f.put("flow", aeInput(box, R.string.manual_flow, R.string.manual_flow_desc, init.flow, true));
            }
            f.put("encryption", aeInput(box, R.string.manual_encryption, R.string.manual_encryption_desc, init.encryption, true));
        }
        if (proto.equals("trojan") || proto.equals("hysteria2")
                || proto.equals("shadowsocks") || proto.equals("socks")
                || proto.equals("http")) {
            if (proto.equals("shadowsocks")) {
                f.put("method", aeInput(box, R.string.manual_method, R.string.manual_method_desc, init.method.isEmpty() ? "aes-256-gcm" : init.method, true));
            }
            if (proto.equals("socks") || proto.equals("http")) {
                f.put("username", aeInput(box, R.string.manual_username, R.string.manual_username_desc, init.username, true));
            }
            f.put("password", aeInput(box, R.string.manual_password, R.string.manual_password_desc, init.password, true));
        }
        if (proto.equals("hysteria2")) {
            f.put("obfs", aeInput(box, R.string.manual_obfs, R.string.manual_obfs_desc, init.obfs, true));
            f.put("obfsPassword", aeInput(box, R.string.manual_obfs_password, R.string.manual_obfs_password_desc, init.obfsPassword, true));
            f.put("pinSha256", aeInput(box, R.string.manual_pin, R.string.manual_pin_desc, init.pinSha256, true));
            f.put("sni", aeSniInput(box, R.string.manual_sni, R.string.manual_sni_desc, init.sni, AetherEditor.MANUAL_SNI_PRESETS));
        }
        if (proto.equals("wireguard")) {
            f.put("privateKey", aeInput(box, R.string.manual_private_key, R.string.manual_private_key_desc, init.privateKey, true));
            f.put("publicKey", aeInput(box, R.string.manual_public_key, R.string.manual_public_key_desc, init.publicKey, true));
            f.put("localAddress", aeInput(box, R.string.manual_local_address, R.string.manual_local_address_desc, init.localAddress.isEmpty() ? "10.0.0.2/32" : init.localAddress, true));
            f.put("mtu", aeInput(box, R.string.manual_mtu, R.string.manual_mtu_desc, init.mtu, true));
            f.get("mtu").setInputType(InputType.TYPE_CLASS_NUMBER);
        }
        if (proto.equals("masque")) {
            f.put("sni", aeSniInput(box, R.string.manual_sni, R.string.manual_masque_sni_desc, init.sni, AetherEditor.MASQUE_SNI_PRESETS));
        }
        if (transportProto) {
            aeChooser(box, R.string.manual_transport, 0,
                    ManualProfile.TRANSPORTS, ManualProfile.TRANSPORTS,
                    transportIdx,
                    () -> { if (updateManualVis[0] != null) updateManualVis[0].run(); });
            aeChooser(box, R.string.manual_security, 0,
                    ManualProfile.SECURITIES, ManualProfile.SECURITIES,
                    securityIdx,
                    () -> { if (updateManualVis[0] != null) updateManualVis[0].run(); });
            groups.put("sni", aeGroup(box));
            f.put("sni", aeSniInput(groups.get("sni"), R.string.manual_sni, R.string.manual_sni_desc, init.sni, AetherEditor.MANUAL_SNI_PRESETS));
            groups.put("host", aeGroup(box));
            f.put("host", aeInput(groups.get("host"), R.string.manual_host, R.string.manual_host_desc, init.host, true));
            groups.put("path", aeGroup(box));
            f.put("path", aeInput(groups.get("path"), R.string.manual_path, R.string.manual_path_desc, init.path, true));
            groups.put("fingerprint", aeGroup(box));
            f.put("fingerprint", aeInput(groups.get("fingerprint"), R.string.manual_fingerprint, R.string.manual_fingerprint_desc, init.fingerprint, true));
            groups.put("publicKeyReality", aeGroup(box));
            f.put("publicKeyReality", aeInput(groups.get("publicKeyReality"), R.string.manual_reality_pbk, R.string.manual_reality_pbk_desc, init.publicKeyReality, true));
            groups.put("shortId", aeGroup(box));
            f.put("shortId", aeInput(groups.get("shortId"), R.string.manual_reality_sid, R.string.manual_reality_sid_desc, init.shortId, true));
        }
        if (proto.equals("http")) {
            aeChooser(box, R.string.manual_security, 0,
                    new String[]{"none", "tls"}, new String[]{"none", "tls"},
                    securityIdx,
                    () -> { if (updateManualVis[0] != null) updateManualVis[0].run(); });
            groups.put("sni", aeGroup(box));
            f.put("sni", aeSniInput(groups.get("sni"), R.string.manual_sni, R.string.manual_sni_desc, init.sni, AetherEditor.MANUAL_SNI_PRESETS));
        }
        // PattNG advanced subsections, field-by-field, all applied.
        // Hidden for custom: none of them reach the raw JSON.
        LinearLayout advHead = isCustom ? null
                : aeSection(box, R.string.manual_advanced);
        String[][] adv = {
            {"mux", "Mux (concurrency)", init.mux},
            {"finalMask", "finalMask (JSON)", init.finalMask},
            {"dialMode", "dialMode", init.dialMode},
            {"decoySni", "Decoy SNI", init.decoySni},
            {"tcpUserTimeout", "tcpUserTimeout", init.tcpUserTimeout},
            {"browserDialer", "Browser Dialer", init.browserDialer},
            {"targetStrategy", "targetStrategy", init.targetStrategy},
            {"allowInsecure", "allowInsecure (1/0)", init.allowInsecure},
            {"alpn", "ALPN", init.alpn},
            {"cipherSuites", "Cipher Suites", init.cipherSuites},
            {"curvePreferences", "Curve Preferences", init.curvePreferences},
            {"sessionResumption", "Session Resumption (1/0)", init.sessionResumption},
            {"ech", "ECH config list", init.ech},
            {"verifyName", "Verify name (vcn)", init.verifyName},
            {"certFingerprint", "Certificate fingerprint (pcs)", init.certFingerprint},
            {"spiderX", "spiderX (spx)", init.spiderX},
            {"pqv", "pqv (ML-DSA verify)", init.pqv},
            {"mode", "Mode (xhttp)", init.mode},
            {"serviceName", "Service name (gRPC)", init.serviceName},
            {"headerType", "Header type", init.headerType},
            {"alterId", "Alter ID (VMess)", init.alterId},
        };
        LinearLayout advBox = aeGroup(box);
        for (String[] a : adv) {
            LinearLayout g = aeGroup(advBox);
            groups.put(a[0], g);
            TextView lab = tv(a[1], 14, P.text, true);
            lab.setPadding(0, dp(10), 0, 0);
            g.addView(lab);
            if (a[0].equals("allowInsecure")) {
                TextView d = tv(getString(R.string.manual_allow_insecure_desc),
                        12, P.muted, false);
                g.addView(d);
            }
            EditText input = styledInput(new EditText(this));
            input.setText(a[2]);
            input.setSingleLine(true);
            input.setTextDirection(View.TEXT_DIRECTION_LTR);
            g.addView(input);
            f.put(a[0], input);
        }
        updateManualVis[0] = () -> {
            java.util.Set<String> vis = ManualProfile.visibleFields(proto,
                    ManualProfile.TRANSPORTS[transportIdx[0]],
                    ManualProfile.SECURITIES[securityIdx[0]]);
            boolean anyAdv = false;
            for (java.util.Map.Entry<String, LinearLayout> e
                    : groups.entrySet()) {
                boolean show = vis.contains(e.getKey());
                e.getValue().setVisibility(show
                        ? View.VISIBLE : View.GONE);
                if (show && advBox.indexOfChild(e.getValue()) >= 0) {
                    anyAdv = true;
                }
            }
            advBox.setVisibility(anyAdv ? View.VISIBLE : View.GONE);
            if (advHead != null) advHead.setVisibility(
                    anyAdv ? View.VISIBLE : View.GONE);
            View fc = box.findViewWithTag("fetchCert");
            if (fc != null) fc.setVisibility(
                    vis.contains("certFingerprint")
                    ? View.VISIBLE : View.GONE);
        };
        updateManualVis[0].run();
        Button fetchCert = compactBtn(btn(getString(R.string.manual_fetch_cert),
                P.surface2, P.teal), 13);
        fetchCert.setTag("fetchCert");
        fetchCert.setOnClickListener(v -> {
            String addr = address.getText().toString().trim();
            String prt = port.getText().toString().trim();
            new Thread(() -> {
                String result = "";
                try {
                    result = libv2ray.Libv2ray.fetchTlsCertSha256(
                            addr + ":" + prt);
                } catch (Throwable ignored) {}
                String r = result == null ? "" : result.trim();
                handler.post(() -> {
                    if (!alive()) return;
                    if (r.isEmpty()) {
                        toast(getString(R.string.manual_fetch_failed));
                    } else if (f.get("certFingerprint") != null) {
                        f.get("certFingerprint").setText(r);
                    }
                });
            }).start();
        });
        if (!isCustom) {
            box.addView(fetchCert);
            fetchCert.setVisibility(ManualProfile.visibleFields(proto,
                    ManualProfile.TRANSPORTS[transportIdx[0]],
                    ManualProfile.SECURITIES[securityIdx[0]])
                    .contains("certFingerprint")
                    ? View.VISIBLE : View.GONE);
        }
        boolean generic = proto.equals("tuic") || proto.equals("naive")
                || proto.equals("anytls") || proto.equals("shadowtls")
                || proto.equals("psiphon") || proto.equals("masque")
                || proto.equals("custom");
        if (generic) {
            // Custom credential field is the raw JSON (audit v2.54).
            f.put("credential", aeInput(box,
                    isCustom ? R.string.manual_raw_json
                            : R.string.manual_credential,
                    isCustom ? R.string.manual_raw_json_desc
                            : R.string.manual_credential_desc,
                    init.credential, true));
            common[3] = f.get("credential");
            if (isCustom) {
                f.get("credential").setSingleLine(false);
                f.get("credential").setMinLines(6);
            }
        }
        java.util.Map<String, EditText> extraInputs =
                new java.util.LinkedHashMap<>();
        for (java.util.Map.Entry<String, String> e
                : init.extraParams.entrySet()) {
            if (isCustom && (e.getKey().equals("customKind")
                    || e.getKey().equals("customVariant")
                    || e.getKey().equals("coreMinVersion")))
                continue; // preserved, not dead-editable
            TextView lab = tv(getString(R.string.manual_extra_param,
                    e.getKey()), 14, P.text, true);
            lab.setPadding(0, dp(10), 0, 0);
            box.addView(lab);
            EditText input = styledInput(new EditText(this));
            input.setText(e.getValue());
            input.setSingleLine(e.getValue().length() <= 200);
            input.setTextDirection(View.TEXT_DIRECTION_LTR);
            input.setGravity(android.view.Gravity.START
                    | android.view.Gravity.CENTER_VERTICAL);
            box.addView(input);
            extraInputs.put(e.getKey(), input);
        }
        sheet(existing != null
                ? getString(R.string.edit_config_title, proto)
                : getString(R.string.add_manual_proto, proto), box, () -> {
            ManualProfile.Fields fields = new ManualProfile.Fields();
            fields.protocol = proto;
            fields.name = name.getText().toString();
            fields.address = address.getText().toString();
            fields.port = port.getText().toString();
            fields.uuid = textOf(f, "uuid");
            fields.flow = textOf(f, "flow");
            fields.encryption = textOf(f, "encryption");
            fields.password = textOf(f, "password");
            fields.method = textOf(f, "method");
            fields.username = textOf(f, "username");
            fields.obfs = textOf(f, "obfs");
            fields.obfsPassword = textOf(f, "obfsPassword");
            fields.pinSha256 = textOf(f, "pinSha256");
            fields.privateKey = textOf(f, "privateKey");
            fields.publicKey = textOf(f, "publicKey");
            fields.localAddress = textOf(f, "localAddress");
            fields.mtu = textOf(f, "mtu");
            java.util.Set<String> vis = ManualProfile.visibleFields(proto,
                    ManualProfile.TRANSPORTS[transportIdx[0]],
                    ManualProfile.SECURITIES[securityIdx[0]]);
            fields.transport = vis.contains("transport")
                    ? ManualProfile.TRANSPORTS[transportIdx[0]] : "";
            fields.security = vis.contains("security")
                    ? ManualProfile.SECURITIES[securityIdx[0]] : "";
            fields.sni = vis.contains("sni") ? textOf(f, "sni") : init.sni;
            fields.host = vis.contains("host") ? textOf(f, "host") : init.host;
            fields.path = vis.contains("path") ? textOf(f, "path") : init.path;
            fields.fingerprint = vis.contains("fingerprint") ? textOf(f, "fingerprint") : init.fingerprint;
            fields.publicKeyReality = vis.contains("publicKeyReality") ? textOf(f, "publicKeyReality") : init.publicKeyReality;
            fields.shortId = vis.contains("shortId") ? textOf(f, "shortId") : init.shortId;
            fields.credential = textOf(f, "credential");
            fields.mux = vis.contains("mux") ? textOf(f, "mux") : init.mux;
            fields.finalMask = vis.contains("finalMask") ? textOf(f, "finalMask") : init.finalMask;
            fields.dialMode = vis.contains("dialMode") ? textOf(f, "dialMode") : init.dialMode;
            fields.decoySni = vis.contains("decoySni") ? textOf(f, "decoySni") : init.decoySni;
            fields.tcpUserTimeout = vis.contains("tcpUserTimeout") ? textOf(f, "tcpUserTimeout") : init.tcpUserTimeout;
            fields.browserDialer = vis.contains("browserDialer") ? textOf(f, "browserDialer") : init.browserDialer;
            fields.targetStrategy = vis.contains("targetStrategy") ? textOf(f, "targetStrategy") : init.targetStrategy;
            fields.allowInsecure = vis.contains("allowInsecure") ? textOf(f, "allowInsecure") : "";
            fields.alpn = vis.contains("alpn") ? textOf(f, "alpn") : init.alpn;
            fields.cipherSuites = vis.contains("cipherSuites") ? textOf(f, "cipherSuites") : init.cipherSuites;
            fields.curvePreferences = vis.contains("curvePreferences") ? textOf(f, "curvePreferences") : init.curvePreferences;
            fields.sessionResumption = vis.contains("sessionResumption") ? textOf(f, "sessionResumption") : init.sessionResumption;
            fields.ech = vis.contains("ech") ? textOf(f, "ech") : init.ech;
            fields.verifyName = vis.contains("verifyName") ? textOf(f, "verifyName") : init.verifyName;
            fields.certFingerprint = vis.contains("certFingerprint") ? textOf(f, "certFingerprint") : init.certFingerprint;
            fields.spiderX = vis.contains("spiderX") ? textOf(f, "spiderX") : init.spiderX;
            fields.pqv = vis.contains("pqv") ? textOf(f, "pqv") : init.pqv;
            fields.mode = vis.contains("mode") ? textOf(f, "mode") : init.mode;
            fields.serviceName = vis.contains("serviceName") ? textOf(f, "serviceName") : init.serviceName;
            fields.headerType = vis.contains("headerType") ? textOf(f, "headerType") : init.headerType;
            fields.alterId = vis.contains("alterId") ? textOf(f, "alterId") : init.alterId;
            if (isCustom) {
                for (String k : new String[]{"customKind",
                        "customVariant", "coreMinVersion"}) {
                    String v = init.extraParams.get(k);
                    if (v != null && !v.trim().isEmpty())
                        fields.extraParams.put(k, v.trim());
                }
            }
            for (java.util.Map.Entry<String, EditText> e
                    : extraInputs.entrySet()) {
                String v = e.getValue().getText().toString().trim();
                if (!v.isEmpty()) fields.extraParams.put(e.getKey(), v);
            }
            java.util.List<String> errors = ManualProfile.validate(fields);
            String link = errors.isEmpty() ? ManualProfile.build(fields) : "";
            List<Profile> found = link.isEmpty()
                    ? new ArrayList<>() : Profile.parseImport(link);
            if (found.isEmpty() || !found.get(0).isConnectable()) {
                toast(getString(R.string.manual_invalid)
                        + (errors.isEmpty() ? "" : " (" + joinStr(", ", errors) + ")"));
                return false;
            }
            if (existing != null) {
                Profile saved = ManualProfile.toEditedProfile(fields);
                if (saved == null) {
                    toast(getString(R.string.manual_invalid));
                    return false;
                }
                // Atomic on fresh data (audit v2.53): deleted
                // while editing is never resurrected, an edited
                // identity colliding with another profile is
                // refused, and favorites/selection move only
                // after the save succeeds.
                final int[] editResult = {0};
                boolean editOk = store.updateData(d -> {
                    editResult[0] = Subscription.replaceEdited(
                            d.profiles, existing.id, saved);
                    return editResult[0] == 1;
                });
                if (editResult[0] != 1) {
                    // Keep sheet + user edits (audit v2.53).
                    toast(getString(R.string.import_rejected,
                            fmtNum(1)));
                    return false;
                }
                if (!editOk) {
                    toastSaveFailed();
                    return false;
                }
                profiles = store.loadProfiles();
                java.util.Set<String> favs = favoriteIds();
                if (favs.remove(existing.id)) {
                    favs.add(saved.id);
                    store.setStr("favoriteIds", joinStr(",", favs));
                }
                if (selected != null && selected.id.equals(existing.id)) {
                    selected = saved;
                    store.setSelectedId(saved.id);
                }
                toast(getString(R.string.profile_edited));
                IcyWidgetProvider.refreshAll(this);
                if (existing.id.equals(IcyVpnService.activeId)
                        || saved.id.equals(IcyVpnService.activeId))
                    reconnectAfterSettings(saved.id);
            } else {
                // Fresh atomic add (audit v2.53): stale in-memory
                // list lost concurrent merges; save result was
                // ignored while selection already moved.
                final int[] addedBox = {0};
                boolean addOk = store.updateData(d -> {
                    addedBox[0] = Subscription.addManual(
                            d.profiles, found);
                    return addedBox[0] > 0;
                });
                if (addedBox[0] > 0 && addOk) {
                    profiles = store.loadProfiles();
                    selected = found.get(0);
                    store.setSelectedId(selected.id);
                } else if (addedBox[0] > 0) {
                    toastSaveFailed();
                    return false;
                } else {
                    toast(getString(R.string.import_rejected,
                            fmtNum(found.size())));
                    return false; // keep edits on duplicate
                }
            }
            buildShell();
            return true;
        }, true);
    }

    private static String textOf(java.util.Map<String, EditText> f, String key) {
        EditText e = f.get(key);
        return e == null ? "" : e.getText().toString();
    }

    /** Edit subscription name/link (owner): stable id, HTTPS only
     *  unless insecure HTTP was explicitly opted in, ping cleared
     *  until retest, refresh from the new link after save, previous
     *  configs kept until the refresh merge replaces them. */
    void promptEditSubscription(Subscription sub) {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(0, dp(6), 0, 0);
        EditText name = styledInput(new EditText(this));
        name.setHint(getString(R.string.sub_name_hint)
                + " (" + sub.displayTitle() + ")");
        name.setText(sub.userTitle);
        box.addView(name);
        EditText link = styledInput(new EditText(this));
        link.setHint("https://…");
        link.setText(sub.url);
        link.setInputType(InputType.TYPE_TEXT_VARIATION_URI);
        link.setTextDirection(View.TEXT_DIRECTION_LTR);
        box.addView(link);
        // Full edit fields (owner): every Subscription user field
        // is editable here and persisted by StoreData.
        java.util.Map<String, EditText> extra =
                new java.util.LinkedHashMap<>();
        String[][] fields = {
            {"userAgent", "User Agent", sub.userAgent},
            {"filterInclude", "Filter include", sub.filterInclude},
            {"filterExclude", "Filter exclude", sub.filterExclude},
            {"overrideAddress", "Override address", sub.overrideAddress},
            {"overridePort", "Override port",
                sub.overridePort > 0 ? String.valueOf(sub.overridePort) : ""},
            {"userIntervalHours", "Update interval (hours)",
                sub.userIntervalHours >= 0
                        ? String.valueOf(sub.userIntervalHours) : ""},
            {"exitProxyId", "Exit proxy config id", sub.exitProxyId},
        };
        for (String[] fd : fields) {
            EditText e = styledInput(new EditText(this));
            e.setHint(fd[1]);
            e.setText(fd[2]);
            e.setTextDirection(View.TEXT_DIRECTION_LTR);
            box.addView(e);
            extra.put(fd[0], e);
        }
        StringBuilder hdr = new StringBuilder();
        for (java.util.Map.Entry<String, String> e
                : sub.customHeaders.entrySet()) {
            if (hdr.length() > 0) hdr.append("\n");
            hdr.append(e.getKey()).append(": ").append(e.getValue());
        }
        EditText headers = styledInput(new EditText(this));
        headers.setHint("Headers (Name: value per line)");
        headers.setText(hdr.toString());
        headers.setTextDirection(View.TEXT_DIRECTION_LTR);
        box.addView(headers);
        android.widget.CheckBox insecureHttp =
                new android.widget.CheckBox(this);
        insecureHttp.setText(R.string.sub_allow_insecure_http);
        insecureHttp.setChecked(sub.allowInsecureHttp);
        insecureHttp.setTextColor(P.text);
        box.addView(insecureHttp);
        android.widget.CheckBox autoUpd =
                new android.widget.CheckBox(this);
        autoUpd.setText(R.string.sub_auto_update);
        autoUpd.setChecked(sub.autoUpdate);
        autoUpd.setTextColor(P.text);
        box.addView(autoUpd);
        final Dialog[] holder = new Dialog[1];
        Button save = btn(getString(R.string.save), P.primary, P.onPrimary);
        save.setOnClickListener(v -> {
            String newUrl = link.getText().toString().trim();
            for (Subscription other : store.loadSubscriptions()) {
                if (!other.id.equals(sub.id)
                        && other.url.equals(newUrl)) {
                    toast(getString(R.string.sub_edit_duplicate));
                    return;
                }
            }
            // Strict parse + validateEdit BEFORE mutating the
            // stored object: invalid values were silently
            // coerced (99999->65535, text->0) with an "edited"
            // toast (audit v2.51).
            int parsedPort; long parsedInterval;
            try {
                String op0 = extra.get("overridePort").getText()
                        .toString().trim();
                parsedPort = op0.isEmpty() ? 0 : Integer.parseInt(op0);
                String ui0 = extra.get("userIntervalHours").getText()
                        .toString().trim();
                parsedInterval = ui0.isEmpty() ? -1
                        : Long.parseLong(ui0);
            } catch (NumberFormatException nfe) {
                toast(getString(R.string.sub_edit_invalid));
                return;
            }
            Subscription probe = new Subscription();
            probe.url = newUrl;
            probe.allowInsecureHttp = insecureHttp.isChecked();
            probe.overridePort = parsedPort;
            probe.overrideAddress = extra.get("overrideAddress")
                    .getText().toString().trim();
            probe.userIntervalHours = parsedInterval;
            probe.userAgent = extra.get("userAgent").getText()
                    .toString().trim();
            for (String line : headers.getText().toString()
                    .split("\n")) {
                int c = line.indexOf(':');
                if (c > 0) probe.customHeaders.put(
                        line.substring(0, c).trim(),
                        line.substring(c + 1).trim());
            }
            if (!probe.validateEdit().isEmpty()) {
                toast(getString(R.string.sub_edit_invalid));
                return;
            }
            sub.allowInsecureHttp = insecureHttp.isChecked();
            String err = sub.editNameAndUrl(name.getText().toString(),
                    newUrl);
            if (!err.isEmpty()) {
                toast(getString(R.string.sub_edit_invalid));
                return;
            }
            sub.userAgent = extra.get("userAgent").getText()
                    .toString().trim();
            sub.filterInclude = extra.get("filterInclude").getText()
                    .toString().trim();
            sub.filterExclude = extra.get("filterExclude").getText()
                    .toString().trim();
            sub.overrideAddress = extra.get("overrideAddress")
                    .getText().toString().trim();
            sub.overridePort = parsedPort;
            sub.userIntervalHours = parsedInterval;
            sub.fetchProxyId = ""; // dead field removed (v2.51)
            sub.exitProxyId = extra.get("exitProxyId").getText()
                    .toString().trim();
            sub.customHeaders.clear();
            for (String line : headers.getText().toString()
                    .split("\n")) {
                int c = line.indexOf(':');
                if (c > 0 && sub.customHeaders.size() < 32) {
                    sub.customHeaders.put(
                            line.substring(0, c).trim(),
                            line.substring(c + 1).trim());
                }
            }
            sub.autoUpdate = autoUpd.isChecked();
            if (!store.upsertSubscription(sub)) { toastSaveFailed(); return; }
            // Ping cleared until the user retests (owner rule).
            store.updateData(d -> {
                for (Profile pr : d.profiles) {
                    if (sub.id.equals(pr.subscriptionId)) {
                        pr.pingMs = -2; pr.tcpPingMs = -2;
                        pr.lastPingKind = "";
                    }
                }
                return true;
            });
            profiles = store.loadProfiles();
            SubscriptionFetcher.scheduleAll(this);
            if (holder[0] != null) holder[0].dismiss();
            toast(getString(R.string.sub_edited));
            buildShell();
            fetchSubscription(sub.url);
        });
        box.addView(save);
        ScrollView sv = new ScrollView(this);
        sv.addView(box);
        holder[0] = sheet(getString(R.string.sub_edit), sv, null, false);
    }

    void promptSubscription() {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(0, dp(6), 0, 0);
        EditText input = styledInput(new EditText(this));
        input.setHint("https://…");
        // Owner: link field empty by default, no ready link inside.
        input.setInputType(InputType.TYPE_TEXT_VARIATION_URI);
        input.setTextDirection(View.TEXT_DIRECTION_LTR);
        box.addView(input);
        final Dialog[] holder = new Dialog[1];
        Button fetch = btn(getString(R.string.fetch), P.primary, P.onPrimary);
        fetch.setOnClickListener(v -> {
            if (holder[0] != null) holder[0].dismiss();
            fetchSubscription(input.getText().toString().trim());
        });
        box.addView(fetch);
        holder[0] = sheet(getString(R.string.sub_link_title), box, null, false);
    }

    void fetchSubscription(String url) {
        if (url.isEmpty()) return;
        Subscription sub = new Subscription(url);
        // Preserve stored headers/settings if this subscription exists.
        for (Subscription existing : store.loadSubscriptions()) {
            if (existing.id.equals(sub.id)
                    || existing.url.equals(sub.url)) sub = existing;
        }
        final Subscription target = sub;
        // Validate before persisting: an invalid/http link must
        // not leave an empty auto-updating subscription behind.
        String urlErr = Subscription.validateUrl(target.url,
                target.allowInsecureHttp);
        if (!urlErr.isEmpty()) {
            toast(getString(R.string.sub_fetch_failed, urlErr));
            return;
        }
        boolean known = false;
        for (Subscription e : store.loadSubscriptions())
            if (e.id.equals(target.id)) known = true;
        if (!known && !store.upsertSubscription(target)) {
            toast(getString(R.string.sub_fetch_failed, "save"));
            return;
        }
        toast(getString(R.string.fetching_sub));
        if (target.isHttp()) toast(getString(R.string.sub_http_warning));
        new Thread(() -> {
            try {
                Subscription.MergeResult merged = SubscriptionFetcher.refresh(this, target);
                handler.post(() -> {
                    profiles = store.loadProfiles();
                    for (Profile pr : profiles) {
                        if (pr.id.equals(store.getSelectedId())) selected = pr;
                    }
                    if (selected == null && !profiles.isEmpty()
                            && store.getSelectedId().isEmpty())
                        selected = profiles.get(0);
                    toast(getString(R.string.stations_arrived,
                            fmtNum(merged.added)));
                    if (merged.filterEmptied) toast(getString(
                            R.string.sub_filter_emptied));
                    buildShell();
                });
            } catch (Exception e) {
                handler.post(() -> toast(getString(R.string.sub_fetch_failed,
                        String.valueOf(e.getMessage()))));
            }
        }).start();
    }

    void promptPaste() {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(0, dp(6), 0, 0);
        EditText input = styledInput(new EditText(this));
        input.setHint(R.string.paste_hint);
        input.setMinLines(4);
        input.setGravity(Gravity.TOP);
        input.setTextDirection(View.TEXT_DIRECTION_LTR);
        box.addView(input);
        final Dialog[] holder = new Dialog[1];
        Button add = btn(getString(R.string.add), P.primary, P.onPrimary);
        add.setOnClickListener(v -> {
            String text = input.getText().toString();
            List<Profile> found = Profile.parseImport(text);
            if (found.isEmpty()) { toast(getString(R.string.invalid_link)); return; }
            profiles = store.loadProfiles();
            int added = Subscription.addManual(profiles, found);
            if (!store.saveProfiles(profiles)) {
                toastSaveFailed(); return;
            }
            if (added > 0) {
                selected = found.get(0);
                store.setSelectedId(selected.id);
            }
            toast(getString(R.string.configs_added, fmtNum(added)));
            if (profiles.size() >= StoreData.MAX_PROFILES
                    && added < found.size()) {
                toast(getString(R.string.import_rejected,
                        fmtNum(found.size() - added)));
            }
            String trimmed = text.trim();
            if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
                Profile.ImportReport rep = Profile.parseJsonImportReport(trimmed);
                int rejected = rep.rejectedDangerous
                        + rep.rejectedUnsupported + rep.rejectedInvalid;
                if (rejected > 0) {
                    toast(getString(R.string.import_rejected, fmtNum(rejected)));
                }
            }
            if (holder[0] != null) holder[0].dismiss();
            buildShell();
        });
        box.addView(add);
        holder[0] = sheet(getString(R.string.paste_config_title), box, null, false);
    }

    /** Test real delays only: core outbound delay per config, one by
     *  one, result beside that same config, -1 when it does not
     *  answer. TCPing results are not touched. */
    void testAll() { testRealDelay(null); }
    void testRealDelay(Profile only) {
        if (pingBusy) { toast(getString(R.string.testing_ping)); return; }
        List<Profile> snapshot = only != null
                ? new ArrayList<>(java.util.Collections.singletonList(only))
                : new ArrayList<>(profiles);
        // Engine protocols (TUIC/Naive/AnyTLS/ShadowTLS/Aether/
        // Psiphon) have no Xray probe: measuring them always
        // recorded -1 and auto-delete could remove the profile
        // (audit v2.30). Skip like TCPing does.
        snapshot.removeIf(pr -> !pr.pingApplicable()
                || XrayConfig.needsEngine(pr)
                || SingBoxEngine.isSingBoxProtocol(pr.protocol));
        if (snapshot.isEmpty()) {
            toast(getString(only != null ? R.string.ping_not_applicable
                    : R.string.no_station_title));
            return;
        }
        pingBusy = true;
        pingCancel = false;
        pingEpochAtStart = Health.PING_EPOCH.get();
        toast(getString(R.string.testing_ping));
        setScanning(true, getString(R.string.test_real_delay));
        new Thread(() -> {
            java.util.Map<String, Long> results = new java.util.HashMap<>();
            for (Profile pr : snapshot) {
                // Real cancel: stop before the next config; ones
                // not measured keep their old value, never -1.
                if (pingCancel) break;
                long v;
                try { v = measure(pr); } catch (Throwable e) { v = -1; }
                if (pingCancel) break; // discard post-cancel result
                results.put(pr.id, Health.normalizeMeasuredPing(v));
            }
            mergePingResults(results, false);
            pingBusy = false;
            pingCancel = false;
        }).start();
    }

    // ---------- Live status + log (Tools) ----------
    void addCockpitCards(LinearLayout content) {
        LinearLayout c = card();
        c.addView(tv(getString(R.string.cockpit_title), 17, P.text, true));
        long dur = IcyVpnService.running ? (System.currentTimeMillis() - IcyVpnService.startedAt) / 1000 : 0;
        c.addView(tv(getString(R.string.status_label, svcStatus()), 15, P.text, false));
        c.addView(tv(getString(R.string.active_server, IcyVpnService.activeName.isEmpty() ? "—" : IcyVpnService.activeName), 15, P.muted, false));
        c.addView(tv(getString(R.string.connection_duration, fmtDur(dur)), 15, P.muted, false));
        c.addView(tv(getString(R.string.download_upload, fmtBytes(IcyVpnService.downBytes), fmtBytes(IcyVpnService.upBytes)), 15, P.teal, false));
        c.addView(tv(getString(R.string.selected_ping, selected != null ? pingText(selected.pingMs) : "—"), 15, P.muted, false));
        content.addView(c);

        if (selected != null) {
            LinearLayout det = card();
            det.addView(tv(getString(R.string.server_card), 16, P.text, true));
            det.addView(tv(selected.name + "\n" + selected.badge() + "\n" + selected.address + ":" + selected.port, 14, P.muted, false));
            Button copyBtn = btn(getString(R.string.copy_config_link), P.surface2, P.primaryLight);
            copyBtn.setOnClickListener(v -> copy(shareLink(selected)));
            det.addView(copyBtn);
            content.addView(det);
        }

        LinearLayout logCard = card();
        logCard.addView(tv(getString(R.string.log_title), 16, P.text, true));
        StringBuilder sb = new StringBuilder();
        synchronized (IcyVpnService.logs) {
            for (String[] e : IcyVpnService.logs) sb.append(renderLog(e)).append("\n");
        }
        TextView logView = tv(sb.length() == 0 ? "—" : sb.toString(), 12, P.muted, false);
        logView.setTextDirection(View.TEXT_DIRECTION_FIRST_STRONG);
        logView.setTypeface(Typeface.MONOSPACE);
        logCard.addView(logView);
        Button refresh = btn(getString(R.string.refresh), P.surface2, P.primaryLight);
        refresh.setOnClickListener(v -> buildShell());
        logCard.addView(refresh);
        content.addView(logCard);
    }

    /** Settings category: titled collapsible subsection, persisted. */
    LinearLayout settingsCategory(int labelRes, String key) {
        boolean open = store.getBool("settingsOpen:" + key, "ui".equals(key));
        LinearLayout box = aeCollapsible(content, getString(labelRes), open);
        // Persist open/closed: wrap the header toggle.
        View head = content.getChildAt(content.getChildCount() - 2);
        head.setOnClickListener(v -> {
            boolean show = box.getVisibility() != View.VISIBLE;
            box.setVisibility(show ? View.VISIBLE : View.GONE);
            if (head instanceof Button) {
                ((Button) head).setText(getString(labelRes)
                        + (show ? "  \u2303" : "  \u2304"));
            }
            if (show && animatorScale() > 0f) {
                box.setAlpha(0f);
                box.animate().alpha(1f).setDuration(dur(180)).start();
            }
            store.setBool("settingsOpen:" + key, show);
        });
        return box;
    }


    Button textSetting(int labelRes, String key, String def, boolean password) {
        String cur = store.getStr(key, def);
        Button b = btn(getString(labelRes) + ": "
                + (cur.isEmpty() ? "—" : password ? "••••" : cur),
                P.surface2, P.primaryLight);
        b.setOnClickListener(v -> promptText(labelRes, labelRes, cur, password,
                val -> { store.setStr(key, val.trim()); buildShell(); }));
        return b;
    }

    /** LAN credential setting: stored encrypted, never plaintext. */
    Button secretTextSetting(int labelRes, String key, boolean password) {
        String cur = store.getSecretStr(key);
        Button b = btn(getString(labelRes) + ": "
                + (cur.isEmpty() ? "—" : password ? "••••" : cur),
                P.surface2, P.primaryLight);
        b.setOnClickListener(v -> promptText(labelRes, labelRes, cur, password,
                val -> {
                    if (!store.setSecretStr(key, val.trim()))
                        toast(warnText("ذخیره امن ممکن نشد؛ ذخیره نشد.",
                                "Secure storage unavailable; not saved."));
                    else reconnectAfterSettings();
                    buildShell();
                }));
        return b;
    }

    /** Text setting that refuses values the core/service would
     *  reject at connect time (Settings must really work). */
    Button validatedTextSetting(int labelRes, String key, String def,
            java.util.function.Predicate<String> valid) {
        String cur = store.getStr(key, def);
        Button b = btn(getString(labelRes) + ": "
                + (cur.isEmpty() ? "—" : cur), P.surface2, P.primaryLight);
        b.setOnClickListener(v -> promptText(labelRes, labelRes, cur, false,
                val -> {
                    String t = val.trim();
                    if (valid.test(t)) {
                        store.setStr(key, t);
                        reconnectAfterSettings();
                    } else {
                        toast(warnText("مقدار معتبر نیست؛ ذخیره نشد.",
                                "Invalid value; not saved."));
                    }
                    buildShell();
                }));
        return b;
    }
    TextView explain(String fa, String en) {
        TextView t = tv(warnText(fa, en), 12, P.muted, false);
        t.setPadding(dp(6), dp(1), dp(6), dp(4));
        return t;
    }

    Button intSetting(int labelRes, String key, int def) {
        Button b = btn(getString(labelRes) + ": " + store.getInt(key, def),
                P.surface2, P.primaryLight);
        b.setOnClickListener(v -> promptText(labelRes, labelRes,
                String.valueOf(store.getInt(key, def)), false, val -> {
                    try {
                        store.setInt(key, Integer.parseInt(val.trim()));
                        reconnectAfterSettings();
                    } catch (Exception ignored) {}
                    buildShell();
                }));
        return b;
    }

    /** PattNG settings extension cards (all real, saved + applied). */
    LinearLayout pattUiCard() {
        LinearLayout c = card();
        c.addView(toggle(getString(R.string.notif_speed), "notifSpeed", true));
        c.addView(toggle(getString(R.string.set_delete_confirm), "deleteConfirm", true));
        c.addView(toggle(getString(R.string.set_two_column), "twoColumn", false));
        c.addView(toggle(getString(R.string.set_all_group), "allGroupTab", true));
        c.addView(toggle(getString(R.string.set_dynamic_color), "dynamicColor", false));
        return c;
    }

    LinearLayout pattVpnCard() {
        LinearLayout c = card();
        c.addView(toggle(getString(R.string.set_prefer_ipv6), "preferIpv6", false));
        c.addView(explain("در پاسخ DNS اول IPv6 ترجیح داده می‌شود؛ مسیر IPv6 همیشه داخل TUN است.",
                "Prefer IPv6 answers in DNS; IPv6 is always routed into the TUN."));
        c.addView(toggle(getString(R.string.set_local_dns), "localDns", false));
        if (store.getBool("localDns", false)) {
            c.addView(tv(warnText(
                    "DNS محلی فقط برای نام‌های محلی (local/lan) استفاده می‌شود؛ برای بقیه دامنه‌ها از تونل می‌رود.",
                    "Local DNS is used only for local names (local/lan); other domains resolve through the tunnel."),
                    12, P.amber, false));
        }
        c.addView(validatedTextSetting(R.string.set_vpn_iface, "vpnIfaceAddr",
                "172.19.0.1", Routing::isValidTunAddrV4));
        c.addView(tv(getString(R.string.set_hev_note), 12, P.muted, false));
        c.addView(tv(getString(R.string.set_mode_help), 12, P.muted, false));
        return c;
    }

    LinearLayout pattCoreCard() {
        LinearLayout c = card();
        c.addView(toggle(getString(R.string.sniffing), "sniffing", true));
        c.addView(toggle(getString(R.string.set_sniff_route), "sniffingRouteOnly", true));
        c.addView(toggle(getString(R.string.set_local_proxy), "localProxy", true));
        c.addView(toggle(getString(R.string.set_allow_lan), "lanShare", false));
        c.addView(toggle(getString(R.string.set_dynamic_port), "dynamicPort", false));
        c.addView(intSetting(R.string.set_socks_port, "socksPort", 10808));
        c.addView(secretTextSetting(R.string.set_proxy_user, "proxyUser", false));
        c.addView(secretTextSetting(R.string.set_proxy_pass, "proxyPass", true));
        c.addView(toggle(getString(R.string.set_socks_udp), "socksUdp", true));
        c.addView(settingChooser(getString(R.string.set_log_level),
                new String[]{"debug", "info", "warning", "error", "none"},
                new String[]{"debug", "info", "warning", "error", "none"},
                "logLevel", "warning"));
        c.addView(settingChooser(getString(R.string.set_domain_strategy),
                new String[]{"AsIs", "IPIfNonMatch", "IPOnDemand"},
                new String[]{"AsIs", "IPIfNonMatch", "IPOnDemand"},
                "domainStrategy", "AsIs"));
        c.addView(tv(getString(R.string.set_observatory), 15, P.text, true));
        c.addView(settingChooser(getString(R.string.set_obs_type),
                new String[]{"leastPing", "leastLoad"},
                new String[]{"leastPing", "leastLoad"},
                "observatoryType", "leastPing"));
        c.addView(intSetting(R.string.set_obs_interval, "observatoryInterval", 180));
        return c;
    }

    LinearLayout pattDnsCard() {
        LinearLayout c = card();
        c.addView(validatedTextSetting(R.string.set_remote_dns, "dns",
                "1.1.1.1", v -> XrayConfig.isValidDnsSetting(
                        v, store.getStr("dnsMode", "plain"), false)));
        c.addView(validatedTextSetting(R.string.set_direct_dns, "directDns",
                "", v -> XrayConfig.isValidDnsSetting(
                        v, store.getStr("dnsMode", "plain"), true)));
        if (!store.getStr("directDns", "").trim().isEmpty()) {
            c.addView(tv(warnText(
                    "DNS مستقیم فقط برای دامنه‌های ایرانی استفاده می‌شود و جایگزین DNS تونل برای بقیه سایت‌ها نیست.",
                    "Direct DNS is used only for Iranian domains; it never replaces tunnel DNS for other sites."),
                    12, P.amber, false));
        }
        c.addView(toggle(getString(R.string.set_dns_parallel), "dnsParallel", false));
        c.addView(explain("پرسش DNS هم‌زمان از چند سرور؛ سریع‌تر ولی مصرف بیشتر.",
                "Query DNS servers in parallel; faster, more traffic."));
        c.addView(toggle(getString(R.string.set_dns_stale), "dnsServeStale", true));
        c.addView(explain("پاسخ منقضی DNS تا رسیدن پاسخ تازه استفاده می‌شود.",
                "Serve stale DNS answers while refreshing."));
        c.addView(validatedTextSetting(R.string.set_dns_hosts, "dnsHosts",
                "", XrayConfig::isValidDnsHosts));
        return c;
    }

    LinearLayout pattAdvancedCard() {
        LinearLayout c = card();
        c.addView(toggle(getString(R.string.set_boot), "connectAfterBoot", false));
        c.addView(toggle(getString(R.string.set_exit_ip_auto), "exitIpAuto", true));
        Button sysVpn = btn(getString(R.string.set_system_vpn),
                P.surface2, P.primaryLight);
        sysVpn.setOnClickListener(v -> {
            try {
                startActivity(new Intent("android.settings.VPN_SETTINGS"));
            } catch (Exception e) {
                toast(getString(R.string.set_system_vpn));
            }
        });
        c.addView(sysVpn);
        c.addView(textSetting(R.string.set_real_delay_url, "realDelayUrl",
                "https://www.google.com/generate_204", false));
        c.addView(intSetting(R.string.set_concurrent, "concurrentTests", 16));
        c.addView(textSetting(R.string.set_conn_info_url, "connInfoUrl",
                "https://www.cloudflare.com/cdn-cgi/trace", false));
        c.addView(toggle(getString(R.string.set_auto_delete), "autoDeleteInvalid", false));
        c.addView(toggle(getString(R.string.set_auto_sort), "autoSort", false));
        return c;
    }

    // ---------- Settings: six categories, everything titled ----------
    // UI / VPN / Core / DNS / Routing / App. Backup, geo and asset
    // files moved here from the removed Tools tab; diagnostics/log
    // too, so no function was lost.
    void showSettings() {
        pageHeader(R.string.page_settings_title);

        LinearLayout ui = settingsCategory(R.string.settings_ui_section, "ui");
        ui.addView(languageCard());
        ui.addView(appearanceCard());
        ui.addView(pattUiCard());
        ui.addView(iconCard());

        LinearLayout vpnBox = settingsCategory(R.string.settings_vpn_section, "vpn");
        LinearLayout vpn = card();
        vpn.addView(toggle(getString(R.string.ipv6_route), "ipv6", true));
        vpn.addView(explain("IPv6 همیشه داخل TUN مسیریابی می‌شود تا نشت نکند؛ این گزینه راهبرد پرسش DNS است.",
                "IPv6 is always routed into the TUN (no leak); this sets the DNS query strategy."));
        vpn.addView(toggle(getString(R.string.proxy_only), "proxyOnly", false));
        if (store.getBool("proxyOnly", false)) {
            vpn.addView(tv(warnText(
                    "حالت فقط‌پروکسی: TUN ساخته نمی‌شود؛ فقط برنامه‌هایی که دستی پروکسی می‌گیرند داخل تونل‌اند و بقیه مستقیم می‌روند. Per-app و kill switch در این حالت اثر ندارند.",
                    "Proxy-only: no TUN is created; only apps configured with the proxy use the tunnel, everything else goes direct. Per-app and kill switch have no effect in this mode."),
                    12, P.amber, false));
        }
        vpn.addView(toggle(getString(R.string.kill_switch), "killSwitch", false));
        vpn.addView(tv(getString(R.string.kill_switch_note), 12, P.muted, false));
        if (store.getBool("killSwitch", false)
                && android.os.Build.VERSION.SDK_INT < 29) {
            vpn.addView(tv(warnText(
                    "این گوشی اندروید کمتر از 10 دارد؛ حالت مسدودکننده TUN در آن پشتیبانی نمی‌شود.",
                    "This phone runs Android below 10; TUN blocking mode is not supported there."),
                    12, P.amber, false));
        }
        if (store.getBool("proxyOnly", false)
                && !Routing.PER_APP_OFF.equals(
                        Routing.normalizePerAppMode(store.loadPerApp().mode))) {
            vpn.addView(tv(getString(R.string.perapp_proxy_only),
                    12, P.amber, false));
        }
        vpn.addView(toggle(getString(R.string.auto_reconnect), "autoReconnect", true));
        vpn.addView(explain("در قطع شدن، همان کانفیگ با مکث افزایشی و سقف تلاش دوباره وصل می‌شود؛ کانفیگ عوض نمی‌شود.",
                "On failure the same config reconnects with capped backoff; the config never switches."));
        Button mtuBtn = btn(getString(R.string.mtu_settings) + ": "
                + store.getInt("mtu", 1400), P.surface2, P.primaryLight);
        mtuBtn.setOnClickListener(v -> promptMtu());
        vpn.addView(mtuBtn);
        vpnBox.addView(vpn);
        vpnBox.addView(pattVpnCard());

        LinearLayout coreBox = settingsCategory(R.string.settings_core_section, "core");
        coreBox.addView(coreCard());
        coreBox.addView(pattCoreCard());
        coreBox.addView(geoCard());
        coreBox.addView(assetFilesCard());

        LinearLayout dnsBox = settingsCategory(R.string.settings_dns_section, "dns");
        dnsBox.addView(dnsCard());
        dnsBox.addView(pattDnsCard());

        LinearLayout routingBox = settingsCategory(
                R.string.settings_routing_section, "routing");
        LinearLayout route = card();
        // Iran-direct / block-ads / block-+18 live in the
        // Apps & Routing tab (owner), not Settings.
        route.addView(toggle(getString(R.string.lan_bypass), "lanBypass", true));
        route.addView(explain("آدرس‌های شبکه محلی مستقیم می‌روند تا چاپگر و مودم در دسترس بمانند.",
                "LAN addresses go direct so local devices stay reachable."));
        route.addView(toggle(getString(R.string.block_quic), "blockQuic", false));
        route.addView(explain("UDP/443 مسدود می‌شود تا برنامه‌ها به TCP/TLS برگردند.",
                "Blocks UDP/443 so apps fall back to TCP/TLS."));
        routingBox.addView(route);
        routingBox.addView(rulesCard());

        LinearLayout appBox = settingsCategory(R.string.settings_app_section, "app");
        appBox.addView(pattAdvancedCard());
        LinearLayout notifCard = card();
        notifCard.addView(toggle(getString(R.string.notif_speed),
                "notifSpeed", true));
        if (android.os.Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(android.Manifest.permission
                        .POST_NOTIFICATIONS)
                        != android.content.pm.PackageManager
                                .PERMISSION_GRANTED) {
            Button notifPerm = btn(
                    getString(R.string.notif_perm_settings),
                    P.surface2, P.primaryLight);
            notifPerm.setOnClickListener(v -> {
                try {
                    Intent i = new Intent(android.provider.Settings
                            .ACTION_APP_NOTIFICATION_SETTINGS)
                            .putExtra(android.provider.Settings
                                    .EXTRA_APP_PACKAGE,
                                    getPackageName());
                    startActivity(i);
                } catch (Exception e) {
                    toast(String.valueOf(e.getMessage()));
                }
            });
            notifCard.addView(notifPerm);
        }
        notifCard.addView(allowInsecureToggle());
        notifCard.addView(tv(warnText(
                "دامنه: این گزینه برای همه پروفایل‌هاست و بررسی گواهی را خاموش می‌کند؛ فقط وقتی روشن کنید که سرور خودتان گواهی معتبر ندارد و pin هم ندارید. لینک یا فایل واردشده نمی‌تواند آن را روشن کند.",
                "Scope: this applies to ALL profiles and skips certificate verification; enable it only for your own server without a valid certificate or pin. An imported link/file cannot turn it on."),
                12, P.amber, false));
        appBox.addView(notifCard);
        appBox.addView(backupCard());
        LinearLayout diag = aeCollapsible(appBox,
                getString(R.string.tools_test_section), false);
        addCockpitCards(diag);
        // About/Update lives only in the Update tab (owner);
        // not duplicated in Settings or Help.
    }

    /** Chooser row: label + current value, opens the option sheet. */
    View settingChooser(String label, String[] values, String[] labels,
                        String key, String def) {
        String cur = store.getStr(key, def);
        int idx = 0;
        for (int i = 0; i < values.length; i++) {
            if (values[i].equals(cur)) idx = i;
        }
        final int curIdx = idx;
        Button b = btn(label + ": " + labels[curIdx] + "  ⌄",
                P.surface2, P.primaryLight);
        b.setOnClickListener(v -> optionSheet(label, labels, curIdx, pick -> {
            store.setStr(key, values[pick]);
            reconnectAfterSettings();
            buildShell();
        }));
        return b;
    }

    LinearLayout dnsCard() {
        LinearLayout c = card();
        Button dnsBtn = btn(getString(R.string.dns_settings) + ": "
                + store.getStr("dns", "1.1.1.1"), P.surface2, P.primaryLight);
        dnsBtn.setOnClickListener(v -> promptDns());
        c.addView(dnsBtn);
        String dnsMode = store.getStr("dnsMode", "plain");
        c.addView(prefOption(getString(R.string.dns_mode_plain), "plain".equals(dnsMode),
                () -> { store.setStr("dnsMode", "plain"); reconnectAfterSettings(); buildShell(); }));
        c.addView(prefOption(getString(R.string.dns_mode_doh), "doh".equals(dnsMode),
                () -> { store.setStr("dnsMode", "doh"); reconnectAfterSettings(); buildShell(); }));
        c.addView(prefOption(getString(R.string.dns_mode_tcp), "tcp".equals(dnsMode),
                () -> { store.setStr("dnsMode", "tcp"); reconnectAfterSettings(); buildShell(); }));
        c.addView(toggle(getString(R.string.fake_dns), "fakeDns", false));
        return c;
    }

    // ---------- Help ----------
    /** Update as a main tab (owner): version, repo, check,
     *  interval and Telegram live here; the home banner and the
     *  update dialog both lead to this same tab. */
    void showUpdate() {
        pageHeader(R.string.tab_update);
        String pending = validPendingUpdateTag();
        if (!pending.isEmpty()) {
            LinearLayout c = card();
            c.setBackground(rounded(P.surface, P.teal, 20));
            c.addView(tv(getString(R.string.update_available, pending),
                    16, P.text, true));
            // Real action (audit v2.53): card was dead text; tap
            // re-checks and opens the asset dialog for that release.
            Button dl = compactBtn(btn(getString(
                    R.string.update_download), P.teal, Color.WHITE), 13);
            dl.setOnClickListener(v -> checkUpdate(false));
            c.addView(dl);
            content.addView(c);
        }
        content.addView(aboutCard());
    }

    void showHelp() {
        pageHeader(R.string.page_help_title);
        LinearLayout trouble = card();
        trouble.addView(tv(getString(R.string.help_trouble_title), 17, P.red, true));
        trouble.addView(tv(getString(R.string.help_trouble_body), 14, P.text, false));
        Button logBtn = btn(getString(R.string.home_view_log),
                P.surface2, P.primaryLight);
        logBtn.setOnClickListener(v -> { tab = 3; buildShell(); });
        trouble.addView(logBtn);
        content.addView(trouble);
        content.addView(helpCard());
    }

    LinearLayout languageCard() {
        LinearLayout lang = card();
        lang.addView(tv(getString(R.string.language_title), 17, P.text, true));
        String pref = L10n.preference(this);
        String sysName = getString(L10n.FA.equals(L10n.resolve(L10n.SYSTEM, L10n.systemLanguage()))
                ? R.string.lang_name_fa : R.string.lang_name_en);
        lang.addView(langOption(getString(R.string.lang_system, sysName), L10n.SYSTEM, pref));
        lang.addView(langOption(getString(R.string.lang_fa), L10n.FA, pref));
        lang.addView(langOption(getString(R.string.lang_en), L10n.EN, pref));
        return lang;
    }

    LinearLayout aboutCard() {
        LinearLayout about = card();
        about.addView(tv(getString(R.string.about_title), 17, P.text, true));
        // Native core version loads libgojni: never on the UI thread
        // or merely by opening Settings; fill in asynchronously.
        TextView aboutBody = tv(getString(R.string.about_body, "—", currentVersion()),
                14, P.muted, false);
        about.addView(aboutBody);
        // No native core load just to show About (QA v2.17); "—".
        // PattNG-style update (owner 2026-12-28): fixed internal
        // repo, no repo field; current version, Check pre-release
        // toggle, Check for update button, Already latest state.
        about.addView(tv(getString(R.string.update_current,
                currentVersion()), 14, P.text, true));
        about.addView(toggle(getString(R.string.update_prerelease),
                "updatePrerelease", false));
        if (validPendingUpdateTag().isEmpty()
                && store.getLong("lastUpdateCheckMs", 0) > 0
                && store.getBool("lastUpdateLatest", false)) {
            about.addView(tv(getString(R.string.update_up_to_date,
                    currentVersion()), 14, P.teal, false));
        }
        Button check = compactBtn(btn(getString(R.string.update_check), P.surface2, P.primaryLight), 13);
        check.setOnClickListener(v -> checkUpdate(false));
        about.addView(check);
        // Scheduled check of the source project at the interval the
        // user set; everything updates from inside the app (geo,
        // subscriptions, free configs already scheduled; app release
        // check here). Interval 0 = manual only.
        long[] intervals = {0, 6, 24, 72, 168};
        long curInterval = store.getLong("updateIntervalHours", 24);
        String curLabel = curInterval <= 0
                ? getString(R.string.update_interval_off)
                : getString(R.string.update_interval_hours, fmtNum(curInterval));
        Button intervalBtn = compactBtn(btn(getString(R.string.update_interval,
                curLabel), P.surface2, P.primaryLight), 13);
        intervalBtn.setOnClickListener(v -> {
            String[] labels = new String[intervals.length];
            int sel = 0;
            for (int i = 0; i < intervals.length; i++) {
                labels[i] = intervals[i] <= 0
                        ? getString(R.string.update_interval_off)
                        : getString(R.string.update_interval_hours,
                                fmtNum(intervals[i]));
                if (intervals[i] == curInterval) sel = i;
            }
            optionSheet(getString(R.string.update_interval, curLabel),
                    labels, sel, pick -> {
                        store.setLong("updateIntervalHours",
                                intervals[pick]);
                        buildShell();
                    });
        });
        about.addView(intervalBtn);
        Button telegram = compactBtn(btn(getString(R.string.telegram_channel)
                + "  t.me/IcyClient", P.surface2, P.teal), 13);
        telegram.setOnClickListener(v -> openTelegram());
        about.addView(telegram);
        return about;
    }

    /** Open the Telegram app directly; web only if not installed. */
    void openTelegram() {
        try {
            startActivity(new Intent(Intent.ACTION_VIEW,
                    android.net.Uri.parse("tg://resolve?domain=IcyClient")));
        } catch (Exception e) {
            try {
                startActivity(new Intent(Intent.ACTION_VIEW,
                        android.net.Uri.parse("https://t.me/IcyClient")));
            } catch (Exception e2) {
                toast("https://t.me/IcyClient");
            }
        }
    }

    /** Update check against the fixed internal repo. */
    void checkUpdate() { checkUpdate(false); }

    private final java.util.concurrent.atomic.AtomicBoolean
            updateCheckInFlight =
            new java.util.concurrent.atomic.AtomicBoolean(false);
    /** Quiet flag of the in-flight check; a manual tap promotes
     *  it so the result surfaces instead of being suppressed
     *  (audit v2.54). */
    private volatile boolean updateCheckQuiet;

    /** Pending tag only while it is really newer than installed;
     *  stale tags clear themselves after updating (audit v2.48). */
    String validPendingUpdateTag() {
        String tag = store.getStr("pendingUpdateTag", "");
        if (tag.isEmpty()) return "";
        if (Updater.compareVersions(tag, currentVersion()) <= 0
                || (tag.contains("-")
                    && !store.getBool("updatePrerelease", false))) {
            store.setStr("pendingUpdateTag", "");
            return "";
        }
        return tag;
    }

    void checkUpdate(boolean quiet) {
        if (!updateCheckInFlight.compareAndSet(false, true)) {
            // Never a silent no-op (audit v2.54): promote a
            // quiet in-flight check to manual.
            if (!quiet) {
                updateCheckQuiet = false;
                toast(getString(R.string.update_checking));
            }
            return;
        }
        updateCheckQuiet = quiet;
        if (!updateCheckQuiet) toast(getString(R.string.update_checking));
        new Thread(() -> {
            try {
                Updater.Release rel = Updater.fetchLatest(
                        store.getBool("updatePrerelease", false),
                        15000);
                // Stamp only after a successful fetch: a failed
                // quiet check must not suppress retry for the
                // whole interval (audit v2.48).
                store.setLong("lastUpdateCheckMs",
                        System.currentTimeMillis());
                if (rel.draft
                        || (rel.prerelease && !store.getBool(
                                "updatePrerelease", false))
                        || Updater.compareVersions(rel.tag,
                                currentVersion()) <= 0) {
                    store.setStr("pendingUpdateTag", "");
                    store.setBool("lastUpdateLatest", true);
                    if (!updateCheckQuiet) runOnUiThread(() -> {
                        if (alive()) toast(getString(
                                R.string.update_up_to_date,
                                currentVersion()));
                    });
                    return;
                }
                String installedAbi = Updater.installedVariant(
                        getApplicationInfo().nativeLibraryDir);
                Updater.Asset asset = Updater.selectAssetForInstalled(
                        rel, installedAbi,
                        android.os.Build.SUPPORTED_ABIS);
                runOnUiThread(() -> {
                    if (!alive()) return;
                    if (asset == null) {
                        store.setStr("pendingUpdateTag", "");
                        if (!updateCheckQuiet) toast(getString(R.string.update_error,
                                getString(R.string.update_no_apk_asset)));
                    } else {
                        store.setStr("pendingUpdateTag", rel.tag);
                        store.setBool("lastUpdateLatest", false);
                        if (!updateCheckQuiet) showUpdateDialog(rel, asset);
                    }
                });
            } catch (Exception e) {
                if (!updateCheckQuiet) runOnUiThread(() -> {
                    if (alive()) toast(getString(
                            R.string.update_error,
                            String.valueOf(e.getMessage())));
                });
            } finally {
                updateCheckInFlight.set(false);
            }
        }).start();
    }

    void showUpdateDialog(Updater.Release rel, Updater.Asset asset) {
        String installedAbi = Updater.installedVariant(
                getApplicationInfo().nativeLibraryDir);
        String message = getString(R.string.update_current,
                currentVersion()
                + (installedAbi.isEmpty() ? "" : " (" + installedAbi + ")"))
                + "\n" + asset.name
                + "\n" + getString(R.string.update_verify_note);
        confirmSheet(getString(R.string.update_available, rel.tag), message,
                getString(R.string.update_download),
                () -> downloadAndInstallUpdate(rel, asset));
    }

    /** Download the asset in-app, verify SHA-256 + signer +
     *  package/versionCode, then hand to the system installer
     *  (audit v2.62: no browser asset, no unverified install).
     *  Same signer as installed, so update installs in place. */
    void downloadAndInstallUpdate(Updater.Release rel,
                                  Updater.Asset asset) {
        toast(getString(R.string.update_downloading));
        new Thread(() -> {
            java.io.File dest = null;
            try {
                java.io.File dir = new java.io.File(
                        getCacheDir(), "update");
                if (!dir.exists()) dir.mkdirs();
                String safeName = asset.name.replaceAll(
                        "[^A-Za-z0-9._-]", "_");
                dest = new java.io.File(dir, safeName);
                Updater.download(asset, dest, null);
                // SHA-256: release digest, else SHA256SUMS asset.
                String expected = Updater.expectedSha256(asset, null);
                if (expected.isEmpty()) {
                    for (Updater.Asset a : rel.assets) {
                        if (a.name.toUpperCase(
                                java.util.Locale.ROOT)
                                .contains("SHA256SUMS")) {
                            java.io.File sums = new java.io.File(
                                    dir, "SHA256SUMS.txt");
                            Updater.download(a, sums, null);
                            expected = Updater.expectedSha256(asset,
                                    new String(java.nio.file.Files
                                            .readAllBytes(sums.toPath()),
                                            "UTF-8"));
                            break;
                        }
                    }
                }
                if (expected.isEmpty()
                        || !Updater.verifySha256(dest, expected)) {
                    throw new Exception("SHA-256 mismatch");
                }
                android.content.pm.PackageManager pm =
                        getPackageManager();
                int flags = android.os.Build.VERSION.SDK_INT >= 28
                        ? android.content.pm.PackageManager
                                .GET_SIGNING_CERTIFICATES
                        : android.content.pm.PackageManager
                                .GET_SIGNATURES;
                android.content.pm.PackageInfo archive =
                        pm.getPackageArchiveInfo(
                                dest.getAbsolutePath(), flags);
                android.content.pm.PackageInfo installed =
                        pm.getPackageInfo(getPackageName(), flags);
                if (archive == null) throw new Exception("bad APK");
                long instVc = android.os.Build.VERSION.SDK_INT >= 28
                        ? installed.getLongVersionCode()
                        : installed.versionCode;
                long archVc = android.os.Build.VERSION.SDK_INT >= 28
                        ? archive.getLongVersionCode()
                        : archive.versionCode;
                if (!Updater.archiveAcceptable(getPackageName(),
                        archive.packageName, instVc, archVc)) {
                    throw new Exception("package/version mismatch");
                }
                String instCert = Updater.certSha256Hex(
                        firstSigner(installed));
                String archCert = Updater.certSha256Hex(
                        firstSigner(archive));
                if (!Updater.sameSigner(instCert, archCert)) {
                    throw new Exception("signer mismatch");
                }
                final java.io.File verified = dest;
                runOnUiThread(() -> {
                    if (!alive()) return;
                    try {
                        android.net.Uri uri = android.net.Uri.parse(
                                "content://com.ali.icyng.share/"
                                        + verified.getName());
                        Intent i = new Intent(Intent.ACTION_VIEW);
                        i.setDataAndType(uri,
                                "application/vnd.android"
                                        + ".package-archive");
                        i.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION
                                | Intent.FLAG_ACTIVITY_NEW_TASK);
                        startActivity(i);
                    } catch (Exception e) {
                        toast(getString(R.string.update_error,
                                String.valueOf(e.getMessage())));
                    }
                });
            } catch (Exception e) {
                if (dest != null) dest.delete();
                runOnUiThread(() -> {
                    if (alive()) toast(getString(
                            R.string.update_error,
                            String.valueOf(e.getMessage())));
                });
            }
        }, "update-download").start();
    }

    static byte[] firstSigner(
            android.content.pm.PackageInfo info) {
        try {
            if (android.os.Build.VERSION.SDK_INT >= 28
                    && info.signingInfo != null) {
                android.content.pm.Signature[] sigs =
                        info.signingInfo.getApkContentsSigners();
                if (sigs != null && sigs.length > 0)
                    return sigs[0].toByteArray();
            }
            if (info.signatures != null
                    && info.signatures.length > 0)
                return info.signatures[0].toByteArray();
        } catch (Exception ignored) {}
        return null;
    }

    /** Asset files (PattNG): import/list/delete files in the core
     *  asset folder (filesDir), e.g. mycert.crt/key for MITM. */
    LinearLayout assetFilesCard() {
        LinearLayout c = card();
        c.addView(tv(getString(R.string.asset_files_title), 17, P.text, true));
        // Controls first, always visible (owner screenshot v2.17:
        // card looked empty). Geo source default FDeghy/Iran.
        String geoSrcId = store.getStr("geoSource", "iran");
        Button geoSrc = btn(getString(R.string.geo_source,
                GeoUpdate.sourceById(geoSrcId).label),
                P.surface2, P.primaryLight);
        geoSrc.setOnClickListener(v -> {
            String[] labels = new String[GeoUpdate.SOURCES.length];
            for (int i = 0; i < labels.length; i++) {
                labels[i] = GeoUpdate.SOURCES[i].label;
            }
            optionSheet(getString(R.string.geo_source_title), labels, -1,
                    pick -> {
                        store.setStr("geoSource",
                                GeoUpdate.SOURCES[pick].id);
                        buildShell();
                    });
        });
        c.addView(geoSrc);
        LinearLayout actions = new LinearLayout(this);
        actions.setOrientation(LinearLayout.HORIZONTAL);
        Button geoDl = btn(getString(R.string.geo_download_update),
                P.surface2, P.primaryLight);
        geoDl.setOnClickListener(v -> {
            // No geo/asset mutation under a live session: the core
            // would pick the new files up on a silent reconnect.
            if (serviceBusy()) {
                toast(getString(R.string.asset_busy_disconnect));
                return;
            }
            geoDl.setEnabled(false);
            new Thread(() -> {
                try {
                    GeoUpdate.updateFromSource(getFilesDir(),
                            GeoUpdate.sourceById(
                                    store.getStr("geoSource", "iran")), null);
                    handler.post(() -> {
                        toast(getString(R.string.geo_updated));
                        buildShell();
                    });
                } catch (Exception e) {
                    handler.post(() -> {
                        geoDl.setEnabled(true);
                        toast(getString(R.string.update_error,
                                String.valueOf(e.getMessage())));
                    });
                }
            }).start();
        });
        actions.addView(geoDl, new LinearLayout.LayoutParams(0,
                LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        Button imp = btn("+ " + getString(R.string.asset_import),
                P.surface2, P.primaryLight);
        imp.setOnClickListener(v -> {
            if (serviceBusy()) {
                toast(getString(R.string.asset_busy_disconnect));
                return;
            }
            Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
            i.setType("*/*");
            i.addCategory(Intent.CATEGORY_OPENABLE);
            startActivityForResult(i, 79);
        });
        actions.addView(imp, new LinearLayout.LayoutParams(0,
                LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        c.addView(actions);
        // Known asset files always listed with real size/date or
        // bundled/missing status; plus any other imported file.
        java.util.LinkedHashSet<String> names = new java.util.LinkedHashSet<>(
                java.util.Arrays.asList("geosite.dat", "geoip.dat",
                        "geoip-only-cn-private.dat", "psiphon_servers.dat",
                        "mycert.crt", "mycert.key"));
        java.io.File[] files = getFilesDir().listFiles((d, n) ->
                n.endsWith(".crt") || n.endsWith(".key")
                        || n.endsWith(".dat") || n.endsWith(".pem"));
        if (files != null) for (java.io.File f : files) names.add(f.getName());
        for (String name : names) {
            java.io.File file = new java.io.File(getFilesDir(), name);
            boolean exists = file.exists() && file.length() > 0;
            String detail;
            if (exists) {
                detail = fmtBytes(file.length()) + "  ·  "
                        + new java.text.SimpleDateFormat("yyyy-MM-dd",
                                java.util.Locale.US).format(
                                new java.util.Date(file.lastModified()));
            } else if (name.equals("geoip.dat") || name.equals("geosite.dat")) {
                detail = getString(R.string.asset_bundled);
            } else {
                detail = getString(R.string.asset_missing);
            }
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(Gravity.CENTER_VERTICAL);
            row.addView(tv(name + "  ·  " + detail, 13,
                    exists ? P.text : P.muted, false),
                    new LinearLayout.LayoutParams(0,
                            LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
            if (exists) {
                Button del = compactBtn(btn(getString(R.string.delete),
                        P.surface2, P.red), 12);
                del.setOnClickListener(v -> {
                    if (serviceBusy()) {
                        toast(getString(R.string.asset_busy_disconnect));
                        return;
                    }
                    //noinspection ResultOfMethodCallIgnored
                    file.delete();
                    // Marker must not claim updated for a missing
                    // file (audit v2.38).
                    new java.io.File(getFilesDir(),
                            name + ".updated").delete();
                    buildShell();
                });
                row.addView(del);
            }
            c.addView(row);
        }
        // MITM personal certificate: generated on-device, private
        // key stays in the app-private folder and is never exported.
        c.addView(tv(getString(R.string.mitm_cert_title), 15, P.text, true));
        c.addView(tv(getString(R.string.mitm_cert_desc), 13, P.amber, false));
        boolean hasCert = new java.io.File(getFilesDir(), "mycert.crt").exists()
                && new java.io.File(getFilesDir(), "mycert.key").exists();
        c.addView(tv(getString(hasCert ? R.string.mitm_cert_exists
                : R.string.mitm_cert_missing), 13,
                hasCert ? P.teal : P.amber, false));
        final CertGen.Info certInfo = hasCert
                ? CertGen.info(readFileText(new java.io.File(
                        getFilesDir(), "mycert.crt")))
                : new CertGen.Info();
        if (hasCert && !certInfo.fingerprint.isEmpty()) {
            TextView fp = tv(getString(R.string.mitm_cert_fingerprint,
                    certInfo.fingerprint), 11, P.muted, false);
            fp.setTextDirection(View.TEXT_DIRECTION_LTR);
            c.addView(fp);
            java.text.SimpleDateFormat df = new java.text.SimpleDateFormat(
                    "yyyy-MM-dd", java.util.Locale.US);
            c.addView(tv(getString(R.string.mitm_cert_validity,
                    df.format(new java.util.Date(certInfo.notBeforeMs)),
                    df.format(new java.util.Date(certInfo.notAfterMs))),
                    12, certInfo.validNow ? P.teal : P.red, false));
            boolean trusted = certTrustedInAndroid(certInfo.fingerprint);
            boolean confirmed = certInfo.fingerprint.equals(
                    store.getStr("mitmCertConfirmedFp", ""));
            c.addView(tv(getString(trusted
                    ? R.string.mitm_cert_trusted
                    : confirmed ? R.string.mitm_cert_confirmed
                    : R.string.mitm_cert_not_trusted), 12,
                    trusted ? P.teal : P.amber, false));
        }
        Button gen = btn(getString(hasCert
                ? R.string.mitm_cert_regenerate
                : R.string.mitm_cert_generate), P.surface2, P.primaryLight);
        Runnable doGen = () -> {
            if (serviceBusy()) {
                toast(getString(R.string.asset_busy_disconnect));
                return;
            }
            new Thread(() -> {
            java.io.File crt = new java.io.File(getFilesDir(), "mycert.crt");
            java.io.File key = new java.io.File(getFilesDir(), "mycert.key");
            java.io.File crtBak = new java.io.File(getFilesDir(), "mycert.crt.bak");
            java.io.File keyBak = new java.io.File(getFilesDir(), "mycert.key.bak");
            boolean backedUp = false;
            try {
                CertGen.Generated g = CertGen.generate("IcyNG Personal CA");
                // Pair replace with rollback: never leave a
                // mismatched crt/key pair behind.
                if (crt.exists() && key.exists()) {
                    copyFile(crt, crtBak);
                    copyFile(key, keyBak);
                    backedUp = true;
                }
                writeFileAtomic(crt, g.certPem);
                writeFileAtomic(key, g.keyPem);
                crtBak.delete(); keyBak.delete();
                // Private key: owner-only where the FS supports it.
                key.setReadable(false, false);
                key.setReadable(true, true);
                key.setWritable(false, false);
                key.setWritable(true, true);
                // Regenerating clears any prior install
                // confirmation for the old certificate.
                store.setStr("mitmCertConfirmedFp", "");
                handler.post(() -> {
                    if (!alive()) return;
                    toast(getString(R.string.mitm_cert_done));
                    buildShell();
                });
            } catch (Exception e) {
                if (backedUp) {
                    try {
                        copyFile(crtBak, crt);
                        copyFile(keyBak, key);
                    } catch (Exception ignored) {}
                    crtBak.delete(); keyBak.delete();
                }
                handler.post(() -> {
                    if (alive()) toast(String.valueOf(e.getMessage()));
                });
            }
            }).start();
        };
        gen.setOnClickListener(v -> {
            if (hasCert) {
                confirmSheet(getString(R.string.mitm_cert_regenerate),
                        getString(R.string.mitm_cert_regen_confirm),
                        getString(R.string.mitm_cert_regenerate), doGen);
            } else {
                doGen.run();
            }
        });
        c.addView(gen);
        if (hasCert) {
            Button exp = btn(getString(R.string.mitm_cert_export),
                    P.surface2, P.primaryLight);
            exp.setOnClickListener(v -> {
                Intent i = new Intent(Intent.ACTION_CREATE_DOCUMENT);
                i.setType("application/x-x509-ca-cert");
                i.putExtra(Intent.EXTRA_TITLE, "mycert.crt");
                i.addCategory(Intent.CATEGORY_OPENABLE);
                startActivityForResult(i, 80);
            });
            c.addView(exp);
            Button install = btn(getString(R.string.mitm_cert_install),
                    P.primary, P.onPrimary);
            install.setOnClickListener(v -> confirmSheet(
                    getString(R.string.mitm_cert_install),
                    getString(R.string.mitm_cert_install_confirm),
                    getString(R.string.mitm_cert_install), () -> {
                        try {
                            Intent i = android.security.KeyChain
                                    .createInstallIntent();
                            i.putExtra(android.security.KeyChain
                                    .EXTRA_CERTIFICATE, certInfo.der);
                            i.putExtra(android.security.KeyChain
                                    .EXTRA_NAME, "IcyNG Personal CA");
                            store.setStr("mitmCertConfirmedFp",
                                    certInfo.fingerprint);
                            startActivity(i);
                        } catch (Exception e) {
                            toast(String.valueOf(e.getMessage()));
                        }
                    }));
            c.addView(install);
        }
        c.addView(tv(getString(R.string.mitm_ca_guide), 13, P.muted, false));
        Button sec = btn(getString(R.string.mitm_open_security),
                P.surface2, P.primaryLight);
        sec.setOnClickListener(v -> {
            try {
                startActivity(new Intent(
                        android.provider.Settings.ACTION_SECURITY_SETTINGS));
            } catch (Exception ignored) {}
        });
        c.addView(sec);

        return c;
    }

    String readFileText(java.io.File f) {
        try {
            return new String(java.nio.file.Files.readAllBytes(
                    f.toPath()), java.nio.charset.StandardCharsets.UTF_8);
        } catch (Exception e) { return ""; }
    }

    /** Fresh trust read: is this exact certificate in Android's
     *  user CA store right now? */
    boolean certTrustedInAndroid(String fingerprint) {
        if (fingerprint == null || fingerprint.isEmpty()) return false;
        try {
            java.security.KeyStore ks = java.security.KeyStore
                    .getInstance("AndroidCAStore");
            ks.load(null, null);
            java.util.Enumeration<String> aliases = ks.aliases();
            while (aliases.hasMoreElements()) {
                java.security.cert.Certificate cert =
                        ks.getCertificate(aliases.nextElement());
                if (cert == null) continue;
                CertGen.Info info = CertGen.info(
                        "-----BEGIN CERTIFICATE-----\n"
                        + B64.encode(cert.getEncoded())
                        + "\n-----END CERTIFICATE-----");
                if (fingerprint.equals(info.fingerprint)) return true;
            }
        } catch (Exception ignored) {}
        return false;
    }

    /** Simple geo data update with rollback (Tools > backup area). */
    LinearLayout geoCard() {
        LinearLayout c = card();
        c.addView(tv(getString(R.string.geo_title), 17, P.text, true));
        String geoipMark = GeoUpdate.geoMarkerShort(getFilesDir(), "geoip.dat");
        String geositeMark = GeoUpdate.geoMarkerShort(getFilesDir(), "geosite.dat");
        c.addView(tv(!geoipMark.isEmpty() || !geositeMark.isEmpty()
                ? getString(R.string.geo_status_updated,
                        geoipMark.isEmpty() ? "—" : geoipMark,
                        geositeMark.isEmpty() ? "—" : geositeMark)
                : getString(R.string.geo_status_bundled), 13, P.teal, false));
        Button geo = btn(getString(R.string.geo_update), P.surface2, P.primaryLight);
        geo.setOnClickListener(v -> {
            // Same guard as the asset card (v2.56): no geo
            // mutation under a live session, no double-tap race
            // on the same .download/.tmp files.
            if (serviceBusy()) {
                toast(getString(R.string.asset_busy_disconnect));
                return;
            }
            geo.setEnabled(false);
            new Thread(() -> {
            try {
                boolean ok = GeoUpdate.updateGeoPair(getFilesDir(), null);
                runOnUiThread(() -> {
                    geo.setEnabled(true);
                    toast(ok ? getString(R.string.geo_updated)
                            : getString(R.string.update_verify_failed));
                    if (ok) buildShell();
                });
            } catch (Exception e) {
                runOnUiThread(() -> {
                    geo.setEnabled(true);
                    toast(getString(R.string.update_error,
                        String.valueOf(e.getMessage())));
                });
            }
            }).start();
        });
        c.addView(geo);
        Button rollback = btn(getString(R.string.geo_rollback), P.surface2, P.primaryLight);
        rollback.setOnClickListener(v -> {
            if (serviceBusy()) {
                toast(getString(R.string.asset_busy_disconnect));
                return;
            }
            rollback.setEnabled(false);
            new Thread(() -> {
            try {
                boolean ok = GeoUpdate.rollbackGeoPair(getFilesDir());
                runOnUiThread(() -> {
                    rollback.setEnabled(true);
                    toast(ok ? getString(R.string.geo_rolled_back)
                            : getString(R.string.update_verify_failed));
                    if (ok) buildShell();
                });
            } catch (Exception e) {
                runOnUiThread(() -> {
                    rollback.setEnabled(true);
                    toast(getString(R.string.update_error,
                        String.valueOf(e.getMessage())));
                });
            }
            }).start();
        });
        c.addView(rollback);
        return c;
    }

    /** Smooth height+alpha expand/collapse (240ms, reduced-motion aware). */
    void expandCollapse(View body, boolean show) {
        if (animatorScale() <= 0f) {
            body.setVisibility(show ? View.VISIBLE : View.GONE);
            return;
        }
        body.measure(View.MeasureSpec.makeMeasureSpec(
                        content != null ? content.getWidth() : 0,
                        View.MeasureSpec.AT_MOST),
                View.MeasureSpec.makeMeasureSpec(0, View.MeasureSpec.UNSPECIFIED));
        final int target = body.getMeasuredHeight();
        android.view.ViewGroup.LayoutParams existing = body.getLayoutParams();
        final android.view.ViewGroup.LayoutParams lp = existing != null ? existing
                : new LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT);
        body.setLayoutParams(lp);
        if (show) {
            body.setVisibility(View.VISIBLE);
            body.setAlpha(0f);
            lp.height = 0;
            body.requestLayout();
            android.animation.ValueAnimator anim =
                    android.animation.ValueAnimator.ofInt(0, target);
            anim.setDuration(dur(240));
            anim.setInterpolator(new android.view.animation.DecelerateInterpolator(1.6f));
            anim.addUpdateListener(a -> {
                lp.height = (int) a.getAnimatedValue();
                body.requestLayout();
            });
            anim.addListener(new android.animation.AnimatorListenerAdapter() {
                @Override public void onAnimationEnd(android.animation.Animator a) {
                    lp.height = android.view.ViewGroup.LayoutParams.WRAP_CONTENT;
                    body.requestLayout();
                }
            });
            anim.start();
            body.animate().alpha(1f).setDuration(dur(240)).start();
        } else {
            final int from = body.getHeight() > 0 ? body.getHeight() : target;
            android.animation.ValueAnimator anim =
                    android.animation.ValueAnimator.ofInt(from, 0);
            anim.setDuration(dur(200));
            anim.setInterpolator(new android.view.animation.AccelerateInterpolator(1.4f));
            anim.addUpdateListener(a -> {
                lp.height = (int) a.getAnimatedValue();
                body.requestLayout();
            });
            anim.addListener(new android.animation.AnimatorListenerAdapter() {
                @Override public void onAnimationEnd(android.animation.Animator a) {
                    body.setVisibility(View.GONE);
                    lp.height = android.view.ViewGroup.LayoutParams.WRAP_CONTENT;
                    body.setAlpha(1f);
                    body.requestLayout();
                }
            });
            anim.start();
            body.animate().alpha(0f).setDuration(dur(180)).start();
        }
    }

    // ---------- Help (offline, fa/en) ----------
    LinearLayout helpCard() {
        LinearLayout c = card();
        c.addView(tv(getString(R.string.help_title), 17, P.text, true));
        int[][] sections = {
                {R.string.help_start_title, R.string.help_start_body},
                {R.string.help_import_title, R.string.help_import_body},
                {R.string.help_kill_title, R.string.help_kill_body},
                {R.string.help_aether_title, R.string.help_aether_body},
                {R.string.help_singbox_title, R.string.help_singbox_body},
                {R.string.help_chain_title, R.string.help_chain_body},
                {R.string.help_rules_title, R.string.help_rules_body},
                {R.string.help_backup_title, R.string.help_backup_body},
                {R.string.help_conn_title, R.string.help_conn_body},
                {R.string.help_aetherproto_title, R.string.help_aetherproto_body},
                {R.string.help_free_title, R.string.help_free_body},
                {R.string.help_sub_title, R.string.help_sub_body},
                {R.string.help_settings_title, R.string.help_settings_body},
                {R.string.help_privacy_title, R.string.help_privacy_body},
                {R.string.help_faq_title, R.string.help_faq_body},
                {R.string.help_about_title, R.string.help_about_body},
                {R.string.help_report_title, R.string.help_report_body},
        };
        for (int[] s : sections) {
            Button head = btn(getString(s[0]) + "  ⌄", P.surface2, P.primaryLight);
            head.setGravity(Gravity.START | Gravity.CENTER_VERTICAL);
            TextView body = tv(getString(s[1]), 14, P.muted, false);
            body.setPadding(dp(6), dp(4), dp(6), dp(10));
            boolean open = helpOpen.contains(s[0]);
            body.setVisibility(open ? View.VISIBLE : View.GONE);
            head.setOnClickListener(v -> {
                boolean show = body.getVisibility() != View.VISIBLE;
                if (show) helpOpen.add(s[0]); else helpOpen.remove(s[0]);
                expandCollapse(body, show);
            });
            c.addView(head);
            c.addView(body);
        }
        return c;
    }

    LinearLayout coreCard() {
        LinearLayout c = card();
        Button firstHop = btn(getString(R.string.chain_first_hop, chainName()),
                P.surface2, P.primaryLight);
        firstHop.setOnClickListener(v -> chainPicker());
        c.addView(firstHop);
        c.addView(toggle(getString(R.string.fragment_title), "fragmentEnabled", false));
        c.addView(settingChooser(getString(R.string.dial_mode),
                new String[]{"", "Decoy222", "oob", "ttl"},
                new String[]{getString(R.string.chain_none), "Decoy222 (SNI spoofing)",
                        "oob", "ttl"},
                "dialMode", ""));
        Button decoyBtn = btn(getString(R.string.decoy_sni) + ": "
                + (store.getStr("decoySni", "").isEmpty() ? "—"
                        : store.getStr("decoySni", "")),
                P.surface2, P.primaryLight);
        decoyBtn.setOnClickListener(v -> {
            String[] presets = AetherEditor.DECOY_SNI_PRESETS;
            String[] labels = new String[presets.length + 1];
            System.arraycopy(presets, 0, labels, 0, presets.length);
            labels[presets.length] = getString(R.string.ae_sni_manual);
            optionSheet(getString(R.string.ae_sni_presets), labels, -1,
                    pick -> {
                        if (pick < presets.length) {
                            store.setStr("decoySni", presets[pick]);
                            buildShell();
                        } else {
                            promptText(R.string.decoy_sni,
                                    R.string.decoy_sni,
                                    store.getStr("decoySni", ""), false,
                                    v0 -> {
                                        String host = v0.trim()
                                                .toLowerCase(
                                                        java.util.Locale.ROOT);
                                        if (host.isEmpty() || host.matches(
                                                "[a-z0-9.-]+\\.[a-z]{2,}")) {
                                            store.setStr("decoySni", host);
                                        } else {
                                            toast(getString(
                                                    R.string.ae_err_decoy_sni));
                                        }
                                        buildShell();
                                    });
                        }
                    });
        });
        c.addView(decoyBtn);
        c.addView(settingChooser(getString(R.string.decoy_method),
                new String[]{"swap", "hello", "get", "post", "embed", "hex"},
                new String[]{"swap", "hello", "get", "post", "embed", "hex"},
                "decoyMethod", "swap"));
        c.addView(toggle(getString(R.string.sniffing), "sniffing", true));
        c.addView(toggle(getString(R.string.sniffing_route_only),
                "sniffingRouteOnly", true));
        c.addView(settingChooser(getString(R.string.domain_strategy),
                new String[]{"AsIs", "IPIfNonMatch", "IPOnDemand"},
                new String[]{"AsIs", "IPIfNonMatch", "IPOnDemand"},
                "domainStrategy", "AsIs"));
        c.addView(settingChooser(getString(R.string.log_level),
                new String[]{"debug", "info", "warning", "error", "none"},
                new String[]{"debug", "info", "warning", "error", "none"},
                "logLevel", "warning"));
        Button socksBtn = btn(getString(R.string.socks_port) + ": "
                + store.getInt("socksPort", 10808), P.surface2, P.primaryLight);
        socksBtn.setOnClickListener(v -> promptPort("socksPort", 10808));
        c.addView(socksBtn);
        Button httpBtn = btn(getString(R.string.http_port) + ": "
                + store.getInt("httpPort", 10809), P.surface2, P.primaryLight);
        httpBtn.setOnClickListener(v -> promptPort("httpPort", 10809));
        c.addView(httpBtn);
        c.addView(toggle(getString(R.string.lan_share), "lanShare", false));
        c.addView(tv(storageStatusText(), 13, P.muted, false));
        return c;
    }

    void promptPort(String key, int def) {
        promptText("socksPort".equals(key) ? R.string.socks_port : R.string.http_port,
                R.string.manual_port,
                String.valueOf(store.getInt(key, def)), false, v0 -> {
                    try {
                        int port = Integer.parseInt(v0.trim());
                        int other = store.getInt(
                                "socksPort".equals(key) ? "httpPort" : "socksPort",
                                "socksPort".equals(key) ? 10809 : 10808);
                        if (port >= 1024 && port <= 65535 && port != other) {
                            store.setInt(key, port);
                            reconnectAfterSettings();
                        } else {
                            toast(getString(R.string.manual_invalid));
                        }
                    } catch (Exception e) {
                        toast(getString(R.string.manual_invalid));
                    }
                    buildShell();
                });
    }

    void promptDns() {
        promptText(R.string.dns_settings, R.string.dns_settings,
                store.getStr("dns", "1.1.1.1"), false, v0 -> {
                    String v = v0.trim();
                    try {
                        XrayConfig.normalizeDns(v, store.getStr("dnsMode", "plain"));
                        store.setStr("dns", v.isEmpty() ? "1.1.1.1" : v);
                        reconnectAfterSettings();
                    } catch (IllegalArgumentException e) {
                        toast(String.valueOf(e.getMessage()));
                    }
                    buildShell();
                });
    }

    void promptMtu() {
        promptText(R.string.mtu_settings, R.string.mtu_settings,
                String.valueOf(store.getInt("mtu", 1400)), false, v0 -> {
                    try {
                        int mtu = Integer.parseInt(v0.trim());
                        if (mtu >= 576 && mtu <= 9000) {
                            store.setInt("mtu", mtu);
                            reconnectAfterSettings();
                        } else toast(getString(R.string.manual_invalid));
                    } catch (Exception ignored) {}
                    buildShell();
                });
    }

    // ---------- rules / per-app / backup ----------
    void promptText(int title, int hint, String initial, boolean password,
                    java.util.function.Consumer<String> done) {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(0, dp(6), 0, 0);
        EditText input = styledInput(new EditText(this));
        input.setHint(hint);
        if (initial != null) input.setText(initial);
        if (password) input.setInputType(InputType.TYPE_CLASS_TEXT
                | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        box.addView(input);
        final Dialog[] holder = new Dialog[1];
        Button add = btn(getString(R.string.add), P.primary, P.onPrimary);
        add.setOnClickListener(v -> {
            if (holder[0] != null) holder[0].dismiss();
            done.accept(input.getText().toString());
        });
        box.addView(add);
        holder[0] = sheet(getString(title), box, null, false);
    }

    LinearLayout rulesCard() {
        LinearLayout c = card();
        c.addView(tv(getString(R.string.rules_title), 17, P.text, true));
        List<Routing.Rule> rules = store.loadRules();
        c.addView(tv(rules.isEmpty() ? getString(R.string.rules_empty)
                : getString(R.string.rules_count, fmtNum(rules.size())), 13, P.muted, false));
        // Union catch-all (split ports/CIDR/regexp beside scoped)
        // is shown here and blocked at add time, not only at
        // connect time (v2.43 validateAll in UI).
        if (!Routing.validateAll(rules).isEmpty())
            c.addView(tv(getString(R.string.rules_catchall), 13, P.red, true));
        for (int i = 0; i < rules.size(); i++) {
            final int idx = i;
            Routing.Rule r = rules.get(i);
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(Gravity.CENTER_VERTICAL);
            TextView label = tv(r.name + " → " + r.action + "  "
                    + joinStr(" ", r.domains) + " " + joinStr(" ", r.ips)
                    + (r.ports.isEmpty() ? "" : " :" + r.ports), 12, P.muted, false);
            row.addView(label, new LinearLayout.LayoutParams(
                    0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
            Button del = btn(getString(R.string.delete), P.surface2, P.red);
            del.setMinHeight(dp(44));
            LinearLayout.LayoutParams dlp = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT);
            del.setLayoutParams(dlp);
            del.setOnClickListener(v -> {
                List<Routing.Rule> cur = store.loadRules();
                if (idx < cur.size()) cur.remove(idx);
                store.saveRules(cur);
                buildShell();
            });
            row.addView(del);
            c.addView(row);
        }
        Button add = btn(getString(R.string.rules_add_domain), P.surface2, P.primaryLight);
        add.setOnClickListener(v -> promptText(R.string.rules_add_domain,
                R.string.rules_domain_hint, "", false, domain -> {
                    String dom = domain.trim().toLowerCase(java.util.Locale.ROOT);
                    if (dom.isEmpty()) return;
                    optionSheet(dom, new String[]{getString(R.string.rules_to_proxy),
                                    getString(R.string.rules_to_direct),
                                    getString(R.string.rules_to_block)}, -1, w -> {
                                String action = w == 0 ? Routing.ACTION_PROXY
                                        : w == 1 ? Routing.ACTION_DIRECT : Routing.ACTION_BLOCK;
                                Routing.Rule r = new Routing.Rule(dom, action);
                                r.domains.add("domain:" + dom);
                                String err = Routing.validate(r);
                                if (err != null && !err.isEmpty()) { toast(err); return; }
                                List<Routing.Rule> cur = store.loadRules();
                                cur.add(r);
                                if (!Routing.validateAll(cur).isEmpty()) {
                                    toast(getString(R.string.rules_catchall));
                                    return;
                                }
                                if (!store.saveRules(cur)) { toastSaveFailed(); return; }
                                toast(getString(R.string.rules_added));
                                buildShell();
                            });
                }));
        c.addView(add);
        if (!rules.isEmpty()) {
            Button clear = btn(getString(R.string.rules_clear), P.surface2, P.red);
            clear.setOnClickListener(v -> {
                store.saveRules(new ArrayList<>());
                toast(getString(R.string.rules_cleared));
                buildShell();
            });
            c.addView(clear);
        }
        return c;
    }

    /** Per-app proxy: enable + mode (only selected / bypass selected)
     *  + launcher-app checkboxes. Apps are found with a launcher-intent
     *  query, so no QUERY_ALL_PACKAGES permission is needed. Selection
     *  persists in the existing Routing.PerApp store format and is
     *  applied by the service on the next connection. */

    /** +18 block toggle in the Apps tab (owner): one key
     *  (blockAdult), same toggle also in Settings > Routing. */
    View adultBlockCard() {
        LinearLayout c = card();
        c.addView(toggle(getString(R.string.block_adult), "blockAdult", false));
        c.addView(explain("روشن باشد سایت‌های غیراخلاقی +18 شناخته‌شده هنگام اتصال مسدود می‌شوند؛ خاموش باشد هیچ مسدودی نیست.",
                "When on, known +18 adult sites are blocked while connected; when off, nothing is blocked."));
        c.addView(toggle(getString(R.string.iran_bypass), "iranBypass", true));
        c.addView(explain("سایت‌های ایرانی پیش‌فرض مستقیم می‌روند (دامنه و IP ایران).",
                "Iranian sites go direct by default (Iran domains and IPs)."));
        c.addView(toggle(getString(R.string.block_ads), "blockAds", false));
        c.addView(explain("دامنه‌های تبلیغاتی شناخته‌شده مسدود می‌شوند.",
                "Known ad domains are blocked."));
        return c;
    }

    // ---------- Per-app tab: apps (installed/system, icons) + sites ----------
    void showPerApp() {
        pageHeader(R.string.perapp_title);
        content.addView(adultBlockCard());
        content.addView(perAppCard());
        content.addView(siteLinksCard());
        Routing.PerApp perApp = store.loadPerApp();
        if (Routing.PER_APP_OFF.equals(perApp.mode)) return;
        LinearLayout c = card();
        EditText search = styledInput(new EditText(this));
        search.setHint(R.string.perapp_search_hint);
        c.addView(search);
        TextView count = tv(getString(R.string.perapp_selected_count,
                fmtNum(perApp.packages.size())), 13, P.teal, false);
        c.addView(count);
        LinearLayout installedBox = aeCollapsible(c,
                getString(R.string.perapp_installed), true);
        LinearLayout systemBox = aeCollapsible(c,
                getString(R.string.perapp_system), false);
        content.addView(c);
        // Load launcher-visible apps off-thread (queries element in the
        // manifest; no QUERY_ALL_PACKAGES), split installed vs system,
        // show the real icon of each app.
        class AppRow { String label; String pkg; boolean system;
            android.graphics.drawable.Drawable icon; }
        java.util.List<AppRow> apps = new ArrayList<>();
        Runnable[] renderRef = new Runnable[1];
        renderRef[0] = () -> {
            installedBox.removeAllViews();
            systemBox.removeAllViews();
            String q = search.getText().toString().trim()
                    .toLowerCase(java.util.Locale.ROOT);
            Routing.PerApp cur = store.loadPerApp();
            int shownI = 0, shownS = 0;
            for (AppRow a : apps) {
                if (!q.isEmpty() && !a.label.toLowerCase(java.util.Locale.ROOT).contains(q)
                        && !a.pkg.toLowerCase(java.util.Locale.ROOT).contains(q)) continue;
                if (a.system ? shownS >= 150 : shownI >= 150) continue;
                if (a.system) shownS++; else shownI++;
                LinearLayout row = new LinearLayout(this);
                row.setOrientation(LinearLayout.HORIZONTAL);
                row.setGravity(Gravity.CENTER_VERTICAL);
                row.setPadding(dp(4), dp(6), dp(4), dp(6));
                ImageView iv = new ImageView(this);
                if (a.icon != null) iv.setImageDrawable(a.icon);
                row.addView(iv, new LinearLayout.LayoutParams(dp(40), dp(40)));
                LinearLayout texts = new LinearLayout(this);
                texts.setOrientation(LinearLayout.VERTICAL);
                texts.setPadding(dp(10), 0, dp(6), 0);
                texts.addView(tv(a.label, 15, P.text, false));
                texts.addView(tv(a.pkg, 12, P.muted, false));
                row.addView(texts, new LinearLayout.LayoutParams(
                        0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
                CheckBox cb = new CheckBox(this);
                cb.setChecked(cur.packages.contains(a.pkg));
                cb.setOnCheckedChangeListener((b, isChecked) -> {
                    Routing.PerApp now = store.loadPerApp();
                    if (isChecked) { if (!now.packages.contains(a.pkg)) now.packages.add(a.pkg); }
                    else now.packages.remove(a.pkg);
                    if (!store.savePerApp(now)) {
                        toastSaveFailed();
                        buildShell();
                        return;
                    }
                    count.setText(getString(R.string.perapp_selected_count,
                            fmtNum(now.packages.size())));
                    if (IcyVpnService.running) {
                        toast(getString(R.string.perapp_next_connect));
                    }
                });
                row.addView(cb);
                row.setOnClickListener(v -> cb.setChecked(!cb.isChecked()));
                (a.system ? systemBox : installedBox).addView(row);
            }
        };
        new Thread(() -> {
            android.content.pm.PackageManager pm = getPackageManager();
            Intent launcher = new Intent(Intent.ACTION_MAIN)
                    .addCategory(Intent.CATEGORY_LAUNCHER);
            java.util.Map<String, AppRow> found = new java.util.TreeMap<>();
            for (android.content.pm.ResolveInfo info
                    : pm.queryIntentActivities(launcher, 0)) {
                String pkg = info.activityInfo.packageName;
                if (pkg.equals(getPackageName()) || found.containsKey(pkg)) continue;
                AppRow a = new AppRow();
                CharSequence label = info.loadLabel(pm);
                a.label = label == null ? pkg : label.toString();
                a.pkg = pkg;
                a.system = (info.activityInfo.applicationInfo.flags
                        & android.content.pm.ApplicationInfo.FLAG_SYSTEM) != 0;
                try { a.icon = info.loadIcon(pm); } catch (Exception ignored) {}
                found.put(a.label.toLowerCase(java.util.Locale.ROOT) + "|" + pkg, a);
            }
            handler.post(() -> {
                if (!alive() || tab != 2) return;
                apps.addAll(found.values());
                apps.sort((x, y) -> Boolean.compare(
                        store.loadPerApp().packages.contains(y.pkg),
                        store.loadPerApp().packages.contains(x.pkg)));
                renderRef[0].run();
            });
        }).start();
        search.addTextChangedListener(new android.text.TextWatcher() {
            public void beforeTextChanged(CharSequence s2, int a2, int b2, int c2) {}
            public void onTextChanged(CharSequence s2, int a2, int b2, int c2) {
                handler.removeCallbacks(renderRef[0]);
                handler.postDelayed(renderRef[0], 200);
            }
            public void afterTextChanged(android.text.Editable s2) {}
        });
    }

    /** Site links: add a website/domain rule (proxy/direct/block),
     *  stored as a real routing rule applied on connect. */
    LinearLayout siteLinksCard() {
        LinearLayout c = card();
        c.addView(tv(getString(R.string.site_title), 17, P.text, true));
        c.addView(tv(getString(R.string.site_desc), 13, P.muted, false));
        EditText input = styledInput(new EditText(this));
        input.setHint(R.string.site_hint);
        input.setTextDirection(View.TEXT_DIRECTION_LTR);
        c.addView(input);
        String[] actions = {Routing.ACTION_PROXY, Routing.ACTION_DIRECT,
                Routing.ACTION_BLOCK};
        String[] actionLabels = {getString(R.string.site_action_proxy),
                getString(R.string.site_action_direct),
                getString(R.string.site_action_block)};
        final int[] picked = {0};
        LinearLayout chips = new LinearLayout(this);
        chips.setOrientation(LinearLayout.HORIZONTAL);
        Button[] chipBtns = new Button[3];
        for (int i = 0; i < 3; i++) {
            final int idx = i;
            chipBtns[i] = compactBtn(btn(actionLabels[i],
                    i == 0 ? P.primary : P.surface2,
                    i == 0 ? P.onPrimary : P.primaryLight), 13);
            chipBtns[i].setOnClickListener(v -> {
                picked[0] = idx;
                for (int j = 0; j < 3; j++) {
                    chipBtns[j].setBackground(rounded(
                            j == idx ? P.primary : P.surface2, P.border, 14));
                    chipBtns[j].setTextColor(j == idx ? P.onPrimary : P.primaryLight);
                }
            });
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                    0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
            lp.setMargins(dp(3), dp(6), dp(3), dp(6));
            chips.addView(chipBtns[i], lp);
        }
        c.addView(chips);
        Button add = btn(getString(R.string.site_add), P.primary, P.onPrimary);
        add.setOnClickListener(v -> {
            String domain = Routing.siteDomain(input.getText().toString());
            if (domain == null) { toast(getString(R.string.site_invalid)); return; }
            java.util.List<Routing.Rule> rules = store.loadRules();
            Routing.Rule r = new Routing.Rule(domain, actions[picked[0]]);
            r.domains.add("domain:" + domain);
            rules.add(r);
            if (!Routing.validateAll(rules).isEmpty()) {
                toast(getString(R.string.rules_catchall)); return;
            }
            if (!store.saveRules(rules)) { toastSaveFailed(); buildShell(); return; }
            toast(getString(R.string.site_added));
            buildShell();
        });
        c.addView(add);
        java.util.List<Routing.Rule> rules = store.loadRules();
        boolean any = false;
        for (Routing.Rule r : rules) {
            if (r.domains.isEmpty()) continue;
            any = true;
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(Gravity.CENTER_VERTICAL);
            String act = Routing.ACTION_DIRECT.equals(r.action)
                    ? getString(R.string.site_action_direct)
                    : Routing.ACTION_BLOCK.equals(r.action)
                    ? getString(R.string.site_action_block)
                    : getString(R.string.site_action_proxy);
            TextView t = tv(r.name + "  ·  " + act, 14, P.text, false);
            row.addView(t, new LinearLayout.LayoutParams(
                    0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
            Button del = compactBtn(btn(getString(R.string.site_delete),
                    P.surface2, P.red), 13);
            del.setOnClickListener(v -> {
                java.util.List<Routing.Rule> now = store.loadRules();
                now.removeIf(x -> x.id.equals(r.id));
                if (!store.saveRules(now)) toastSaveFailed();
                buildShell();
            });
            row.addView(del);
            c.addView(row);
        }
        if (!any) c.addView(tv(getString(R.string.site_empty), 13, P.muted, false));
        return c;
    }

    LinearLayout perAppCard() {
        LinearLayout c = card();
        c.addView(tv(getString(R.string.perapp_title), 17, P.text, true));
        if (store.getBool("proxyOnly", false)) {
            c.addView(tv(getString(R.string.perapp_proxy_only),
                    13, P.amber, false));
        }
        Routing.PerApp perApp = store.loadPerApp();
        boolean enabled = !Routing.PER_APP_OFF.equals(perApp.mode);
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        TextView label = tv(getString(R.string.perapp_enable), 15, P.text, false);
        row.addView(label, new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        Switch sw = new Switch(this);
        sw.setChecked(enabled);
        tintSwitch(sw);
        sw.setOnCheckedChangeListener((b, checked) -> {
            Routing.PerApp cur = store.loadPerApp();
            // Re-enable restores the previous mode (allow/bypass),
            // it does not silently flip bypass to allow-only.
            if (checked) cur.enable();
            else cur.setMode(Routing.PER_APP_OFF);
            if (!store.savePerApp(cur)) toastSaveFailed();
            if (IcyVpnService.running) {
                toast(getString(R.string.perapp_next_connect));
            }
            buildShell();
        });
        row.addView(sw);
        c.addView(row);
        if (!enabled) return c;
        c.addView(prefOption(getString(R.string.perapp_mode_allow),
                Routing.PER_APP_ALLOW.equals(perApp.mode), () -> {
                    Routing.PerApp cur = store.loadPerApp();
                    cur.setMode(Routing.PER_APP_ALLOW);
                    if (!store.savePerApp(cur)) toastSaveFailed();
                    buildShell();
                }));
        c.addView(prefOption(getString(R.string.perapp_mode_bypass),
                Routing.PER_APP_DISALLOW.equals(perApp.mode), () -> {
                    Routing.PerApp cur = store.loadPerApp();
                    cur.setMode(Routing.PER_APP_DISALLOW);
                    if (!store.savePerApp(cur)) toastSaveFailed();
                    buildShell();
                }));
        c.addView(tv(getString(R.string.perapp_selected_count,
                fmtNum(perApp.packages.size())), 13, P.teal, false));
        return c;
    }

    void showPerAppPicker() {
        Routing.PerApp perApp = store.loadPerApp();
        java.util.Set<String> checked = new java.util.HashSet<>(perApp.packages);
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(16), dp(8), dp(16), dp(8));
        EditText search = styledInput(new EditText(this));
        search.setHint(R.string.perapp_search_hint);
        box.addView(search);
        TextView count = tv(getString(R.string.perapp_selected_count,
                fmtNum(checked.size())), 13, P.teal, false);
        box.addView(count);
        LinearLayout listBox = new LinearLayout(this);
        listBox.setOrientation(LinearLayout.VERTICAL);
        box.addView(listBox);
        // App query + label loading off the main thread (no jank);
        // render capped, selected apps first.
        java.util.Map<String, String> apps = new java.util.TreeMap<>();
        Runnable[] renderRef = new Runnable[1];
        renderRef[0] = () -> {
            listBox.removeAllViews();
            String q = search.getText().toString().trim()
                    .toLowerCase(java.util.Locale.ROOT);
            java.util.List<java.util.Map.Entry<String, String>> rows =
                    new ArrayList<>(apps.entrySet());
            rows.sort((a, b) -> Boolean.compare(
                    checked.contains(b.getValue()), checked.contains(a.getValue())));
            int shown = 0;
            for (java.util.Map.Entry<String, String> e : rows) {
                if (shown >= 120) break;
                if (!q.isEmpty() && !e.getKey().toLowerCase(java.util.Locale.ROOT).contains(q)
                        && !e.getValue().toLowerCase(java.util.Locale.ROOT).contains(q)) {
                    continue;
                }
                shown++;
                CheckBox cb = new CheckBox(this);
                cb.setText(e.getKey() + "\n" + e.getValue());
                cb.setTextColor(P.text);
                cb.setTypeface(font(false));
                cb.setPadding(dp(8), dp(8), dp(8), dp(8));
                cb.setChecked(checked.contains(e.getValue()));
                cb.setOnCheckedChangeListener((b, isChecked) -> {
                    if (isChecked) checked.add(e.getValue());
                    else checked.remove(e.getValue());
                    count.setText(getString(R.string.perapp_selected_count,
                            fmtNum(checked.size())));
                });
                listBox.addView(cb);
            }
        };
        new Thread(() -> {
            android.content.pm.PackageManager pm = getPackageManager();
            Intent launcher = new Intent(Intent.ACTION_MAIN)
                    .addCategory(Intent.CATEGORY_LAUNCHER);
            java.util.List<android.content.pm.ResolveInfo> infos =
                    pm.queryIntentActivities(launcher, 0);
            java.util.Map<String, String> found = new java.util.TreeMap<>();
            for (android.content.pm.ResolveInfo info : infos) {
                String pkg = info.activityInfo.packageName;
                if (pkg.equals(getPackageName())) continue;
                CharSequence label = info.loadLabel(pm);
                found.put(label == null ? pkg : label.toString(), pkg);
            }
            handler.post(() -> {
                if (!alive()) return;
                apps.putAll(found);
                renderRef[0].run();
            });
        }).start();
        search.addTextChangedListener(new android.text.TextWatcher() {
            public void beforeTextChanged(CharSequence s2, int a2, int b2, int c2) {}
            public void onTextChanged(CharSequence s2, int a2, int b2, int c2) {
                handler.removeCallbacks(renderRef[0]);
                handler.postDelayed(renderRef[0], 200);
            }
            public void afterTextChanged(android.text.Editable s2) {}
        });
        sheet(getString(R.string.perapp_pick), box, () -> {
            Routing.PerApp cur = store.loadPerApp();
            cur.packages.clear();
            cur.packages.addAll(checked);
            if (!store.savePerApp(cur)) toastSaveFailed();
            if (IcyVpnService.running) {
                toast(getString(R.string.perapp_next_connect));
            }
            buildShell();
            return true;
        }, true);
    }

    LinearLayout backupCard() {
        LinearLayout c = card();
        c.addView(tv(getString(R.string.backup_title), 17, P.text, true));
        c.addView(tv(storageStatusText(), 13, P.muted, false));
        Button exp = btn(getString(R.string.backup_export), P.surface2, P.primaryLight);
        exp.setOnClickListener(v -> promptText(R.string.backup_export,
                R.string.backup_password_hint, "", true, pass -> {
                    // Duplicate-export guard (audit v2.54): set
                    // only on confirm, so cancelling the password
                    // sheet never wedges later exports; a second
                    // confirm cannot race pendingBackupEnv.
                    if (!backupExportInFlight
                            .compareAndSet(false, true)) {
                        toast(getString(R.string.fetching_sub));
                        return;
                    }
                    new Thread(() -> {
                    try {
                        StoreData.Data data = store.loadData();
                        String enc = store.encryptionStatus();
                        if ("decrypt-failed".equals(enc)
                                || "corrupt".equals(enc)
                                || "future-version".equals(enc)
                                || data.droppedRecords > 0) {
                            throw new Exception("store not clean: " + enc
                                    + " dropped=" + data.droppedRecords);
                        }
                        data.settings = store.settingsSnapshot();
                        data.selectedId = store.getSelectedId();
                        if (StoreData.isEmptyBackup(data)) {
                            throw new Exception("empty backup refused");
                        }
                        String payload = StoreData.encode(data);
                        String env = Backup.encrypt(pass, payload, 0);
                        pendingBackupEnv = env;
                        handler.post(() -> {
                            Intent i = new Intent(
                                    Intent.ACTION_CREATE_DOCUMENT);
                            i.setType("text/plain");
                            i.putExtra(Intent.EXTRA_TITLE,
                                    "icyng-backup.txt");
                            i.addCategory(Intent.CATEGORY_OPENABLE);
                            try {
                                startActivityForResult(i, 81);
                            } catch (Exception e) {
                                backupExportInFlight.set(false);
                                copySensitive(env);
                                toast(getString(R.string.backup_exported));
                            }
                        });
                    } catch (Exception e) {
                        backupExportInFlight.set(false);
                        handler.post(() -> toast(getString(R.string.backup_failed,
                                String.valueOf(e.getMessage()))));
                    }
                    }).start();
                }));
        c.addView(exp);
        Button imp = btn(getString(R.string.backup_import), P.surface2, P.teal);
        imp.setOnClickListener(v -> promptText(R.string.backup_import,
                R.string.backup_paste_hint, "", false, text ->
                        promptText(R.string.backup_import, R.string.backup_password_hint,
                                "", true, pass -> new Thread(() -> {
                                    try {
                                        String payload = Backup.decrypt(pass, text.trim(),
                                                System.currentTimeMillis());
                                        if (StoreData.isCorrupt(payload)) {
                                            throw new Exception("corrupt backup");
                                        }
                                        StoreData.Data incoming = StoreData.decode(payload);
                                        if (StoreData.isEmptyBackup(incoming)) {
                                            throw new Exception("empty backup");
                                        }
                                        // Preview + explicit confirm
                                        // before ANY write.
                                        final StoreData.Data incomingF = incoming;
                                        handler.post(() -> confirmSheet(
                                                getString(R.string.backup_import),
                                                getString(R.string.backup_preview,
                                                        fmtNum(incomingF.profiles.size()),
                                                        fmtNum(incomingF.subscriptions.size()),
                                                        fmtNum(incomingF.rules.size()))
                                                        + backupPreviewMore(incomingF)
                                                    + (incomingF.droppedRecords > 0
                                                                ? "\n" + getString(
                                                                        R.string.backup_preview_dropped,
                                                                        fmtNum(incomingF.droppedRecords))
                                                                : ""),
                                                getString(R.string.backup_import),
                                                () -> new Thread(() -> {
                                                    try {
                                                        applyBackupImport(incomingF);
                                                    } catch (Exception e) {
                                                        handler.post(() -> toast(
                                                                getString(R.string.backup_failed,
                                                                        String.valueOf(e.getMessage()))));
                                                    }
                                                }).start()));
                                    } catch (Exception e) {
                                        handler.post(() -> toast(getString(R.string.backup_failed,
                                                String.valueOf(e.getMessage()))));
                                    }
                                }).start())));
        c.addView(imp);
        Button impFile = btn(getString(R.string.backup_import_file),
                P.surface2, P.teal);
        impFile.setOnClickListener(v -> {
            Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
            i.setType("*/*");
            i.addCategory(Intent.CATEGORY_OPENABLE);
            try { startActivityForResult(i, 82); }
            catch (Exception e) { toast(getString(R.string.backup_failed,
                    String.valueOf(e.getMessage()))); }
        });
        c.addView(impFile);
        return c;
    }

    /** Apply a previewed+confirmed backup import atomically:
     *  merge runs on fresh data inside the store lock and data +
     *  settings + selected commit together (audit v2.36). */
    /** Extra backup-preview disclosure (audit v2.40): per-app,
     *  free-cache and auto-subscription replacement counts. */
    String backupPreviewMore(StoreData.Data in) {
        int auto = 0;
        for (Subscription s : in.subscriptions) if (s.autoUpdate) auto++;
        return "\n" + getString(R.string.backup_preview_more,
                fmtNum(in.perApp == null ? 0 : in.perApp.packages.size()),
                fmtNum(in.freeProfiles == null ? 0 : in.freeProfiles.size()),
                fmtNum(auto));
    }

    void applyBackupImport(StoreData.Data incoming) throws Exception {
        if (StoreData.isEmptyBackup(incoming))
            throw new Exception("empty backup");
        if (incoming.futureVersion)
            throw new Exception("backup from a newer version");
        if (!store.settingsValid(incoming.settings))
            throw new Exception("backup settings malformed");
        final int[] capped = {0};
        final int[] mergedCount = {0};
        boolean ok = store.importBackupAtomic(cur -> {
            Organize.MergeResult mr =
                    Organize.mergeImport(cur.profiles, incoming.profiles);
            cur.profiles = mr.profiles;
            capped[0] += mr.capped;
            mergedCount[0] = mr.profiles.size();
            for (Subscription sub : incoming.subscriptions) {
                // A backup must never silently enable cleartext
                // subscription fetching: that opt-in is explicit
                // per-subscription in the UI (audit v2.50).
                sub.allowInsecureHttp = false;
                boolean found = false;
                for (int i = 0; i < cur.subscriptions.size(); i++) {
                    if (cur.subscriptions.get(i).id.equals(sub.id)) {
                        cur.subscriptions.set(i, sub); found = true;
                    }
                }
                if (!found) {
                    if (cur.subscriptions.size()
                            >= StoreData.MAX_SUBSCRIPTIONS) capped[0]++;
                    else cur.subscriptions.add(sub);
                }
            }
            if (incoming.hasRules) {
                cur.rules.clear(); cur.rules.addAll(incoming.rules);
            }
            if (incoming.hasPerApp && incoming.perApp != null) {
                cur.perApp = incoming.perApp;
            }
            if (incoming.hasFree && incoming.freeProfiles != null) {
                cur.freeProfiles = incoming.freeProfiles;
                cur.freeUpdatedAt = incoming.freeUpdatedAt;
            }
            for (Profile pr : cur.profiles) {
                if (pr.id.equals(incoming.selectedId)) {
                    cur.selectedId = incoming.selectedId;
                    return incoming.selectedId;
                }
            }
            return "";
        }, incoming.settings);
        if (!ok) throw new Exception("save failed");
        try { SubscriptionFetcher.scheduleAll(this); } catch (Throwable ignored) {}
        try { FreeConfigFetcher.schedule(this); } catch (Throwable ignored) {}
        handler.post(() -> {
            profiles = store.loadProfiles();
            selected = null;
            for (Profile pr : profiles) {
                if (pr.id.equals(store.getSelectedId())) selected = pr;
            }
            if (selected == null && !profiles.isEmpty()
                    && store.getSelectedId().isEmpty()) {
                selected = profiles.get(0);
            }
            toast(getString(R.string.backup_imported,
                    fmtNum(mergedCount[0]))
                    + (capped[0] > 0
                            ? " (capped: " + fmtNum(capped[0]) + ")" : ""));
            // Appearance refresh (audit v2.53): imported theme/
            // language/font must apply now, not after restart.
            // Imported launcher icon + VPN notification language
            // too (audit v2.54), like the manual pickers do.
            fontRegular = null; fontBold = null;
            initTheme();
            applyLauncherIconQuiet(
                    store.getStr("launcherIcon", "IconClassic"));
            IcyWidgetProvider.refreshAll(this);
            if (IcyVpnService.running
                    || IcyVpnService.statusCode
                            == IcyVpnService.ST_CONNECTING) {
                try {
                    // Imported DNS/per-app/credentials must apply
                    // to the live session, not just refresh the
                    // notification (audit v2.59).
                    Intent restart = new Intent(this, IcyVpnService.class)
                            .setAction(IcyVpnService.ACTION_RESTART);
                    if (android.os.Build.VERSION.SDK_INT >= 26)
                        startForegroundService(restart);
                    else startService(restart);
                } catch (Throwable ignored) {}
            }
            recreate();
        });
    }

    void confirmOpenProvider(String portal) {
        confirmSheet(getString(R.string.sub_support_confirm_title),
                getString(R.string.sub_support_confirm_body,
                        portal, providerHost(portal)),
                getString(R.string.sub_support_open_action), () -> {
                    try {
                        startActivity(new Intent(Intent.ACTION_VIEW,
                                android.net.Uri.parse(portal)));
                    } catch (Exception e) {
                        toast(getString(R.string.sub_support_no_browser));
                    }
                });
    }

    String warnText(String fa, String en) {
        return L10n.isRtl(this) ? fa : en;
    }
    void toastSaveFailed() {
        toast(warnText("ذخیره انجام نشد؛ تغییر اعمال نشد.",
                "Save failed; the change was not applied."));
    }
    /** Honest storage status for every state Store can report. */
    String storageStatusText() {
        String st = store.encryptionStatus();
        switch (st) {
            case "keystore": return getString(R.string.storage_encrypted);
            case "plaintext-fallback":
                return getString(R.string.storage_plaintext);
            case "decrypt-failed":
            case "corrupt":
                return getString(R.string.storage_decrypt_failed);
            case "future-version":
                return warnText(
                        "داده ذخیره‌شده از نسخه جدیدتر برنامه است؛ دست نخورده نگه داشته شد و بازنویسی نمی‌شود.",
                        "Saved data is from a newer app version; it is kept untouched and will not be overwritten.");
            case "legacy-pending":
                return warnText(
                        "داده نسخه قدیم در حال مهاجرت است؛ هنوز ذخیره نهایی نشده ولی حذف هم نشده است.",
                        "Data from the old version is pending migration; it is shown but not yet finally saved, and nothing was deleted.");
            case "keystore-error":
                return warnText(
                        "خطای Keystore هنگام ذخیره؛ داده رمزنگاری‌شده قبلی دست نخورده ماند.",
                        "Keystore error while saving; the previous encrypted data was left untouched.");
            default:
                return warnText("وضعیت ذخیره‌سازی نامشخص است.",
                        "Storage status is unknown.");
        }
    }
    /** allowInsecure: default off, explicit confirmation to turn
     *  on, synchronous save, never settable by imported data. */
    View allowInsecureToggle() {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setBackground(rounded(P.surface2, P.border, 14));
        row.setPadding(dp(14), dp(8), dp(14), dp(8));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, dp(4), 0, dp(4));
        row.setLayoutParams(lp);
        TextView t = tv(getString(R.string.allow_insecure_toggle),
                15, P.text, false);
        row.addView(t, new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        Switch sw = new Switch(this);
        sw.setChecked(store.getBool("allowInsecureUser", false));
        tintSwitch(sw);
        final boolean[] guard = {false};
        sw.setOnCheckedChangeListener((b, checked) -> {
            if (guard[0]) return;
            if (!checked) {
                if (!store.setBoolCommit("allowInsecureUser", false)) {
                    toastSaveFailed();
                } else reconnectAfterSettings();
                buildShell();
                return;
            }
            guard[0] = true;
            sw.setChecked(false);
            guard[0] = false;
            confirmSheet(getString(R.string.allow_insecure_toggle),
                    warnText(
                            "بررسی گواهی برای همه پروفایل‌ها خاموش می‌شود. فقط برای سرور خودتان بدون گواهی معتبر و بدون pin روشن کنید.",
                            "Certificate verification will be skipped for ALL profiles. Enable only for your own server without a valid certificate or pin."),
                    warnText("روشن شود", "Turn on"),
                    () -> {
                        if (!store.setBoolCommit("allowInsecureUser", true)) {
                            toastSaveFailed();
                        } else reconnectAfterSettings();
                        buildShell();
                    });
        });
        row.addView(sw);
        ripple(row, 14);
        row.setOnClickListener(v -> sw.setChecked(!sw.isChecked()));
        return row;
    }

    View toggle(String label, String key, boolean def) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setBackground(rounded(P.surface2, P.border, 14));
        row.setPadding(dp(14), dp(8), dp(14), dp(8));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, dp(4), 0, dp(4));
        row.setLayoutParams(lp);
        TextView t = tv(label, 15, P.text, false);
        row.addView(t, new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        Switch sw = new Switch(this);
        sw.setChecked(store.getBool(key, def));
        tintSwitch(sw);
        sw.setOnCheckedChangeListener((b, checked) -> {
            boolean critical = "proxyOnly".equals(key)
                    || "killSwitch".equals(key) || "localDns".equals(key)
                    || "lanShare".equals(key);
            if (critical) {
                if (!store.setBoolCommit(key, checked)) {
                    toastSaveFailed();
                } else {
                    reconnectAfterSettings();
                }
                // Mid-session changes apply from the NEXT connection;
                // say so instead of fake immediate protection.
                if (Health.nextConnectionWarning(key,
                        Health.connectBusy(IcyVpnService.running,
                                connecting,
                                IcyVpnService.statusCode
                                        == IcyVpnService.ST_CONNECTING))) {
                    toast(getString(checked
                            ? R.string.toggle_on_next
                            : R.string.toggle_off_next));
                }
                buildShell(); // refresh leak/mode warnings
            } else {
                if (Health.nextConnectionWarning(key,
                        Health.connectBusy(IcyVpnService.running,
                                connecting,
                                IcyVpnService.statusCode
                                        == IcyVpnService.ST_CONNECTING))) {
                    toast(getString(checked
                            ? R.string.toggle_on_next
                            : R.string.toggle_off_next));
                }
                store.setBool(key, checked);
                if (!Health.nonSessionToggle(key))
                    reconnectAfterSettings();
                if ("dynamicColor".equals(key) || "twoColumn".equals(key)) {
                    // Apply immediately: dynamic color must visibly
                    // change the palette without an app restart.
                    initTheme();
                    buildShell();
                }
            }
        });
        row.addView(sw);
        ripple(row, 14);
        row.setOnClickListener(v -> sw.setChecked(!sw.isChecked()));
        return row;
    }

    /** Palette-tinted switch (identity instead of stock Material tint). */
    void tintSwitch(Switch sw) {
        try {
            int[][] states = {{android.R.attr.state_checked}, {}};
            sw.setThumbTintList(new android.content.res.ColorStateList(states,
                    new int[]{P.onPrimary, P.muted}));
            sw.setTrackTintList(new android.content.res.ColorStateList(states,
                    new int[]{P.primary, P.surface}));
        } catch (Exception ignored) {}
    }

    View prefOption(String label, boolean active, Runnable action) {
        Button b = btn((active ? "● " : "○ ") + label, active ? P.primary : P.surface2,
                active ? P.onPrimary : P.primaryLight);
        b.setOnClickListener(v -> { if (!active) action.run(); });
        return b;
    }

    LinearLayout appearanceCard() {
        LinearLayout c = card();
        c.addView(tv(getString(R.string.appearance_title), 17, P.text, true));
        String cur = store.getStr("appearance", Theme.APPEARANCE_SYSTEM);
        c.addView(prefOption(getString(R.string.appearance_system),
                Theme.APPEARANCE_SYSTEM.equals(cur), () -> setAppearance(Theme.APPEARANCE_SYSTEM)));
        c.addView(prefOption(getString(R.string.appearance_dark),
                Theme.APPEARANCE_DARK.equals(cur), () -> setAppearance(Theme.APPEARANCE_DARK)));
        c.addView(prefOption(getString(R.string.appearance_light),
                Theme.APPEARANCE_LIGHT.equals(cur), () -> setAppearance(Theme.APPEARANCE_LIGHT)));
        c.addView(tv(getString(R.string.theme_title), 15, P.text, true));
        String themeCur = store.getStr("theme", store.getStr("themeId", "blue"));
        String[][] themes = {{"blue", getString(R.string.theme_blue)},
                {"teal", getString(R.string.theme_teal)},
                {"violet", getString(R.string.theme_violet)},
                {"amber", getString(R.string.theme_amber)},
                {"amoled", getString(R.string.theme_amoled)},
                {"rose", getString(R.string.theme_rose)},
                {"mono", getString(R.string.theme_mono)},
                {"green", getString(R.string.theme_green)}};
        for (String[] t : themes) {
            c.addView(prefOption(t[1], t[0].equals(themeCur), () -> {
                store.setStr("theme", t[0]);
                IcyWidgetProvider.refreshAll(this);
                recreate();
            }));
        }
        c.addView(tv(getString(R.string.font_size_title), 15, P.text, true));
        String size = store.getStr("fontSize", "normal");
        String[][] sizes = {{"small", getString(R.string.font_small)},
                {"normal", getString(R.string.font_normal)},
                {"large", getString(R.string.font_large)},
                {"xlarge", getString(R.string.font_xlarge)}};
        for (String[] s : sizes) {
            c.addView(prefOption(s[1], s[0].equals(size), () -> {
                store.setStr("fontSize", s[0]);
                recreate();
            }));
        }
        c.addView(tv(getString(R.string.font_family_title), 15, P.text, true));
        String family = store.getStr("fontFamily", "vazirmatn");
        String[][] families = {{"vazirmatn", getString(R.string.font_vazirmatn)},
                {"system", getString(R.string.font_system)},
                {"serif", getString(R.string.font_serif)},
                {"mono", getString(R.string.font_mono)}};
        for (String[] s : families) {
            c.addView(prefOption(s[1], s[0].equals(family), () -> {
                store.setStr("fontFamily", s[0]);
                fontRegular = null; fontBold = null;
                recreate();
            }));
        }
        return c;
    }

    /** Launcher icon variants: real activity-alias switching. */
    LinearLayout iconCard() {
        LinearLayout c = card();
        c.addView(tv(getString(R.string.icon_title), 17, P.text, true));
        String[] aliases = {"IconClassic", "IconTeal", "IconMono", "IconAmber"};
        int[] icons = {R.mipmap.ic_launcher_classic, R.mipmap.ic_launcher_teal,
                R.mipmap.ic_launcher_mono, R.mipmap.ic_launcher_amber};
        int[] labels = {R.string.icon_classic, R.string.icon_teal,
                R.string.icon_mono, R.string.icon_amber};
        String cur = store.getStr("launcherIcon", "IconClassic");
        if (!java.util.Arrays.asList(aliases).contains(cur)) {
            cur = "IconClassic"; store.setStr("launcherIcon", cur);
        }
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        c.addView(row);
        for (int i = 0; i < aliases.length; i++) {
            final String alias = aliases[i];
            LinearLayout cell = new LinearLayout(this);
            cell.setOrientation(LinearLayout.VERTICAL);
            cell.setGravity(Gravity.CENTER_HORIZONTAL);
            cell.setBackground(rounded(P.surface2,
                    alias.equals(cur) ? P.teal : P.border, 18));
            cell.setPadding(dp(8), dp(10), dp(8), dp(10));
            ImageView img = new ImageView(this);
            img.setImageResource(icons[i]);
            cell.addView(img, new LinearLayout.LayoutParams(dp(56), dp(56)));
            TextView lab = tv(getString(labels[i]), 12,
                    alias.equals(cur) ? P.teal : P.muted, alias.equals(cur));
            lab.setGravity(Gravity.CENTER);
            cell.addView(lab);
            LinearLayout.LayoutParams clp = new LinearLayout.LayoutParams(
                    0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
            clp.setMargins(dp(3), dp(6), dp(3), dp(2));
            cell.setLayoutParams(clp);
            ripple(cell, 18);
            pressFeedback(cell);
            cell.setContentDescription(getString(labels[i]));
            cell.setOnClickListener(v -> applyLauncherIcon(alias, aliases));
            row.addView(cell);
        }
        return c;
    }

    static final String[] LAUNCHER_ALIASES = {"IconClassic",
            "IconTeal", "IconMono", "IconAmber"};

    /** Apply a stored/imported launcher icon without toast or
     *  rebuild (audit v2.54); unknown values fall back classic. */
    void applyLauncherIconQuiet(String chosen) {
        if (!java.util.Arrays.asList(LAUNCHER_ALIASES)
                .contains(chosen)) chosen = "IconClassic";
        try {
            android.content.pm.PackageManager pm =
                    getPackageManager();
            for (String alias : LAUNCHER_ALIASES) {
                pm.setComponentEnabledSetting(
                        new android.content.ComponentName(this,
                                "com.ali.icyng." + alias),
                        alias.equals(chosen)
                                ? android.content.pm.PackageManager
                                        .COMPONENT_ENABLED_STATE_ENABLED
                                : android.content.pm.PackageManager
                                        .COMPONENT_ENABLED_STATE_DISABLED,
                        android.content.pm.PackageManager
                                .DONT_KILL_APP);
            }
            store.setStr("launcherIcon", chosen);
        } catch (Throwable ignored) {}
    }

    void applyLauncherIcon(String chosen, String[] aliases) {
        android.content.pm.PackageManager pm = getPackageManager();
        for (String alias : aliases) {
            pm.setComponentEnabledSetting(
                    new android.content.ComponentName(this,
                            "com.ali.icyng." + alias),
                    alias.equals(chosen)
                            ? android.content.pm.PackageManager
                                    .COMPONENT_ENABLED_STATE_ENABLED
                            : android.content.pm.PackageManager
                                    .COMPONENT_ENABLED_STATE_DISABLED,
                    android.content.pm.PackageManager.DONT_KILL_APP);
        }
        store.setStr("launcherIcon", chosen);
        toast(getString(R.string.icon_applied));
        buildShell();
    }

    void setAppearance(String value) {
        store.setStr("appearance", value);
        IcyWidgetProvider.refreshAll(this);
        recreate();
    }

    View langOption(String label, String value, String pref) {
        boolean active = value.equals(pref);
        Button b = btn((active ? "● " : "○ ") + label, active ? P.primary : P.surface2,
                active ? P.onPrimary : P.primaryLight);
        b.setOnClickListener(v -> {
            if (!value.equals(L10n.preference(this))) {
                L10n.setPreference(this, value);
                // Notification + widget re-render in the new language
                // immediately, connection untouched.
                IcyWidgetProvider.refreshAll(this);
                if (IcyVpnService.running
                        || IcyVpnService.statusCode
                                == IcyVpnService.ST_CONNECTING) {
                    startService(new Intent(this, IcyVpnService.class)
                            .setAction(IcyVpnService.ACTION_REFRESH));
                }
                recreate(); // applies immediately; configs/settings/connection persist
            }
        });
        return b;
    }

    String svcStatus() {
        switch (IcyVpnService.statusCode) {
            case IcyVpnService.ST_CONNECTING: return getString(R.string.svc_connecting);
            case IcyVpnService.ST_CONNECTED: return getString(R.string.svc_connected);
            case IcyVpnService.ST_ERROR: return getString(R.string.svc_error, IcyVpnService.statusArg);
            default: return getString(R.string.svc_disconnected);
        }
    }

    String renderLog(String[] e) {
        if ("raw".equals(e[0])) return e[1];
        int id = getResources().getIdentifier(e[0], "string", getPackageName());
        if (id == 0) return e[1];
        try { return getString(id, e[1], e[2]); } catch (Exception ex) { return e[1]; }
    }

    /** Localized digits (Persian digits in fa, Latin in en); IPs/configs stay LTR. */
    String fmtNum(long v) {
        return java.text.NumberFormat.getIntegerInstance(
                java.util.Locale.US).format(v);
    }
    String localizeDigits(String s) { return s; } // numbers always English

    volatile String pendingBackupEnv;
    private final java.util.concurrent.atomic.AtomicBoolean
            backupExportInFlight =
            new java.util.concurrent.atomic.AtomicBoolean(false);

    /** Clipboard fallback for backup: sensitive flag (API 33+),
     *  size cap and try/catch so a large envelope can never crash
     *  with TransactionTooLargeException (audit v2.27). */
    void copySensitive(String s) {
        try {
            if (s == null || s.length() > 200_000) {
                toast(getString(R.string.backup_failed, "too large for clipboard"));
                return;
            }
            ClipData clip = ClipData.newPlainText("icyng-backup", s);
            if (android.os.Build.VERSION.SDK_INT >= 33) {
                android.os.PersistableBundle extras =
                        new android.os.PersistableBundle();
                extras.putBoolean("android.content.extra.IS_SENSITIVE", true);
                clip.getDescription().setExtras(extras);
            }
            ClipboardManager cm = (ClipboardManager)
                    getSystemService(Context.CLIPBOARD_SERVICE);
            cm.setPrimaryClip(clip);
        } catch (Throwable e) {
            toast(getString(R.string.backup_failed,
                    String.valueOf(e.getMessage())));
        }
    }

    void copy(String s) {
        // Config links carry credentials: sensitive flag on every
        // copy, not only backup (audit v2.38).
        try {
            ClipData clip = ClipData.newPlainText("icyng", s == null ? "" : s);
            if (android.os.Build.VERSION.SDK_INT >= 33) {
                android.os.PersistableBundle extras =
                        new android.os.PersistableBundle();
                extras.putBoolean("android.content.extra.IS_SENSITIVE", true);
                clip.getDescription().setExtras(extras);
            }
            ClipboardManager cm = (ClipboardManager)
                    getSystemService(Context.CLIPBOARD_SERVICE);
            cm.setPrimaryClip(clip);
        } catch (Throwable ignored) {}
        toast(getString(R.string.copied));
    }

    /** Link actually shared: raw link or generated from fields
     *  (manual/JSON profiles), with transient allowInsecure
     *  consent scrubbed — sharing must never export it. */
    String shareLink(Profile p) {
        String generated = "";
        try { generated = p.toLink(); } catch (Exception ignored) {}
        String link = Profile.scrubUserAllowFromLink(
                Health.shareableLink(p.rawLink, generated));
        if (link.trim().isEmpty()) {
            // Custom/JSON profiles have no link form: share the
            // real same config as JSON instead of empty contents
            // (QR "Found empty contents" bug).
            link = StoreData.profileJson(p);
        }
        return link;
    }

    /** Share a config as link / JSON via the system share sheet. */
    void shareText(String title, String text) {
        Intent i = new Intent(Intent.ACTION_SEND);
        i.setType("text/plain");
        i.putExtra(Intent.EXTRA_SUBJECT, title);
        i.putExtra(Intent.EXTRA_TEXT, text);
        startActivity(Intent.createChooser(i, getString(R.string.share_config)));
    }

    /** Share a config as a QR code image (real ZXing encoding of the
     *  config link; shown full-size and shareable as PNG). */
    void shareQr(Profile p) { shareQrContent(shareLink(p)); }

    /** Real QR of any content (config or subscription link).
     *  Subscription links are sensitive: shared only on the
     *  user's explicit tap, never logged. */
    void shareQrContent(String content) {
        if (content == null || content.trim().isEmpty()) {
            toast(getString(R.string.qr_empty));
            return;
        }
        if (content.getBytes(java.nio.charset.StandardCharsets.UTF_8).length
                > 2900) {
            toast(getString(R.string.qr_too_big));
            return;
        }
        try {
            com.google.zxing.common.BitMatrix m =
                    new com.google.zxing.qrcode.QRCodeWriter().encode(
                            content, com.google.zxing.BarcodeFormat.QR_CODE,
                            720, 720);
            android.graphics.Bitmap bmp = android.graphics.Bitmap.createBitmap(
                    720, 720, android.graphics.Bitmap.Config.ARGB_8888);
            for (int y = 0; y < 720; y++)
                for (int x = 0; x < 720; x++)
                    bmp.setPixel(x, y, m.get(x, y) ? 0xFF000000 : 0xFFFFFFFF);
            // Owner: QR share shows only the QR code, nothing else.
            android.widget.ImageView iv = new android.widget.ImageView(this);
            iv.setImageBitmap(bmp);
            iv.setAdjustViewBounds(true);
            iv.setContentDescription(getString(R.string.share_qr));
            int pad = dp(16);
            iv.setPadding(pad, pad, pad, pad);
            new android.app.AlertDialog.Builder(this)
                    .setView(iv)
                    .show();
        } catch (Exception e) {
            toast(getString(R.string.qr_failed));
        }
    }

    void toast(String s) { Toast.makeText(getApplicationContext(), s, Toast.LENGTH_SHORT).show(); }

    String currentVersion() {
        try {
            return getPackageManager().getPackageInfo(getPackageName(), 0).versionName;
        } catch (Exception e) { return ""; }
    }

    String fmtDate(long epochMs) {
        if (epochMs <= 0) return "—";
        // Owner: numbers/dates always English digits, even in Persian.
        java.text.DateFormat df = java.text.DateFormat.getDateTimeInstance(
                java.text.DateFormat.MEDIUM, java.text.DateFormat.SHORT,
                java.util.Locale.US);
        return df.format(new java.util.Date(epochMs));
    }

    String fmtBytes(long v) {
        String out;
        if (v < 1024) out = v + " B";
        else if (v < 1024 * 1024) out = String.format(java.util.Locale.US, "%.1f KB", v / 1024.0);
        else if (v < 1024L * 1024 * 1024) out = String.format(java.util.Locale.US, "%.1f MB", v / 1048576.0);
        else out = String.format(java.util.Locale.US, "%.2f GB", v / 1073741824.0);
        return localizeDigits(out);
    }
    String fmtDur(long sec) {
        return localizeDigits(String.format(java.util.Locale.US, "%02d:%02d:%02d", sec / 3600, (sec % 3600) / 60, sec % 60));
    }
}
