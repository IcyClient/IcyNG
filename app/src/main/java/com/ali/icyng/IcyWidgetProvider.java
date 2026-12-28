package com.ali.icyng;

import android.app.PendingIntent;
import android.appwidget.AppWidgetManager;
import android.appwidget.AppWidgetProvider;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.net.VpnService;
import android.os.Build;
import android.widget.RemoteViews;
import java.util.List;

/**
 * Home-screen widget. State comes only from IcyVpnService (single source of
 * truth) + the persisted selected profile; after process death/reboot the
 * service is not running, so the widget truthfully shows disconnected.
 */
public class IcyWidgetProvider extends AppWidgetProvider {

    @Override
    public void onUpdate(Context context, AppWidgetManager mgr, int[] ids) {
        // One stale id must not block the rest (audit v2.50).
        for (int id : ids) {
            try { mgr.updateAppWidget(id, buildViews(context, mgr, id)); }
            catch (Throwable ignored) {}
        }
    }

    @Override
    public void onAppWidgetOptionsChanged(Context context, AppWidgetManager mgr,
                                          int id, android.os.Bundle options) {
        mgr.updateAppWidget(id, buildViews(context, mgr, id));
    }

    /** Only the non-exported IcyWidgetActionReceiver may toggle. */
    protected boolean toggleEnabled() { return false; }

    @Override
    public void onReceive(Context context, Intent intent) {
        try { onReceiveInner(context, intent); } catch (Throwable ignored) {}
    }
    void onReceiveInner(Context context, Intent intent) {
        super.onReceive(context, intent);
        String action = intent.getAction();
        if (toggleEnabled() && IcyVpnService.ACTION_TOGGLE.equals(action)) {
            if (IcyVpnService.running) {
                startSvc(context, IcyVpnService.ACTION_STOP);
            } else if (VpnService.prepare(context) != null) {
                // VPN consent not granted yet: open the app to request it.
                Intent open = new Intent(context, MainActivity.class)
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                        .putExtra("autoConnect", true);
                context.startActivity(open);
            } else {
                startSvc(context, IcyVpnService.ACTION_TOGGLE);
            }
        }
        // super.onReceive already dispatched APPWIDGET_UPDATE /
        // options-changed to onUpdate; refreshing all again was
        // duplicate RemoteViews work (audit v2.50).
        if (!AppWidgetManager.ACTION_APPWIDGET_UPDATE.equals(action)
                && !AppWidgetManager
                        .ACTION_APPWIDGET_OPTIONS_CHANGED
                        .equals(action)) {
            refreshAll(context);
        }
    }

    private void startSvc(Context context, String action) {
        Intent i = new Intent(context, IcyVpnService.class).setAction(action);
        if (Build.VERSION.SDK_INT >= 26) context.startForegroundService(i);
        else context.startService(i);
    }

    public static void refreshAll(Context context) {
        AppWidgetManager mgr;
        try { mgr = AppWidgetManager.getInstance(context); }
        catch (Throwable ignored) { return; }
        for (Class<?> cls : new Class<?>[]{IcyWidgetProvider.class,
                Small.class, Large.class, XLarge.class}) {
            int[] ids;
            try {
                ids = mgr.getAppWidgetIds(
                        new ComponentName(context, cls));
            } catch (Throwable ignored) { continue; }
            for (int id : ids) {
                try {
                    mgr.updateAppWidget(id,
                            buildViews(context, mgr, id));
                } catch (Throwable ignored) {}
            }
        }
    }

    static RemoteViews buildViews(Context raw, AppWidgetManager mgr, int id) {
        int widthDp = 280, heightDp = 140;
        try {
            android.os.Bundle opt = mgr.getAppWidgetOptions(id);
            widthDp = opt.getInt(AppWidgetManager.OPTION_APPWIDGET_MIN_WIDTH, widthDp);
            heightDp = opt.getInt(AppWidgetManager.OPTION_APPWIDGET_MIN_HEIGHT, heightDp);
        } catch (Throwable ignored) {}
        return buildViews(raw, widthDp, heightDp);
    }

    static RemoteViews buildViews(Context raw, int widthDp, int heightDp) {
        int tier = Health.widgetTier(widthDp, heightDp);
        Context ctx = L10n.wrap(raw);
        // Small tier uses the small layout (status+server+button
        // only); forcing the large layout into a 2x1 frame clipped
        // the button (audit v2.45).
        RemoteViews rv = new RemoteViews(raw.getPackageName(),
                tier == 0 ? R.layout.widget_icyng_small
                        : R.layout.widget_icyng);
        Store themeStore = new Store(raw);
        int night = android.content.res.Resources.getSystem().getConfiguration().uiMode
                & android.content.res.Configuration.UI_MODE_NIGHT_MASK;
        boolean dark = Theme.isDark(themeStore.getStr("appearance", Theme.APPEARANCE_SYSTEM),
                night == android.content.res.Configuration.UI_MODE_NIGHT_YES);
        // Blue-black identity widget in both themes; the rounded
        // background drawable is kept (no flat colour override).
        // Widget background drawable is fixed dark; text must use
        // the dark palette in both appearances or light mode is
        // near-black on near-black (audit v2.26).
        Theme.Palette tp = Theme.palette(
                themeStore.getStr("theme", "blue"), true);
        int accent = tp.primaryLight;
        int accent2 = tp.teal;
        if (themeStore.getBool("dynamicColor", false)
                && android.os.Build.VERSION.SDK_INT >= 31) {
            try {
                // Fixed dark widget background: always light
                // accent shades, even in light appearance (v2.48).
                accent = raw.getColor(android.R.color.system_accent1_200);
                accent2 = raw.getColor(android.R.color.system_accent2_200);
            } catch (Throwable ignored) {}
        }
        rv.setTextColor(R.id.widget_status, tp.text);
        rv.setTextColor(R.id.widget_ping, accent2);
        rv.setTextColor(R.id.widget_server, tp.muted);
        rv.setTextColor(R.id.widget_speed, accent);
        rv.setTextColor(R.id.widget_exit, accent2);
        rv.setTextColor(R.id.widget_toggle, 0xFFFFFFFF);
        // Content by real size: small=status+button, medium=+server/
        // ping, large=+speed/traffic/exit IP.
        rv.setViewVisibility(R.id.widget_server,
                tier >= 1 ? android.view.View.VISIBLE : android.view.View.GONE);
        rv.setViewVisibility(R.id.widget_ping,
                tier >= 1 ? android.view.View.VISIBLE : android.view.View.GONE);
        rv.setViewVisibility(R.id.widget_speed,
                tier >= 2 ? android.view.View.VISIBLE : android.view.View.GONE);
        rv.setViewVisibility(R.id.widget_exit,
                tier >= 2 ? android.view.View.VISIBLE : android.view.View.GONE);
        // Proportional type by tier; no overflow/clipping.
        float statusSp = tier == 0 ? 14f : tier == 1 ? 16f : 18f;
        rv.setTextViewTextSize(R.id.widget_status,
                android.util.TypedValue.COMPLEX_UNIT_SP, statusSp);
        rv.setTextViewTextSize(R.id.widget_toggle,
                android.util.TypedValue.COMPLEX_UNIT_SP, tier == 0 ? 13f : 15f);
        rv.setTextViewTextSize(R.id.widget_server,
                android.util.TypedValue.COMPLEX_UNIT_SP, tier >= 2 ? 14f : 13f);

        Store store = new Store(raw);
        Profile sel = store.loadSelectedProfile();

        boolean running = IcyVpnService.running
                && IcyVpnService.statusCode == IcyVpnService.ST_CONNECTED;
        int code = IcyVpnService.statusCode;
        String status;
        if (running) status = ctx.getString(R.string.widget_connected);
        else if (code == IcyVpnService.ST_CONNECTING) status = ctx.getString(R.string.widget_connecting);
        else if (code == IcyVpnService.ST_ERROR) status = ctx.getString(R.string.widget_error);
        else status = ctx.getString(R.string.widget_disconnected);
        rv.setTextViewText(R.id.widget_status, status);

        String server = running && !IcyVpnService.activeName.isEmpty()
                ? IcyVpnService.activeName
                : (sel == null ? ctx.getString(R.string.widget_no_server)
                        : sel.name + " • " + sel.badge());
        rv.setTextViewText(R.id.widget_server, server);

        // Only the live session ping, never a stored ping from an
        // earlier test posing as current. A failed live probe
        // shows exactly -1 ms; unknown/not running shows nothing.
        // (RemoteViews has no honest looping animation: the widget
        // updates on real state changes only, no battery drain.)
        long ping = Health.widgetPingMs(running, IcyVpnService.activePingMs);
        rv.setTextViewText(R.id.widget_ping, ping > 0
                ? ctx.getString(R.string.ping_value, L10n.num(ctx, ping))
                : ping == Health.PING_FAILED
                        ? ctx.getString(R.string.ping_failed) : "");

        String speedLine;
        if (running) {
            long dur = (System.currentTimeMillis() - IcyVpnService.startedAt) / 1000;
            speedLine = "proxy \u2193" + L10n.speed(ctx, IcyVpnService.downSpeed)
                    + " \u2191" + L10n.speed(ctx, IcyVpnService.upSpeed)
                    + "\ndirect \u2193"
                    + L10n.speed(ctx, IcyVpnService.directDownSpeed)
                    + " \u2191"
                    + L10n.speed(ctx, IcyVpnService.directUpSpeed)
                    + "  •  " + L10n.duration(ctx, dur)
                    + "  •  ↓" + L10n.bytes(ctx, IcyVpnService.downBytes
                            + IcyVpnService.directDownBytes)
                    + " ↑" + L10n.bytes(ctx, IcyVpnService.upBytes
                            + IcyVpnService.directUpBytes);
        } else {
            speedLine = ctx.getString(R.string.app_name);
        }
        rv.setTextViewText(R.id.widget_speed, speedLine);
        String exitLine = running && !IcyVpnService.exitIp.isEmpty()
                ? IcyVpnService.exitIp + (IcyVpnService.exitCountry.isEmpty()
                        ? "" : " (" + IcyVpnService.exitCountry + ")")
                : "";
        rv.setTextViewText(R.id.widget_exit, exitLine);

        rv.setTextViewText(R.id.widget_toggle, ctx.getString(
                running || code == IcyVpnService.ST_CONNECTING
                        ? R.string.widget_disconnect : R.string.widget_connect));

        int flags = PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE;
        rv.setOnClickPendingIntent(R.id.widget_toggle, PendingIntent.getBroadcast(raw, 10,
                new Intent(raw, IcyWidgetActionReceiver.class).setAction(IcyVpnService.ACTION_TOGGLE), flags));
        rv.setOnClickPendingIntent(R.id.widget_root, PendingIntent.getActivity(raw, 12,
                new Intent(raw, MainActivity.class), flags));
        return rv;
    }

    /** Small 2x1 widget choice. */
    public static class Small extends IcyWidgetProvider {}
    /** Large 4x3 widget choice. */
    public static class Large extends IcyWidgetProvider {}
    /** Extra-large 4x4 widget choice. */
    public static class XLarge extends IcyWidgetProvider {}
}
