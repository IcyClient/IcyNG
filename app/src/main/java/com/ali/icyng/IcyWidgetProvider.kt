package com.ali.icyng

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.RectF
import android.net.VpnService
import android.os.Build
import android.widget.RemoteViews

/**
 * Home-screen widget. State comes only from IcyVpnService (single source of
 * truth) + the persisted selected profile; after process death/reboot the
 * service is not running, so the widget truthfully shows disconnected.
 */
open // batch12-3: stale widget refreshed on SCREEN_ON (v303-22) + updatePeriod
class IcyWidgetProvider : AppWidgetProvider() {
    override fun onUpdate(context: Context?, mgr: AppWidgetManager?, ids: IntArray?) {
        // One stale id must not block the rest (audit v2.50).
        __loop1@ for (id in (ids)!!) {
            try {
                (mgr)!!.updateAppWidget(id, buildViews(context, mgr, id))
            } catch (ignored: Throwable) {
            }
        }
    }
    override fun onAppWidgetOptionsChanged(context: Context?, mgr: AppWidgetManager?, id: Int, options: android.os.Bundle?) {
        // One bad resize must not crash the launcher host
        // process path (audit v3.04), same as onUpdate.
        try {
            (mgr)!!.updateAppWidget(id, buildViews(context, mgr, id))
        } catch (ignored: Throwable) {
        }
    }
    /** Only the non-exported IcyWidgetActionReceiver may toggle. */
    protected open fun toggleEnabled(): Boolean {
        return false
    }
    /** Pill (4x1 elongated) provider uses the pill layout. */
    protected open fun pillLayout(): Boolean {
        return false
    }
    /** Minimum height this provider class represents
     *  (batch3-3): Large/XLarge keep their own layout even
     *  when resized short. */
    protected open fun minTierHeightDp(): Int {
        return 0
    }
    override fun onReceive(context: Context,  intent: Intent) {
        try {
            onReceiveInner(context, intent)
        } catch (ignored: Throwable) {
        }
    }
    internal open fun onReceiveInner(context: Context?, intent: Intent?) {
        super.onReceive(context, intent)
        var action: String? = (intent)!!.getAction()
        if ((toggleEnabled() && (IcyVpnService.ACTION_TOGGLE)!!.equals(action))) {
            if (IcyVpnService.running) {
                startSvc(context, IcyVpnService.ACTION_STOP)
            } else if ((Health.vpnConsentRequired(try {
                    (context)!!.getSharedPreferences("icyng",
                        Context.MODE_PRIVATE)
                        .getBoolean("proxyOnly", false)
                } catch (ignored: Throwable) { false })
                && (VpnService.prepare(context) != null))) {
                // VPN consent not granted yet: open the app to
                // request it. One-time nonce (audit v3.02):
                // MainActivity is exported, so a bare
                // autoConnect=true extra from ANY app must not
                // trigger the connect prompt; only a caller that
                // could write our private prefs (us) can mint it.
                var nonce: String? = java.util.UUID.randomUUID().toString()
                (context)!!.getSharedPreferences("icyng", Context.MODE_PRIVATE)
                    .edit()
                    .putString("autoConnectNonce", nonce)
                    .putLong("autoConnectNonceAtMs", System.currentTimeMillis())
                    .commit()
                var `open`: Intent? = (Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))!!.putExtra("autoConnect", true).putExtra("autoConnectNonce", nonce)
                // batch9-7: BAL-safe via PendingIntent on Android 10+
                try {
                    if (android.os.Build.VERSION.SDK_INT >= 29) {
                        var pi7 = android.app.PendingIntent.getActivity(context, 7007, `open`, android.app.PendingIntent.FLAG_UPDATE_CURRENT or android.app.PendingIntent.FLAG_IMMUTABLE)
                        pi7.send()
                    } else {
                        (context)!!.startActivity((`open`)!!)
                    }
                } catch (ignored: Throwable) {
                    try { (context)!!.startActivity((`open`)!!) } catch (ignored2: Throwable) {}
                }
            } else {
                startSvc(context, IcyVpnService.ACTION_TOGGLE)
            }
        }
        // super.onReceive already dispatched APPWIDGET_UPDATE /
        // options-changed to onUpdate; refreshing all again was
        // duplicate RemoteViews work (audit v2.50).
        if ((!((AppWidgetManager.ACTION_APPWIDGET_UPDATE)!!.equals(action)) && !((AppWidgetManager.ACTION_APPWIDGET_OPTIONS_CHANGED)!!.equals(action)))) {
            refreshAll(context)
        }
    }
    private fun startSvc(context: Context?, action: String?) {
        var i: Intent? = Intent(context, IcyVpnService::class.java).setAction(action)
        if ((Build.VERSION.SDK_INT >= 26)) {
            (context)!!.startForegroundService(i)
        } else {
            (context)!!.startService((i)!!)
        }
    }
    internal open fun buildViews(raw: Context?, mgr: AppWidgetManager?, id: Int): RemoteViews? {
        var widthDp: Int = 280
        var heightDp: Int = 140
        try {
            var opt: android.os.Bundle? = (mgr)!!.getAppWidgetOptions(id)
            var minW: Int = (opt)!!.getInt(AppWidgetManager.OPTION_APPWIDGET_MIN_WIDTH, widthDp)
            var maxW: Int = (opt)!!.getInt(AppWidgetManager.OPTION_APPWIDGET_MAX_WIDTH, minW)
            var minH: Int = (opt)!!.getInt(AppWidgetManager.OPTION_APPWIDGET_MIN_HEIGHT, heightDp)
            var maxH: Int = (opt)!!.getInt(AppWidgetManager.OPTION_APPWIDGET_MAX_HEIGHT, minH)
            // Launcher options are orientation pairs (audit
            // v3.02): portrait = (minW, maxH), landscape =
            // (maxW, minH). Taking max width AND max height
            // invented a size that never exists and over-scaled
            // text/icons. Pick the pair for the current
            // orientation; fall back to the portrait pair.
            var landscape: Boolean = false
            try {
                landscape = ((raw)!!.resources.configuration.orientation ==
                    android.content.res.Configuration.ORIENTATION_LANDSCAPE)
            } catch (ignored: Throwable) {
            }
            var size: IntArray? = widgetSizeDp(minW, maxW, minH, maxH, landscape)
            widthDp = (size)!![0]
            heightDp = (size)!![1]
        } catch (ignored: Throwable) {
        }
        return buildViews(raw, widthDp, Math.max(heightDp, minTierHeightDp()), pillLayout())
    }
    // No config name, no flag, no fixed title (v2.94):
    // app icon + status + connection icon only, continuous
    // scale from the real (MAX) widget size.
    companion object {
        /** Orientation-paired widget size (see buildViews). */
        internal @JvmStatic fun widgetSizeDp(minW: Int, maxW: Int, minH: Int, maxH: Int, landscape: Boolean): IntArray? {
            var w: Int = if (landscape) Math.max(minW, maxW) else Math.min(minW, maxW)
            var h: Int = if (landscape) Math.min(minH, maxH) else Math.max(minH, maxH)
            return intArrayOf(Math.max(1, w), Math.max(1, h))
        }
        /** Tap action label must match what the tap DOES
             *  (audit v3.02): while Connecting a tap stops the
             *  attempt, so it must not announce "Connect". */
        internal @JvmStatic fun tapDisconnects(statusCode: Int): Boolean {
            return statusCode == IcyVpnService.ST_CONNECTED ||
                statusCode == IcyVpnService.ST_CONNECTING
        }
        /** API <31 size bucket for the one resizable widget
         *  (item 26): RemoteViews.setViewLayoutWidth/Height
         *  exist only from API 31, so pre-31 the icon size
         *  comes from the bucket layout chosen here. Bucket
         *  icon sizes: 28/48/64/96/144/192dp. */
        internal @JvmStatic fun pre31WidgetLayoutRes(
                widthDp: Int, heightDp: Int): Int {
            var connDp: Float =
                Health.widgetConnIconDp(widthDp, heightDp)
            return when {
                connDp <= 34f -> R.layout.widget_icyng_xs
                connDp <= 56f -> R.layout.widget_icyng_s
                connDp <= 80f -> R.layout.widget_icyng
                connDp <= 112f -> R.layout.widget_icyng_l
                connDp <= 168f -> R.layout.widget_icyng_xl
                else -> R.layout.widget_icyng_xxl
            }
        }
        /** Approved IcyNG mark without the state halo
         *  (item 26): thin state ring only, no filled outer
         *  disc. Muted palette for the disconnected state. */
        internal @JvmStatic fun widgetStatusIconBitmap(
                px: Int, stateColor: Int,
                muted: Boolean): Bitmap {
            var size: Int = Math.max(24, px)
            var bmp: Bitmap = Bitmap.createBitmap(size, size,
                Bitmap.Config.ARGB_8888)
            var canvas: Canvas = Canvas(bmp)
            var paint: Paint = Paint(Paint.ANTI_ALIAS_FLAG)
            var c: Float = size / 2f
            // Thin state ring (the halo was a thick filled
            // outer circle behind this disc).
            paint.style = Paint.Style.STROKE
            paint.strokeWidth = Math.max(2f, size * 0.03f)
            paint.color = stateColor
            canvas.drawCircle(c, c, size * 0.465f, paint)
            paint.style = Paint.Style.FILL
            paint.color = if (muted) 0xFF1F2937.toInt()
                else 0xFF14263F.toInt()
            canvas.drawCircle(c, c, size * 0.44f, paint)
            // Blue/teal orbit arcs.
            paint.style = Paint.Style.STROKE
            paint.strokeWidth = size * 0.052f
            var orbit: RectF = RectF(size * 0.165f,
                size * 0.165f, size * 0.835f, size * 0.835f)
            paint.color = if (muted) 0xFF64748B.toInt()
                else 0xFF3B82F6.toInt()
            canvas.drawArc(orbit, 180f, 180f, false, paint)
            paint.color = if (muted) 0xFF475569.toInt()
                else 0xFF14B8A6.toInt()
            canvas.drawArc(orbit, 0f, 180f, false, paint)
            // Inner disc + top dot.
            paint.style = Paint.Style.FILL
            paint.color = if (muted) 0xFF334155.toInt()
                else 0xFF2456C8.toInt()
            canvas.drawCircle(c, c, size * 0.28f, paint)
            paint.color = if (muted) 0xFF94A3B8.toInt()
                else 0xFFF59E0B.toInt()
            canvas.drawCircle(c, size * 0.115f,
                size * 0.057f, paint)
            // White power mark.
            paint.style = Paint.Style.STROKE
            paint.strokeCap = Paint.Cap.ROUND
            paint.strokeWidth = size * 0.062f
            paint.color = 0xFFFFFFFF.toInt()
            var power: RectF = RectF(size * 0.335f,
                size * 0.335f, size * 0.665f, size * 0.665f)
            canvas.drawArc(power, -35f, 250f, false, paint)
            canvas.drawLine(c, size * 0.32f, c,
                size * 0.54f, paint)
            paint.strokeWidth = size * 0.052f
            canvas.drawLine(size * 0.437f, size * 0.312f,
                c, size * 0.375f, paint)
            canvas.drawLine(c, size * 0.375f,
                size * 0.562f, size * 0.312f, paint)
            return bmp
        }
        @JvmStatic fun refreshAll(context: Context?) {
            var mgr: AppWidgetManager? = null
            try {
                mgr = AppWidgetManager.getInstance(context)
            } catch (ignored: Throwable) {
                return
            }
            __loop2@ for (cls in arrayOf(IcyWidgetProvider::class.java)) {
                var ids: IntArray? = null
                try {
                    ids = (mgr)!!.getAppWidgetIds(ComponentName((context)!!, cls))
                } catch (ignored: Throwable) {
                    continue@__loop2
                }
                __loop3@ for (id in (ids)!!) {
                    try {
                        var prov: IcyWidgetProvider? = ((((cls)!!.getDeclaredConstructor())!!.newInstance()) as IcyWidgetProvider?)
                        (mgr)!!.updateAppWidget(id, (prov)!!.buildViews(context, mgr, id))
                    } catch (ignored: Throwable) {
                    }
                }
            }
        }
        internal @JvmStatic fun buildViews(raw: Context?, widthDp: Int, heightDp: Int): RemoteViews? {
            return buildViews(raw, widthDp, heightDp, false)
        }
        internal @JvmStatic fun buildViews(raw: Context?, widthDp: Int, heightDp: Int, pill: Boolean): RemoteViews? {
            var tier: Int = Health.widgetTier(widthDp, heightDp)
            var ctx: Context? = L10n.wrap(raw)
            // One resizable widget for every size (item 26):
            // API 31+ resizes the single layout exactly below;
            // API <31 has no RemoteViews layout-size API, so
            // the same widget picks an internal size-bucket
            // layout (still one provider/picker entry) instead
            // of leaving the icon frozen at the default 64dp.
            var layoutRes26: Int = if (Build.VERSION.SDK_INT >= 31)
                R.layout.widget_icyng
                else pre31WidgetLayoutRes(widthDp, heightDp)
            var rv: RemoteViews? = RemoteViews((raw)!!.getPackageName(), layoutRes26)
            // Light prefs read (audit v3.04): constructing a
            // full Store on every widget refresh ran reset/
            // restore/migrate/remap/snapshot side effects.
            // Read the four theme keys directly, type-safe.
            var prefs304: Map<String, *>? = try {
                (raw)!!.getSharedPreferences("icyng",
                    Context.MODE_PRIVATE).all
            } catch (ignored: Throwable) { null }
            fun prefStr304(k: String): String? =
                prefs304?.get(k) as? String
            var night: Int = ((((raw)!!.getResources())!!.getConfiguration())!!.uiMode and android.content.res.Configuration.UI_MODE_NIGHT_MASK)
            var dark: Boolean = Theme.isDark(
                prefStr304("appearance") ?: Theme.APPEARANCE_SYSTEM,
                (night == android.content.res.Configuration.UI_MODE_NIGHT_YES))
            var themeId304: String = Theme.resolveThemeId(
                prefStr304("theme"), prefStr304("themeId"))
            // AMOLED is black in both appearances (vc30700):
            // widget must use the dark variant or status text
            // is white-on-white in light appearance.
            dark = Theme.widgetDark307(themeId304, dark)
            var tp: Theme.Palette? = Theme.palette(themeId304, dark)
            var dyn304: Boolean =
                (prefs304?.get("dynamicColor") as? Boolean) ?: false
            if (Theme.dynamicApplies305(themeId304, dyn304)
                    && Build.VERSION.SDK_INT >= 31) {
                try {
                    Theme.applyDynamic(tp,
                        (raw)!!.getColor(if (dark)
                            android.R.color.system_accent1_200
                            else android.R.color.system_accent1_600),
                        (raw)!!.getColor(if (dark)
                            android.R.color.system_accent2_200
                            else android.R.color.system_accent2_600))
                } catch (ignored: Throwable) {
                }
            }
            (rv)!!.setTextColor(R.id.widget_status, (tp)!!.text)
            // Narrow fit (qa v3.04): status text capped by
            // available width and font scale.
            var fontScale: Float = try {
                (raw)!!.resources.configuration.fontScale
            } catch (ignored: Throwable) { 1f }
            var availDp: Float = widthDp * 0.72f
            var statusSp: Float = Math.min(
                Health.widgetStatusSp(widthDp, heightDp),
                Math.max(9f, availDp / (7f * fontScale)))
            (rv)!!.setTextViewTextSize(R.id.widget_status, android.util.TypedValue.COMPLEX_UNIT_SP, statusSp)
            if (widthDp < 110) {
                // 1x1 tier (item 26): connection icon only.
                (rv)!!.setViewVisibility(R.id.widget_app_icon, android.view.View.GONE)
                (rv)!!.setViewVisibility(R.id.widget_status, android.view.View.GONE)
            } else if (heightDp < 110 && widthDp * 0.28f < 44f) {
                (rv)!!.setViewVisibility(R.id.widget_app_icon, android.view.View.GONE)
            }
            var connIconDp26: Float =
                Health.widgetConnIconDp(widthDp, heightDp)
            if ((Build.VERSION.SDK_INT >= 31)) {
                var appIcon: Float = Health.widgetAppIconDp(widthDp, heightDp)
                var connIcon: Float = connIconDp26
                (rv)!!.setViewLayoutWidth(R.id.widget_app_icon, appIcon, android.util.TypedValue.COMPLEX_UNIT_DIP)
                (rv)!!.setViewLayoutHeight(R.id.widget_app_icon, appIcon, android.util.TypedValue.COMPLEX_UNIT_DIP)
                (rv)!!.setViewLayoutWidth(R.id.widget_conn_icon, connIcon, android.util.TypedValue.COMPLEX_UNIT_DIP)
                (rv)!!.setViewLayoutHeight(R.id.widget_conn_icon, connIcon, android.util.TypedValue.COMPLEX_UNIT_DIP)
                var padPx: Int = Math.round((Health.widgetPaddingDp(widthDp, heightDp) * (((raw)!!.getResources())!!.getDisplayMetrics())!!.density))
                (rv)!!.setViewPadding(R.id.widget_root, padPx, padPx, padPx, padPx)
            }
            var running: Boolean = (IcyVpnService.running && (IcyVpnService.statusCode == IcyVpnService.ST_CONNECTED))
            var code: Int = IcyVpnService.statusCode
            var status: String? = null
            if (running) {
                status = (ctx)!!.getString(R.string.widget_connected)
            } else if ((code == IcyVpnService.ST_CONNECTING)) {
                status = (ctx)!!.getString(R.string.widget_connecting)
            } else if ((code == IcyVpnService.ST_ERROR)) {
                status = (ctx)!!.getString(R.string.widget_error)
            } else {
                status = (ctx)!!.getString(R.string.widget_disconnected)
            }
            (rv)!!.setTextViewText(R.id.widget_status, status)
            // Connecting = amber, Error/Disconnected = red,
            // Connected = green (v2.95); status text follows
            // the in-app theme palette (dynamic colour feeds
            // the same palette in-app).
            var connecting295: Boolean = (!running && (code == IcyVpnService.ST_CONNECTING))
            (rv)!!.setInt(R.id.widget_root, "setBackgroundResource", (if (running) (if (dark) R.drawable.widget_bg_green else R.drawable.widget_bg_green_light) else (if (connecting295) (if (dark) R.drawable.widget_bg_amber else R.drawable.widget_bg_amber_light) else (if ((code == IcyVpnService.ST_ERROR)) (if (dark) R.drawable.widget_bg_red else R.drawable.widget_bg_red_light) else R.drawable.widget_bg))))
            (rv)!!.setTextColor(R.id.widget_status, (if (running) (tp)!!.green else (if (connecting295) (tp)!!.amber else (if ((code == IcyVpnService.ST_ERROR)) (tp)!!.red else (tp)!!.text))))
            // Connecting/error/disconnected are distinct by
            // icon too, not only colour (batch3-4).
            // No halo (item 26): the old button/power resources
            // carry a thick filled state ring around the icon.
            // Draw the same approved mark with only a thin
            // state ring, sized for the real widget size on
            // every API level; the launcher icon (also
            // halo-free) is the only fallback.
            var stateColor26: Int = when {
                running -> 0xFF22C55E.toInt()
                connecting295 -> 0xFFF59E0B.toInt()
                code == IcyVpnService.ST_ERROR -> 0xFFEF4444.toInt()
                else -> 0xFF94A3B8.toInt()
            }
            var density26: Float = try {
                (raw)!!.resources.displayMetrics.density
            } catch (ignored: Throwable) { 2f }
            var iconPx26: Int = Math.max(48, Math.min(320,
                Math.round(connIconDp26 * density26)))
            (rv)!!.setImageViewResource(R.id.widget_conn_icon,
                if (running || connecting295) R.drawable.widget_button_on else R.drawable.widget_button_off)
            (rv)!!.setImageViewResource(R.id.widget_app_icon,
                if (running || connecting295) R.drawable.widget_button_on else R.drawable.widget_button_off)
            var fullRes: Int = when {
                widthDp >= 220 && heightDp < 140 ->
                    if (running || connecting295) R.drawable.widget_4x1_on else R.drawable.widget_4x1_off
                widthDp >= 110 && heightDp >= 110 ->
                    if (running || connecting295) R.drawable.widget_2x2_on else R.drawable.widget_2x2_off
                else -> 0
            }
            if (fullRes != 0) {
                (rv)!!.setViewVisibility(R.id.widget_full, android.view.View.VISIBLE)
                (rv)!!.setImageViewResource(R.id.widget_full, fullRes)
                (rv)!!.setViewVisibility(R.id.widget_app_icon, android.view.View.GONE)
                (rv)!!.setViewVisibility(R.id.widget_status, android.view.View.GONE)
                (rv)!!.setViewVisibility(R.id.widget_conn_icon, android.view.View.GONE)
                (rv)!!.setViewPadding(R.id.widget_root, 0, 0, 0, 0)
            }
            (rv)!!.setContentDescription(R.id.widget_conn_icon, ((status + ", ") + (ctx)!!.getString((if (tapDisconnects(code)) R.string.widget_disconnect else R.string.widget_connect))))
            var flags: Int = (PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
            (rv)!!.setOnClickPendingIntent(R.id.widget_full, PendingIntent.getBroadcast(raw, 10, (Intent(raw, IcyWidgetActionReceiver::class.java).setAction(IcyVpnService.ACTION_TOGGLE))!!, flags))
            (rv)!!.setOnClickPendingIntent(R.id.widget_conn_icon, PendingIntent.getBroadcast(raw, 10, (Intent(raw, IcyWidgetActionReceiver::class.java).setAction(IcyVpnService.ACTION_TOGGLE))!!, flags))
            (rv)!!.setOnClickPendingIntent(R.id.widget_root, PendingIntent.getActivity(raw, 12, Intent(raw, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP), flags))
            return rv
        }
    }
}
