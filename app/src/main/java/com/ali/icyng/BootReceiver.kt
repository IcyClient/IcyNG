package com.ali.icyng

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/** Connect after boot/update (PattNG advanced setting): only when the user
 *  enabled it and VPN consent was already granted; otherwise the
 *  system consent dialog cannot be shown from background, so it
 *  opens the app instead of silently failing. */
open class BootReceiver : BroadcastReceiver() {
    override fun onReceive(ctx: Context,  intent: Intent) {
        try {
            onReceiveInner(ctx, intent)
        } catch (ignored: Throwable) {
        }
    }
    internal open fun onReceiveInner(ctx: Context?, intent: Intent?) {
        if (((intent == null) || (!(((Intent.ACTION_BOOT_COMPLETED)!!.equals((intent)!!.getAction()) || (Intent.ACTION_LOCKED_BOOT_COMPLETED)!!.equals((intent)!!.getAction()) || (Intent.ACTION_MY_PACKAGE_REPLACED)!!.equals((intent)!!.getAction())))))) {
            return
        }
        // next-5: degraded view, no auto fetch arm
        try {
            if (StoreData.isReadOnlyDegradedStatus(Store(ctx).encryptionStatus())) return
        } catch (ignored: Throwable) {}
        // Widget statics die with the process: repaint from real
        // state on boot/update or a pre-reboot Connected widget
        // stays wrong until the 30-min periodic update.
        // Finding 32: clean orphaned root state from a
        // killed previous process, independent of auto-connect.
        try {
            RemovedFeatures.scrubAsync(ctx)
            IcyVpnService.cleanupLegacyState(ctx)
        } catch (ignored: Throwable) {
        }
        try {
            IcyWidgetProvider.refreshAll(ctx)
        } catch (ignored: Throwable) {
        }
        // Alarms do not survive reboot/update: always re-arm
        // subscription/free refresh, independent of auto-connect.
        try {
            SubscriptionFetcher.scheduleAll(ctx)
        } catch (ignored: Throwable) {
        }
        try {
            FreeConfigFetcher.schedule(ctx)
        } catch (ignored: Throwable) {
        }
        // fix5: re-arm update-check alarm after reboot/update.
        try {
            Updater.scheduleNextCheck(ctx)
        } catch (ignored: Throwable) {
        }
        var store: Store? = Store(ctx)
        // Was-connected after update (v2.56): the update killed
        // a live VPN; reconnect that profile even when
        // connectAfterBoot is off. Boot itself still requires
        // the user's connectAfterBoot setting. The flag is
        // consumed here; the service re-sets it on connect, and
        // an explicit stop clears it, so this cannot resurrect
        // a VPN the user turned off.
        var replaced: Boolean = (Intent.ACTION_MY_PACKAGE_REPLACED)!!.equals((intent)!!.getAction())
        var wasAt: Long = (store)!!.getLong("wasConnectedAtMs", 0L)
        var wasAge: Long = (System.currentTimeMillis() - wasAt)
        var wasFresh: Boolean = (((wasAt > (0).toLong()) && (wasAge >= (0).toLong())) && (wasAge < 3600000L))
        var wasConnected: Boolean = ((replaced && wasFresh) && (store)!!.getBool("wasConnected", false))
        var wasProfileId: String? = (if (wasConnected) (store)!!.getStr("wasConnectedProfileId", "") else "")
        // Flag consumed only after a successful start below
        // (audit v2.62): an FGS failure must not lose it.
        if ((!(wasConnected) && !((store)!!.getBool("connectAfterBoot", false)))) {
            return
        }
        // batch10-19: when this app is the always-on VPN, the
        // system starts the service itself; a second manual start
        // here races it. Alarms above are already re-armed.
        try {
            var alwaysOnApp: String? = android.provider.Settings.Secure.getString((ctx)!!.getContentResolver(), "always_on_vpn_app")
            if (((alwaysOnApp != null) && (alwaysOnApp)!!.equals((ctx)!!.getPackageName()))) {
                return
            }
        } catch (ignored: Throwable) {
        }
        // Consent already granted: start the VPN service directly
        // (opening the activity from boot is blocked/unreliable).
        if ((!(Health.vpnConsentRequired(
                (store)!!.getBool("proxyOnly", false)))
            || (android.net.VpnService.prepare(ctx) == null))) {
            var svc: Intent? = Intent(ctx, IcyVpnService::class.java).setAction(IcyVpnService.ACTION_START)
            if ((wasConnected && !((wasProfileId)!!.isEmpty()))) {
                (svc)!!.putExtra("profileId", (wasProfileId)!!)
            }
            try {
                if ((android.os.Build.VERSION.SDK_INT >= 26)) {
                    (ctx)!!.startForegroundService(svc)
                } else {
                    (ctx)!!.startService((svc)!!)
                }
            } catch (e: Throwable) {
                // wasConnected is NOT consumed here (v2.77): only
                // a real connection re-sets it and an explicit
                // stop clears it. If this start fails to connect,
                // the fresh (<1h) flag still allows a retry.
                // Never silent: boot auto-connect failure is logged
                // (redacted) so it is diagnosable from the log page.
                IcyVpnService.logRaw(("boot auto-connect failed: " + Health.redact(java.lang.String.valueOf((e)!!.message))))
            }
            return
        }
        // One-time nonce in private prefs (audit v3.02), same
        // as widget/tile: bare autoConnect=true is not honoured.
        var nonce: String? = java.util.UUID.randomUUID().toString()
        (ctx)!!.getSharedPreferences("icyng", android.content.Context.MODE_PRIVATE)
            .edit().putString("autoConnectNonce", nonce)
            .putLong("autoConnectNonceAtMs", System.currentTimeMillis())
            .commit()
        var launch: Intent? = (Intent(ctx, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))!!.putExtra("autoConnect", true).putExtra("autoConnectNonce", nonce)
        try {
            (ctx)!!.startActivity((launch)!!)
        } catch (e: Exception) {
            IcyVpnService.logRaw(("boot launch failed: " + Health.redact(java.lang.String.valueOf((e)!!.message))))
        }
    }
}
