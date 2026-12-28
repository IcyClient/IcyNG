package com.ali.icyng;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/** Connect after boot/update (PattNG advanced setting): only when the user
 *  enabled it and VPN consent was already granted; otherwise the
 *  system consent dialog cannot be shown from background, so it
 *  opens the app instead of silently failing. */
public class BootReceiver extends BroadcastReceiver {
    @Override public void onReceive(Context ctx, Intent intent) {
        try { onReceiveInner(ctx, intent); } catch (Throwable ignored) {}
    }
    void onReceiveInner(Context ctx, Intent intent) {
        if (intent == null || !(Intent.ACTION_BOOT_COMPLETED.equals(intent.getAction())
                || Intent.ACTION_MY_PACKAGE_REPLACED.equals(intent.getAction()))) return;
        // Alarms do not survive reboot/update: always re-arm
        // subscription/free refresh, independent of auto-connect.
        try { SubscriptionFetcher.scheduleAll(ctx); } catch (Throwable ignored) {}
        try { FreeConfigFetcher.schedule(ctx); } catch (Throwable ignored) {}
        Store store = new Store(ctx);
        // Was-connected after update (v2.56): the update killed
        // a live VPN; reconnect that profile even when
        // connectAfterBoot is off. Boot itself still requires
        // the user's connectAfterBoot setting. The flag is
        // consumed here; the service re-sets it on connect, and
        // an explicit stop clears it, so this cannot resurrect
        // a VPN the user turned off.
        boolean replaced = Intent.ACTION_MY_PACKAGE_REPLACED
                .equals(intent.getAction());
        long wasAt = store.getLong("wasConnectedAtMs", 0L);
        long wasAge = System.currentTimeMillis() - wasAt;
        boolean wasFresh = wasAt > 0 && wasAge >= 0
                && wasAge < 3600_000L;
        boolean wasConnected = replaced && wasFresh
                && store.getBool("wasConnected", false);
        String wasProfileId = wasConnected
                ? store.getStr("wasConnectedProfileId", "") : "";
        // Flag consumed only after a successful start below
        // (audit v2.62): an FGS failure must not lose it.
        if (!wasConnected
                && !store.getBool("connectAfterBoot", false)) return;
        // Consent already granted: start the VPN service directly
        // (opening the activity from boot is blocked/unreliable).
        if (android.net.VpnService.prepare(ctx) == null) {
            Intent svc = new Intent(ctx, IcyVpnService.class)
                    .setAction(IcyVpnService.ACTION_START);
            if (wasConnected && !wasProfileId.isEmpty()) {
                svc.putExtra("profileId", wasProfileId);
            }
            try {
                if (android.os.Build.VERSION.SDK_INT >= 26)
                    ctx.startForegroundService(svc);
                else ctx.startService(svc);
                if (wasConnected) {
                    store.setBoolCommit("wasConnected", false);
                    store.setStrCommit("wasConnectedProfileId", "");
                }
            } catch (Throwable e) {
                // Never silent: boot auto-connect failure is logged
                // (redacted) so it is diagnosable from the log page.
                IcyVpnService.logRaw("boot auto-connect failed: "
                        + Health.redact(String.valueOf(e.getMessage())));
            }
            return;
        }
        Intent launch = new Intent(ctx, MainActivity.class)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                .putExtra("autoConnect", true);
        try { ctx.startActivity(launch); } catch (Exception e) {
            IcyVpnService.logRaw("boot launch failed: "
                    + Health.redact(String.valueOf(e.getMessage())));
        }
    }
}
