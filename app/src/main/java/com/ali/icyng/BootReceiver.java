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
        if (!store.getBool("connectAfterBoot", false)) return;
        // Consent already granted: start the VPN service directly
        // (opening the activity from boot is blocked/unreliable).
        if (android.net.VpnService.prepare(ctx) == null) {
            Intent svc = new Intent(ctx, IcyVpnService.class)
                    .setAction(IcyVpnService.ACTION_START);
            try {
                if (android.os.Build.VERSION.SDK_INT >= 26)
                    ctx.startForegroundService(svc);
                else ctx.startService(svc);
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
