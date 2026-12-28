package com.ali.icyng;

import android.app.AlarmManager;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import java.util.List;

/**
 * Periodic + manual fetching of the free-config cache.
 *
 * Reuses the hardened subscription fetcher (https only, redirect and
 * body/profile caps) against the single pinned public source. The
 * result only replaces the separate free cache in the encrypted
 * store — it NEVER touches the user's own config list; adding is an
 * explicit user action in the UI. Refresh runs on app open when due
 * (24h) and via an inexact alarm, so no new permission is needed.
 */
public final class FreeConfigFetcher {
    private FreeConfigFetcher() {}

    /**
     * Fetch every enabled source now and replace the cache.
     * A source that fails keeps its previous cached entries; the
     * refresh only fails outright when every source fails.
     * Returns cached count.
     */
    private static final java.util.concurrent.atomic.AtomicBoolean
            REFRESHING = new java.util.concurrent.atomic.AtomicBoolean();

    public static int refresh(Context ctx) throws Exception {
        if (!REFRESHING.compareAndSet(false, true)) {
            throw new Exception("free-config refresh already running");
        }
        try {
            return refreshInner(ctx);
        } finally {
            REFRESHING.set(false);
        }
    }

    private static int refreshInner(Context ctx) throws Exception {
        Store store = new Store(ctx);
        java.util.List<FreeConfigs.Source> enabled = FreeConfigs.enabledSources(
                store.getStr("freeSources", ""));
        if (enabled.isEmpty()) {
            // All sources off: clear the cache too, so disabled
            // sources' configs do not linger (audit v2.40).
            store.updateData(cur -> {
                cur.freeProfiles.clear();
                cur.freeLastError = "";
                return true;
            });
            return 0;
        }
        StoreData.Data d = store.loadData();
        java.util.List<Profile> fresh = new java.util.ArrayList<>();
        StringBuilder errors = new StringBuilder();
        int okSources = 0;
        for (FreeConfigs.Source src : enabled) {
            try {
                SubscriptionFetcher.Result r =
                        SubscriptionFetcher.fetch(src.url);
                if (r.profiles.isEmpty()) {
                    throw new Exception("empty response");
                }
                fresh.addAll(FreeConfigs.normalize(r.profiles, src));
                okSources++;
            } catch (Exception e) {
                if (errors.length() > 0) errors.append("; ");
                errors.append(src.name).append(": ")
                        .append(String.valueOf(e.getMessage()));
                // Keep this source's previous cache entries.
                for (Profile old : d.freeProfiles) {
                    if (src.label().equals(old.subscription)) fresh.add(old);
                }
            }
        }
        if (okSources == 0) throw new Exception(errors.toString());
        // Atomic merge on fresh data: user edits during fetch
        // must not be overwritten (audit v2.18/v2.33).
        final int[] mergedSize = new int[1];
        boolean saved = store.updateData(cur -> {
            // Recheck enabled sources at merge time: a source
            // turned off during the fetch must not come back
            // into the cache (audit v2.40).
            java.util.Set<String> enabledNow = new java.util.HashSet<>();
            for (FreeConfigs.Source src : FreeConfigs.enabledSources(
                    store.getStr("freeSources", ""))) {
                enabledNow.add(src.label());
            }
            java.util.List<Profile> useFresh = new java.util.ArrayList<>();
            for (Profile pr : fresh) {
                if (enabledNow.contains(pr.subscription)) useFresh.add(pr);
            }
            if (enabledNow.isEmpty()) {
                cur.freeProfiles.clear();
                cur.freeUpdatedAt = System.currentTimeMillis();
                cur.freeLastError = "";
                mergedSize[0] = 0;
                return true;
            }
            if (useFresh.isEmpty() && !cur.freeProfiles.isEmpty()) {
                useFresh = new java.util.ArrayList<>(cur.freeProfiles);
            }
            List<Profile> merged =
                    FreeConfigs.mergeCache(cur.freeProfiles, useFresh);
            cur.freeProfiles = merged;
            cur.freeUpdatedAt = System.currentTimeMillis();
            cur.freeLastError = errors.toString();
            mergedSize[0] = merged.size();
            return true;
        });
        if (!saved) {
            throw new Exception("free-config cache save failed");
        }
        schedule(ctx);
        return mergedSize[0];
    }

    /** Refresh only when the 24h cadence says so; failures recorded. */
    public static boolean refreshIfDue(Context ctx) {
        Store store = new Store(ctx);
        StoreData.Data d = store.loadData();
        if (!FreeConfigs.isDue(d.freeUpdatedAt, System.currentTimeMillis())) {
            schedule(ctx);
            return false;
        }
        try {
            refresh(ctx);
            return true;
        } catch (Throwable e) {
            try {
                String err = String.valueOf(e.getMessage());
                store.updateData(cur -> {
                    cur.freeLastError = err;
                    return true;
                });
            } catch (Throwable ignored) {}
            schedule(ctx);
            return false;
        }
    }

    /** Inexact daily alarm; re-armed on every app open / refresh. */
    public static void schedule(Context ctx) {
        try {
            AlarmManager am = (AlarmManager)
                    ctx.getSystemService(Context.ALARM_SERVICE);
            if (am == null) return;
            if (FreeConfigs.enabledSources(
                    new Store(ctx).getStr("freeSources", "")).isEmpty()) {
                am.cancel(pendingIntent(ctx)); // all off: cancel stale
                return;
            }
            StoreData.Data d = new Store(ctx).loadData();
            long now = System.currentTimeMillis();
            long at = FreeConfigs.nextDueAt(d.freeUpdatedAt, now);
            if (at <= now) at = now + 15L * 60_000L; // failed fetch: back off
            PendingIntent pi = pendingIntent(ctx);
            if (Build.VERSION.SDK_INT >= 23) {
                am.setAndAllowWhileIdle(AlarmManager.RTC_WAKEUP, at, pi);
            } else {
                am.set(AlarmManager.RTC_WAKEUP, at, pi);
            }
        } catch (Throwable ignored) {
            // On-open refresh still covers the daily cadence.
        }
    }

    private static PendingIntent pendingIntent(Context ctx) {
        Intent i = new Intent(ctx, FreeAlarmReceiver.class)
                .setAction("com.ali.icyng.FREE_REFRESH");
        int flags = PendingIntent.FLAG_UPDATE_CURRENT
                | PendingIntent.FLAG_IMMUTABLE;
        return PendingIntent.getBroadcast(ctx, 0x46524545, i, flags);
    }

    /** Alarm target: refresh the free cache in the background. */
    public static class FreeAlarmReceiver extends BroadcastReceiver {
        @Override
        public void onReceive(Context ctx, Intent intent) {
            try { schedule(ctx); } catch (Throwable ignored) {}
            // JobService, not goAsync: a slow fetch outlives the
            // ~10s goAsync window and was killed mid-refresh
            // (v2.56).
            FetchJobService.schedule(ctx, FetchJobService.KIND_FREE);
        }
    }
}
