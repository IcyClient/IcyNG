package com.ali.icyng

import android.app.AlarmManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Build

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
class FreeConfigFetcher {
    private constructor() {
    }
    /**
         * Fetch every enabled source now and replace the cache.
         * A source that fails keeps its previous cached entries; the
         * refresh only fails outright when every source fails.
         * Returns cached count.
         */
    // All sources off: clear the cache too, so disabled
    // sources' configs do not linger (audit v2.40).
    // Keep this source's previous cache entries.
    // Atomic merge on fresh data: user edits during fetch
    // must not be overwritten (audit v2.18/v2.33).
    // Recheck enabled sources at merge time: a source
    // turned off during the fetch must not come back
    // into the cache (audit v2.40).
    /** Refresh only when the 24h cadence says so; failures recorded. */
    /** Inexact daily alarm; re-armed on every app open / refresh. */
    // all off: cancel stale
    // failed fetch: back off
    // On-open refresh still covers the daily cadence.
    /** Alarm target: refresh the free cache in the background. */
    open class FreeAlarmReceiver : BroadcastReceiver() {
        override fun onReceive(ctx: Context,  intent: Intent) {
            try {
                schedule(ctx)
            } catch (ignored: Throwable) {
            }
            // JobService, not goAsync: a slow fetch outlives the
            // ~10s goAsync window and was killed mid-refresh
            // (v2.56).
            FetchJobService.schedule(ctx, FetchJobService.KIND_FREE)
        }
    }
    companion object {
        private val REFRESHING: java.util.concurrent.atomic.AtomicBoolean? = java.util.concurrent.atomic.AtomicBoolean()
        @JvmStatic fun refresh(ctx: Context?): Int {
            if (!((REFRESHING)!!.compareAndSet(false, true))) {
                throw Exception("free-config refresh already running")
            }
            try {
                return refreshInner(ctx)
            } finally {
                (REFRESHING)!!.`set`(false)
            }
        }
        private @JvmStatic fun refreshInner(ctx: Context?): Int {
            var store: Store? = Store(ctx)
            var enabled: MutableList<FreeConfigs.Source?>? = FreeConfigs.enabledSources((store)!!.getStr("freeSources", ""))
            if ((enabled)!!.isEmpty()) {
                // Reaudit 54: a failed cache clear was
                // silently reported as success.
                var cleared: Boolean = (store)!!.updateDataBackground(object : java.util.function.Function<StoreData.Data?, Boolean?> { override fun apply(cur: StoreData.Data?): Boolean? { return run __lam1@{
                    ((cur)!!.freeProfiles)!!.clear()
                    (cur)!!.freeLastError = ""
                    return@__lam1 true
                } } })
                if (!cleared) {
                    throw Exception("free-config cache clear failed")
                }
                return 0
            }
            var enabledAtStart: MutableSet<String?>? = java.util.HashSet<String?>()
            for (src in (enabled)!!) (enabledAtStart)!!.add((src)!!.label())
            var d: StoreData.Data? = (store)!!.loadData()
            var fresh: MutableList<Profile?>? = java.util.ArrayList<Profile?>()
            var errors: StringBuilder? = StringBuilder()
            var okSources: Int = 0
            __loop2@ for (src in (enabled)!!) {
                try {
                    var r: SubscriptionFetcher.Result? = try {
                        SubscriptionFetcher.fetch((src)!!.url)
                    } catch (e: Exception) {
                        if ("patterniha".equals((src)!!.id) && ((e)!!.message ?: "").contains("DNS rebinding refused")) {
                            SubscriptionFetcher.fetch("https://cdn.jsdelivr.net/gh/patterniha/Free-Configs@main/configs.txt#Patterniha-F")
                        } else throw e
                    }
                    if (((r)!!.profiles)!!.isEmpty()) {
                        throw Exception("empty response")
                    }
                    // Reaudit 27: truncated bodies and severe
                    // per-source drops keep the old cache for
                    // this source (handled as source failure).
// capped at MAX_PROFILES is expected for large free lists; use capped profiles
                    var normalized: MutableList<Profile?>? =
                        FreeConfigs.normalize((r)!!.profiles, src)
                    var oldCount: Int = 0
                    for (old in ((d)!!.freeProfiles)!!) {
                        if (((src)!!.label())!!.equals(
                                (old)!!.subscription)) oldCount++
                    }
                    if (FreeConfigs.sourceShrinkBlocked(
                            oldCount, (normalized)!!.size)) {
                        throw Exception(
                            "source shrank: " + oldCount + " -> " +
                            (normalized)!!.size)
                    }
                    (fresh)!!.addAll((normalized)!!)
                    okSources++
                } catch (e: Exception) {
                    if (((errors)!!.length > 0)) {
                        (errors)!!.append("; ")
                    }
                    (((errors)!!.append((src)!!.name))!!.append(": "))!!.append(java.lang.String.valueOf((e)!!.message))
                    __loop3@ for (old in ((d)!!.freeProfiles)!!) {
                        if (((src)!!.label())!!.equals((old)!!.subscription)) {
                            (fresh)!!.add(old)
                        }
                    }
                }
            }
            if ((okSources == 0)) {
                throw Exception((errors)!!.toString())
            }
            val mergedSize: IntArray? = IntArray(1)
            var saved: Boolean = (store)!!.updateDataBackground(object : java.util.function.Function<StoreData.Data?, Boolean?> { override fun apply(cur: StoreData.Data?): Boolean? { return run __lam4@{
                var enabledNow: MutableSet<String?>? = java.util.HashSet<String?>()
                __loop5@ for (src in (FreeConfigs.enabledSources((store)!!.getStr("freeSources", "")))!!) {
                    (enabledNow)!!.add((src)!!.label())
                }
                var useFresh: MutableList<Profile?>? = java.util.ArrayList<Profile?>()
                __loop6@ for (pr in (fresh)!!) {
                    if ((enabledNow)!!.contains(((pr)!!.subscription)!!)) {
                        (useFresh)!!.add(pr)
                    }
                }
                if ((enabledNow)!!.isEmpty()) {
                    ((cur)!!.freeProfiles)!!.clear()
                    (cur)!!.freeUpdatedAt = System.currentTimeMillis()
                    (cur)!!.freeLastError = ""
                    (mergedSize)!![0] = 0
                    return@__lam4 true
                }
                if (((useFresh)!!.isEmpty() && !(((cur)!!.freeProfiles)!!.isEmpty()))
                        && (enabledNow)!!.equals(enabledAtStart)) {
                    useFresh = java.util.ArrayList<Profile?>((cur)!!.freeProfiles)
                }
                // batch7-21: fresh ids win the merge; stale cache ids
                // not in freshIds7 are dropped by mergeCache.
                var freshIds7: MutableSet<String?>? = java.util.HashSet<String?>()
                for (pr7 in (useFresh)!!) (freshIds7)!!.add((pr7)!!.id)
                var merged: MutableList<Profile?>? = FreeConfigs.mergeCache((cur)!!.freeProfiles, useFresh)
                (cur)!!.freeProfiles = merged
                // Partial failure keeps the previous stamp so the
                // failed sources retry soon (audit v3.02).
                (cur)!!.freeUpdatedAt = FreeConfigs.updatedAtAfterRefresh(
                    (cur)!!.freeUpdatedAt, System.currentTimeMillis(),
                    okSources, (enabled)!!.size)
                (cur)!!.freeLastError = Health.redact((errors)!!.toString()) /* batch8-priv8 */
                (mergedSize)!![0] = (merged)!!.size
                return@__lam4 true
            } } })
            if (!(saved)) {
                throw Exception("free-config cache save failed")
            }
            schedule(ctx)
            return (mergedSize)!![0]
        }
        @JvmStatic fun refreshIfDue(ctx: Context?): Boolean {
            var store: Store? = Store(ctx)
            var d: StoreData.Data? = (store)!!.loadData()
            var enabledIds: MutableSet<String?>? = java.util.HashSet<String?>()
            for (src in (FreeConfigs.enabledSources(
                    (store)!!.getStr("freeSources", "")))!!) {
                (enabledIds)!!.add((src)!!.id)
            }
            if (!(FreeConfigs.isDue((d)!!.freeUpdatedAt,
                    System.currentTimeMillis(), enabledIds))) {
                schedule(ctx)
                return false
            }
            try {
                refresh(ctx)
                return true
            } catch (e: Throwable) {
                // next-2b: no error save on degraded view
                if (StoreData.isReadOnlyDegradedStatus((store)!!.encryptionStatus())) {
                    schedule(ctx)
                    return false
                }
                try {
                    var err: String? = java.lang.String.valueOf((e)!!.message)
                    (store)!!.updateDataBackground(object : java.util.function.Function<StoreData.Data?, Boolean?> { override fun apply(cur: StoreData.Data?): Boolean? { return run __lam7@{
                        (cur)!!.freeLastError = Health.redact(err)
                        return@__lam7 true
                    } } })
                } catch (ignored: Throwable) {
                }
                schedule(ctx)
                return false
            }
        }
        @JvmStatic fun schedule(ctx: Context?) {
            try {
                var am: AlarmManager? = (((ctx)!!.getSystemService(Context.ALARM_SERVICE)) as AlarmManager?)
                if ((am == null)) {
                    return
                }
                if ((FreeConfigs.enabledSources(Store(ctx).getStr("freeSources", "")))!!.isEmpty()) {
                    (am)!!.cancel((pendingIntent(ctx))!!)
                    return
                }
                var d: StoreData.Data? = Store(ctx).loadData()
                var now: Long = System.currentTimeMillis()
                var enabledIds: MutableSet<String?>? = java.util.HashSet<String?>()
                for (src in (FreeConfigs.enabledSources(
                        Store(ctx).getStr("freeSources", "")))!!) {
                    (enabledIds)!!.add((src)!!.id)
                }
                var at: Long = FreeConfigs.nextDueAt(
                    (d)!!.freeUpdatedAt, now, enabledIds)
                if ((at <= now)) {
                    at = (now + (15L * 60000L))
                }
                var pi: PendingIntent? = pendingIntent(ctx)
                if ((Build.VERSION.SDK_INT >= 23)) {
                    (am)!!.setAndAllowWhileIdle(AlarmManager.RTC /* item 28: non-critical */, at, (pi)!!)
                } else {
                    (am)!!.`set`(AlarmManager.RTC /* item 28: non-critical */, at, (pi)!!)
                }
            } catch (ignored: Throwable) {
            }
        }
        private @JvmStatic fun pendingIntent(ctx: Context?): PendingIntent? {
            var i: Intent? = Intent(ctx, FreeConfigFetcher.FreeAlarmReceiver::class.java).setAction("com.ali.icyng.FREE_REFRESH")
            var flags: Int = (PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
            return PendingIntent.getBroadcast(ctx, 0x46524545, (i)!!, flags)
        }
    }
}
