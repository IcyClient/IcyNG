package com.ali.icyng

/**
 * Scheduled update check (item 57): the interval is a real
 * alarm, not only an app-open test. The receiver fetches,
 * records a newer tag for the update page, and re-arms itself;
 * it never downloads or installs. Kept out of Updater.kt so
 * Updater stays JVM-pure for the pure test compile.
 */
open class UpdateAlarmReceiver : android.content.BroadcastReceiver() {
    override fun onReceive(ctx: android.content.Context?, intent: android.content.Intent?) {
        // fix6 U4: recheck the setting at fire time. A
        // stale alarm (interval since set to manual-only,
        // or lengthened / already checked in-app) must not
        // fetch: cancel (manual-only) or re-arm for the
        // real due time and return.
        try {
            val gateStore = Store(ctx)
            val intervalHours =
                gateStore.getLong("updateIntervalHours", 24L)
            if (intervalHours <= 0L ||
                    !Updater.isDue(
                        gateStore.getLong(
                            "lastUpdateCheckMs", 0L),
                        System.currentTimeMillis(),
                        intervalHours)) {
                try {
                    Updater.scheduleNextCheck(ctx)
                } catch (ignored: Throwable) {
                }
                return
            }
        } catch (ignored: Throwable) {
            // fix7 U-b: gate read failed => fail closed.
            // Never fetch on an unreadable gate (the
            // interval may since have been set to
            // manual-only); re-arm only the bounded
            // retry and return without fetching.
            try {
                Updater.scheduleRetryCheck(ctx)
            } catch (ignored2: Throwable) {
            }
            return
        }
        // fix5 F4: re-arm BEFORE the fetch. goAsync gives a
        // short window and the process may be killed during
        // it; the next check must already be armed, not only
        // in a finally that may never run. Success/failure
        // below re-arms again (normal / bounded retry),
        // replacing this pre-arm via the same PendingIntent.
        // fix7 U-a: the pre-arm is the BOUNDED RETRY
        // (now + retryDelayMs), not scheduleNextCheck:
        // lastUpdateCheckMs is still stale here, so the
        // normal arm landed in 1..5 min and a fetch that
        // got killed (or hung in direct DNS resolution,
        // which no watchdog disconnect can interrupt)
        // looped every few minutes, defeating the bounded
        // retry. The bounded pre-arm is the mitigation
        // for that uninterruptible hang; success below
        // re-arms the normal schedule.
        try { Updater.scheduleRetryCheck(ctx) } catch (ignored: Throwable) {
        }
        val pending = goAsync()
        Thread({
            var fetchOk = false
            try {
                val store = Store(ctx)
                val includePre = store.getBool("updatePrerelease", false)
                // fix5 F4: fetch budget <= 8s inside the
                // goAsync window (was 15s: kill risk).
                val rel = Updater.fetchLatest(includePre, 8000)
                fetchOk = true
                store.setLong("lastUpdateCheckMs", System.currentTimeMillis())
                var cur = ""
                try {
                    cur = (ctx)!!.packageManager
                        .getPackageInfo((ctx)!!.packageName, 0).versionName ?: ""
                } catch (ignored: Exception) {
                }
                val isNewer = rel != null && !(rel)!!.draft
                    && (!(rel)!!.prerelease || includePre)
                    && Updater.compareVersions((rel)!!.tag, cur) > 0
                if (isNewer) {
                    store.setStr("pendingUpdateTag", ((rel)!!.tag ?: ""))
                    store.setBool("lastUpdateLatest", false)
                    notifyUpdate(ctx, store, ((rel)!!.tag ?: ""))
                } else {
                    // Latest already installed (or only a draft /
                    // excluded pre-release): a stale pending tag
                    // must not keep the banner/update card alive.
                    // Network failure goes to catch and leaves
                    // the recorded tag untouched.
                    store.setStr("pendingUpdateTag", "")
                    store.setBool("lastUpdateLatest", true)
                    cancelUpdateNotification(ctx, store)
                }
            } catch (ignored: Throwable) {
            } finally {
                // fix5 F3: a failed check retries after
                // min(interval, 6h), not the full interval;
                // success keeps the normal schedule.
                try {
                    if (fetchOk) Updater.scheduleNextCheck(ctx)
                    else Updater.scheduleRetryCheck(ctx)
                } catch (ignored: Throwable) {
                }
                try { pending.finish() } catch (ignored: Throwable) {
                }
            }
        }, "update-alarm").start()
    }

    companion object {
        // fix7 U-c: manual check and alarm check can race
        // notifyUpdate's check-then-post dedupe; serialize
        // notify/cancel so one tag posts at most once.
        private val NOTIFY_LOCK: Any = Any()
        const val UPDATE_NOTIFICATION_ID = 7301
        const val UPDATE_CHANNEL_ID = "updates"

        /**
         * Real system notification, one per new tag: tapping
         * opens the official release page only (nothing is
         * downloaded or installed in-app). When POST_NOTIFICATIONS
         * is not granted the in-app banner (pendingUpdateTag)
         * remains the fallback and no notification is posted.
         */
        fun notifyUpdate(ctx: android.content.Context?, store: Store, tag: String) {
          synchronized(NOTIFY_LOCK) {
            try {
                if (ctx == null || tag.isEmpty()) return
                if (store.getStr("notifiedUpdateTag", "") == tag) return
                if (android.os.Build.VERSION.SDK_INT >= 33 &&
                    ctx.checkSelfPermission(
                        android.Manifest.permission.POST_NOTIFICATIONS) !=
                        android.content.pm.PackageManager.PERMISSION_GRANTED) {
                    return // banner fallback via pendingUpdateTag
                }
                val nm = ctx.getSystemService(
                    android.content.Context.NOTIFICATION_SERVICE)
                    as android.app.NotificationManager
                if (android.os.Build.VERSION.SDK_INT >= 26) {
                    nm.createNotificationChannel(
                        android.app.NotificationChannel(
                            UPDATE_CHANNEL_ID,
                            // fix6 U5: static channel name;
                            // embedding the first tag froze
                            // it in system settings forever.
                            ctx.getString(
                                R.string.update_channel_name),
                            android.app.NotificationManager.IMPORTANCE_DEFAULT))
                }
                // fix5 F10: never burn the one-per-tag dedupe
                // when nothing can actually be shown (app
                // notifications off, or the updates channel
                // blocked by the user). notifiedUpdateTag is
                // recorded only after a real post below, so
                // unblocking later still notifies this tag.
                if (!nm.areNotificationsEnabled()) return
                if (android.os.Build.VERSION.SDK_INT >= 26) {
                    val channel = nm.getNotificationChannel(UPDATE_CHANNEL_ID)
                    if (channel != null &&
                        channel.importance ==
                            android.app.NotificationManager.IMPORTANCE_NONE) {
                        return
                    }
                }
                val url = "https://github.com/" + Updater.DEFAULT_REPO + "/releases/tag/" +
                    android.net.Uri.encode(tag)
                val view = android.content.Intent(
                    android.content.Intent.ACTION_VIEW, android.net.Uri.parse(url))
                val pi = android.app.PendingIntent.getActivity(
                    ctx, UPDATE_NOTIFICATION_ID, view,
                    android.app.PendingIntent.FLAG_UPDATE_CURRENT or
                        android.app.PendingIntent.FLAG_IMMUTABLE)
                val n = android.app.Notification.Builder(ctx, UPDATE_CHANNEL_ID)
                    .setSmallIcon(android.R.drawable.stat_sys_download_done)
                    .setContentTitle(ctx.getString(R.string.update_available, tag))
                    .setContentText(ctx.getString(R.string.update_open_release_page))
                    .setContentIntent(pi)
                    .setAutoCancel(true)
                    .build()
                nm.notify(UPDATE_NOTIFICATION_ID, n)
                store.setStr("notifiedUpdateTag", tag)
            } catch (ignored: Throwable) {
            }
          }
        }

        fun cancelUpdateNotification(ctx: android.content.Context?, store: Store) {
          synchronized(NOTIFY_LOCK) {
            try {
                store.setStr("notifiedUpdateTag", "")
                if (ctx == null) return
                val nm = ctx.getSystemService(
                    android.content.Context.NOTIFICATION_SERVICE)
                    as android.app.NotificationManager
                nm.cancel(UPDATE_NOTIFICATION_ID)
            } catch (ignored: Throwable) {
            }
          }
        }
    }
}
