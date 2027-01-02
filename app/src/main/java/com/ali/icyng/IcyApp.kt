package com.ali.icyng

import android.app.Application

/** Crash safety (P0 v3.02): a crash must never wipe user data.
 *  The handler only records a crash marker in the separate
 *  backup prefs and delegates; it never clears prefs/cache/
 *  configs, and no Clear-cache/bug fallback writes empty over
 *  healthy data. Recovery is Store.loadData's job. */
class IcyApp : Application() {
    override fun onCreate() {
        super.onCreate()
        RemovedFeatures.scrubAsync(this)
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, error ->
            try {
                getSharedPreferences("icyng_backup", MODE_PRIVATE)
                    .edit()
                    .putLong("lastCrashAtMs", System.currentTimeMillis())
                    .putString("lastCrashType", error.javaClass.simpleName)
                    .commit()
            } catch (ignored: Throwable) {
            }
            previous?.uncaughtException(thread, error)
        }
    }
}
