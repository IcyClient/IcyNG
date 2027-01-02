package com.ali.icyng

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import android.os.Build
import android.os.PersistableBundle

/**
 * Background subscription / free-config refresh (v2.56).
 *
 * The alarm receivers used BroadcastReceiver.goAsync() with a
 * plain thread: goAsync only buys ~10 seconds before the system
 * may kill the process, while a subscription fetch over a slow
 * network legitimately runs far longer — refreshes died
 * mid-fetch and only the re-armed alarm saved the cadence.
 * A JobService job is the platform contract for this work: the
 * system keeps the process alive for the job, enforces the
 * network constraint, and reschedules on stop.
 */
open class FetchJobService : JobService() {
    private val workers: MutableMap<String, Thread> =
        java.util.concurrent.ConcurrentHashMap()
    /** Queue a refresh job; false when JobScheduler is absent.
         *  Expedited on Android 12+ so a due refresh is not deferred
         *  for hours, with a plain-job fallback when the expedited
         *  quota refuses it. */
    override fun onStartJob(params: JobParameters?): Boolean {
        var kind: String? = (if (((params)!!.getExtras() == null)) KIND_SUB else ((params)!!.getExtras())!!.getString("kind", KIND_SUB))
        // next-6: never run two workers of same kind concurrently after a stop/reschedule
        var existing6: Thread? = workers[kind ?: KIND_SUB]
        if (existing6 != null && (existing6)!!.isAlive()) return false
        var t: Thread? = Thread({ run __lam1@{
            try {
                if ((KIND_FREE)!!.equals(kind)) {
                    FreeConfigFetcher.refreshIfDue(this)
                } else {
                    SubscriptionFetcher.refreshDue(this)
                }
            } catch (ignored: Throwable) {
            } finally {
                // Failures are recorded per subscription / in the
                // free cache by the fetchers; the alarm re-arm
                // already scheduled the next attempt.
                jobFinished(params, false)
            }
        } }, "fetch-job")
        workers[kind ?: KIND_SUB] = (t)!!
        (t)!!.start()
        return true
    }
    // work continues on the worker thread
    override fun onStopJob(params: JobParameters?): Boolean {
        var kind: String? = params?.extras?.getString("kind", KIND_SUB)
        workers[kind ?: KIND_SUB]?.interrupt()
        return true
    }
    companion object {
        const val KIND_FREE: String = "free"
        const val KIND_SUB: String = "sub"
        private const val JOB_FREE: Int = 7101
        private const val JOB_SUB: Int = 7102
        @JvmStatic fun schedule(ctx: Context?, kind: String?): Boolean {
            try {
                var js: JobScheduler? = (((ctx)!!.getSystemService(Context.JOB_SCHEDULER_SERVICE)) as JobScheduler?)
                if ((js == null)) {
                    return false
                }
                var id: Int = (if ((KIND_FREE)!!.equals(kind)) JOB_FREE else JOB_SUB)
                var extras: PersistableBundle? = PersistableBundle()
                (extras)!!.putString("kind", kind)
                var b: JobInfo.Builder? = (JobInfo.Builder(id, ComponentName((ctx)!!, FetchJobService::class.java)).setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY))!!.setExtras(extras)
                if ((Build.VERSION.SDK_INT >= 31)) {
                    (b)!!.setExpedited(true)
                    if (((js)!!.schedule((b)!!.build()) == JobScheduler.RESULT_SUCCESS)) {
                        return true
                    }
                    (b)!!.setExpedited(false)
                }
                return ((js)!!.schedule((b)!!.build()) == JobScheduler.RESULT_SUCCESS)
            } catch (e: Throwable) {
                return false
            }
        }
    }
}

// reschedule: refresh is still due
