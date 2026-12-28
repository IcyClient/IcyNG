package com.ali.icyng;

import android.app.job.JobInfo;
import android.app.job.JobParameters;
import android.app.job.JobScheduler;
import android.app.job.JobService;
import android.content.ComponentName;
import android.content.Context;
import android.os.Build;
import android.os.PersistableBundle;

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
public class FetchJobService extends JobService {
    public static final String KIND_FREE = "free";
    public static final String KIND_SUB = "sub";
    private static final int JOB_FREE = 7101;
    private static final int JOB_SUB = 7102;

    private volatile Thread worker;

    /** Queue a refresh job; false when JobScheduler is absent.
     *  Expedited on Android 12+ so a due refresh is not deferred
     *  for hours, with a plain-job fallback when the expedited
     *  quota refuses it. */
    public static boolean schedule(Context ctx, String kind) {
        try {
            JobScheduler js = (JobScheduler) ctx.getSystemService(
                    Context.JOB_SCHEDULER_SERVICE);
            if (js == null) return false;
            int id = KIND_FREE.equals(kind) ? JOB_FREE : JOB_SUB;
            PersistableBundle extras = new PersistableBundle();
            extras.putString("kind", kind);
            JobInfo.Builder b = new JobInfo.Builder(id,
                    new ComponentName(ctx, FetchJobService.class))
                    .setRequiredNetworkType(
                            JobInfo.NETWORK_TYPE_ANY)
                    .setExtras(extras);
            if (Build.VERSION.SDK_INT >= 31) {
                b.setExpedited(true);
                if (js.schedule(b.build())
                        == JobScheduler.RESULT_SUCCESS) return true;
                b.setExpedited(false);
            }
            return js.schedule(b.build())
                    == JobScheduler.RESULT_SUCCESS;
        } catch (Throwable e) {
            return false;
        }
    }

    @Override
    public boolean onStartJob(JobParameters params) {
        String kind = params.getExtras() == null ? KIND_SUB
                : params.getExtras().getString("kind", KIND_SUB);
        Thread t = new Thread(() -> {
            try {
                if (KIND_FREE.equals(kind)) {
                    FreeConfigFetcher.refreshIfDue(this);
                } else {
                    SubscriptionFetcher.refreshDue(this);
                }
            } catch (Throwable ignored) {
                // Failures are recorded per subscription / in the
                // free cache by the fetchers; the alarm re-arm
                // already scheduled the next attempt.
            } finally {
                jobFinished(params, false);
            }
        }, "fetch-job");
        worker = t;
        t.start();
        return true; // work continues on the worker thread
    }

    @Override
    public boolean onStopJob(JobParameters params) {
        Thread t = worker;
        if (t != null) t.interrupt();
        return true; // reschedule: refresh is still due
    }
}
