package com.ali.icyng

import java.io.File

/** vc33000 fix7 guards, slice D: service (S1 scrub gate,
 *  S2 Aether confirmed stop), MainActivity (S3 ping state
 *  dir, S4 unknown stored country), update (U-a/U-b/U-c),
 *  MITM (M-a/M-b/M-c) and network (N-a deferred DEAD,
 *  N-b traits caps). Source guards plus pure helper
 *  checks; no compile, network, KeyStore or phone proof
 *  is claimed. Contracts from other slices:
 *  RemovedFeatures.scrubBlocksConnect(): Boolean and
 *  AetherEngine.stop(): Boolean (confirmed death only). */
object Fix7ServiceUpdMitmGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(name: String, cond: Boolean) {
        if (cond) { passed++; println("PASS $name") }
        else { failed++; println("FAIL $name") }
    }
    private fun src(path: String): String =
        try { File(path).readText() } catch (e: Exception) { "" }
    private fun count(hay: String, needle: String): Int =
        hay.split(needle).size - 1

    @JvmStatic fun main(args: Array<String?>?) {
        val base = "app/src/main/java/com/ali/icyng/"
        val svc = src(base + "IcyVpnService.kt")
        val main = src(base + "MainActivity.kt")
        val updater = src(base + "Updater.kt")
        val receiver = src(base + "UpdateAlarmReceiver.kt")
        val mitm = src(base + "MitmCertStore.kt")

        // S1: scrub gate before ST_CONNECTING in both
        // external entry paths, named NR fail, inner
        // backstop for internal recovery funnels, and the
        // root-removed guard is preserved.
        val restartSeg = svc.substring(
            svc.indexOf("ACTION_RESTART"))
        check("s1-restart-gate-before-connecting",
            restartSeg.indexOf(
                "removedFeaturesScrubBlocks()") in
                0 until restartSeg.indexOf(
                    "statusCode = ST_CONNECTING") &&
                svc.contains(
                    "RemovedFeatures.scrubBlocksConnect()"))
        val startProfileSeg = svc.substring(
            svc.indexOf("private fun startProfile"))
        check("s1-startprofile-gate-before-connecting",
            startProfileSeg.indexOf(
                "removedFeaturesScrubBlocks()") in
                0 until startProfileSeg.indexOf(
                    "statusCode = ST_CONNECTING") &&
                svc.contains("\"NR:removed-features-scrub\"") &&
                svc.contains(
                    "return \"NR:removed-features-scrub\""))
        check("s1-root-removed-preserved",
            svc.contains("return \"NR:root-removed\""))

        // S2: stop():Boolean via stopAetherConfirmed at
        // every former stop+clear site; aetherActive kept
        // on unconfirmed death; retry via health slice
        // and bounded deduped thread; no direct
        // aetherEngine.stop()+aetherActive=false remains
        // outside the confirmed helper/retry.
        check("s2-confirmed-stop-sites",
            count(svc, "stopAetherConfirmed()") >= 7 &&
                !svc.contains(
                    "(aetherEngine)!!.stop(); aetherActive = false") &&
                svc.contains("aetherStopPending") &&
                svc.contains(
                    "aether stop unconfirmed; will retry"))
        check("s2-retry-health-and-thread",
            svc.contains("stopAetherConfirmed(quiet = true)") &&
                svc.contains("\"aether-stop-retry\"") &&
                svc.contains("attempts < 24") &&
                svc.contains("aetherStopPending = false"))

        // S3: ping state dir deleted only after confirmed
        // death; retained engine/dir, later ping retries
        // teardown and never sweeps the retained dir.
        check("s3-ping-dir-confirmed-death-only",
            main.contains("var aetherStopped: Boolean") &&
                main.contains("retainedAetherPingEngine") &&
                main.contains("retainedAetherPingStateDir") &&
                count(main,
                    "retainedAetherPingStateDir?.name") >= 1 &&
                main.contains("retained.stop()"))
        val measureSeg = main.substring(
            main.indexOf("internal open fun measureAether(profile: Profile?,\n            budgetMs: Long)"))
        check("s3-retained-retry-before-sweep",
            measureSeg.indexOf("retained.stop()") in
                0 until measureSeg.indexOf(
                    "Sweep crash leftovers"))

        // S4: unknown stored country prepended in
        // aeCountry; collect still reads the holders for
        // exitCountry/handshakeRegion/psiphonRegion.
        val aeCountrySeg = main.substring(
            main.indexOf("private fun aeCountry(box: LinearLayout?, label: Int, current: String?, firstLabel: Int"))
        check("s4-unknown-country-prepended",
            aeCountrySeg.contains("unknownStored") &&
                aeCountrySeg.contains("(codes)!![1] = current") &&
                main.contains(
                    "(g)!!.exitCountry = (exitCountry4)!![0]") &&
                main.contains(
                    "(g)!!.handshakeRegion = (handshakeRegion)!![0]") &&
                main.contains("(psiphonRegion)!![0]"))

        // U-a: pre-arm is the bounded retry, not the
        // 1..5min normal arm; success re-arms normally;
        // uninterruptible direct DNS documented.
        val preArmSeg = receiver.substring(
            receiver.indexOf("fix7 U-a"))
        check("ua-prearm-bounded-retry",
            preArmSeg.indexOf(
                "Updater.scheduleRetryCheck(ctx)") in
                0 until preArmSeg.indexOf("goAsync()") &&
                receiver.contains(
                    "if (fetchOk) Updater.scheduleNextCheck(ctx)") &&
                receiver.contains("direct DNS resolution") &&
                Updater.retryDelayMs(24L) == 6L * 3600000L &&
                Updater.retryDelayMs(1L) == 3600000L &&
                Updater.retryDelayMs(0L) == 0L)
        // U-b: gate Throwable fails closed, bounded
        // re-arm, no fetch on that path.
        val gateSeg = receiver.substring(
            receiver.indexOf("fix7 U-b"))
        check("ub-gate-fail-closed",
            gateSeg.indexOf(
                "Updater.scheduleRetryCheck(ctx)") in
                0 until gateSeg.indexOf("\n            return\n") &&
                !receiver.contains(
                    "fall through to the old"))
        // U-c: Content-Length partial-body check (pure)
        // and notify dedupe lock around notify/cancel.
        check("uc-content-length-pure",
            Updater.bodyCompleteForContentLength(10, 10L) &&
                !Updater.bodyCompleteForContentLength(9, 10L) &&
                Updater.bodyCompleteForContentLength(0, -1L) &&
                updater.contains("truncated body: "))
        check("uc-notify-lock",
            receiver.contains("NOTIFY_LOCK") &&
                count(receiver,
                    "synchronized(NOTIFY_LOCK)") == 2)

        // M-a: recover deletes checked/named, card checks
        // bak/tmp plaintext forms, connect gate surfaces
        // the named failure.
        check("ma-recover-checked-deletes",
            count(mitm, "checkedDelete(") >= 12 &&
                mitm.contains("hasPlaintextLeftover") &&
                mitm.contains("KEY_BAK_FILE + \".tmp\"") &&
                main.contains(
                    "MitmCertStore.hasPlaintextLeftover(getFilesDir())") &&
                main.contains(
                    "if (!recoverCertPairBak305())"))
        // M-b: permanently-invalidated / wrong-type alias
        // recreated once on wrap only; transient stays
        // fail-closed; unwrap never recreates.
        check("mb-unusable-alias-recreate-once",
            mitm.contains(
                "KeyPermanentlyInvalidatedException") &&
                mitm.contains("recreateUnusable = true") &&
                mitm.contains("deleteAliasForRecreate()") &&
                mitm.contains("key(allowCreate = false)") &&
                count(mitm,
                    "mitm-keystore-unavailable") >= 4)
        // M-c: export rechecks status and toasts failure.
        val exportSeg = main.substring(
            main.indexOf("fix7 M-c"))
        check("mc-export-status-recheck-toast",
            exportSeg.indexOf("MitmCertStore.status(") in
                0 until exportSeg.indexOf("writeSafRestore") &&
                exportSeg.contains("R.string.backup_failed") &&
                exportSeg.contains("exportOk"))

        // N-a: deferred DEAD flag consumed by monitor
        // seeding failures=5, deduped waiter, 600s cap
        // recheck without waking into scan state.
        check("na-deferred-dead-consumed",
            svc.contains("consumeDeferredDead(gen)") &&
                svc.contains("deferredDeadGen = gen") &&
                svc.contains(
                    "deferredDeadThreadGen == gen") &&
                svc.contains("600000L") &&
                svc.contains(
                    "not waking health monitor"))
        val deferSeg = svc.substring(
            svc.indexOf("private fun deferDeadVerdictForScan"))
        check("na-defer-no-immediate-wake",
            !deferSeg.substring(
                0, deferSeg.indexOf(
                    "\"network-dead-scan-reprobe\""))
                .contains("networkChanged5 = true\n        var t"))
        // N-b: suspended/congested caps in traits sig.
        check("nb-traits-suspended-congested",
            svc.contains("NET_CAPABILITY_NOT_SUSPENDED") &&
                svc.contains("NET_CAPABILITY_NOT_CONGESTED"))
        // Preserved: B1 5s health slices, notify-only
        // update (no download/install in receiver).
        check("preserved-b1-and-notify-only",
            svc.contains("Thread.sleep(5000L)") &&
                !receiver.contains("DownloadManager") &&
                !receiver.contains("ACTION_INSTALL"))

        println("Fix7ServiceUpdMitmGuardTest: $passed passed, $failed failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
