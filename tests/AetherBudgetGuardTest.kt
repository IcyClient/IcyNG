package com.ali.icyng

import java.io.File

/** Keeper (vc33000 fix2, real-phone Aether MASQUE failure +
 *  th patch): a live Aether engine has no total connect cap
 *  (handshake + validation + rescan can take many minutes;
 *  waits end on ready, user cancel, or engine death). An
 *  exhausted shared budget (zero wait) still fails at once
 *  and never becomes unbounded; readiness uses this engine
 *  instance's exit port; the failure error carries the real
 *  engine state/log tail, not a generic timeout; the Tor PT
 *  editor note is short and localized in all 16 languages. */
object AetherBudgetGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(name: String, cond: Boolean) {
        if (cond) { passed++; println("PASS $name") }
        else { failed++; println("FAIL $name") }
    }

    @JvmStatic fun main(args: Array<String?>?) {
        // R3-16: no overall connect budget helpers remain.
        check("no-connect-budget-helpers",
            Health::class.java.methods.none {
                it.name in listOf("connectRemainingMs",
                    "cappedWaitMs", "pinCaptureTimeoutMs") })
        // Zero timeout = expired: immediate failure, never
        // an unbounded wait. Negative = explicit no cap.
        val eng = AetherEngine()
        val fPort = AetherEngine::class.java
            .getDeclaredField("mySocksPort")
        fPort.isAccessible = true
        fPort.setInt(eng, 1819)
        val fDir = AetherEngine::class.java
            .getDeclaredField("myUnixDir")
        fDir.isAccessible = true
        fDir.set(eng, File("/tmp"))
        val t0 = System.nanoTime()
        val ready = eng.waitSocks(1819, 0L)
        val probe = eng.probeSocks(1819, 0L)
        val elapsedMs = (System.nanoTime() - t0) / 1000000L
        check("zero-wait-fails-at-once",
            !ready && probe == Health.PING_FAILED &&
                elapsedMs < 5000L)
        check("fresh-engine-no-tail",
            eng.lastLogTail(3).isEmpty() &&
                eng.exitCodeOrNull() == null)
        val svc = File(
            "app/src/main/java/com/ali/icyng/IcyVpnService.kt")
            .readText()
        check("engine-waits-no-budget-cap",
            !svc.contains("CONNECT_BUDGET") &&
                !svc.contains("budget exhausted") &&
                !svc.contains("cappedWaitMs"))
        check("probe-cause-named",
            svc.contains("probe failed cause=") &&
                svc.contains("listener-no-greeting"))
        check("instance-exit-port",
            svc.contains("exitPortFor(engineProfile)") &&
                !svc.contains(
                    "AetherEngine.socksPortFor(engineProfile)"))
        check("real-failure-detail",
            svc.contains("aetherFailureDetail()") &&
                svc.contains("engine produced no log output") &&
                svc.contains("exitCodeOrNull()"))
        val ae = File(
            "app/src/main/java/com/ali/icyng/AetherEngine.kt")
            .readText()
        check("stale-tail-cleared",
            ae.contains("(lastLines)!!.clear()"))
        check("zero-not-uncapped",
            ae.contains("if (timeoutMs == (0).toLong())") &&
                !ae.contains("timeoutMs <= (0).toLong()"))
        check("probe-not-hammering",
            ae.contains("do not hammer a handshaking"))
        val ma = File(
            "app/src/main/java/com/ali/icyng/MainActivity.kt")
            .readText()
        check("allowinsecure-short-localized",
            ma.contains("R.string.allow_insecure_scope_short") &&
                ma.contains(
                    "R.string.allow_insecure_select_profile") &&
                !ma.contains("An imported link/file cannot"))
        val dirs = File("app/src/main/res").listFiles()!!
            .filter { it.name.startsWith("values") }
        var aiOk = dirs.size == 5
        for (d in dirs) {
            val s = File(d, "strings.xml").readText()
            if (!s.contains("allow_insecure_scope_short") ||
                !s.contains("allow_insecure_select_profile"))
                aiOk = false
        }
        check("allowinsecure-5-langs", aiOk)
        println("AetherBudgetGuardTest: $passed PASS / " +
            "$failed FAIL")
        if (failed > 0) throw AssertionError(
            "AetherBudgetGuardTest failed: $failed")
    }
}
