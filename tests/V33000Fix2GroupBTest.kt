package com.ali.icyng

import java.io.File

// vc33000 fix2 guard, group B: reaudit defects
// 3,6,14,15,16,17,18,19,20,37,42,48. Pure Health policy
// checks plus service wiring checks. Aether MASQUE keeps
// its no-total-cap live-engine wait and failure detail.
object V33000Fix2GroupBTest {
    @JvmStatic fun main(args: Array<String>) {
        var passed = 0; var failed = 0
        fun check(name: String, ok: Boolean) {
            if (ok) passed++ else { failed++; println("FAIL $name") }
        }
        val svc = File(
            "app/src/main/java/com/ali/icyng/IcyVpnService.kt")
            .readText()
        // 3: reverse + selected exit country must be measured.
        check("d3-reverse-exit-region",
            Health.reverseExitRegion("reverse", "de", true) == "DE"
            && Health.reverseExitRegion("reverse", "DE", false) == ""
            && Health.reverseExitRegion("chain", "DE", true) == ""
            && Health.reverseExitRegion("reverse", "", true) == ""
            && Health.reverseExitRegion(null, "DE", true) == "")
        check("d3-wired-into-expected-region",
            svc.contains("Health.reverseExitRegion(fShape,")
            && svc.contains("warp exit must measure "))
        // 6: MITM/Serverless need real data-plane proof;
        // inconclusive never claims Connected.
        check("d6-proof-required",
            Health.probeRequired(false, false, true)
            && !Health.probeRequired(false, false, false)
            && Health.probeRequired(false, true, false))
        check("d6-mitm-serverless-wired",
            svc.contains("var dataPlaneProof: Boolean =")
            && svc.contains("(p)!!.isCustomKind(\"mitm\")")
            && svc.contains("Profile.profileIsMitm306(p)"))
        check("d6-inconclusive-not-connected",
            !svc.contains("|| serverlessProbeInconclusive)")
            && !svc.contains("&& !serverlessProbeInconclusive)) {")
            && svc.contains("serverless data-plane unverified")
            && svc.contains(
                "serverless probe inconclusive; not probe_ok"))
        check("d6-can-claim-needs-probe",
            !Health.canClaimConnected(true, true, false, false)
            && Health.canClaimConnected(true, true, false, true))
        // R3-16: pin capture fixed nominal 10s, no budget.
        check("d14-pin-capture-fixed-10s",
            svc.contains("CertPinCapture.capture(p, 10000)")
            && svc.contains("CertPinCapture.capture(hop, 10000)")
            && !svc.contains("pinCaptureTimeoutMs"))
        // 15: escalating probe backoff with bounded jitter.
        check("d15-probe-backoff",
            Health.probeBackoffMs(0, 0L) == 25L
            && Health.probeBackoffMs(1, 0L) == 50L
            && Health.probeBackoffMs(2, 0L) == 100L
            && Health.probeBackoffMs(3, 0L) == 200L
            && Health.probeBackoffMs(9, 0L) == 800L
            && Health.probeBackoffMs(9, 10000L) == 1200L
            && Health.probeBackoffMs(0, -5L) == 25L)
        check("d15-wired",
            svc.contains("Health.probeBackoffMs(")
            && !svc.contains("Thread.sleep((25).toLong())"))
        // 16: health cadence + first-failure deadline capped.
        check("d16-health-interval",
            Health.healthIntervalSec(3600, false, 0) == 300
            && Health.healthIntervalSec(60, false, 0) == 60
            && Health.healthIntervalSec(0, false, 0) == 60
            && Health.healthIntervalSec(10, false, 0) == 30
            && Health.healthIntervalSec(3600, false, 1) == 15
            && Health.healthIntervalSec(3600, true, 0) == 15)
        check("d16-failure-deadline",
            !Health.healthFailureDeadlineExceeded(
                1000L, 1000L + 119999L, 1)
            && Health.healthFailureDeadlineExceeded(
                1000L, 1000L + 120000L, 1)
            && !Health.healthFailureDeadlineExceeded(
                0L, 999999L, 1)
            && !Health.healthFailureDeadlineExceeded(
                1000L, 999999L, 0))
        check("d16-wired",
            svc.contains("Health.healthIntervalSec(")
            && svc.contains("firstFailureAtMs")
            && !svc.contains("Math.min(3600,"))
        // 17: Tor exit region rechecked periodically.
        check("d17-expected-region",
            Health.expectedRegionForCheck("NL", "DE") == "NL"
            && Health.expectedRegionForCheck("", "DE") == "DE"
            && Health.expectedRegionForCheck(null, null) == "")
        check("d18-claim-finally",
            svc.contains("} finally {\n            autoRestartInFlight = false\n        }"))
        // 19: claim lock separate from startCoreOnce monitor.
        check("d19-claim-lock",
            svc.contains("synchronized(autoRestartClaimLock)")
            && svc.split("synchronized(this) {").size - 1 == 1)
        // 20: health thread death tears session down.
        check("d20-health-death-teardown",
            svc.contains("private fun healthMonitorDied(")
            && svc.contains("health monitor died; tearing session down")
            && svc.contains("healthThread == t32"))
        // 37: notification dedupe key covers rendered fields.
        val base = Health.notificationDedupeKey(
            2, true, 1, 10L, 20L, 0L, 0L, 30L, "n", "vless",
            false, "system", "blue", null, false, "en")
        check("d37-key-fields",
            base != Health.notificationDedupeKey(
                2, true, 1, 10L, 20L, 5L, 0L, 30L, "n", "vless",
                false, "system", "blue", null, false, "en")
            && base != Health.notificationDedupeKey(
                2, true, 1, 10L, 20L, 0L, 0L, 30L, "n", "vless",
                true, "system", "blue", null, false, "en")
            && base != Health.notificationDedupeKey(
                2, true, 1, 10L, 20L, 0L, 0L, 30L, "n", "vless",
                false, "dark", "blue", null, false, "en")
            && base != Health.notificationDedupeKey(
                2, true, 1, 10L, 20L, 0L, 0L, 30L, "n", "vless",
                false, "system", "blue", null, false, "fa"))
        check("d37-wired",
            svc.contains("Health.notificationDedupeKey(")
            && svc.contains("directUpSpeed, directDownSpeed"))
        // R3-16: Hysteria1 wait fixed nominal 30s.
        check("d42-hysteria1-fixed-30s",
            svc.contains("hysteria1Engine.waitReady(30000L)")
            && !svc.contains("cappedWaitMs"))
        // 48: underlying switch claimed, no secondary hijack.
        check("d48-claim-policy",
            Health.shouldClaimUnderlying(false, false, false, true)
            && Health.shouldClaimUnderlying(true, true, true, true)
            && Health.shouldClaimUnderlying(true, false, false, true)
            && !Health.shouldClaimUnderlying(true, false, true, true)
            && !Health.shouldClaimUnderlying(false, false, false, false))
        check("d48-wired",
            svc.contains("claimUnderlyingIfEligible(cm2, network, true)")
            && svc.contains("Health.shouldClaimUnderlying("))
        // Aether no-total-cap wait + failure detail intact.
        check("aether-no-cap-intact",
            svc.contains("waitSocks(enginePort, -1L)")
            && svc.contains("probeSocks(enginePort, -1L)")
            && svc.contains("aetherFailureDetail()"))
        println("V33000Fix2GroupBTest: $passed passed, $failed failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
