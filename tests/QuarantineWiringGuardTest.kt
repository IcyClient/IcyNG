package com.ali.icyng

import java.io.File

/** Finding 68: the native-probe quarantine helper must never
 *  silently sit dead while looking active. Passes in exactly
 *  two states: (a) the finding-17 owner has wired the live
 *  ping path through measureNativeWithDeadline, or (b) the
 *  explicit FINDING 68 / DEPENDENCY annotation is present
 *  saying it is not wired yet. Fails if the helper vanishes
 *  without wiring, or the annotation is removed while the
 *  live path still bypasses the cap. */
object QuarantineWiringGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(name: String, cond: Boolean) {
        if (cond) { passed++; println("PASS $name") }
        else { failed++; println("FAIL $name") }
    }

    @JvmStatic fun main(args: Array<String?>?) {
        val ma = try {
            File("app/src/main/java/com/ali/icyng/MainActivity.kt")
                .readText()
        } catch (t: Throwable) { "" }
        val helperDefined =
            ma.contains("fun measureNativeWithDeadline")
        val capPresent =
            ma.contains("nativeProbePermits") &&
                ma.contains("Semaphore(Health.PROBE_QUARANTINE_CAP)")
        // Call sites other than the definition itself.
        val callSites = ma.split("measureNativeWithDeadline(")
            .size - 1 - if (helperDefined) 1 else 0
        val annotated = ma.contains("FINDING 68 / DEPENDENCY")
        check("68 quarantine cap exists or wired",
            (helperDefined && capPresent) || callSites > 0)
        check("68 wired or dependency annotated",
            callSites > 0 || annotated)
        println("QuarantineWiringGuardTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
