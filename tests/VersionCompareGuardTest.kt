package com.ali.icyng

/** batch11-32: version components beyond Int.MAX must not
 *  compare as zero. */
object VersionCompareGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    @JvmStatic fun main(a: Array<String?>?) {
        check("big-component-newer",
            Updater.compareVersions("3.9999999999", "3.4") > 0)
        check("huge-component-saturates",
            Updater.compareVersions(
                "3.99999999999999999999", "3.4") > 0)
        check("normal-order",
            Updater.compareVersions("3.04", "3.4") == 0
                && Updater.compareVersions("3.5", "3.4") > 0)
        println("VersionCompareGuardTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
