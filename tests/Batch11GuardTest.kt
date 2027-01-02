package com.ali.icyng

/** Batch 11 items 1-32. */
object Batch11GuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }

    @JvmStatic fun main(a: Array<String?>?) {
        check("zh-hans-tw", L10n.canonical("zh-Hans-TW") == null)
        check("yue-hant-hk", L10n.canonical("yue-Hant-HK") == null)
        check("supported-copy", L10n.SUPPORTED !== L10n.SUPPORTED)
        println("Batch11GuardTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
