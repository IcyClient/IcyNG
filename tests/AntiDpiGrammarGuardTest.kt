package com.ali.icyng

/** batch11-3/8/23/25: contradictory Decoy222 grammar and
 *  fragment boundary specs must be rejected in validation,
 *  not by the core at connect time. */
object AntiDpiGrammarGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    @JvmStatic fun main(a: Array<String?>?) {
        check("decoy-valid",
            AntiDpi.isValidDialMode("decoy222.cut3.hello.example.com"))
        check("decoy-two-cuts-rejected",
            !AntiDpi.isValidDialMode(
                "decoy222.cut3.cut4.example.com"))
        check("decoy-two-methods-rejected",
            !AntiDpi.isValidDialMode(
                "decoy222.hello.swap.example.com"))
        check("decoy-two-drops-rejected",
            !AntiDpi.isValidDialMode(
                "decoy222.auto.md5.example.com"))
        check("decoy-bad-hostname-rejected",
            !AntiDpi.isValidDialMode("decoy222.example..com"))
        check("fragment-zero-rejected",
            !AntiDpi.isRangeCsv("0-0") && !AntiDpi.isRangeCsv("0"))
        check("fragment-huge-delay-rejected",
            !AntiDpi.isRangeCsv("1000000"))
        check("fragment-trailing-comma-rejected",
            !AntiDpi.isRangeCsv("10-20,"))
        check("fragment-valid", AntiDpi.isRangeCsv("10-20,30"))
        println("AntiDpiGrammarGuardTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
