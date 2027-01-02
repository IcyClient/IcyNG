package com.ali.icyng

/** batch11-11: strict percent-decoding. */
object PctDecodeGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    @JvmStatic fun main(a: Array<String?>?) {
        check("valid-utf8", Profile.pctDecode("%D8%B3%D9%84%D8%A7%D9%85")
            == "\u0633\u0644\u0627\u0645")
        check("invalid-utf8-verbatim",
            Profile.pctDecode("%FF%FE") == "%FF%FE")
        check("overlong-verbatim",
            Profile.pctDecode("%C0%AF") == "%C0%AF")
        check("arabic-digit-not-hex",
            Profile.pctDecode("%\u0661\u0662") == "%\u0661\u0662")
        println("PctDecodeGuardTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
