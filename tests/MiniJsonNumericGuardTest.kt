package com.ali.icyng

/** batch11-4: no silent numeric truncation/saturation. */
object MiniJsonNumericGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    @JvmStatic fun main(a: Array<String?>?) {
        val m = MiniJson.parseObject(
            "{\"port\":443.9,\"big\":1e30,\"half\":0.5,"
                + "\"obj\":{\"a\":1},\"ok\":443}")!!
        check("fractional-lng-default",
            MiniJson.lng(m, "port", -1) == -1L)
        check("huge-lng-default", MiniJson.lng(m, "big", -1) == -1L)
        check("integral-lng-kept", MiniJson.lng(m, "ok", -1) == 443L)
        check("half-bool-default",
            !MiniJson.bool(m, "half", false)
                && MiniJson.bool(m, "half", true))
        check("map-str-default",
            MiniJson.str(m, "obj", "def") == "def")
        println("MiniJsonNumericGuardTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
