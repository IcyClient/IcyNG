package com.ali.icyng

/** batch11-15/16/17: placeholder values are not a location,
 *  comma names survive, bogus IPv6 never resolves. */
object ExitInfoGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    @JvmStatic fun main(a: Array<String?>?) {
        val boolLoc = ExitInfo.parse(
            "{\"ip\":\"1.2.3.4\",\"country_name\":true,\"city\":false}")!!
        check("boolean-not-location",
            boolLoc.country!!.isEmpty() && boolLoc.city!!.isEmpty())
        val korea = ExitInfo.parse(
            "{\"ip\":\"1.2.3.4\",\"country_name\":\"Korea, Republic of\","
                + "\"city\":\"Washington, D.C.\"}")!!
        check("comma-names-kept",
            korea.country == "Korea, Republic of"
                && korea.city == "Washington, D.C.")
        check("bogus-ipv6-rejected",
            ExitInfo.validIp("evil.example.com:80")!!.isEmpty()
                && ExitInfo.validIp("gggg::1")!!.isEmpty())
        check("valid-ipv6-kept",
            ExitInfo.validIp("2001:db8::1") == "2001:db8::1")
        check("xx-placeholder-rejected",
            ExitInfo.validCode("XX")!!.isEmpty())
        println("ExitInfoGuardTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
