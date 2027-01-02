package com.ali.icyng

object V288QaTest {
    private var passed = 0
    private var failed = 0

    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }

    @JvmStatic fun main(a: Array<String?>?) {
        check("fb-v6-compressed", "exit [ip] ok" == Feedback.sanitize("exit 2001:db8::1 ok"))
        check("fb-v6-mapped", "exit [ip] ok" == Feedback.sanitize("exit ::ffff:192.168.1.5 ok"))
        check("fb-v6-zone", "addr [ip] end" == Feedback.sanitize("addr fe80::abcd:1234%wlan0 end"))
        check("fb-mac", "mac [mac] end" == Feedback.sanitize("mac aa:bb:cc:dd:ee:ff end"))
        check("fb-time-kept", "at 12:30 ok" == Feedback.sanitize("at 12:30 ok"))
        check("routing-private-null", Routing.isPrivateIp(null))
        check("routing-cidr-null", !Routing.cidrMatches(null, "1.2.3.4") && !Routing.cidrMatches("10.0.0.0/8", null))
        check("routing-cidr-129", !Routing.cidrMatches("2001:db8::1/129", "2001:db8::1"))
        check("routing-cidr-neg", !Routing.cidrMatches("10.0.0.0/-1", "10.0.0.0"))
        check("routing-cidr-junk", !Routing.cidrMatches("10.0.0.0/8x", "10.9.9.9"))
        check("routing-cidr-ok", Routing.cidrMatches("10.0.0.0/8", "10.9.9.9"))
        println("V288QaTest: $passed PASS, $failed FAIL")
        if (failed > 0) System.exit(1)
    }
}
