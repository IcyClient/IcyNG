package com.ali.icyng

/** batch11-6/9: millisecond/decimal expire headers and
 *  surrogate-safe title cap. */
object SubscriptionHeaderGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    @JvmStatic fun main(a: Array<String?>?) {
        val sub = Subscription()
        sub.applyHeaders(hashMapOf<String?, String?>(
            "subscription-userinfo" to
                "upload=1; download=2; total=100; expire=1893456000000"))
        check("expire-ms-normalized", sub.expireAtSec == 1893456000L)
        sub.applyHeaders(hashMapOf<String?, String?>(
            "subscription-userinfo" to "expire=1893456000.9"))
        check("expire-decimal-parsed", sub.expireAtSec == 1893456000L)
        check("parseLong-nan-invalid",
            Subscription.parseLong("NaN") == -1L)
        val flag = "x".repeat(119) + "\uD83C\uDDE9\uD83C\uDDEA"
        sub.applyHeaders(hashMapOf<String?, String?>(
            "profile-title" to flag))
        check("title-cap-no-lone-surrogate",
            sub.title!!.length <= 120
                && !Character.isHighSurrogate(
                    sub.title!![sub.title!!.length - 1]))
        println("SubscriptionHeaderGuardTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
