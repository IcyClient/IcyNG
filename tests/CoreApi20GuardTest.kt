package com.ali.icyng
object CoreApi20GuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val xray = java.io.File("app/src/main/java/com/ali/icyng/XrayConfig.kt").readText()
        check(xray.contains("fun validateCustomSockopt"))
        check(xray.contains("custom config sockopt domainStrategy unsupported by current Xray: "))
        check(xray.contains("custom config sockopt happyEyeballs unsupported by current Xray"))
        check(xray.contains("validateCustomSockopt(cfg, null)"))
        println("CoreApi20GuardTest: PASS")
    }
    private fun check(c: Boolean) { if (!c) throw AssertionError("CoreApi20GuardTest failed") }
}
