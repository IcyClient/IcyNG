package com.ali.icyng
object CoreApi18GuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val xray = java.io.File("app/src/main/java/com/ali/icyng/XrayConfig.kt").readText()
        check(xray.contains("wireguard address unsupported by current Xray: "))
        check(xray.contains("wireguard allowedIPs unsupported by current Xray: "))
        check(xray.contains("fun validWgCidr"))
        println("CoreApi18GuardTest: PASS")
    }
    private fun check(c: Boolean) { if (!c) throw AssertionError("CoreApi18GuardTest failed") }
}
