package com.ali.icyng
object CoreApi21GuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val xray = java.io.File("app/src/main/java/com/ali/icyng/XrayConfig.kt").readText()
        check(xray.contains("fun validWgPeerCidr"))
        check(xray.split("wireguard peer allowedIPs unsupported by current Xray: ").size - 1 == 2)
        println("CoreApi21GuardTest: PASS")
    }
    private fun check(c: Boolean) { if (!c) throw AssertionError("CoreApi21GuardTest failed") }
}
