package com.ali.icyng
object CoreApi4GuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val xray = java.io.File("app/src/main/java/com/ali/icyng/XrayConfig.kt").readText()
        check(xray.contains("vless flow unsupported by current Xray") && xray.contains("xtls-rprx-vision-udp443"))
        check(xray.contains("vless encryption unsupported by current Xray") && xray.contains("mlkem768x25519plus"))
        println("CoreApi4GuardTest: PASS")
    }
    private fun check(c: Boolean) { if (!c) throw AssertionError("CoreApi4GuardTest failed") }
}
