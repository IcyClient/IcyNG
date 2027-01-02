package com.ali.icyng
object CoreApi15GuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val xray = java.io.File("app/src/main/java/com/ali/icyng/XrayConfig.kt").readText()
        check(xray.contains("curvePreferences unsupported by current Xray: "))
        check(xray.contains("\"x25519mlkem768\""))
        println("CoreApi15GuardTest: PASS")
    }
    private fun check(c: Boolean) { if (!c) throw AssertionError("CoreApi15GuardTest failed") }
}
