package com.ali.icyng
object CoreApi16GuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val xray = java.io.File("app/src/main/java/com/ali/icyng/XrayConfig.kt").readText()
        check(xray.contains("reality shortId unsupported by current Xray: "))
        check(xray.contains("reality spiderX unsupported by current Xray: "))
        check(xray.contains("reality mldsa65Verify unsupported by current Xray"))
        println("CoreApi16GuardTest: PASS")
    }
    private fun check(c: Boolean) { if (!c) throw AssertionError("CoreApi16GuardTest failed") }
}
