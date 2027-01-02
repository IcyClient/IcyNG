package com.ali.icyng
object CoreApi17GuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val xray = java.io.File("app/src/main/java/com/ali/icyng/XrayConfig.kt").readText()
        check(xray.contains("xhttp extra value unsupported by current Xray: "))
        check(xray.contains("\"queryInHeader\""))
        println("CoreApi17GuardTest: PASS")
    }
    private fun check(c: Boolean) { if (!c) throw AssertionError("CoreApi17GuardTest failed") }
}
