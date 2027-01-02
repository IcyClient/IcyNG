package com.ali.icyng
object CoreApi7GuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val xray = java.io.File("app/src/main/java/com/ali/icyng/XrayConfig.kt").readText()
        check(xray.contains("hysteria2 congestion unsupported by current Xray"))
        check(xray.contains("hysteria2 force-brutal requires up rate"))
        println("CoreApi7GuardTest: PASS")
    }
    private fun check(c: Boolean) { if (!c) throw AssertionError("CoreApi7GuardTest failed") }
}
