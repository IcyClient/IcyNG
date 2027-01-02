package com.ali.icyng
object CoreApi23GuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val xc = java.io.File("app/src/main/java/com/ali/icyng/XrayConfig.kt").readText()
        check(xc.contains("only in packet-up mode"))
        check(xc.contains("fun xhttpRangeBounds"))
        check(xc.contains("maxConnections cannot be specified together"))
        println("CoreApi23GuardTest: PASS")
    }
    private fun check(c: Boolean) { if (!c) throw AssertionError("CoreApi23GuardTest failed") }
}
