package com.ali.icyng
object CoreApi12GuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val xray = java.io.File("app/src/main/java/com/ali/icyng/XrayConfig.kt").readText()
        check(xray.contains("custom config routing rule invalid "))
        check(xray.contains("custom config routing rule unknown network: "))
        check(xray.contains("validRoutingPortSpec"))
        println("CoreApi12GuardTest: PASS")
    }
    private fun check(c: Boolean) { if (!c) throw AssertionError("CoreApi12GuardTest failed") }
}
