package com.ali.icyng
object CoreApi6GuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val xray = java.io.File("app/src/main/java/com/ali/icyng/XrayConfig.kt").readText()
        check(xray.contains("fingerprint unknown to current Xray"))
        check(xray.contains("reality fingerprint unsupported by current Xray"))
        check(xray.contains("\"hellochrome_155\"") && xray.contains("\"randomizednoalpn\""))
        println("CoreApi6GuardTest: PASS")
    }
    private fun check(c: Boolean) { if (!c) throw AssertionError("CoreApi6GuardTest failed") }
}
