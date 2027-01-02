package com.ali.icyng
object CoreApi14GuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val xray = java.io.File("app/src/main/java/com/ali/icyng/XrayConfig.kt").readText()
        check(xray.contains("probeUrl reaches observatory/burstObservatory"))
        // R3-13: probe default is gstatic, not cloudflare.
        check(xray.contains("https://www.gstatic.com/generate_204"))
        check(!xray.contains("cp.cloudflare.com"))
        println("CoreApi14GuardTest: PASS")
    }
    private fun check(c: Boolean) { if (!c) throw AssertionError("CoreApi14GuardTest failed") }
}
