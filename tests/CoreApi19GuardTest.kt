package com.ali.icyng
object CoreApi19GuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val xray = java.io.File("app/src/main/java/com/ali/icyng/XrayConfig.kt").readText()
        check(xray.contains("masque warp address unsupported by current Xray: "))
        check(xray.contains("fun validMasqueWarpCidr"))
        println("CoreApi19GuardTest: PASS")
    }
    private fun check(c: Boolean) { if (!c) throw AssertionError("CoreApi19GuardTest failed") }
}
