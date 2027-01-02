package com.ali.icyng
object CoreApi11GuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val xray = java.io.File("app/src/main/java/com/ali/icyng/XrayConfig.kt").readText()
        check(xray.contains("exit-node finalMask mask type unknown to current Xray"))
        check(xray.contains("\"proxy-protocol\", \"fragment\", \"sudoku\", \"xmc\""))
        check(xray.contains("\"mkcp-legacy\", \"noise\", \"salamander\""))
        println("CoreApi11GuardTest: PASS")
    }
    private fun check(c: Boolean) { if (!c) throw AssertionError("CoreApi11GuardTest failed") }
}
