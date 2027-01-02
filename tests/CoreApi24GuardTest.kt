package com.ali.icyng
object CoreApi24GuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val xc = java.io.File("app/src/main/java/com/ali/icyng/XrayConfig.kt").readText()
        check(xc.contains("sessionIDLength must be greater than 0 with sessionIDTable"))
        check(xc.contains("sessionIDTable or sessionIDLength is too small"))
        check(xc.contains("sessionIDTable must contain only ASCII characters"))
        println("CoreApi24GuardTest: PASS")
    }
    private fun check(c: Boolean) { if (!c) throw AssertionError("CoreApi24GuardTest failed") }
}
