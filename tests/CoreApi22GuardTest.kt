package com.ali.icyng
object CoreApi22GuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val mp = java.io.File("app/src/main/java/com/ali/icyng/ManualProfile.kt").readText()
        check(mp.contains("fun validManualCidr"))
        check(mp.contains("length % 2 != 0"))
        println("CoreApi22GuardTest: PASS")
    }
    private fun check(c: Boolean) { if (!c) throw AssertionError("CoreApi22GuardTest failed") }
}
