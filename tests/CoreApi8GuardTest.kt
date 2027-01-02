package com.ali.icyng
object CoreApi8GuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val xray = java.io.File("app/src/main/java/com/ali/icyng/XrayConfig.kt").readText()
        check(xray.contains("masque fingerprint unknown to current Xray"))
        check(xray.contains("validMasqueFingerprint((p)!!.`param`(\"fp\"))"))
        println("CoreApi8GuardTest: PASS")
    }
    private fun check(c: Boolean) { if (!c) throw AssertionError("CoreApi8GuardTest failed") }
}
