package com.ali.icyng
object CoreApi13GuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val xray = java.io.File("app/src/main/java/com/ali/icyng/XrayConfig.kt").readText()
        check(xray.contains("bad sockopt happyEyeballs"))
        check(xray.contains("tcpNoDelay is not a current Xray sockopt field"))
        check(!xray.contains("arrayOf(\"tcpMptcp\", \"tcpNoDelay\")"))
        println("CoreApi13GuardTest: PASS")
    }
    private fun check(c: Boolean) { if (!c) throw AssertionError("CoreApi13GuardTest failed") }
}
