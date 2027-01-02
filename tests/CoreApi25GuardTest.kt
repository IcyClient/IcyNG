package com.ali.icyng
object CoreApi25GuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val xc = java.io.File("app/src/main/java/com/ali/icyng/XrayConfig.kt").readText()
        val mp = java.io.File("app/src/main/java/com/ali/icyng/ManualProfile.kt").readText()
        check(xc.contains("\"dns\", \"srtp\", \"utp\", \"wechat\", \"wechat-video\""))
        check(xc.contains("if ((\"wechat-video\").equals(kHeader)) kHeader = \"wechat\""))
        check(mp.contains("\"dns\", \"srtp\", \"utp\", \"wechat\", \"wechat-video\""))
        println("CoreApi25GuardTest: PASS")
    }
    private fun check(c: Boolean) { if (!c) throw AssertionError("CoreApi25GuardTest failed") }
}
