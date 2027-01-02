package com.ali.icyng
object CoreApi5GuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val xray = java.io.File("app/src/main/java/com/ali/icyng/XrayConfig.kt").readText()
        check(xray.contains("vmess security unsupported by current Xray"))
        check(xray.contains("shadowsocks method unsupported by current Xray"))
        check(xray.contains("2022-blake3-chacha20-poly1305"))
        println("CoreApi5GuardTest: PASS")
    }
    private fun check(c: Boolean) { if (!c) throw AssertionError("CoreApi5GuardTest failed") }
}
