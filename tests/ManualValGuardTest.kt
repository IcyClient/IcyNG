package com.ali.icyng
object ManualValGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val src = java.io.File("app/src/main/java/com/ali/icyng/ManualProfile.kt").readText()
        check(src.contains("xtls-rprx-vision(-udp443)?"))
        check(!src.contains("\"chacha20-poly1305\", \"none\", \"zero\""))
        check(src.contains("Current Xray removed VMess alterId; only 0 saves."))
        println("ManualValGuardTest OK")
    }
}
