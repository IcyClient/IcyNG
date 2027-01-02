package com.ali.icyng
object WsEarlyDataGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val src = java.io.File("app/src/main/java/com/ali/icyng/XrayConfig.kt").readText()
        check(src.contains("batch7-26") && src.contains("wsPathWithEarlyData") && src.contains("?ed=") && !src.contains("\"maxEarlyData\":"))
    }
}
