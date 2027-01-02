package com.ali.icyng
object QrHintGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val src = java.io.File("app/src/main/java/com/ali/icyng/QrScanActivity.kt").readText()
        check(src.contains("batch10-14"))
    }
}
