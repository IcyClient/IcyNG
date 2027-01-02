package com.ali.icyng
object QrConfigGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val src = java.io.File("app/src/main/AndroidManifest.xml").readText()
        check(src.contains("QrScanActivity"))
        check(src.contains("fontScale"))
    }
}
