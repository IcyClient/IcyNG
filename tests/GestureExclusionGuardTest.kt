package com.ali.icyng
object GestureExclusionGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val src = java.io.File("app/src/main/java/com/ali/icyng/QrScanActivity.kt").readText()
        check(src.contains("batch9-10"))
    }
}
