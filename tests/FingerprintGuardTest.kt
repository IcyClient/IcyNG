package com.ali.icyng
object FingerprintGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val src = java.io.File("app/src/main/java/com/ali/icyng/AntiDpi.kt").readText()
        check(src.contains("batch12-8"))
    }
}
