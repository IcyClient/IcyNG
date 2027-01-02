package com.ali.icyng
object DecoySniGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val src = java.io.File("app/src/main/java/com/ali/icyng/AntiDpi.kt").readText()
        check(src.contains("batch11-24"))
    }
}
