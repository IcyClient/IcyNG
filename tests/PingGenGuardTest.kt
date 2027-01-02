package com.ali.icyng
object PingGenGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val src = java.io.File("app/src/main/java/com/ali/icyng/MainActivity.kt").readText()
        check(src.contains("batch8-conc1"))
    }
}
