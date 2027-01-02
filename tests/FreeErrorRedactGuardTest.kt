package com.ali.icyng
object FreeErrorRedactGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val src = java.io.File("app/src/main/java/com/ali/icyng/FreeConfigFetcher.kt").readText()
        check(src.contains("batch8-priv8"))
    }
}
