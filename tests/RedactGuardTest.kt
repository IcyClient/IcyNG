package com.ali.icyng
object RedactGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val src = java.io.File("app/src/main/java/com/ali/icyng/Health.kt").readText()
        check(src.contains("batch8-priv7"))
    }
}
