package com.ali.icyng
object InnerSeenGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val src = java.io.File("app/src/main/java/com/ali/icyng/AetherEditor.kt").readText()
        check(src.contains("v303-16"))
    }
}
