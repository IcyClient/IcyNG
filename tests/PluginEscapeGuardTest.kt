package com.ali.icyng
object PluginEscapeGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val src = java.io.File("app/src/main/java/com/ali/icyng/Profile.kt").readText()
        check(src.contains("batch9-48"))
    }
}
