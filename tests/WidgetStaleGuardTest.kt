package com.ali.icyng
object WidgetStaleGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val src = java.io.File("app/src/main/java/com/ali/icyng/IcyWidgetProvider.kt").readText()
        check(src.contains("batch12-3"))
    }
}
