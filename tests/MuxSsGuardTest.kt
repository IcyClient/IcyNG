package com.ali.icyng
object MuxSsGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val src = java.io.File("app/src/main/java/com/ali/icyng/XrayConfig.kt").readText()
        check(src.contains("batch12-20"))
    }
}
