package com.ali.icyng
object FakeDnsV6GuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val src = java.io.File("app/src/main/java/com/ali/icyng/XrayConfig.kt").readText()
        check(src.contains("batch9-20"))
    }
}
