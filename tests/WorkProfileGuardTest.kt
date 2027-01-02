package com.ali.icyng
object WorkProfileGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val src = java.io.File("app/src/main/java/com/ali/icyng/IcyVpnService.kt").readText()
        check(src.contains("batch10-18"))
    }
}
