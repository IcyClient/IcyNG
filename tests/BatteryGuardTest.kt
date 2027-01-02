package com.ali.icyng
object BatteryGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val src = java.io.File("app/src/main/java/com/ali/icyng/IcyVpnService.kt").readText()
        check(src.contains("batch10-21"))
    }
}
