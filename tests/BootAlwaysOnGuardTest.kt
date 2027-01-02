package com.ali.icyng
import java.io.File
object BootAlwaysOnGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val s = File("app/src/main/java/com/ali/icyng/BootReceiver.kt").readText()
        check(s.contains("batch10-19"))
        check(s.contains("always_on_vpn_app"))
    }
}
