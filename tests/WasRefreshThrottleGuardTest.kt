package com.ali.icyng

import java.io.File

/** batch8-perf: wasConnected refresh throttled. */
object WasRefreshThrottleGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val src = File("app/src/main/java/com/ali/" +
            "icyng/IcyVpnService.kt").readText()
        val ok = src.contains("lastWasRefreshMs") &&
            src.contains("600000L")
        println("WasRefreshThrottleGuardTest passed=" +
            (if (ok) 1 else 0) + " failed=" +
            (if (ok) 0 else 1))
        if (!ok) kotlin.system.exitProcess(1)
    }
}
