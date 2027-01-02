package com.ali.icyng

import java.io.File

/** batch11-26: speed-test join deadlines monotonic. */
object SpeedTestClockGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val src = File("app/src/main/java/com/ali/" +
            "icyng/SpeedTest.kt").readText()
        val bad = src.lines().filter {
            it.contains("JoinUntil") &&
            it.contains("currentTimeMillis") }
        if (bad.isNotEmpty()) {
            println("FAIL wall-clock join deadline")
            kotlin.system.exitProcess(1)
        }
        println("SpeedTestClockGuardTest passed=1 failed=0")
    }
}
