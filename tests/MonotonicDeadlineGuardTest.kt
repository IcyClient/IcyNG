package com.ali.icyng

import java.io.File

/** batch11-5: engine deadlines use a monotonic clock,
 *  so wall-clock changes cannot extend or cut them. */
object MonotonicDeadlineGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        var passed = 0; var failed = 0
        fun check(name: String, cond: Boolean) {
            if (cond) passed++ else { failed++
                println("FAIL: " + name) }
        }
        val src = File("app/src/main/java/com/ali/" +
            "icyng/AetherEngine.kt").readText()
        val bad = src.lines().filter {
            (it.contains("deadline") || it.contains("until")) &&
            it.contains("currentTimeMillis") }
        check("no wall-clock deadlines", bad.isEmpty())
        check("monotonic clock used",
            src.contains("System.nanoTime()"))
        println("MonotonicDeadlineGuardTest passed=" +
            passed + " failed=" + failed)
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
