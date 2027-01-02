package com.ali.icyng

import java.io.File

/** batch10-28/8: tile lock guard, disabled button state. */
object TileLockGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        var passed = 0; var failed = 0
        fun check(n: String, c: Boolean) {
            if (c) passed++ else { failed++
                println("FAIL: " + n) }
        }
        val tile = File("app/src/main/java/com/ali/" +
            "icyng/IcyTileService.kt").readText()
        check("unlockAndRun", tile.contains("unlockAndRun"))
        check("locked subtitle generic",
            tile.contains("isLocked"))
        val main = File("app/src/main/java/com/ali/" +
            "icyng/MainActivity.kt").readText()
        check("disabled state drawable",
            main.contains("state_enabled"))
        println("TileLockGuardTest passed=" + passed +
            " failed=" + failed)
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
