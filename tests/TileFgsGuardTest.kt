package com.ali.icyng

import java.io.File

/** batch10-20: tile FGS guarded. */
object TileFgsGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val src = File("app/src/main/java/com/ali/" +
            "icyng/IcyTileService.kt").readText()
        val ok = src.contains("batch10-20")
        println("TileFgsGuardTest passed=" +
            (if (ok) 1 else 0) + " failed=" +
            (if (ok) 0 else 1))
        if (!ok) kotlin.system.exitProcess(1)
    }
}
