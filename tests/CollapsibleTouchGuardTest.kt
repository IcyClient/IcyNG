package com.ali.icyng

import java.io.File

/** batch10-9: collapsible touch target. */
object CollapsibleTouchGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val src = File("app/src/main/java/com/ali/" +
            "icyng/MainActivity.kt").readText()
        val ok = src.contains("batch10-9") &&
            src.contains("setMinimumHeight(dp(48))")
        println("CollapsibleTouchGuardTest passed=" +
            (if (ok) 1 else 0) + " failed=" +
            (if (ok) 0 else 1))
        if (!ok) kotlin.system.exitProcess(1)
    }
}
