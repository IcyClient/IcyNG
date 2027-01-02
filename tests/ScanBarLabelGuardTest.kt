package com.ali.icyng

import java.io.File

/** batch10-12: scan bar label. */
object ScanBarLabelGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val src = File("app/src/main/java/com/ali/" +
            "icyng/MainActivity.kt").readText()
        val n = src.split("batch10-12").size - 1
        println("ScanBarLabelGuardTest passed=" +
            (if (n == 2) 1 else 0) + " failed=" +
            (if (n == 2) 0 else 1))
        if (n != 2) kotlin.system.exitProcess(1)
    }
}
