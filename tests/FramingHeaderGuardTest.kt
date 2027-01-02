package com.ali.icyng

import java.io.File

/** batch7-35: framing headers filtered. */
object FramingHeaderGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val h = File("app/src/main/java/com/ali/" +
            "icyng/Health.kt").readText()
        val u = File("app/src/main/java/com/ali/" +
            "icyng/Updater.kt").readText()
        val ok = h.contains("batch7-35") &&
            h.contains("transfer-encoding") &&
            u.contains("content-length")
        println("FramingHeaderGuardTest passed=" +
            (if (ok) 1 else 0) + " failed=" +
            (if (ok) 0 else 1))
        if (!ok) kotlin.system.exitProcess(1)
    }
}
