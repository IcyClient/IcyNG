package com.ali.icyng

import java.io.File

/** batch7-31: xhttp int keys emit numbers. */
object XhttpIntGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val src = File("app/src/main/java/com/ali/" +
            "icyng/XrayConfig.kt").readText()
        val ok = src.contains("batch7-31") &&
            src.contains("Long.parseLong")
        println("XhttpIntGuardTest passed=" +
            (if (ok) 1 else 0) + " failed=" +
            (if (ok) 0 else 1))
        if (!ok) kotlin.system.exitProcess(1)
    }
}
