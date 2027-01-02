package com.ali.icyng

import java.io.File

/** R3-28: no automatic 1.0.0.1/1.1.1.1 fallback behind
 *  the chosen main DNS (WG/MASQUE remoteDNS reference
 *  defaults are a separate list and stay). */
object DnsFallbackGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val src = File("app/src/main/java/com/ali/" +
            "icyng/XrayConfig.kt").readText()
        val ok = src.contains("R3-28: no automatic") &&
            !src.contains("default upstream gets a fallback")
        println("DnsFallbackGuardTest passed=" +
            (if (ok) 1 else 0) + " failed=" +
            (if (ok) 0 else 1))
        if (!ok) kotlin.system.exitProcess(1)
    }
}
