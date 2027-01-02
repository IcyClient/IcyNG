package com.ali.icyng

import java.io.File

/** batch7-30: single WS Host header. */
object WsHostGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val src = File("app/src/main/java/com/ali/" +
            "icyng/XrayConfig.kt").readText()
        val ok = src.contains("Current Xray: Host is wsSettings.host") &&
            src.contains("equals(\"host\", true)")
        println("WsHostGuardTest passed=" +
            (if (ok) 1 else 0) + " failed=" +
            (if (ok) 0 else 1))
        if (!ok) kotlin.system.exitProcess(1)
    }
}
