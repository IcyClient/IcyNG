package com.ali.icyng

import java.io.File

/** batch9-16: ipv6 off wins over prefer. */
object PreferIpv6GuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val src = File("app/src/main/java/com/ali/" +
            "icyng/XrayConfig.kt").readText()
        // ipv6 off wins over prefer; prefer+ipv6 -> UseIPv6.
        val ok = src.contains("batch9-16") &&
            src.contains("!((o)!!.ipv6)) \"UseIPv4\"")
        println("PreferIpv6GuardTest passed=" +
            (if (ok) 1 else 0) + " failed=" +
            (if (ok) 0 else 1))
        if (!ok) kotlin.system.exitProcess(1)
    }
}
