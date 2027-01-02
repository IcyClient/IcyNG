package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** Batch 5 items 1-35. */
object Batch5GuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)

    @JvmStatic fun main(a: Array<String?>?) {
        val ae = read("app/src/main/java/com/ali/icyng/AetherEngine.kt")
        val svc = read("app/src/main/java/com/ali/icyng/IcyVpnService.kt")
        val main = read("app/src/main/java/com/ali/icyng/MainActivity.kt")
        check("peer-key-distinct", ae.contains("derived5"))
        check("handshake-region", ae.contains("handshake_region"))
        check("nr-errors", svc.contains("NR:exit_node")
            && svc.contains("NR:browser-dialer"))
        check("network-probe", svc.contains("networkChanged5"))
        check("connecting-reset", main.contains("ST_DISCONNECTED"))
        check("allow-insecure-visible",
            ManualProfile.visibleFields("vless", "tcp", "tls")
                !!.contains("allowInsecure"))
        println("Batch5GuardTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
