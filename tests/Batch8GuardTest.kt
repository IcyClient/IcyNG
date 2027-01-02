package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** Batch 8 items 1-44. */
object Batch8GuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)
    private val K = "app/src/main/java/com/ali/icyng/"

    @JvmStatic fun main(a: Array<String?>?) {
        check("exitip-default-off", read(K + "IcyVpnService.kt")
            .contains("getBool(\"exitIpAuto\", false)"))
        check("volatile-threads", read(K + "IcyVpnService.kt")
            .contains("@Volatile private var healthThread"))
        check("sanitize-c1", Profile.sanitizeName("a\u0085b\u200bc")
            == "abc")
        println("Batch8GuardTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
