package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** Batch 7 items 1-36. */
object Batch7GuardTest {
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
        check("geosite-sha-name", read(K + "GeoUpdate.kt")
            .contains("\"dlc.dat\""))
        check("feedback-0098", read(K + "Feedback.kt").contains("0098"))
        check("alterid-emit", read(K + "XrayConfig.kt")
            .contains("alterId"))
        check("probe-url-case", Health.realDelayUrl(
            "HTTPS://example.com/generate_204")!!
            .contains("example.com"))
        println("Batch7GuardTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
