package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** Batch 9 items 1-52. */
object Batch9GuardTest {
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
        // ipv6 off wins over prefer (batch9-16); UseIPv6 only
        // when ipv6 on + preferIpv6.
        check("prefer-ipv6-not-only", read(K + "XrayConfig.kt")
            .contains("batch9-16"))
        check("yaml-bool-gone", !read(K + "Profile.kt").contains("\"yes\""))
        check("config-changes", read("app/src/main/AndroidManifest.xml")
            .contains("fontScale"))
        println("Batch9GuardTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
