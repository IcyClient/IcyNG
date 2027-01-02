package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** Batch 10 items 1-34. */
object Batch10GuardTest {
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
        check("fgs-immediate", read(K + "IcyVpnService.kt")
            .contains("FOREGROUND_SERVICE_IMMEDIATE"))
        check("task-affinity", read("app/src/main/AndroidManifest.xml")
            .contains("taskAffinity"))
        check("text-direction", read(K + "MainActivity.kt")
            .contains("TEXT_DIRECTION_FIRST_STRONG"))
        println("Batch10GuardTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
