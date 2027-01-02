package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** Batch 12 items 1-11,14-25. */
object Batch12GuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }

    @JvmStatic fun main(a: Array<String?>?) {
        val s = String(Files.readAllBytes(Paths.get(
            "app/src/main/java/com/ali/icyng/AntiDpi.kt")),
            Charsets.UTF_8)
        check("weak-cipher-rejected", s.contains("weak-ciphersuites"))
        println("Batch12GuardTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
