package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** Batch 6 items 1-34 build/manifest/docs guards. */
object Batch6GuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)

    @JvmStatic fun main(a: Array<String?>?) {
        check("agp", read("build.gradle").contains("9.5.3"))
        check("gradle", read("gradle/wrapper/gradle-wrapper.properties")
            .contains("8.11.1"))
        check("native-gate", read("app/build.gradle")
            .contains("verifyNativeLibs"))
        // Finding 62: protected system broadcasts need no
        // signature permission; it must stay absent.
        check("boot-permission", !read("app/src/main/AndroidManifest.xml")
            .contains("permission.BOOT"))
        check("locale-config", read("app/src/main/AndroidManifest.xml")
            .contains("localeConfig"))
        println("Batch6GuardTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
