package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** API-compat coding continuation (Ali: all accounts code):
 *  java.nio.file.Files is API 26+; minSdk is 29. Per-app
 *  listing uses getInstalledApplications (QUERY_ALL_PACKAGES
 *  parity), not the launcher-intent query. */
object ApiCompatGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)

    @JvmStatic fun main(a: Array<String?>?) {
        val k = "app/src/main/java/com/ali/icyng/"
        val main = read(k + "MainActivity.kt")
        check("installed-apps-listing",
            main.split("getInstalledApplications(0)").size >= 3
                && !main.contains("queryIntentActivities"))
        for (f in listOf("MainActivity.kt", "AetherEngine.kt",
                "GeoUpdate.kt")) {
            check("no-nio-files-$f",
                !read(k + f).contains("java.nio.file.Files"))
        }
        println("ApiCompatGuardTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
