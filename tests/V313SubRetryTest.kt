package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** vc31300 subscription retry checks for mapped row 14.
 *  Static source checks only; no ledger item closes without
 *  a same-build real-phone test. */
object V313SubRetryTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)

    @JvmStatic fun main(a: Array<String?>?) {
        val fetcher = read(
            "app/src/main/java/com/ali/icyng/SubscriptionFetcher.kt")
        val gradle = read("app/build.gradle")

        check("vc31300-versionname-304",
            gradle.contains("versionCode 33000")
                && gradle.contains("versionName '3.04'"))
        check("short-error-backoff",
            fetcher.contains("short error backoff, not a full interval")
                && fetcher.contains("+ 300000L"))
        check("backoff-respects-autoupdate-off",
            fetcher.contains("never re-arms a subscription")
                && fetcher.contains("!((sub)!!.autoUpdate)"))

        println("V313SubRetryTest: $passed PASS / $failed FAIL")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
