package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** vc31000 subscription identity checks for mapped rows 13/42.
 *  Static source checks only; no ledger item closes without a
 *  same-build real-phone test. */
object V310SubscriptionIdentityTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)

    @JvmStatic fun main(a: Array<String?>?) {
        val sub = read("app/src/main/java/com/ali/icyng/Subscription.kt")
        val fetcher = read(
            "app/src/main/java/com/ali/icyng/SubscriptionFetcher.kt")
        val gradle = read("app/build.gradle")

        check("vc31000-versionname-304",
            gradle.contains("versionCode 33000")
                && gradle.contains("versionName '3.04'"))
        check("normalized-remarks-strips-version",
            sub.contains("fun normalizedRemarks")
                && sub.contains("Serverless v3.04"))
        check("unique-remarks-replacement-only",
            sub.contains("remarksReplacement")
                && sub.contains("count != 1")
                && sub.contains("ownedRemarksCounts"))
        check("selected-manual-migration",
            sub.contains("idRemap")
                && sub.contains("(r)!!.selectedId = (replacement)!!.id"))
        check("favorite-remap-after-save",
            fetcher.contains("Live favoriteIds pref follows")
                && fetcher.contains("setStrCommit(\"favoriteIds\""))
        check("typed-favorite-prefix-kept",
            fetcher.contains("Typed settings snapshot"))

        println("V310SubscriptionIdentityTest: $passed PASS / $failed FAIL")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
