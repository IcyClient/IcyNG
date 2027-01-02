package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** Keeper: vc32000 native completeness + allowInsecure consent.
 *  Missing jniLibs, a required engine, or libv2ray.aar fails the
 *  build; consent clears only for candidate ids absent from the
 *  final saved set, and open-prune never runs on a degraded view. */
object NativeConsentGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)

    @JvmStatic fun main(a: Array<String?>?) {
        val build = read("app/build.gradle")
        check("native-aar-required",
            build.contains("file('libs/libv2ray.aar')")
                && build.contains("Missing native engine archive"))
        check("native-jnilibs-required",
            build.contains("if (!jniDir.isDirectory())")
                && build.contains("Missing native engines directory")
                && !build.contains("if (jniDir.isDirectory())"))
        check("native-engines-required",
            build.contains("'libgojni.so', 'libaether.so', 'libpsiphon.so'") && !build.contains("'libsingbox.so'")
                && build.contains("Missing native engines: "))
        check("native-alignment-gate-kept",
            build.contains("pAlign < 16384")
                && build.contains("below 16KB")
                && build.contains("Native gate failed")
                && build.contains("'libhysteria1.so'")
                && build.contains("'libicybindshim.so'"))

        check("consent-final-absent-clears",
            StoreData.consentIdsToClear(
                listOf("gone", "alive", "remapped-old", "capped"),
                listOf("alive", "remapped-new")) ==
                listOf("gone", "remapped-old", "capped"))
        check("consent-final-present-keeps",
            StoreData.consentIdsToClear(
                listOf("alive", "alive", null, ""),
                listOf("alive")).isEmpty())
        check("consent-null-safe",
            StoreData.consentIdsToClear(null, null).isEmpty())

        val fetcher = read(
            "app/src/main/java/com/ali/icyng/SubscriptionFetcher.kt")
        check("consent-refresh-final-set-wired",
            fetcher.contains("consentCandidateIds309")
                && fetcher.contains("StoreData.consentIdsToClear(")
                && fetcher.contains("consentCandidateIds309, finalIds309"))
        val main = read(
            "app/src/main/java/com/ali/icyng/MainActivity.kt")
        check("consent-delete-all-actual-only",
            main.contains("(confirmedIds)!!.retainAll((beforeIds309)!!)")
                && main.contains("(confirmedIds)!!.removeAll((aliveIds309)!!)")
                && main.contains("clearConsent309(confirmedIds)"))
        val store = read("app/src/main/java/com/ali/icyng/Store.kt")
        check("consent-open-prune-healthy-only",
            !store.contains("\"legacy-pending\" == encryptionStatus\n            || (getStr(\"dataEnc\"")
                && store.contains("(d)!!.futureVersion")
                && store.contains("(d)!!.droppedRecords > 0) return")
                && store.contains("profilesLegacyPreservedEnc"))
        println("NativeConsentGuardTest $passed passed, $failed failed")
        if (failed > 0) throw AssertionError("NativeConsentGuardTest")
    }
}
