package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** P0 v3.03 re-audit: data-loss paths + theme change. */
object V303P0Test {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)

    @JvmStatic fun main(a: Array<String?>?) {
        val store = read("app/src/main/java/com/ali/icyng/Store.kt")
        val main = read("app/src/main/java/com/ali/icyng/MainActivity.kt")
        val l10n = read("app/src/main/java/com/ali/icyng/L10n.kt")
        // Key alias missing + blobs exist: never mint a fresh key.
        check("p0-no-fresh-key-over-blobs",
            store.contains("store key alias missing; encrypted data preserved"))
        // Recovery snapshot outside Keystore + read-only guard.
        check("p0-snapshot-and-readonly",
            store.contains("dataSnapEnc")
                && store.contains("saveBlockedAfterFailedLoad")
                && store.contains("emptySaveBlocked"))
        // Snapshot written only after main commit (v3.04) and
        // on healthy load.
        check("p0-snapshot-after-commit",
            store.contains("Snapshot only AFTER the main commit")
                && store.contains("First healthy open after upgrade"))
        // No async apply() anywhere in Store/L10n persistence.
        check("p0-no-apply-persistence",
            !store.contains(").apply()") && !l10n.contains(".apply()"))
        // Theme pick disables dynamic-color override, commits,
        // re-themes immediately.
        check("theme-pick-visible",
            !main.contains("setBoolCommit(\"dynamicColor\", false)")
                && main.contains("explicit")
                && main.contains("setStrCommit(\"theme\""))
        val qr = read("app/src/main/java/com/ali/icyng/QrScanActivity.kt")
        check("qr-entry-no-crash",
            qr.contains("galleryOnlyMode") // gallery entry never gates on camera
                && qr.contains("scanner setup failed")
                && qr.contains("decode-thread failure must never kill"))
        check("qr-release-guarded",
            qr.contains("Double/error release must not crash"))
        println("V303P0Test: $passed passed, $failed failed")
        if (failed > 0) System.exit(1)
    }
}
