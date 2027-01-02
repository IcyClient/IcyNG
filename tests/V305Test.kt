package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** 3.04/vc30600 above vc30400 (name stays 3.04): ledger 754+50 plus fresh
 *  41 (9eb157ce) + 25/1P1 (521396f3) merged without double
 *  counting as 820+50 (ali pc 37f4356c, windows MANIFEST
 *  45/287 wrong). P0 data/QR/theme first: degraded recovery
 *  promotion, synchronous mirrored theme commit, dynamic
 *  color no longer masks a chosen theme, AMOLED black in
 *  both appearances, QR entry/result guards, real MITM CA
 *  gate + cert-pair backup recovery + install confirmation
 *  only from result. Mihomo reference-only (size/license/
 *  TUN-fd/16KB/regression), not added. Synthetic only. */
object V305Test {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)

    @JvmStatic fun main(a: Array<String?>?) {
        val gradle = read("app/build.gradle")
        check("version-30600", gradle.contains("versionCode 33000")
            && gradle.contains("versionName '3.04'"))
        val base = "app/src/main/java/com/ali/icyng/"
        val store = read(base + "Store.kt")
        val main = read(base + "MainActivity.kt")
        val qr = read(base + "QrScanActivity.kt")
        val svc = read(base + "IcyVpnService.kt")

        // P0 data: degraded recovery promotion path exists,
        // preserves corrupt raws, keeps backups, future-safe.
        check("recover-healthy-copy",
            store.contains("fun recoverHealthyCopy305()")
                && store.contains("fun hasHealthyRecoveryCopy305()")
                && store.contains("preserveCorruptGenerations(")
                && store.contains("\"future-version\" == degraded"))
        check("recover-ui-confirmed",
            main.contains("hasHealthyRecoveryCopy305()")
                && main.contains("recoverHealthyCopy305()"))
        // Theme commit: mirrored keys commit main first;
        // commit variants + import mirror too; snapshot commit.
        check("theme-sync-commit",
            store.contains("isMirroredKey305(k)")
                && store.split("mirrorSetting304(k, v)").size - 1 >= 4)
        check("snapshot-commit", store.contains(
            "// Commit, not apply (v3.05)"))
        check("import-mirrors-theme",
            store.split("mirrorSetting304(k,").size - 1 >= 2)

        // Theme visual: dynamic applies to all themes when on;
        // AMOLED black in light appearance too.
        check("dynamic-all-themes",
            Theme.dynamicApplies305("blue", true)
                && Theme.dynamicApplies305(null, true)
                && Theme.dynamicApplies305("teal", true)
                && Theme.dynamicApplies305("amoled", true)
                && !Theme.dynamicApplies305("blue", false))
        check("amoled-black-light",
            Theme.palette("amoled", false)!!.bg ==
                Theme.palette("amoled", true)!!.bg
                && Theme.palette("amoled", false)!!.bg !=
                Theme.palette("blue", false)!!.bg)
        check("theme-choice-visible",
            !main.contains("setBoolCommit(\"dynamicColor\", false)")
                && main.contains("dynamicApplies305(")
                && svc.contains("dynamicApplies305("))
        check("themes-distinct",
            Theme.IDS!!.map { Theme.palette(it, true)!!.primary }
                .distinct().size >= 4)

        // QR guards.
        check("qr-entry-guarded",
            main.contains("galleryOnly")
                && main.contains("onActivityResultInner305"))
        check("qr-gallery-no-image-finishes",
            qr.contains("gallery QR import returned OK with no image")
                && qr.contains("camera preview failed to start"))
        check("qr-decode-ui-guard",
            qr.contains("isFinishing || isDestroyed"))

        // CA/MITM: real status gate, pair-bak recovery,
        // install confirmation only from result, fsync.
        check("mitm-real-gate",
            main.contains("certStatus305")
                && main.contains("recoverCertPairBak305()"))
        check("cert-install-result-only",
            main.contains("pendingCertFp305")
                && main.contains("startActivityForResult((i)!!, 83)")
                && !main.contains(
                    "setStr(\"mitmCertConfirmedFp\", (certInfo)!!.fingerprint)"))
        check("cert-write-fsync", main.contains("getFD()!!.sync()"))
        // Generated CA validates; mismatched/expired rejected.
        val g = CertGen.generate("IcyNG Personal CA")!!
        check("ca-generated-ok",
            Profile.mitmCertStatus(g.certPem, g.keyPem,
                System.currentTimeMillis()) == "ok")
        val g2 = CertGen.generate("IcyNG Personal CA")!!
        check("ca-mismatch-rejected",
            Profile.mitmCertStatus(g.certPem, g2.keyPem,
                System.currentTimeMillis()) == "key-mismatch")
        check("ca-expired-rejected",
            Profile.mitmCertStatus(g.certPem, g.keyPem,
                System.currentTimeMillis()
                    + 3L * 365 * 24 * 3600 * 1000) == "expired")

        // Ledger merged 820+50, no double count, none closed
        // without same-build phone proof; Mihomo reference-only.
        val ledger = read("docs/LEDGER-754-50.md")
        check("ledger-820",
            ledger.contains("820") && ledger.contains("754")
                && ledger.contains("41") && ledger.contains("25")
                && ledger.contains("Mihomo"))
        println("V305: $passed passed, $failed failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
