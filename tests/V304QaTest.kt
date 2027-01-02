package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** qa v3.04 guard tests: qa-fixed2+qa-fixed3 basis merged onto
 *  v3.04 without losing v3.04 P0 data/QR/theme work, plus the
 *  P0 defects found in v3.04 itself. */
object V304QaTest {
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
        // vc330 table 30: prev is written by the guarded
        // save-path put and by generation rotation
        // (BACKUP_KEYS[0] is dataEncPrev) in the caller's
        // editor/commit; still read-guarded and cleared.
        check("prev-slot-read-guarded-rotated-cleared",
            store.contains("BACKUP_KEYS + StoreData.PREV_KEY")
                && store.contains("contains(\"dataEncPrev\")")
                && store.contains("contains(\"proxyUserEnc\")")
                && store.contains(
                    "(ed295)!!.putString(\"dataEncPrev\", outgoing)")
                && store.contains(
                    "(ed)!!.putString(StoreData.BACKUP_KEYS[i], v)")
                && StoreData.BACKUP_KEYS[0] == StoreData.PREV_KEY
                && store.contains("remove(StoreData.PREV_KEY)"))
        check("empty-save-guard-wired",
            store.contains("emptySaveBlocked(loadBad295, d, unreadableBlob295)"))
        check("v304-degraded-generations-survive",
            store.contains("anyGenerationBlob()")
                && store.contains("rotateBackupGenerations")
                && store.contains("roundtripOk")
                && store.contains("degradedStatus")
                && store.contains("mirrorSetting304"))
        check("degraded-selection-readonly",
            store.contains("dataTxnDepth == 0) && isDegradedReadOnly()"))
        val qr = read("app/src/main/java/com/ali/icyng/QrScanActivity.kt")
        check("v304-qr-null-result-guard",
            qr.contains("onActivityResultInner")
                && qr.contains("`data`: Intent?"))
        // Password-only SOCKS emits auth (qa audit), never anonymous.
        val p = Profile()
        p.protocol = "socks"; p.address = "127.0.0.1"; p.port = 1080
        p.credential = ""; p.params!!["pass"] = "synthetic-pass"
        val cfg = XrayConfig.build(p, XrayConfig.Options())!!
        check("socks-password-only-auth-merged",
            cfg.contains("\"pass\":\"synthetic-pass\""))
        // P0: lone surrogate never makes unparseable JSON.
        val lone = MiniJson.stringify(
            mutableMapOf<String?, Any?>("x" to "\uD83C"))
        check("minijson-lone-surrogate-write-safe",
            MiniJson.parse(lone) != null && !(lone)!!.contains("\uD83C"))
        val flag = MiniJson.stringify(
            mutableMapOf<String?, Any?>("x" to "a\uD83C\uDDEE\uD83C\uDDF7"))
        check("minijson-flag-pair-write-safe",
            MiniJson.parse(flag) != null)
        // P0: wipe-blocked retry is not degraded-blocked.
        check("wipe-blocked-degraded-gate",
            StoreData.saveBlockedDegraded("wipe-blocked", null, false)
                && StoreData.saveBlockedDegraded("corrupt", null, false)
                && StoreData.saveBlockedDegraded(null, "restored-backup", false))
        check("degradedstatus-not-snapshotted",
            !StoreData.snapshotKeyAllowed("degradedStatus"))
        // Language mirror wired.
        val l10n = read("app/src/main/java/com/ali/icyng/L10n.kt")
        check("language-mirrored-committed",
            l10n.contains("icyng_backup") && l10n.contains(".commit()"))
        // Help scan text matches PattNG behaviour (en/fa).
        val en = read("app/src/main/res/values/strings.xml")
        val fa = read("app/src/main/res/values-fa/strings.xml")
        check("help-scan-manual-first-healthy",
            en.contains("first healthy endpoint wins")
                && en.contains("never scans automatically")
                && fa.contains("اولین اندپوینت سالم"))
        var markers = 0
        Files.walk(Paths.get("app/src/main/java")).forEach { f ->
            if (f.toString().endsWith(".kt")) {
                val s = String(Files.readAllBytes(f), Charsets.UTF_8)
                if (s.contains("<<<<<<<") || s.contains(">>>>>>>")) markers++
            }
        }
        check("no-merge-markers", markers == 0)
        println("V304QaTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
