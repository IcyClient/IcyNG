package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** v2.97 QA: F2/F10 present, F7/F8/F12 fixes. */
object V297QaTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)

    @JvmStatic fun main(a: Array<String?>?) {
        val main = read("app/src/main/java/com/ali/icyng/MainActivity.kt")
        // F2 (v3.03 audit): absent section never wipes;
        // carried-but-empty section clears via
        // StoreData.applyBackupSections.
        val sd = read("app/src/main/java/com/ali/icyng/StoreData.kt")
        check("f2-empty-restore-guard",
            main.contains("applyBackupSections")
                && sd.contains("incoming.hasRules")
                && sd.contains("incoming.hasPerApp")
                && sd.contains("incoming.hasFree"))
        // F10: shared link scrubbed of scan_fresh marker.
        check("f10-share-scrub-scan-fresh",
            main.contains("scrubScanFreshFromLink"))
        // F7: clipboard fallback clears pending envelope.
        val fb = main.indexOf("clipboard fallback must not leak")
        check("f7-pending-env-cleared", fb >= 0
            && main.substring(fb, minOf(main.length, fb + 400))
                .contains("pendingBackupEnv = null"))
        // F12: import rotates outgoing healthy blob to prev/backup slots.
        val store = read("app/src/main/java/com/ali/icyng/Store.kt")
        val imp = store.indexOf("fun importBackupAtomic")
        val seg = if (imp >= 0) store.substring(imp,
            minOf(store.length, imp + 12000)) else ""
        // vc330 table 30: rotation alone places the outgoing
        // blob at generation 1 (BACKUP_KEYS[0] = dataEncPrev)
        // and shifts older generations down; the old explicit
        // dataEncBackup put overwrote the shifted distinct
        // generation with a copy, so it must stay absent.
        // Reaudit 8: rotateBackupGenerations now also takes
        // the outgoing generation stamp and shifts per-slot
        // stamps WITH their blobs (dataGenPrev/dataGenBackup/
        // ... via stampKeys), so no older generation can
        // look as fresh as the newest on recovery.
        val rot = store.indexOf("private fun rotateBackupGenerations")
        val rotSeg = if (rot >= 0) store.substring(rot,
            minOf(store.length, rot + 3000)) else ""
        check("f12-import-rotates-prev",
            seg.contains("rotateBackupGenerations(ed, prevEnc295,")
                && seg.contains("outJson,")
                && seg.contains("slotGen(\"dataGenEnc\")")
                && seg.contains("outgoingEnc")
                && rotSeg.contains(
                    "StoreData.rotatedGenerations(current, prevEnc)")
                && rotSeg.contains("\"dataGenPrev\"")
                && rotSeg.contains("\"dataGenBackup\"")
                && rotSeg.contains("\"dataGenBackup2\"")
                && rotSeg.contains("\"dataGenBackup3\"")
                && rotSeg.contains(
                    "putLong(stampKeys[i], newStamps[i])")
                && !seg.contains(
                    "putString(\"dataEncBackup\", prevEnc295)")
                && StoreData.BACKUP_KEYS.toList() == listOf(
                    "dataEncPrev", "dataEncBackup",
                    "dataEncBackup2", "dataEncBackup3"))
        // F8: present-but-empty panel headers clear stale values,
        // absent headers keep prior (existing guard tests).
        val sub = Subscription()
        sub.title = "Old Title"; sub.updateIntervalHours = 48
        sub.quotaPeriod = "monthly"
        val h = HashMap<String?, String?>()
        h["profile-title"] = ""; h["profile-update-interval"] = "0"
        h["quota-period"] = ""
        sub.applyHeaders(h)
        check("f8-empty-title-clears", sub.title!!.isEmpty())
        check("f8-zero-interval-clears", sub.updateIntervalHours == -1L)
        check("f8-empty-quota-clears", sub.quotaPeriod!!.isEmpty())
        sub.title = "Keep"; sub.updateIntervalHours = 12
        sub.applyHeaders(HashMap<String?, String?>())
        check("f8-absent-keeps-prior",
            sub.title == "Keep" && sub.updateIntervalHours == 12L)
        sub.uploadBytes = 5; sub.totalBytes = 9; sub.quotaPeriod = "m"
        sub.deviceLimit = 3
        sub.applyHeaders(HashMap<String?, String?>(), true)
        check("f8-authoritative-clears-stale",
            sub.title!!.isEmpty() && sub.updateIntervalHours == -1L
                && sub.uploadBytes == -1L && sub.totalBytes == -1L
                && sub.quotaPeriod!!.isEmpty() && sub.deviceLimit == -1)
        println("RESULT passed=$passed failed=$failed")
        if (failed > 0) System.exit(1)
    }
}
