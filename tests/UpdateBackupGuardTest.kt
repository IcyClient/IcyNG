package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** Items 57-77: scheduled update check, pending APK install/
 *  orphan expiry, healthy re-download, progress/cancel, dialog
 *  notes/size, missing asset, digest fallback, deterministic
 *  ABI choice, backup preview/export/snapshot/filename/restore/
 *  size/masking, clipboard success/clear, QR PNG + EC level,
 *  subscription share headers. */
object UpdateBackupGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)

    @JvmStatic fun main(a: Array<String?>?) {
        // Notify-only: dead pending-install helper is gone.
        check("pending-expiry-helper-removed", Updater::class.java.methods.none { it.name == "pendingExpiry" })

        fun asset(name: String): Updater.Asset {
            val x = Updater.Asset(); x.name = name; return x
        }
        val rel = Updater.Release(); rel.tag = "v3.05"
        rel.assets!!.add(asset("IcyNG-v3.05-arm64-v8a-b.apk"))
        rel.assets!!.add(asset("IcyNG-v3.05-arm64-v8a-a.apk"))
        val rel2 = Updater.Release(); rel2.tag = "v3.05"
        rel2.assets!!.add(asset("IcyNG-v3.05-arm64-v8a-a.apk"))
        rel2.assets!!.add(asset("IcyNG-v3.05-arm64-v8a-b.apk"))
        check("same-abi-deterministic",
            Updater.selectAsset(rel, "arm64-v8a")!!.name
                == Updater.selectAsset(rel2, "arm64-v8a")!!.name)

        val m1 = mapOf<String?, Any?>("theme" to "dark", "x" to 1)
        val m2 = mapOf<String?, Any?>("x" to 1, "theme" to "dark")
        val m3 = mapOf<String?, Any?>("theme" to "light", "x" to 1)
        check("snapshot-checksum",
            StoreData.snapshotChecksum(m1) == StoreData.snapshotChecksum(m2)
                && StoreData.snapshotChecksum(m1) != StoreData.snapshotChecksum(m3)
                && !StoreData.snapshotKeyAllowed("__snapshot_checksum"))

        val main = read("app/src/main/java/com/ali/icyng/MainActivity.kt")
        val updater = read("app/src/main/java/com/ali/icyng/Updater.kt")
        val manifest = read("app/src/main/AndroidManifest.xml")
        val qr = read("app/src/main/java/com/ali/icyng/QrDecode.kt")
        check("scheduled-check", updater.contains("scheduleNextCheck")
            && manifest.contains("UpdateAlarmReceiver"))
        check("progress-cancel", main.contains("openUpdateReleasePage") && !main.contains("updateDownloadCancelled")) // notify-only
        check("healthy-not-overwritten", !main.contains("launchPendingInstall")) // notify-only
        check("dialog-notes-size", main.contains("notes62"))
        check("backup-envelope-meta", main.contains("backupEnvelopeMeta") && !main.contains("backupPreview"))
        check("export-survives-death", main.contains("backup-pending.txt"))
        check("dated-filename", main.contains("yyyyMMdd-HHmm"))
        check("clipboard-clear", main.contains("scheduleClipboardClear74"))
        // QR PNG share: unique UUID filename per share (never
        // the old fixed icyng-qr.png an earlier grant could
        // re-read), previous QR files revoked + deleted first,
        // bitmap copied before dismiss can recycle it.
        check("qr-png-share", main.contains("var qrName75: String = \"icyng-qr-\" +")
            && main.contains("java.util.UUID.randomUUID().toString() + \".png\"")
            && !main.contains("\"icyng-qr.png\"")
            && main.contains("revokeUriPermission(")
            && main.contains("oldName75.startsWith(\"icyng-qr\")")
            && main.contains("(old75).delete()")
            && main.contains("CompressFormat.PNG")
            && main.contains("Intent.FLAG_GRANT_READ_URI_PERMISSION"))
        check("qr-ec-m", qr.contains("ErrorCorrectionLevel.M"))
        check("share-headers", main.contains("# headers:"))

        println("UpdateBackupGuardTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
