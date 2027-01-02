package com.ali.icyng

import java.io.File

/** Encrypted-only backup: no readable backup copy is
 *  created; the legacy plaintext-backup key is deleted
 *  on open and recovery uses encrypted generations
 *  (dataEncPrev) only. */
object EncryptedOnlyGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        var passed = 0; var failed = 0
        fun check(name: String, cond: Boolean) {
            if (cond) passed++ else { failed++
                println("FAIL: " + name) }
        }
        val legacy = "data" + "PlainBackup"
        val store = File("app/src/main/java/com/ali/" +
            "icyng/Store.kt").readText()
        val data = File("app/src/main/java/com/ali/" +
            "icyng/StoreData.kt").readText()
        check("no plain-backup constant",
            !store.contains("PLAIN_BACKUP") &&
            !data.contains("PLAIN_BACKUP"))
        // vc330 table 4: the only plainBackup helper left is
        // the removal gate -- the legacy readable backup is
        // deleted only after a verified encrypted copy whose
        // decryption equals it. No other plainBackup helper
        // (writer/reader) may exist, and the gate itself must
        // refuse missing/mismatched preservation.
        check("no plain-backup helpers",
            !store.replace("plainBackupRemovalAllowed", "")
                .contains("plainBackup") &&
            !data.replace("plainBackupRemovalAllowed", "")
                .contains("plainBackup") &&
            store.contains("plainBackupRemovalAllowed(") &&
            StoreData.plainBackupRemovalAllowed("blob", "blob") &&
            !StoreData.plainBackupRemovalAllowed("blob", "other") &&
            !StoreData.plainBackupRemovalAllowed("blob", null) &&
            !StoreData.plainBackupRemovalAllowed(null, null))
        check("never writes legacy key",
            !store.contains("putString(\"" + legacy))
        check("legacy key deleted on open",
            store.contains("remove(\"" + legacy))
        check("never writes readable primary",
            !store.contains("putString(\"dataPlain\""))
        check("legacy plain migrates on open",
            store.contains("migratePlainOnOpen") &&
            store.contains("remove(\"dataPlain\")"))
        check("migration only after encrypt succeeds",
            store.indexOf("encrypt(plain)") in
                0 until store.indexOf("remove(\"dataPlain\")",
                    store.indexOf("migratePlainOnOpen")))
        check("encrypted prev key kept",
            StoreData.PREV_KEY == "dataEncPrev")
        check("prev in recovery generations",
            data.contains("BACKUP_KEYS") &&
            store.contains("PREV_KEY"))
        println("EncryptedOnlyGuardTest passed=" + passed +
            " failed=" + failed)
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
