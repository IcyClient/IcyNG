package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** Plaintext primary removal (owner decision, on qa-fixed
 *  vc30700): dataPlainBackup is never built and dataPlain
 *  primary is never written again. Without a Keystore no
 *  readable blob is stored; the store fails closed and stays
 *  degraded/read-only with encrypted recovery (dataEncPrev /
 *  backup generations). A legacy dataPlain left by an older
 *  build is migrated to dataEnc and removed in one commit,
 *  or served read-only ("plaintext-legacy") — never deleted
 *  sight-unseen and never overwritten by a routine save.
 *  EngineSocksGateway + V241 scan-cancel fix are integrated
 *  on the same basis. Synthetic data only. */
object V307PlainTest {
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
        val storeData = read("app/src/main/java/com/ali/icyng/StoreData.kt")
        val main = read("app/src/main/java/com/ali/icyng/MainActivity.kt")

        // No readable primary/backup is ever written again.
        check("no-dataplain-write", !store.contains("putString(\"dataPlain"))
        // Old readable dataPlainBackup is never built/written;
        // the only references are its encrypted migration and
        // delete-all scrub (qa ali pc, final870).
        check("no-dataplainbackup-write-migration-only",
            !store.contains("putString(\"dataPlainBackup\"")
                && store.contains(
                    "arrayOf(\"dataPlainBackup\", \"dataPlainBackupLegacyEnc\")")
                && !storeData.contains("dataPlainBackup")
                && !main.contains("dataPlainBackup"))
        check("no-plaintext-fallback-produced",
            !store.contains("\"plaintext-fallback\""))
        check("no-plain-corrupt-write",
            !store.contains("putString(\"dataPlainCorrupt\"")
                && !store.contains("PLAIN_CORRUPT_KEYS,"))

        // Legacy plain: degraded + read-only + save-blocked,
        // rescue-exportable but never a clean export.
        check("plaintext-legacy-degraded-readonly",
            StoreData.isDegradedStatus("plaintext-legacy")
                && StoreData.isReadOnlyDegradedStatus("plaintext-legacy"))
        check("plaintext-legacy-save-blocked",
            StoreData.saveBlockedDegraded("plaintext-legacy", null, false)
                && StoreData.saveBlockedDegraded("keystore", "plaintext-legacy", false)
                && StoreData.backgroundSaveBlocked("plaintext-legacy", true))
        check("plaintext-legacy-not-clean-export",
            !StoreData.isExportableStatus("plaintext-legacy")
                && StoreData.exportAllowed("plaintext-legacy", 0))
        check("healthy-keystore-still-allowed",
            !StoreData.saveBlockedDegraded("keystore", "keystore", false)
                && !StoreData.isDegradedStatus("keystore"))

        // Migration + encrypted preservation paths exist.
        check("legacy-plain-migrates-encrypted",
            store.contains("encrypt(plainMig)")
                && store.contains("remove(\"dataPlain\")"))
        check("plain-preservation-encrypted-only",
            store.contains("preservePlainEncryptedInto")
                && store.contains("preservePlainCorruptEncrypted")
                && store.contains("encrypt(plain)"))
        check("keystore-failure-fail-closed",
            store.split("\"keystore-error\"").size - 1 >= 3)
        check("encrypted-recovery-kept",
            store.contains("dataEncPrev")
                && store.contains("loadBackupData()")
                && store.contains("recoverHealthyCopy305"))
        check("ui-plaintext-legacy-honest",
            main.contains("\"plaintext-legacy\""))

        // Integrated on this basis: gateway + V241 fix keepers.
        check("engine-socks-gateway-integrated",
            Files.exists(Paths.get(
                "app/src/main/java/com/ali/icyng/EngineSocksGateway.kt"))
                && Files.exists(Paths.get("tests/EngineSocksGatewayTest.kt")))
        val v241 = read("tests/V241Test.kt")
        check("v241-cancel-keepers-integrated",
            v241.contains("holder-attach-after-close")
                && v241.contains("socks-connect-cancel-immediate"))

        println("V307PlainTest: $passed PASS / $failed FAIL")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
