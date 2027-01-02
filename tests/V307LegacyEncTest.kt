package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** Legacy readable copies migrate encrypted (owner/main
 *  decision, on no-plaintext vc30700): profilesLegacyPreserved,
 *  subUrlLegacyPreserved and legacy plaintext secrets are
 *  migrated to their encrypted keys and the plaintext is
 *  removed only in the same commit, after encryption
 *  succeeds. Nothing is lost: on failure/conflict the
 *  readable copy stays untouched (read-only) and no new
 *  readable copy is ever written. Synthetic data only. */
object V307LegacyEncTest {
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

        // No readable legacy copy is ever written again.
        check("no-legacy-preserved-plain-write",
            !store.contains("putString(\"profilesLegacyPreserved\",")
                && !store.contains("putString(\"subUrlLegacyPreserved\","))
        check("no-secret-plain-rewrite",
            !store.contains("putString(k, plain)"))
        check("no-dataplain-write-kept",
            !store.contains("putString(\"dataPlain")
                && store.contains(
                    "arrayOf(\"dataPlainBackup\", \"dataPlainBackupLegacyEnc\")"))

        // Encrypted targets exist for all three paths.
        check("legacy-preserved-enc-keys",
            store.contains("profilesLegacyPreservedEnc")
                && store.contains("subUrlLegacyPreservedEnc"))
        check("secret-enc-keys",
            store.contains("arrayOf(\"proxyUser\", \"proxyUserEnc\")")
                && store.contains("arrayOf(\"proxyPass\", \"proxyPassEnc\")"))

        // Same-commit encrypt-then-remove, fail-closed.
        check("preserve-legacy-encrypted-only",
            store.contains("private fun preserveLegacyInto(")
                && store.contains("): Boolean")
                && store.contains("preserveLegacyValueInto"))
        check("encrypt-then-remove-same-editor",
            store.contains("(ed)!!.putString(encKey, encrypt(value))")
                && store.contains("(ed)!!.remove(plainKey)"))
        check("existing-enc-never-overwritten",
            store.contains("existingPlain")
                && store.contains("decrypt(existingEnc)"))
        check("standalone-migration-retried",
            store.contains("migrateLegacyPlaintextEncrypted()")
                && store.contains("arrayOf(\"profilesLegacyPreserved\",")
                && store.contains("arrayOf(\"subUrlLegacyPreserved\","))

        // Every path that removes legacy keys preserves first
        // and aborts untouched on failure.
        check("save-aborts-on-preserve-failure",
            store.contains("if (!preserveLegacyInto(ed295))"))
        check("import-aborts-on-preserve-failure",
            store.contains("if (!preserveLegacyInto(ed))"))
        check("migrate-cleanup-gated-on-preserve",
            store.contains("if (!preserveLegacyInto(delEd)) return false"))
        check("recovery-preserves-legacy-first",
            store.split("preserveLegacyInto(ed)").size - 1 >= 2)

        // Key-loss guard covers the new encrypted keys, and
        // the snapshot filter can never copy them readable.
        check("key-guard-covers-legacy-enc",
            store.contains("contains(\"profilesLegacyPreservedEnc\")")
                && store.contains("contains(\"subUrlLegacyPreservedEnc\")"))
        check("snapshot-excludes-legacy-enc",
            !StoreData.snapshotKeyAllowed("profilesLegacyPreservedEnc")
                && !StoreData.snapshotKeyAllowed("subUrlLegacyPreservedEnc")
                && !StoreData.snapshotKeyAllowed("profilesLegacyPreserved")
                && !StoreData.snapshotKeyAllowed("subUrlLegacyPreserved")
                && !StoreData.snapshotKeyAllowed("proxyUser")
                && !StoreData.snapshotKeyAllowed("proxyPass")
                && !StoreData.snapshotKeyAllowed("proxyPassEnc"))
        check("backup-excludes-legacy-and-secrets",
            !StoreData.backupSettingAllowed("profilesLegacyPreservedEnc")
                && !StoreData.backupSettingAllowed("subUrlLegacyPreservedEnc")
                && !StoreData.backupSettingAllowed("proxyPass"))

        // Secret read migration: encrypted copy + plaintext
        // removal in one commit; failure keeps the only copy.
        check("secret-migration-one-commit",
            store.contains("putString((k + \"Enc\"), enc)")
                && store.contains("Migration failure must not destroy"))

        println("V307LegacyEncTest: $passed PASS / $failed FAIL")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
