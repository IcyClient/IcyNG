package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** v3.04 above v3.03: P0 degraded read-only save (ali pc
 *  2be12813) — adding a config while the primary blob is
 *  unreadable/degraded must not overwrite it; backup/corrupt
 *  rotation generations; selected id only with a successful
 *  commit; encode-decode roundtrip before save; explicit
 *  degraded status. Synthetic data only. */
object V304DataTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)
    private fun vless(host: String, name: String): Profile =
        Profile.parse("vless://11111111-2222-3333-4444-555555555555@"
            + host + ":443?security=tls&sni=" + host + "#" + name)!!

    @JvmStatic fun main(a: Array<String?>?) {
        // Version bump itself is outside this chunk's file scope;
        // accept v3.03 (pre-bump) or v3.04 (post-bump).
        val gradle = read("app/build.gradle")
        check("version-at-least-303",
            gradle.contains("versionCode 33000")
                || gradle.contains("versionCode 33000"))

        // --- P0: degraded routine save is read-only ---
        // Adding a config (non-empty next view) does not matter:
        // the gate has no content exception.
        check("block-decrypt-failed",
            StoreData.saveBlockedDegraded("decrypt-failed", null, false))
        check("block-corrupt",
            StoreData.saveBlockedDegraded("corrupt", null, false))
        check("block-restored-backup",
            StoreData.saveBlockedDegraded("restored-backup", null, false))
        check("block-degraded-readonly",
            StoreData.saveBlockedDegraded("degraded-readonly", null, false))
        check("block-wipe-blocked",
            StoreData.saveBlockedDegraded("wipe-blocked", null, false))
        check("block-cached-degraded",
            StoreData.saveBlockedDegraded("keystore", "restored-backup", false))
        // Fresh instance that never loaded reports "keystore"
        // from mere key presence; the primary probe still blocks.
        check("block-primary-probe-fresh-instance",
            StoreData.saveBlockedDegraded("keystore", null, true))
        check("block-primary-probe-unknown",
            StoreData.saveBlockedDegraded("unknown", null, true))
        check("allow-healthy-keystore",
            !StoreData.saveBlockedDegraded("keystore", "keystore", false))
        check("allow-plaintext-healthy",
            !StoreData.saveBlockedDegraded("plaintext-fallback", null, false))
        check("allow-legacy-pending",
            !StoreData.saveBlockedDegraded("legacy-pending", null, false))
        check("allow-first-run",
            !StoreData.saveBlockedDegraded("unknown", null, false))

        // Explicit degraded status contract.
        check("readonly-statuses",
            StoreData.isReadOnlyDegradedStatus("decrypt-failed")
                && StoreData.isReadOnlyDegradedStatus("corrupt")
                && StoreData.isReadOnlyDegradedStatus("restored-backup")
                && StoreData.isReadOnlyDegradedStatus("degraded-readonly")
                && !StoreData.isReadOnlyDegradedStatus("keystore")
                && !StoreData.isReadOnlyDegradedStatus("plaintext-fallback")
                && !StoreData.isReadOnlyDegradedStatus(null))
        check("degraded-not-exportable",
            StoreData.isDegradedStatus("degraded-readonly")
                && !StoreData.isExportableStatus("degraded-readonly")
                && !StoreData.isExportableStatus("roundtrip-failed"))

        // --- Backup/corrupt rotation generations ---
        check("generation-keys-historic-gen1",
            StoreData.BACKUP_KEYS.contentEquals(arrayOf(
                "dataEncPrev", "dataEncBackup", "dataEncBackup2", "dataEncBackup3"))
                && StoreData.CORRUPT_KEYS.contentEquals(arrayOf(
                    "dataEncCorrupt", "dataEncCorrupt2", "dataEncCorrupt3"))
                && StoreData.PLAIN_CORRUPT_KEYS.contentEquals(arrayOf(
                    "dataPlainCorrupt", "dataPlainCorrupt2",
                    "dataPlainCorrupt3")))
        check("rotate-shift",
            StoreData.rotatedGenerations(
                listOf("g1", "g2", "g3"), "prev")
                == listOf("prev", "g1", "g2", "g3"))
        check("rotate-into-empty",
            StoreData.rotatedGenerations(
                listOf(null, null, null), "prev")
                == listOf("prev", null, null, null))
        check("rotate-dedupe-present",
            StoreData.rotatedGenerations(
                listOf("g1", "prev", "g3"), "prev")
                == listOf("g1", "prev", "g3", null))
        check("rotate-null-prev-noop",
            StoreData.rotatedGenerations(listOf("g1", null, null), null)
                == listOf("g1", null, null, null))
        check("rotate-empty-prev-noop",
            StoreData.rotatedGenerations(listOf("g1", null, null), "")
                == listOf("g1", null, null, null))
        check("rotate-normalizes-size",
            StoreData.rotatedGenerations(listOf("only"), "prev")
                == listOf("prev", "only", null, null)
                && StoreData.rotatedGenerations(null, "prev")
                    == listOf("prev", null, null, null))
        // Repeated blocked saves preserve the same corrupt blob
        // once; a distinct corrupt blob shifts, never overwrites.
        val c1 = StoreData.rotatedGenerations(
            listOf(null, null, null), "corruptA")
        val c2 = StoreData.rotatedGenerations(c1, "corruptA")
        val c3 = StoreData.rotatedGenerations(c2, "corruptB")
        check("corrupt-generations-preserve-distinct",
            c1 == c2 && c3 == listOf("corruptB", "corruptA", null, null))

        // --- Encode-decode roundtrip before save ---
        val d = StoreData.Data()
        val p1 = vless("one.example.com", "one")
        val p2 = vless("two.example.com", "two")
        d.profiles!!.add(p1); d.profiles!!.add(p2)
        d.freeProfiles!!.add(vless("free.example.com", "free"))
        d.subscriptions!!.add(Subscription("https://sub.example.com/link"))
        val rule = Routing.Rule("mine", Routing.ACTION_DIRECT)
        rule.domains!!.add("domain:example.org")
        d.rules!!.add(rule)
        d.perApp!!.mode = Routing.PER_APP_DISALLOW
        d.perApp!!.packages!!.add("com.example.app")
        d.selectedId = p2.id
        d.settings!!["theme"] = "s:dark"
        check("roundtrip-ok", StoreData.roundtripOk(d, StoreData.encode(d)))
        check("roundtrip-empty-ok",
            StoreData.roundtripOk(StoreData.Data(),
                StoreData.encode(StoreData.Data())))
        // Non-allowlisted settings are dropped by encode by
        // design; that alone must not refuse the save.
        val dSettings = StoreData.Data()
        dSettings.settings!!["proxyPass"] = "s:synthetic"
        check("roundtrip-settings-allowlist",
            StoreData.roundtripOk(dSettings, StoreData.encode(dSettings)))
        // Duplicate ids would silently drop one on restart.
        val dDup = StoreData.Data()
        dDup.profiles!!.add(vless("dup.example.com", "a"))
        dDup.profiles!!.add(vless("dup.example.com", "b"))
        check("roundtrip-duplicate-refused",
            !StoreData.roundtripOk(dDup, StoreData.encode(dDup))
                && StoreData.roundtripMismatch(dDup, StoreData.encode(dDup))
                    .isNotEmpty())
        // Null entries would silently vanish on restart.
        val dNull = StoreData.Data()
        dNull.profiles!!.add(p1); dNull.profiles!!.add(null)
        check("roundtrip-null-entry-refused",
            !StoreData.roundtripOk(dNull, StoreData.encode(dNull)))
        // JSON of a different view (lost profile / moved
        // selection) is not this save's roundtrip.
        val dOther = StoreData.Data()
        dOther.profiles!!.add(p1)
        check("roundtrip-lost-profile-refused",
            StoreData.roundtripMismatch(d, StoreData.encode(dOther))
                == "profiles")
        val dSel = StoreData.Data()
        dSel.profiles!!.add(p1); dSel.profiles!!.add(p2)
        dSel.selectedId = p1.id
        check("roundtrip-selected-mismatch",
            !StoreData.roundtripOk(dSel, StoreData.encode(d)))
        check("roundtrip-corrupt-json",
            StoreData.roundtripMismatch(d, "not json") == "corrupt")
        check("roundtrip-future-json",
            StoreData.roundtripMismatch(d, "{\"version\":99}")
                == "future-version")
        check("roundtrip-null",
            !StoreData.roundtripOk(null, StoreData.encode(d))
                && !StoreData.roundtripOk(d, null))

        // --- Store wiring (source-level, Android class) ---
        val store = read("app/src/main/java/com/ali/icyng/Store.kt")
        check("store-probes-primary",
            store.contains("primaryDegradedStatus()")
                && store.contains("saveBlockedDegraded(encryptionStatus"))
        // The degraded block returns before any primary write:
        // its first occurrence precedes the dataEnc put.
        // Scoped to saveDataLocked: migratePlainOnOpen writes
        // dataEnc earlier in the file (healthy legacy plain ->
        // encrypted, only when no dataEnc exists yet).
        check("store-block-before-primary-write",
            store.indexOf("saveBlockedDegraded(encryptionStatus")
                in store.indexOf("fun saveDataLocked") until
                    store.indexOf("putString(\"dataEnc\", enc)",
                        store.indexOf("saveBlockedDegraded(encryptionStatus")))
        check("store-degraded-status-kept",
            store.contains("isReadOnlyDegradedStatus(encryptionStatus)")
                && store.contains("\"degraded-readonly\"")
                && store.contains("open fun isDegradedReadOnly()"))
        check("store-roundtrip-before-save-and-import",
            store.split("roundtripOk(d, json)").size - 1 >= 2
                && store.contains("\"roundtrip-failed\""))
        check("store-backup-generations",
            store.contains("rotateBackupGenerations(ed295")
                && store.contains("rotateBackupGenerations(ed, prevEnc")
                && store.contains("clearBackupGenerations(ed295)")
                && store.contains("for (key in StoreData.BACKUP_KEYS)"))
        check("store-corrupt-generations",
            store.contains("preserveCorruptGenerations(StoreData.CORRUPT_KEYS")
                && store.contains("PLAIN_CORRUPT_KEYS"))
        check("store-generation-orphan-guard",
            store.contains("anyGenerationBlob()"))
        // Selected id: deferred in transaction, same commit as
        // the blob, standalone commit, never apply().
        check("store-selected-deferred",
            store.contains("pendingSelectedId")
                && store.contains("hasPendingSelected")
                && store.contains("dataTxnDepth"))
        check("store-selected-same-commit",
            store.contains("putString(\"selected\", pendingSelectedId)")
                && store.contains("pendingSelectedCommitted = true"))
        check("store-selected-commit-only",
            store.contains("open fun setSelectedId(id: String?): Boolean")
                && store.contains("commitSelectedId(id)")
                && !store.contains(
                    "putString(\"selected\", id))!!.apply()"))
        check("store-import-explicit-recovery-only",
            store.contains("explicit user-confirmed restore is the one path"))
        check("store-remap-not-from-degraded",
            store.contains("Never remap selection/favorites from a degraded"))

        // Emoji flag raw surrogate pair must parse (42b869cb).
        check("minijson-emoji-flag",
            (MiniJson.parse("{\"name\":\"\\uD83C\\uDDEE\\uD83C\\uDDF7 x\"}") as Map<*, *>)["name"] != null
                && (MiniJson.parse("{\"name\":\"\uD83C\uDDEE\uD83C\uDDF7 x\"}") as Map<*, *>)["name"] != null)
        check("degraded-persistent",
            store.contains("persistDegraded304")
                && store.contains("\"degradedStatus\"")
                && store.contains("mirrorSetting304"))
        println("V304Data: $passed passed, $failed failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
