package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** Audit v3.02 data-section fixes (slice A, v3.03). */
object V303DataTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)

    private fun prof(name: String): Profile {
        val p = Profile()
        p.protocol = "vless"; p.address = "example.com"; p.port = 443
        p.credential = "00000000-0000-4000-8000-000000000001"
        p.name = name; p.refreshId(); return p
    }

    @JvmStatic fun main(a: Array<String?>?) {
        // 1. Legacy migration partial: cleanup only when the
        // surviving copy holds everything, no dropped records.
        val full = StoreData.Data(); full.profiles!!.add(prof("a"))
        val partial = StoreData.Data(); partial.droppedRecords = 1
        check("legacy-cleanup-blocked-dropped",
            !StoreData.legacyCleanupSafe(full, partial)
                && !StoreData.legacyCleanupSafe(partial, full))
        val richer = StoreData.Data()
        richer.profiles!!.add(prof("a")); richer.profiles!!.add(prof("b"))
        check("legacy-cleanup-blocked-richer-original",
            !StoreData.legacyCleanupSafe(full, richer)
                && StoreData.legacyCleanupSafe(richer, full))
        val wrongShape = StoreData.migrateLegacy("{\"x\":1}", "", "")
        check("legacy-wrong-shape-counted", wrongShape!!.droppedRecords > 0)
        val store = read("app/src/main/java/com/ali/icyng/Store.kt")
        check("legacy-original-preserved-wiring",
            store.contains("legacyCleanupSafe(d, legacyKeep)")
                && store.contains("migratedDropped"))

        // 2. Delete-all configs with sub/rule/free remaining.
        val before = StoreData.Data(); before.profiles!!.add(prof("a"))
        val after = StoreData.Data()
        after.subscriptions!!.add(Subscription("https://example.com/sub"))
        check("profiles-deleted-all-detected",
            StoreData.profilesDeletedAll(before, after, false)
                && !StoreData.profilesDeletedAll(before, after, true)
                && !StoreData.profilesDeletedAll(after, after, false))
        check("profiles-deleted-all-rotation-wiring",
            store.contains("profilesDeletedAll(outgoingData, d,")
                && store.contains("rotatedSlotsNeedScrub(existingData, d")) // generation scrub wiring

        // 3. Settings snapshot: dead/consent/state keys excluded,
        // content-aware replace/restore (not count-only).
        check("snapshot-dead-consent-state-excluded",
            !StoreData.snapshotKeyAllowed("icon")
                && !StoreData.snapshotKeyAllowed("dnsPool")
                && !StoreData.snapshotKeyAllowed("allowInsecureProfile:x")
                && !StoreData.snapshotKeyAllowed("mitmCertConfirmedFp")
                && !StoreData.snapshotKeyAllowed("wasConnected")
                && !StoreData.snapshotKeyAllowed("renewalNotify1")
                && !StoreData.snapshotKeyAllowed("pendingApkSha")
                && StoreData.snapshotKeyAllowed("theme")
                && StoreData.snapshotKeyAllowed("selected"))
        fun settings(vararg ks: String): Map<String?, Any?> =
            ks.associateWith { "v" }
        val bak = settings("theme", "language", "appearance",
            "fontFamily", "fontSize", "logLevel")
        val changed = settings("theme", "language", "appearance",
            "fontFamily", "fontSize", "logLevel")
        val lostKey = settings("theme", "language", "appearance",
            "fontFamily", "fontSize", "otherKey")
        // qa v3.02: identical eligible content never rewrites
        // the snapshot; a lost key with a replacement key is
        // a partial reset and must not overwrite it either.
        check("snapshot-replace-content-aware",
            !StoreData.snapshotShouldReplace(changed, bak)
                && !StoreData.snapshotShouldReplace(lostKey, bak))
        check("snapshot-restore-content-aware",
            StoreData.shouldRestoreSettings(lostKey, bak)
                && !StoreData.shouldRestoreSettings(changed, bak))
        val ctor = store.substring(store.indexOf("constructor(c: Context?)"),
            store.indexOf("private fun resetDeletedPrefs"))
        check("snapshot-after-reset-migrate-remap",
            ctor.indexOf("resetDeletedPrefs()") <
                ctor.indexOf("restoreSettingsIfWiped()")
                && ctor.lastIndexOf("snapshotSettings()") >
                ctor.indexOf("remapLegacyProfileIds()"))

        // 4. No async apply() left in Store; snapshot refreshes
        // after import/applySettings/setters, synchronously.
        check("store-no-async-apply",
            !store.contains(")!!.apply()"))
        check("snapshot-refresh-after-import",
            store.split("snapshotSettings(true)").size - 1 >= 2
                && store.contains("refreshSettingsSnapshot()"))

        // 5. Secret migration failure keeps legacy plaintext.
        check("secret-failure-keeps-plaintext",
            !store.contains("remove(k))!!.apply()")
                && store.contains("Migration failure must not destroy"))

        // 6. Selected-id side effect rolls back in updateData
        // and import.
        check("selected-rollback-wiring",
            store.contains("restoreSelected(selectedBefore)")
                && store.contains("restoreSelected(selectedBeforeImport)"))

        // 7. Degraded recovery: rescue export + heal + save guard.
        check("rescue-export-status",
            StoreData.isRescueExportableStatus("restored-backup", before)
                && StoreData.isRescueExportableStatus("recovered-prev", before)
                && !StoreData.isRescueExportableStatus(
                    "decrypt-failed", before)
                && !StoreData.isRescueExportableStatus(
                    "restored-backup", StoreData.Data())
                && !StoreData.isExportableStatus("restored-backup"))
        check("degraded-heal-and-guard-wiring",
            store.contains("healRecovered(bak295)")
                && store.contains("healRecovered(prevData)")
                && store.contains("isDegradedStatus(encryptionStatus)")
                && store.contains("rescueExportSnapshot"))
        // Corrupt-plain / orphan-snapshot branches reachable
        // (merged tree had them nested after a return).
        check("recovery-branches-reachable",
            store.contains("return (recPlain)!!.copy()\n                    }\n                    if (!(d)!!.futureVersion")
                && store.contains("return (recoveredAbsent)!!.copy()\n            }\n            var orphan302"))

        // 8. Backup export: atomic snapshot API + over-cap fails.
        val big = StoreData.Data()
        for (i in 0..StoreData.MAX_PROFILES) big.profiles!!.add(prof("p$i"))
        check("overcap-counted", StoreData.overCapCount(big) == 1)
        var encodeThrew = false
        try { StoreData.encodeChecked(big) }
        catch (e: IllegalStateException) { encodeThrew = true }
        check("encode-checked-refuses-overcap", encodeThrew)
        var backupThrew = false
        try {
            Backup.encrypt("long-enough-password",
                StoreData.encode(big)!!.replace(
                    "\"profiles\":[", "\"profiles\":[{\"link\":\"x\"},"))
        } catch (e: IllegalArgumentException) { backupThrew = true }
        check("backup-encrypt-refuses-overcap-payload", backupThrew)
        check("export-atomic-snapshot-wiring",
            store.contains("fun backupExportSnapshot()")
                && store.contains("overCapCount(d) > 0"))

        // 9. Subscription field truncation disclosed / refused.
        val subJson = "{\"version\":2,\"profiles\":[],\"subscriptions\":[{" +
            "\"url\":\"https://example.com/s\",\"userAgent\":\"" +
            "u".repeat(300) + "\",\"filterInclude\":\"" +
            "f".repeat(600) + "\"}],\"rules\":[]}"
        val decodedSub = StoreData.decode(subJson)
        check("sub-field-truncation-counted",
            decodedSub!!.droppedRecords >= 2
                && decodedSub.subscriptions!![0]!!.userAgent!!.isEmpty()) // qa306 clearIfOver: functional field cleared, not truncated
        val overSub = Subscription("https://example.com/s")
        overSub.userAgent = "u".repeat(300)
        check("sub-field-overcap-detected",
            StoreData.subscriptionFieldOverCap(overSub)
                && !StoreData.subscriptionFieldOverCap(
                    Subscription("https://example.com/s")))
        val hdrSub = Subscription("https://example.com/s")
        hdrSub.applyHeaders(mutableMapOf<String?, String?>("profile-title" to "t".repeat(200),
            "announce" to "a".repeat(600)))
        check("sub-header-truncation-disclosed",
            hdrSub.truncatedFields >= 2
                && hdrSub.title!!.length == 120)
        val editSub = Subscription("https://example.com/s")
        check("sub-edit-title-too-long-rejected",
            editSub.editNameAndUrl("x".repeat(200),
                "https://example.com/s")!!.isNotEmpty()
                && editSub.userTitle!!.isEmpty())

        // 10. Import can empty carried sections; absent keeps.
        val cur = StoreData.Data()
        cur.rules!!.add(Routing.Rule())
        cur.freeProfiles!!.add(prof("free"))
        cur.perApp!!.packages!!.add("com.example.app")
        val incoming = StoreData.decode(
            "{\"version\":2,\"profiles\":[],\"subscriptions\":[]," +
                "\"rules\":[],\"freeProfiles\":[]," +
                "\"perApp\":{\"mode\":\"off\",\"packages\":[]}}")
        StoreData.applyBackupSections(cur, incoming)
        check("import-empties-carried-sections",
            cur.rules!!.isEmpty() && cur.freeProfiles!!.isEmpty()
                && cur.perApp!!.packages!!.isEmpty())
        val cur2 = StoreData.Data(); cur2.rules!!.add(Routing.Rule())
        val absent = StoreData.decode(
            "{\"version\":2,\"profiles\":[],\"subscriptions\":[]}")
        StoreData.applyBackupSections(cur2, absent)
        check("import-absent-section-keeps",
            cur2.rules!!.size == 1 && !absent!!.hasRules)
        check("import-sections-wiring",
            store.contains("applyBackupSections(d, incoming)"))

        println("V303DataTest: $passed passed, $failed failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
