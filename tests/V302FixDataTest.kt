package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** Audit v3.02 DATA-area open-defect fixes (qa-fixed2 base). */
object V302FixDataTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)
    private fun prof(id: String): Profile {
        val p = Profile(); p.id = id; p.name = id; return p
    }

    @JvmStatic fun main(a: Array<String?>?) {
        // --- settings snapshot: dead/consent/mode keys excluded
        check("snapshot-dead-keys-excluded",
            !StoreData.snapshotKeyAllowed("icon")
                && !StoreData.snapshotKeyAllowed("dnsPool")
                && !StoreData.snapshotKeyAllowed("echConfig")
                && !StoreData.snapshotKeyAllowed("renewalNotify:x")
                && !StoreData.snapshotKeyAllowed("allowInsecureProfile:x")
                && !StoreData.snapshotKeyAllowed("profilesLegacyPreserved"))
        check("snapshot-mode-transient-excluded",
            !StoreData.snapshotKeyAllowed("wasConnected")
                && !StoreData.snapshotKeyAllowed("proxyOnly")
                && !StoreData.snapshotKeyAllowed("lanShare")
                && StoreData.snapshotKeyAllowed("killSwitch")
                && !StoreData.snapshotKeyAllowed("pendingApkSha")
                && StoreData.snapshotKeyAllowed("theme")
                && StoreData.snapshotKeyAllowed("selected")
                && StoreData.snapshotKeyAllowed("iranBypass"))

        // --- snapshot replace is content-aware, not count-only
        fun settings(vararg kv: Pair<String, Any>): HashMap<String?, Any?> {
            val m = HashMap<String?, Any?>()
            m["schemaVersion"] = 2
            for ((k, v) in kv) m[k] = v
            return m
        }
        val snap = settings("theme" to "dark", "appearance" to "a",
            "language" to "fa", "fontSize" to "m", "logLevel" to "w",
            "dnsMode" to "plain")
        val sameCountChanged = settings("theme" to "light",
            "appearance" to "a", "language" to "fa", "fontSize" to "m",
            "logLevel" to "w", "dnsMode" to "plain")
        check("snapshot-value-change-replaces",
            StoreData.snapshotShouldReplace(sameCountChanged, snap))
        check("snapshot-identical-no-rewrite",
            !StoreData.snapshotShouldReplace(snap, snap))
        val partialWipe = settings("theme" to "dark",
            "appearance" to "a", "language" to "fa")
        check("snapshot-partial-wipe-kept",
            !StoreData.snapshotShouldReplace(partialWipe, snap))
        val oneDeleted = settings("theme" to "dark", "appearance" to "a",
            "language" to "fa", "fontSize" to "m", "logLevel" to "w")
        check("snapshot-legit-deletion-replaces",
            StoreData.snapshotShouldReplace(oneDeleted, snap))

        // --- restore gate: deliberate deletion on live prefs
        // must not resurrect; fresh/catastrophic wipe restores.
        check("restore-not-on-deliberate-deletion",
            !StoreData.shouldRestoreSettings(oneDeleted, snap))
        val fresh = HashMap<String?, Any?>()
        fresh["theme"] = "dark"
        check("restore-on-fresh-wipe",
            StoreData.shouldRestoreSettings(fresh, snap))
        val noSchema = HashMap<String?, Any?>(oneDeleted)
        noSchema.remove("schemaVersion")
        check("restore-on-uninitialized-main",
            StoreData.shouldRestoreSettings(noSchema, snap))

        // --- delete-all-configs scrub decision
        val before = StoreData.Data()
        before.profiles!!.add(prof("a"))
        before.subscriptions!!.add(Subscription("https://example.com/sub"))
        val afterDeleteAll = StoreData.Data()
        afterDeleteAll.subscriptions!!.add(
            Subscription("https://example.com/sub"))
        check("scrub-profiles-emptied-sub-remains",
            StoreData.rotatedSlotsNeedScrub(before, afterDeleteAll, false)
                && !StoreData.shouldClearBackup(afterDeleteAll, false))
        check("scrub-not-when-degraded",
            !StoreData.rotatedSlotsNeedScrub(before, afterDeleteAll, true))
        val afterEdit = StoreData.Data()
        afterEdit.profiles!!.add(prof("a"))
        afterEdit.subscriptions!!.add(
            Subscription("https://example.com/sub"))
        check("scrub-not-on-normal-edit",
            !StoreData.rotatedSlotsNeedScrub(before, afterEdit, false))
        val rulesBefore = StoreData.Data()
        val rule = Routing.Rule(); rule.id = "r1"
        rulesBefore.rules!!.add(rule)
        check("scrub-rules-emptied",
            StoreData.rotatedSlotsNeedScrub(
                rulesBefore, StoreData.Data(), false))

        // --- rescue export + background autosave gates
        check("export-clean-allowed",
            StoreData.exportAllowed("keystore", 0)
                && !StoreData.exportAllowed("keystore", 1)
                && !StoreData.exportAllowed("future-version", 0)
                && !StoreData.exportAllowed("unknown", 0))
        check("export-rescue-degraded-allowed",
            StoreData.exportAllowed("restored-backup", 0)
                && StoreData.exportAllowed("decrypt-failed", 3)
                && StoreData.isRescueExportStatus("recovered-prev")
                && !StoreData.isRescueExportStatus("keystore"))
        check("background-save-blocked-degraded-main-present",
            StoreData.backgroundSaveBlocked("restored-backup", true)
                && !StoreData.backgroundSaveBlocked("restored-backup", false)
                && !StoreData.backgroundSaveBlocked("keystore", true))

        // --- over-cap sections refused, not silently truncated
        val big = StoreData.Data()
        for (i in 0..StoreData.MAX_PROFILES) big.profiles!!.add(prof("p$i"))
        check("overcap-profiles-detected",
            StoreData.overCapSection(big) == "profiles"
                && StoreData.overCapSection(StoreData.Data()) == null)

        // --- subscription fields: functional cleared+counted,
        // display truncated+counted, never silently wrong.
        val payload = "{\"version\":2,\"profiles\":[]," +
            "\"subscriptions\":[{" +
            "\"url\":\"https://example.com/sub\"," +
            "\"title\":\"" + "t".repeat(200) + "\"," +
            "\"supportUrl\":\"http://insecure.example.com\"," +
            "\"userAgent\":\"" + "u".repeat(300) + "\"," +
            "\"filterInclude\":\"" + "f".repeat(600) + "\"," +
            "\"overrideAddress\":\"" + "o".repeat(300) + "\"," +
            "\"overridePort\":70000," +
            "\"fetchProxyId\":\"" + "x".repeat(200) + "\"}]}"
        val decoded = StoreData.decode(payload)!!
        val sub = decoded.subscriptions!![0]!!
        check("sub-functional-fields-cleared-not-truncated",
            sub.filterInclude!!.isEmpty()
                && sub.overrideAddress!!.isEmpty()
                && sub.userAgent!!.isEmpty()
                && sub.fetchProxyId!!.isEmpty()
                && sub.overridePort == 0)
        check("sub-truncation-counted",
            decoded.droppedRecords >= 6
                && sub.title!!.length == 120
                && sub.supportUrl!!.isEmpty())

        // --- legacy migration dropped counting
        check("legacy-wrong-shape-counted",
            StoreData.migrateLegacy("{}", "", null)!!.droppedRecords > 0
                && StoreData.migrateLegacy(
                    "[{\"link\":\"not-a-link\"}]", "", null)!!
                    .droppedRecords > 0
                && StoreData.migrateLegacy("[]", "", null)!!
                    .droppedRecords == 0)

        // --- section presence flags
        val absent = StoreData.decode("{}")!!
        val present = StoreData.decode(
            StoreData.encode(StoreData.Data()))!!
        check("section-presence-flags",
            !absent.hasProfiles && !absent.hasSubscriptions
                && present.hasProfiles && present.hasSubscriptions
                && present.hasRules && present.hasFree)

        // --- source guards for Android-only paths
        val store = read("app/src/main/java/com/ali/icyng/Store.kt")
        val ctor = store.substring(store.indexOf("constructor(c: Context?)"),
            store.indexOf("open fun encryptionStatus"))
        check("store-snapshot-after-reset-deleted",
            ctor.indexOf("resetDeletedPrefs()") in 0 until
                ctor.indexOf("snapshotSettings()")
                && ctor.lastIndexOf("resetDeletedPrefs()") >
                ctor.indexOf("restoreSettingsIfWiped()")) // reset-restore-reset
        check("store-legacy-preserved-on-partial-migration",
            store.contains("profilesLegacyPreserved")
                && store.contains("preserveLegacyInto(ed)")
                && store.contains("preservePlainInto(ed, d)"))
        check("store-scrub-and-overcap-and-background",
            store.contains("rotatedSlotsNeedScrub(existingData, d")
                && store.contains("overCapSection(d)")
                && store.contains("updateDataBackground")
                && store.contains("backgroundSaveBlocked("))
        check("store-selected-rollback",
            store.contains("rollbackSelected()")
                && store.contains("prevSelected"))
        check("store-secret-migration-keeps-plaintext",
            store.contains("Migration failure must not destroy")
                && store.contains("Clearing (empty value)"))
        check("store-atomic-export-snapshot",
            store.contains("fun exportSnapshot()")
                && store.contains("exportAllowed(encryptionStatus"))
        check("store-snapshot-commit-and-import-refresh",
            store.split("snapshotSettings()").size - 1 >= 4)
        val main = read("app/src/main/java/com/ali/icyng/MainActivity.kt")
        check("main-rescue-export-confirm",
            main.contains("isRescueExportStatus")
                && main.contains("exportSnapshot()")
                && main.contains("backupExportPrompts()"))
        check("main-saf-write-restores-destination",
            main.split("writeSafRestore(uri").size - 1 >= 2 // work name, same restore semantics
                && main.contains("openOutputStream(uri, \"wt\")"))
        val free = read(
            "app/src/main/java/com/ali/icyng/FreeConfigFetcher.kt")
        val subF = read(
            "app/src/main/java/com/ali/icyng/SubscriptionFetcher.kt")
        check("fetchers-background-autosave",
            free.contains("updateDataBackground(object")
                && subF.contains("updateDataBackground(object")
                && !free.contains("updateData(object")
                && !subF.contains("updateData(object"))
        println("V302FixDataTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
