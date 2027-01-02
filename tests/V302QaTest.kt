package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** qa v3.02 guard tests: degraded-cache completeness and the
 *  unreadable-blob empty-save block (P0 data preservation). */
object V302QaTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)

    @JvmStatic fun main(a: Array<String?>?) {
        val empty = StoreData.Data()

        // recovered-prev is a degraded (recovery) view too.
        check("degraded-recovered-prev",
            StoreData.isDegradedStatus("recovered-prev")
                && StoreData.isDegradedStatus("decrypt-failed")
                && !StoreData.isDegradedStatus("keystore")
                && !StoreData.isDegradedStatus("plaintext-fallback"))

        // Empty save blocked when degraded or blob unreadable;
        // healthy delete-all and content saves stay allowed.
        check("empty-save-blocked-unreadable",
            StoreData.emptySaveBlocked(false, empty, true)
                && StoreData.emptySaveBlocked(true, empty, false)
                && !StoreData.emptySaveBlocked(false, empty, false))
        val withContent = StoreData.Data()
        withContent.selectedId = "p1"
        withContent.profiles!!.add(Profile.parse("trojan://pw@example.com:443#x")) // qa303: selectedId alone is bookkeeping, not content
        check("content-save-not-blocked",
            !StoreData.emptySaveBlocked(true, withContent, true)
                && !StoreData.emptySaveBlocked(false, withContent, true))

        // Snapshot filter keeps legitimate bypass settings
        // (qa v3.01 fix must survive the v3.02 merge).
        check("snapshot-bypass-keys-allowed",
            StoreData.snapshotKeyAllowed("iranBypass")
                && StoreData.snapshotKeyAllowed("lanBypass")
                && !StoreData.snapshotKeyAllowed("proxyPass")
                && !StoreData.snapshotKeyAllowed("dataEncPrev"))

        val store = read("app/src/main/java/com/ali/icyng/Store.kt")
        // Key-alias guard covers every encrypted slot, not only
        // dataEnc/dataEncBackup.
        check("key-guard-all-slots",
            store.contains("store key alias missing")
                && store.contains("contains(\"dataEncPrev\")")
                && store.contains("contains(\"dataEncCorrupt\")"))
        // Degraded statuses travel with the process-wide cache on
        // every recovery path (recovered-prev, decrypt-failed).
        check("cached-status-recovery-paths",
            store.split("cachedStatus = encryptionStatus").size - 1 >= 8)
        // Healthy delete-all clears both rotated slots.
        check("delete-all-clears-prev",
            store.contains("remove(\"dataEncBackup\")")
                && store.contains("remove(StoreData.PREV_KEY)"))
        // Anti-wipe guard consults the unreadable-blob signal.
        check("unreadable-blob-guard-wired",
            store.contains("unreadableBlob295")
                && store.contains("emptySaveBlocked(loadBad295, d, unreadableBlob295)"))

        println("V302QaTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
