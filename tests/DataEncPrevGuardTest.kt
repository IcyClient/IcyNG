package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** Keeper: unified dataEncPrev slot on vc30600+6f6bb0a0.
 *  Previous healthy encrypted primary is kept beside the
 *  backup generations, read as recovery, counted as a
 *  generation blob, and cleared on healthy delete-all. */
object DataEncPrevGuardTest {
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
        val data = read("app/src/main/java/com/ali/icyng/StoreData.kt")
        check("prev-key-name", StoreData.PREV_KEY == "dataEncPrev")
        check("prev-in-typed-keys", data.contains("\"dataEncPrev\""))
        check("prev-read-as-recovery",
            store.contains("StoreData.BACKUP_KEYS + StoreData.PREV_KEY"))
        check("prev-counts-as-generation",
            store.contains("getStr(StoreData.PREV_KEY, null) != null"))
        // vc330 table 30: save writes the outgoing blob to
        // dataEncPrev in the primary editor (ed295) under the
        // rotatePrevAllowed guard; import rotates via
        // rotateBackupGenerations into BACKUP_KEYS, whose
        // generation-1 slot IS dataEncPrev, in the import
        // editor. The old explicit import puts overwrote the
        // shifted distinct generation, so they must stay gone.
        // Reaudit 8: rotation also carries the outgoing
        // generation stamp, and per-slot stamps shift WITH
        // their blobs (dataGenPrev/Backup/Backup2/Backup3), so
        // an older generation never looks as fresh as prev.
        check("prev-written-same-commit",
            store.contains("(ed295)!!.putString(\"dataEncPrev\", outgoing)")
                && store.contains("StoreData.rotatePrevAllowed(")
                && store.contains(
                    "rotateBackupGenerations(ed, prevEnc295,")
                && store.contains(
                    "rotateBackupGenerations(ed295, outgoing,")
                && store.contains("slotGen(\"dataGenEnc\")")
                && store.contains(
                    "val stampKeys = arrayOf(\"dataGenPrev\", \"dataGenBackup\",")
                && store.contains(
                    "val newStamps = listOf(prevGen, oldStamps[0],")
                && store.contains(
                    "(ed)!!.putLong(stampKeys[i], newStamps[i])")
                && store.contains(
                    "(ed)!!.putString(StoreData.BACKUP_KEYS[i], v)")
                && StoreData.BACKUP_KEYS[0] == StoreData.PREV_KEY
                && !store.contains(
                    "putString(\"dataEncBackup\", prevEnc295)"))
        check("prev-cleared-delete-all",
            store.contains("remove(StoreData.PREV_KEY)"))
        check("snapshot-excludes-data-keys",
            !StoreData.snapshotKeyAllowed("dataEncPrev"))
        println("DataEncPrev: $passed passed, $failed failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
