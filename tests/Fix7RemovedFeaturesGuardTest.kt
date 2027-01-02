package com.ali.icyng

import java.io.File

/** vc33000 fix7 slice A guards: RemovedFeatures audit
 *  defects D1-D5 (su process-tree kill + serialization,
 *  latch-after-complete + direct-boot deferral,
 *  scrubBlocksConnect API, marker integrity, symlink /
 *  no-follow safety). Source assertions and pure checks
 *  only; no su, binary, network or phone proof is
 *  claimed, and java/kotlinc execution is not asserted
 *  here. */
object Fix7RemovedFeaturesGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(name: String, cond: Boolean) {
        if (cond) { passed++; println("PASS $name") }
        else { failed++; println("FAIL $name") }
    }
    private fun read(p: String): String =
        try { File(p).readText() } catch (t: Throwable) { "" }
    private fun before(src: String, a: String, b: String):
            Boolean {
        val ia = src.indexOf(a)
        val ib = src.indexOf(b)
        return ia >= 0 && ib >= 0 && ia < ib
    }

    @JvmStatic fun main(args: Array<String?>?) {
        val k = "app/src/main/java/com/ali/icyng/"
        val scrub = read(k + "RemovedFeatures.kt")
        check("scrub present", scrub.isNotEmpty())

        // D1 HIGH: timeout kills the whole process tree
        // (descendants via /proc + destroyForcibly), under
        // a serialization lock, and waits until the tree
        // is provably dead; 15s caps execution.
        check("d1 killTree present",
            scrub.contains("private fun killTree(") &&
                scrub.contains("descendantRefs") &&
                scrub.contains("File(\"/proc\")") &&
                scrub.contains("\"/proc/\" + pid + \"/stat\""))
        check("d1 destroyForcibly not destroy alone",
            scrub.contains("proc.destroyForcibly()") &&
                !scrub.contains(".destroy()"))
        check("d1 descendants killed by pid",
            scrub.contains("ProcessBuilder(") &&
                scrub.contains("\"kill\", \"-9\""))
        check("d1 serialization lock",
            scrub.contains("private val execLock = Any()") &&
                scrub.contains("synchronized(execLock)"))
        check("d1 wait until tree dead",
            scrub.contains("private fun waitTreeDead(") &&
                scrub.contains("victims.none { refAlive(it) }") &&
                scrub.contains("waitTreeDead(p, known.values)"))
        check("d1 pid reuse guarded by starttime",
            scrub.contains("startTime") &&
                scrub.contains("info.ref.startTime == " +
                    "ref.startTime"))
        check("d1 timeout named and bounded 15s",
            scrub.contains("teardown-timeout") &&
                scrub.contains("runSuScript(canonicalScript, " +
                    "15000L)"))
        check("d1 surviving descendants fail closed",
            scrub.contains("teardown-descendants-survived") &&
                scrub.contains(
                    "known.values.filter { refAlive(it) }"))

        // D2 MEDIUM: latch only after a completed scrub;
        // deferred attempts re-arm; direct-boot locked
        // never latches.
        check("d2 no latch-before-eligibility",
            !scrub.contains("scrubStarted"))
        check("d2 latch after completed scrub",
            before(scrub, "scrub(appCtx)",
                "scrubCompleted = true") &&
                scrub.contains("if (done)"))
        check("d2 running guard re-arms",
            scrub.contains("scrubRunning = false") &&
                scrub.contains(
                    "if (scrubCompleted || scrubRunning)"))
        check("d2 isUserUnlocked checked",
            scrub.contains("UserManager") &&
                scrub.contains("um.isUserUnlocked") &&
                scrub.contains("(user-locked)"))
        check("d2 unlocked check before any delete",
            before(scrub, "isUserUnlocked(ctx)",
                "deleteTree(File(filesDir, \"tor\"))"))
        check("d2 session deferral keeps marker",
            scrub.contains("(session-active)") &&
                scrub.contains("marker and script "))

        // D3 MEDIUM: exact API for the service fixer, and
        // the existing scrubAsync entry stays compatible
        // with the IcyApp/BootReceiver callers.
        check("d3 scrubInFlight API exact",
            scrub.contains(
                "@Volatile var scrubInFlight: Boolean"))
        check("d3 scrubBlocksConnect API exact",
            scrub.contains(
                "fun scrubBlocksConnect(): Boolean") &&
                scrub.contains("return scrubInFlight"))
        check("d3 claimed before final session recheck",
            before(scrub, "scrubInFlight = true",
                "runSuScript(canonicalScript, 15000L)") &&
                scrub.contains("scrubInFlight = false"))
        check("d3 scrubAsync signature compatible",
            scrub.contains(
                "@JvmStatic fun scrubAsync(ctx: Context?)") &&
                read(k + "IcyApp.kt")
                    .contains("RemovedFeatures.scrubAsync") &&
                read(k + "BootReceiver.kt")
                    .contains("RemovedFeatures.scrubAsync"))

        // D4 MEDIUM: marker integrity. Unreadable is not
        // false; missing script and canonical escape keep
        // marker/files and log by name.
        check("d4 marker unreadable branch",
            scrub.contains("Marker.UNREADABLE") &&
                scrub.contains("(marker-unreadable: store " +
                    "error)") &&
                scrub.contains("(marker-unreadable: type " +
                    "mismatch)"))
        check("d4 raw marker read distinguishes type",
            scrub.contains("ClassCastException") &&
                scrub.contains(
                    "prefs.getBoolean(\"rootStateActive\", " +
                        "false)") &&
                !scrub.contains(
                    "getBool(\"rootStateActive\", false)"))
        check("d4 unreadable keeps root and script",
            scrub.contains("keeping files/root and teardown"))
        check("d4 missing script keeps marker",
            scrub.contains("(teardown-script-missing)") &&
                scrub.contains("keeping marker, will retry") &&
                !scrub.contains(
                    "Marker without its script"))
        check("d4 canonical escape named, keeps marker",
            scrub.contains("(canonical-escape)") &&
                scrub.contains("keeping marker "))

        // D5 MEDIUM/LOW: symlink safety. deleteTree is
        // lstat/no-follow; the script must be exactly
        // canonicalRoot + "/teardown.sh", a regular file,
        // not a symlink, owner-only; files/root itself
        // not a symlink.
        check("d5 lstat no-follow delete",
            scrub.contains("private fun lstatMode(") &&
                scrub.contains(
                    "Class.forName(\"android.system.Os\")") &&
                scrub.contains("\"lstat\"") &&
                scrub.contains("canonicalFile") &&
                scrub.contains("the link itself only"))
        check("d5 symlink/dir/regular mode checks",
            scrub.contains("(mode and 0xF000) == 0xA000") &&
                scrub.contains("(mode and 0xF000) == 0x4000") &&
                scrub.contains("(mode and 0xF000) == 0x8000"))
        check("d5 exact canonical script path",
            scrub.contains(
                "canonicalScript != canonicalRoot + " +
                    "\"/teardown.sh\""))
        check("d5 root/script symlink rejected named",
            scrub.contains("(teardown-root-symlink)") &&
                scrub.contains("(teardown-script-symlink)") &&
                scrub.contains(
                    "(teardown-script-not-regular-file)"))
        check("d5 owner-only mode check",
            scrub.contains(
                "(teardown-script-mode-not-owner-only)") &&
                scrub.contains("scriptMode and 0xFFF"))

        // Preserved contract: stored rootMode/tor data
        // untouched, no reactivation, only su in source
        // remains here, success self-deletes, failure
        // keeps marker+script and never claims clean.
        check("keep stored data untouched",
            !scrub.contains("setBoolCommit(\"rootMode\"") &&
                scrub.contains("rootStateActive"))
        check("keep only one su invocation",
            scrub.split("\"su\"").size - 1 == 1)
        check("keep success self-deletes",
            scrub.contains("clearMarker(ctx)") &&
                scrub.contains("deleteTree(rootDir)") &&
                scrub.contains(
                    "orphan root state torn down"))
        check("keep failure never claims clean",
            scrub.contains("marker and script kept") &&
                scrub.contains("(marker-clear-failed)"))

        println("Fix7RemovedFeaturesGuardTest: $passed " +
            "passed, $failed failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
