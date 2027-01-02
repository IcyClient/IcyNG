package com.ali.icyng

import java.io.File

/** Unified-tree guards for the confirmed 60-item basis:
 *  fast_open never emitted, shipped Psiphon entries are
 *  fail-closed with no fake shipped-list, Root/Tor legacy
 *  cleanup preserves stored data, dex scan allowlist. */
object UnifiedBasisGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(name: String, cond: Boolean) {
        if (cond) { passed++; println("PASS $name") }
        else { failed++; println("FAIL $name") }
    }
    private fun src(path: String): String =
        try { File(path).readText() } catch (e: Exception) { "" }

    @JvmStatic fun main(args: Array<String?>?) {
        val hy1 = src(
            "app/src/main/java/com/ali/icyng/Hysteria1Engine.kt")
        check("fast-open-never-emitted",
            !hy1.contains("field(sb, \"fast_open\""))
        val ae = src(
            "app/src/main/java/com/ali/icyng/AetherEngine.kt")
        check("entries-no-shipped-list",
            !ae.contains("\"shipped-list\"") &&
                ae.contains("--psiphon-server-entries") &&
                ae.contains("materializeBundledAssetAtomically") &&
                ae.contains("psiphon-server-entries-missing") &&
                ae.contains(
                    "psiphon-server-entries-hash-mismatch") &&
                ae.contains("psiphon-state-dir-missing"))
        check("entries-helper-defined-once",
            ae.split("fun materializeBundledAssetAtomically")
                .size == 2)
        check("entries-both-sites",
            ae.split("addPsiphonEntries(context, args, stateDir)")
                .size == 3)
        val svc = src(
            "app/src/main/java/com/ali/icyng/IcyVpnService.kt")
        check("legacy-cleanup-preserves-stored",
            svc.contains("RemovedFeatures.scrubAsync(ctx)") &&
                !svc.contains("removeKeyCommit(\"rootMode\")") &&
                !svc.contains(
                    "removeKeyCommit(\"rootStateActive\")"))
        val rf = src(
            "app/src/main/java/com/ali/icyng/RemovedFeatures.kt")
        check("orphan-tor-lyrebird-ptstate-cleanup",
            rf.contains("\"lyrebird\"") &&
                rf.contains("\"pt_state\""))
        val checkApk = src("tools/check-apk.py")
        check("dex-removed-string-scan",
            checkApk.contains("REMOVED_DEX_ALLOWLIST") &&
                checkApk.contains("DEX-REMOVED-STRING") &&
                checkApk.contains("singboxUrlTest"))
        check("entries-gate-wired",
            File("tools/check-psiphon-entries.py").isFile() &&
                src("build-manual.sh")
                    .contains("check-psiphon-entries.py") &&
                src("app/build.gradle")
                    .contains("verifyPsiphonEntries") &&
                src(".github/workflows/ci.yml")
                    .contains("check-psiphon-entries.py"))
        val theme = src(
            "app/src/main/java/com/ali/icyng/Theme.kt")
        check("theme-comment-current",
            !theme.contains("teal/violet/amber/mono"))
        val mainForThemes = src(
            "app/src/main/java/com/ali/icyng/MainActivity.kt")
        check("item4-removed-themes-absent",
            !mainForThemes.contains("R.string.theme_amber") &&
                !mainForThemes.contains("R.string.theme_green") &&
                !mainForThemes.contains("R.string.theme_mono") &&
                listOf("", "-fa", "-ar", "-tr", "-ru").all { suffix ->
                    val strings = src(
                        "app/src/main/res/values$suffix/strings.xml")
                    !strings.contains("name=\"theme_amber\"") &&
                        !strings.contains("name=\"theme_green\"") &&
                        !strings.contains("name=\"theme_mono\"")
                })
        val main = src(
            "app/src/main/java/com/ali/icyng/MainActivity.kt")
        check("item1-help-in-settings-no-tab",
            !main.contains("tab_help") &&
                !main.contains("ic_nav_help") &&
                !main.contains("fun showHelp()") &&
                main.contains("settingsCategory(\n" +
                    "            R.string.page_help_title, \"help\")") &&
                main.contains("(helpBox)!!.addView(helpCard())"))
        check("items3-16-single-log-surface",
            !main.contains("cockpitSearch") &&
                !main.contains("settingsLog") &&
                main.contains("fun showLogSheet()") &&
                main.contains("settingsCategory(R.string.log_title"))
        check("item8-ping-notification",
            main.contains("fun notifyPingFinished(") &&
                main.contains("notifyPingFinished(results, tcp)") &&
                main.contains("R.string.ping_notif_body") &&
                main.contains("nm.notify(7301, notification)"))
        val svcLog = src(
            "app/src/main/java/com/ali/icyng/IcyVpnService.kt")
        check("item11-aether-log-only-this-config",
            svcLog.split("(e)!![4] = activeId").size == 3 &&
                svcLog.contains("fun logFor(profileId: String?") &&
                main.contains("only this Aether config's log") &&
                main.contains("Unsaved config: only its untagged lines"))
        val speed = src(
            "app/src/main/java/com/ali/icyng/SpeedTest.kt")
        check("item18-direct-speed-test",
            SpeedTest().usesDirect(0) &&
                !SpeedTest().usesDirect(10808) &&
                speed.contains("InetSocketAddress(HOST, 443)") &&
                main.contains("R.string.speed_direct_note") &&
                main.contains("var directMode: Boolean = " +
                    "(!IcyVpnService.running") &&
                main.contains(
                    "IcyVpnService.statusCode != " +
                        "IcyVpnService.ST_CONNECTING"))
        val manifest = src("MANIFEST.sha256")
        val gitignore = src(".gitignore")
        check("no-generated-python-cache-in-source",
            !manifest.contains("__pycache__/") &&
                !manifest.contains(".pyc") &&
                gitignore.contains("__pycache__/") &&
                gitignore.contains("*.pyc") &&
                File(".").walkTopDown().none {
                    it.isFile &&
                        (it.path.contains("__pycache__") ||
                            it.extension == "pyc")
                })
        println("UnifiedBasisGuardTest: $passed passed, " +
            "$failed failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
