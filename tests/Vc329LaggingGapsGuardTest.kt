package com.ali.icyng

import java.io.File

/** vc32900 lagging-gaps keeper (comparison vc32800 vs PattNG):
 *  notify-only update docs, Root/Tor fail-closed honesty, no
 *  dead fixed Aether port, 16KB gate, roadmap/all-parts
 *  discrepancy transparency; five removals stay removed.
 *  Synthetic only. */
object Vc329LaggingGapsGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(name: String, cond: Boolean) {
        if (cond) { passed++; println("PASS $name") }
        else { failed++; println("FAIL $name") }
    }
    private fun read(p: String): String =
        try { File(p).readText() } catch (t: Throwable) { "" }

    @JvmStatic fun main(args: Array<String?>?) {
        check("version 32900",
            read("app/build.gradle").contains("versionCode 33000"))
        // Notify-only update: manifest + current docs agree.
        val manifest = read("app/src/main/AndroidManifest.xml")
        check("manifest no install permission",
            !manifest.contains("android.permission.REQUEST_INSTALL_PACKAGES"))
        for (doc in listOf("docs/UPDATE-SPEC.md", "docs/PLAY-RELEASE.md",
                "docs/DEPENDENCIES.md", "docs/INSTALL-CHECK.md",
                "docs/PRIVACY.md", "docs/RELEASE-SIGNING.md",
                "docs/PATTNG-PARITY-VC32800.md")) {
            val t = read(doc)
            check("notify-only doc $doc",
                (t.contains("notify-only") || t.contains("notify only") || t.contains("no in-app APK download")) && // vc32900 merged docs
                !t.contains("in-app update only") &&
                !t.contains("verified in-app update install") &&
                !t.contains("channel, in-app update"))
        }
        check("updater never installs",
            read("app/src/main/java/com/ali/icyng/Updater.kt")
                .contains("never downloads or installs an APK"))
        val main = read("app/src/main/java/com/ali/icyng/MainActivity.kt")
        check("no fixed aether port row",
            !main.contains("intSetting(R.string.set_aether_port"))
        check("gateway upstream random",
            read("app/src/main/java/com/ali/icyng/IcyVpnService.kt")
                .contains("preferredSocksPort = 0") &&
            read("app/src/main/java/com/ali/icyng/EngineSocksGateway.kt")
                .contains("Unix"))
        // 16KB gate measured at fetch, blocks release.
        check("fetch measures 16kb",
            read("fetch-cores.sh").contains("16KB alignment gate failed")) // vc32900 ag fail-closed gate
        check("release blocked by 16kb",
            read("build-manual.sh")
                .contains("release build blocked by 16KB gate"))
        // Chunk doc: discrepancies transparent, blockers exact.
        val chunk = read("docs/CHUNK-VC32900-LAGGING-GAPS.md")
        check("chunk roadmap discrepancy",
            chunk.contains("381cd7c0") && chunk.contains("9a3fdfb7"))
        check("chunk all-parts discrepancy",
            chunk.contains("be80e574") && chunk.contains("dc6944b9"))
        check("chunk phone open", chunk.contains("0/870"))
        check("chunk five removals",
            chunk.contains("sing-box") && chunk.contains("FLAG_SECURE"))
        check("always-on declared",
            manifest.contains("SUPPORTS_ALWAYS_ON"))
        check("four shortcuts",
            read("app/src/main/res/xml/shortcuts.xml")
                .split("shortcutId=").size == 5 &&
            main.contains("handleShortcut"))
        check("raw logcat own pid",
            main.contains("rawLogcat") && main.contains("--pid="))
        check("update opens release page",
            read("app/src/main/java/com/ali/icyng/Updater.kt")
                .contains("releasePageUrl") &&
            !main.contains("openUpdateDownload"))
        println("RESULT Vc329LaggingGapsGuardTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
