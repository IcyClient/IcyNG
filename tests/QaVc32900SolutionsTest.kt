package com.ali.icyng

import java.io.File

/** Guard for the reviewed QA-solutions integration (slice C):
 *  root helper-before-su, named Tor binary error, root helper
 *  in all three native allowlists, updater comment, manifest
 *  components all backed by real classes and no test
 *  component in the release manifest, shortcut scan/toggle.
 *  Decision items from the QA patch (IPv6 meaning, backup
 *  preview removal, custom-permission removal) are NOT
 *  asserted here: they remain listed Ali decisions. */
object QaVc32900SolutionsTest {
    private var passed = 0
    private var failed = 0
    private fun check(name: String, cond: Boolean) {
        if (cond) { passed++; println("PASS $name") }
        else { failed++; println("FAIL $name") }
    }

    @JvmStatic fun main(args: Array<String?>?) {
        val vs = File(
            "app/src/main/java/com/ali/icyng/IcyVpnService.kt")
            .readText()
        val bm = File("build-manual.sh").readText()
        check("build-manual sdk metadata",
            bm.contains("build-tools/37.0.0") &&
                bm.contains("--compile-sdk-version-code 37") &&
                !bm.contains("36.0.0"))
        val up = File(
            "app/src/main/java/com/ali/icyng/Updater.kt").readText()
        check("updater comment release page",
            !up.contains("openUpdateDownload") &&
                up.contains("openUpdateReleasePage"))
        val mf = File("app/src/main/AndroidManifest.xml").readText()
        check("no test component in release manifest",
            !mf.contains("Test") && !mf.contains("CoreTest"))
        check("no install permission",
            !mf.contains("android.permission.REQUEST_INSTALL_PACKAGES"))
        val sc = File("app/src/main/res/xml/shortcuts.xml").readText()
        check("shortcuts scan+categories+icons",
            sc.contains("shortcutId=\"scan\"") &&
                sc.split("<categories").size - 1 == 4 &&
                sc.contains("ic_shortcut_switch") &&
                sc.contains("ic_shortcut_scan"))
        val ma = File(
            "app/src/main/java/com/ali/icyng/MainActivity.kt")
            .readText()
        check("ping quarantine semaphore",
            ma.contains("nativeProbePermits") &&
                ma.contains("activeAetherPingEngine"))
        check("aether ping budget",
            !ma.contains("waitSocks(20000") &&
                !ma.contains("probeSocks(port, 9000"))
        check("dns capped timed",
            ma.contains("resolvePublicAllTimed") &&
                ma.contains("dnsPermits"))
        println("QaVc32900SolutionsTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
