package com.ali.icyng

import java.io.File

/** Root and Tor fully removed (owner decision): no engine,
 *  UI, setting, profile parse, binary pin or gate remains;
 *  legacy state cleanup only, Psiphon-in-Aether untouched. */
object RootTorRemovedGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(name: String, cond: Boolean) {
        if (cond) { passed++; println("PASS $name") }
        else { failed++; println("FAIL $name") }
    }
    private fun src(name: String) =
        File("app/src/main/java/com/ali/icyng/$name").readText()

    @JvmStatic fun main(args: Array<String?>?) {
        val dir = File("app/src/main/java/com/ali/icyng")
        check("engines-gone", !File(dir, "TorEngine.kt").exists() &&
            !File(dir, "RootExec.kt").exists() &&
            !File(dir, "PtArgsGateway.kt").exists())
        val all = dir.listFiles()!!.filter { it.name.endsWith(".kt") }
            .joinToString("\n") { it.readText() }
        check("no-tor-root-refs", !all.contains("TorEngine") &&
            !all.contains("RootExec") &&
            !all.contains("--tor"))
        check("no-root-toggle", !src("MainActivity.kt")
            .contains("rootModeToggle"))
        check("legacy-cleanup-only", src("IcyVpnService.kt")
            .contains("cleanupLegacyState") &&
            !src("IcyVpnService.kt").contains("runSuScript"))
        check("tor-removed-protocol", Profile.isRemovedProtocol("tor") &&
            Profile.isRemovedLink("tor://example"))
        check("psiphon-in-aether-kept", src("AetherEngine.kt")
            .contains("--psiphon-bin") &&
            src("AetherEngine.kt").contains("needsPsiphonBind"))
        val gradle = File("app/build.gradle").readText()
        check("pins-no-tor-root", !gradle.contains("libtor.so'") &&
            !gradle.contains("liblyrebird.so'") &&
            !gradle.contains("libhevsockstun.so'"))
        check("hy1-fix5-pins", gradle.contains(
            "5511285a4eb8770a828aa65aeb4400837c9d13cc4ea1b995f7499a97576456d8"))
        val strings = File("app/src/main/res/values/strings.xml")
            .readText()
        check("strings-no-tor-root", !strings.contains("tor_pt_") &&
            !strings.contains("root_warn") &&
            !strings.contains("log_tor_"))
        check("warp-listfiles-null-safe", src("AetherEngine.kt")
            .contains("?: return \"warp-identity-missing\""))
        println("RootTorRemovedGuardTest: $passed passed, $failed failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
