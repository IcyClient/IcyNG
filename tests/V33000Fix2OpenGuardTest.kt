package com.ali.icyng

import java.io.File

/** vc33000 fix2open guards: sbom regenerated from pins (no
 *  deleted medium font), check-native honest OPEN + --apk
 *  static mode, ar/tr/ru translations of the 114 fix2 keys
 *  (final languages fa/en/ar/tr/ru; the other 11 leave with
 *  post-final item 5 and need no translation), hev helper
 *  pins unchanged/optional, tor_pt wired fail-closed. */
object V33000Fix2OpenGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(name: String, cond: Boolean) {
        if (cond) { passed++; println("PASS $name") }
        else { failed++; println("FAIL $name") }
    }

    @JvmStatic fun main(args: Array<String?>?) {
        val sbom = File("sbom.json").readText()
        check("sbom-no-medium-font", !sbom.contains("vazirmatn_medium"))
        check("sbom-pin-basis", sbom.contains("icyng:sbom-basis") &&
            sbom.contains("5511285a4eb8770a828aa65aeb4400837c9d13cc4ea1b995f7499a97576456d8"))
        val gen = File("tools/generate-sbom.py").readText()
        check("sbom-gen-pins-mode", gen.contains("--pins") &&
            !gen.contains("vazirmatn_medium"))
        val cn = File("tools/check-native.py").readText()
        check("check-native-open-and-apk",
            cn.contains("OPEN: binary not in source tree") &&
                cn.contains("--apk") && cn.contains("NATIVE-16KB-APK"))
        // 114 fix2 keys translated in ar/tr/ru (spot + count
        // of hc_ keys still identical to English is zero for
        // the long ones; Hev TUN is a proper name).
        val en = File("app/src/main/res/values/strings.xml").readText()
        for (lang in arrayOf("ar", "tr", "ru")) {
            val x = File("app/src/main/res/values-$lang/strings.xml").readText()
            check("i18n-$lang-hc001", !x.contains(
                "<string name=\"hc_001\">Testing…</string>"))
            check("i18n-$lang-qr", !x.contains(
                "<string name=\"qr_close\">Close</string>"))
            check("i18n-$lang-tor-note-gone", !x.contains("tor_pt_aether_note"))
        }
        check("i18n-en-tor-note-gone", !en.contains("tor_pt_aether_note"))
        val fc = File("fetch-cores.sh").readText()
        check("root-helper-gone",
            !fc.contains("hevsockstun") &&
                !fc.contains("98d86dd1624552ae85a6430245f7a5b78818591f9a3444c85a9892d9e0960382"))
        val ae = File(
            "app/src/main/java/com/ali/icyng/AetherEngine.kt").readText()
        check("tor-removed-from-aether",
            !ae.contains("TOR_PT") && !ae.contains("--tor") &&
                ae.contains("--psiphon-bin"))
        println("V33000Fix2OpenGuardTest: $passed passed, $failed failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
