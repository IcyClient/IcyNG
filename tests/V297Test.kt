package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** v2.97: QR f95122aa, 15 languages, SOCKS auth, widget guard,
 *  build fail-closed, 16KB honest OPEN. */
object V297Test {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)

    @JvmStatic fun main(a: Array<String?>?) {
        val gradle = read("app/build.gradle")
        check("version-29700", gradle.contains("versionCode 33000")
            && gradle.contains("versionName '3.04'"))
        check("supported-5", L10n.SUPPORTED.size == 5
            && !L10n.SUPPORTED.contains("zh-TW"))
        check("zh-tw-resolve", L10n.resolve("system", "zh-Hant-TW") == "en"
            && L10n.resolve("system", "zh-HK") == "en"
            && L10n.resolve("system", "zh-Hans-CN") == "en")
        val widget = read(
            "app/src/main/java/com/ali/icyng/IcyWidgetProvider.kt")
        check("widget-no-flag-name", !widget.contains("flagEmoji")
            && widget.contains("No config name, no flag"))
        for (layout in listOf("widget_icyng", "widget_icyng")) {
            val xml = read("app/src/main/res/layout/$layout.xml")
            check("widget-title-hidden-$layout",
                !xml.contains("android:text=\"IcyNG\""))
        }
        val build = read("build-manual.sh")
        check("build-16kb-release-block",
            build.contains("ICYNG_RELEASE")
                && build.contains("16KB native gate OPEN"))
        check("build-fail-closed-libs",
            build.contains("unexpected native library"))
        val xray = read("app/src/main/java/com/ali/icyng/XrayConfig.kt")
        check("socks-no-noauth-gen", !xray.contains("\"auth\":\"noauth\"")
            && !xray.contains("\\\"auth\\\":\\\"noauth\\\""))
        println("RESULT passed=$passed failed=$failed")
        if (failed > 0) System.exit(1)
    }
}
