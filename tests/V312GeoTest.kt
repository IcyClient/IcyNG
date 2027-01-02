package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** vc31200 geo residual checks for mapped row 15. Static
 *  source checks only; no ledger item closes without a
 *  same-build real-phone test. */
object V312GeoTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)

    @JvmStatic fun main(a: Array<String?>?) {
        val xray = read("app/src/main/java/com/ali/icyng/XrayConfig.kt")
        val gradle = read("app/build.gradle")

        check("vc31200-versionname-304",
            gradle.contains("versionCode 33000")
                && gradle.contains("versionName '3.04'"))
        check("xray-ir-dns-scoped",
            xray.contains("geosite:category-ir")
                && xray.contains("direct-dns"))
        check("xray-ir-exact-and-suffix",
            xray.contains("full:ir") && xray.contains("domain:.ir"))
        check("xray-geoip-per-rule-strategy-keeper",
            xray.contains("geoip rules must match domain destinations")
                && xray.contains("presetIranDirectRules"))

        println("V312GeoTest: $passed PASS / $failed FAIL")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
