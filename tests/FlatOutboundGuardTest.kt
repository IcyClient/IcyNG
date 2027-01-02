package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** Keeper: Xray-core v26.12.22+ (pinned v26.12.30) flat outbound settings.
 *  Nested settings.vnext/servers in custom configs are
 *  flattened in buildCustom; generated outbounds never emit
 *  the nested form. Source guards only. */
object FlatOutboundGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    @JvmStatic fun main(a: Array<String?>?) {
        val xray = String(Files.readAllBytes(Paths.get(
            "app/src/main/java/com/ali/icyng/XrayConfig.kt")),
            Charsets.UTF_8)
        check("flatten-helper-present",
            xray.contains("fun flattenNestedOutboundSettings"))
        check("flatten-called-in-buildcustom",
            xray.contains("flattenNestedOutboundSettings(cfg)"))
        check("flatten-covers-vnext-servers",
            xray.contains("arrayOf(\"vnext\", \"servers\")"))
        check("no-nested-emit",
            !xray.contains("put(\"vnext\""))
        println("FlatOutboundGuardTest $passed passed, $failed failed")
        if (failed > 0) throw AssertionError("FlatOutboundGuardTest")
    }
}
