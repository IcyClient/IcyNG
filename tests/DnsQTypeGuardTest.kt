package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** Keeper: proven vc32500 no-connect cause. Generated dns-out
 *  qType was array [1,28]; core accepts only string "1,28", so
 *  every connect died at config parse in silent retry. Pin all
 *  generation sites to the string form. */
object DnsQTypeGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }

    @JvmStatic fun main(a: Array<String?>?) {
        val src = String(Files.readAllBytes(Paths.get(
            "app/src/main/java/com/ali/icyng/XrayConfig.kt")),
            Charsets.UTF_8)
        check("no-qtype-array-literal",
            !src.contains("\\\"qType\\\":[")
                && !src.contains("put(\"qType\", java.util.Arrays"))
        check("qtype-string-sites",
            src.split("put(\"qType\", \"1,28\")").size - 1 == 2
                && src.contains("\\\"qType\\\":\\\"1,28\\\""))
        val rules = XrayConfig.legacyDnsRules("reject",
            mutableListOf<Any?>(1, 28))!!
        val json = MiniJson.stringify(rules)!!
        check("legacy-rules-qtype-string",
            json.contains("\"qType\":\"1,28\"")
                && !json.contains("\"qType\":["))
        val zero = MiniJson.stringify(XrayConfig.legacyDnsRules(
            "reject", mutableListOf<Any?>(0)))!!
        check("blocktypes-zero-dropped",
            !zero.contains("\"qType\":\"0\"")
                && zero.contains("\"qType\":\"1,28\""))
        println("RESULT DnsQTypeGuardTest passed=$passed " +
            "failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
