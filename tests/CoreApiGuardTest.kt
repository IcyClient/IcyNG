package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** Keeper: current-core API compatibility for Xray v26.12.30.
 *  Source guards only; compile/JVM/phone proof is official-lane. */
object CoreApiGuardTest {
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
        check("normalize-helper-present",
            xray.contains("fun normalizeCurrentCoreCustomConfig"))
        check("normalize-called-in-buildcustom",
            xray.contains("normalizeCurrentCoreCustomConfig(cfg"))
        check("no-allowinsecure-emit",
            !xray.contains("\"allowInsecure\":true"))
        check("multiplex-modern",
            xray.contains("\\\"multiplex\\\":{") &&
            xray.contains("\\\"maxInnerConns\\\":") &&
            xray.contains("xudpMaxInnerConns") &&
            !xray.contains(",\\\"mux\\\":{"))
        check("direct-block-modern",
            xray.contains("\\\"protocol\\\":\\\"direct\\\"") &&
            xray.contains("\\\"firewall\\\":[{\\\"action\\\":\\\"block\\\"}]") &&
            xray.contains("\\\"sockopt\\\":{\\\"domainStrategy\\\":\\\"UseIP\\\"}"))
        check("gun-grpc", xray.contains("\"gun\".equals(type)"))
        check("host-lift", xray.contains("fun liftHostHeader"))
        check("finalrules-firewall",
            xray.contains("containsKey(\"finalRules\")"))
        check("proxy-settings-dialer",
            xray.contains("remove(\"proxySettings\")") &&
            xray.contains("put(\"dialerProxy\", tag)"))
        check("xhttp-brutal-bbr",
            xray.contains("put(\"congestion\", \"bbr\")"))
        check("fingerprint-none",
            xray.contains("fun validFingerprint") && xray.contains("(\"none\").equals(v)"))
        println("CoreApiGuardTest $passed passed, $failed failed")
        if (failed > 0) throw AssertionError("CoreApiGuardTest")
    }
}
