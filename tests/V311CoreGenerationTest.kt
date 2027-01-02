package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** vc31100 core-generation residual checks for mapped rows
 *  31, 32, 34 and 36. Static source checks only; no ledger
 *  item closes without a same-build real-phone test. */
object V311CoreGenerationTest {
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

        check("vc34700-versionname-321",
            gradle.contains("versionCode 34700")
                && gradle.contains("versionName '3.21'"))
        check("buffersize-2048-removed",
            !xray.contains("\"bufferSize\":2048")
                && xray.contains("bufferSize is KiB"))
        check("sni-fallback-host-authority-address",
            xray.contains("fun sniFallback")
                && xray.contains("arrayOf(\"host\", \"authority\")")
                && xray.contains("q(sniFallback(p))"))
        check("hop-interval-range-lower-bound",
            xray.contains("hopIntervalRange")
                && xray.contains("\\\"udphop\\\""))
        check("process-rule-uid-or-omit",
            xray.contains("processRuleValues")
                && xray.contains("whole rule must be omitted"))
        check("kcp-multimode-keepers",
            xray.contains("mkcp-legacy")
                && xray.contains("multiMode"))

        println("V311CoreGenerationTest: $passed PASS / $failed FAIL")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
