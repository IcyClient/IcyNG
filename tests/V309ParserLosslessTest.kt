package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** vc30900 parser/protocol lossless residual checks for mapped
 *  rows 21, 22, 26 and 27. Static source checks only; no ledger
 *  item closes without a same-build real-phone test. */
object V309ParserLosslessTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)

    @JvmStatic fun main(a: Array<String?>?) {
        val editor = read(
            "app/src/main/java/com/ali/icyng/AetherEditor.kt")
        val engine = read(
            "app/src/main/java/com/ali/icyng/AetherEngine.kt")
        val gradle = read("app/build.gradle")

        check("vc30900-versionname-304",
            gradle.contains("versionCode 33000")
                && gradle.contains("versionName '3.04'"))
        check("ech-boolean-aliases-auto",
            editor.contains("(ech)!!.equals(\"1\")")
                && editor.contains("(ech)!!.equals(\"true\")")
                && engine.contains("equals(\"1\")"))
        check("ech-value-preserved-case-sensitive",
            editor.contains("var echValue")
                && editor.contains("Base64 ECH is case-sensitive")
                && editor.contains("(q)!!.put(\"ech\""))
        check("fingerprint-alias-normalized",
            editor.contains("normalizeFingerprint")
                && editor.contains("\"chrome-120\", \"chrome_120\"")
                && editor.contains("-> \"chrome120\""))
        check("noize-whitelist-named-error",
            engine.contains("bad-noize:")
                && engine.contains("\"firewall\", \"balanced\""))
        check("new-profile-defaults-wg-balanced-v4", "wg".equals(AetherEditor.Fields().protocol) && "balanced".equals(AetherEditor.Fields().scan) && "v4".equals(AetherEditor.Fields().ipVersion))
        check("protocol-aliases-kept",
            editor.contains("\"wg-over-masque\"")
                && engine.contains("\"masque-in-masque\" -> \"mim\""))
        check("opener-off-and-sni-auto-kept",
            engine.contains("opener=off must reach the engine")
                && engine.contains("equals(\"auto\", true)"))

        println("V309ParserLosslessTest: $passed PASS / $failed FAIL")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
