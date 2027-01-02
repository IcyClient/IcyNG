package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** Keeper: vc32700 QA found docs/QA306-STATUS.md still pointing
 *  at the vc30800 evidence dir and the VC30700 chunk report while
 *  claiming versionCode 32900. Pin the evidence/chunk references
 *  to the current build so the status doc cannot silently lag
 *  the tree again. */
object Qa324DocGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }

    @JvmStatic fun main(a: Array<String?>?) {
        val doc = String(
            Files.readAllBytes(Paths.get("docs/QA306-STATUS.md")),
            Charsets.UTF_8)
        val gradle = String(
            Files.readAllBytes(Paths.get("app/build.gradle")),
            Charsets.UTF_8)
        check("qa306-doc-no-stale-evidence-dir",
            !doc.contains("evidence-v304-vc30800"))
        check("qa306-doc-no-stale-chunk",
            !doc.contains("CHUNK-V304-VC30700"))
        check("qa306-doc-current-chunk",
            doc.contains("CHUNK-VC32800-PATTNG-ADDITIONS.md"))
        check("qa306-doc-versioncode-matches-gradle",
            doc.contains("versionCode 32900") &&
                gradle.contains("versionCode 33100"))
        val trace = String(
            Files.readAllBytes(Paths.get("docs/QA306-TRACE.md")),
            Charsets.UTF_8)
        check("qa306-trace-current-build",
            trace.contains("current build v3.04 / vc32900") &&
                !trace.contains("vc30400"))
        println("RESULT Qa324DocGuardTest passed=$passed " +
            "failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
