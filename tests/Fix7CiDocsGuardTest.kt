package com.ali.icyng

import java.io.File

/** fix7 slice E keeper: CI/docs coherence. CONTRIBUTING must
 *  not instruct building deleted scripts, the scope docs must
 *  state the current vc33000 status (with phone evidence,
 *  lockfile and F2 still open), and CI must not claim a dead
 *  SBOM hash exception for self-built cores. */
object Fix7CiDocsGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(name: String, cond: Boolean) {
        if (cond) { passed++; println("PASS $name") }
        else { failed++; println("FAIL $name") }
    }
    private fun read(p: String): String =
        try { File(p).readText() } catch (t: Throwable) { "" }

    @JvmStatic fun main(args: Array<String?>?) {
        val contrib = read("CONTRIBUTING.md")
        check("contributing present", contrib.isNotEmpty())
        check("contributing no build-lyrebird instruction",
            !contrib.contains("build-lyrebird"))
        check("contributing current build steps",
            contrib.contains("tools/build-psiphon-16kb.sh") &&
                contrib.contains("tools/build-bindshim.sh") &&
                contrib.contains("tools/build-hysteria1.sh") &&
                contrib.contains("fetch-cores.sh"))

        val fm = read("FEATURE-MATRIX.md")
        check("feature-matrix vc33000 current",
            fm.contains("vc33000") && !fm.contains("vc32900"))
        check("feature-matrix hysteria v1 row",
            fm.contains("Hysteria v1") &&
                fm.contains("no x86"))
        check("feature-matrix root/tor removal",
            fm.contains("Removed in vc33000 fix6") &&
                fm.contains("unsupported:tor-removed"))
        check("feature-matrix LAN authenticated only",
            fm.contains("LAN allow (authenticated") &&
                !fm.contains("no-auth inbounds"))
        check("feature-matrix opens preserved",
            fm.contains("0 phone-closed") &&
                fm.contains("app/gradle.lockfile"))

        val eng = read("docs/ENGINES.md")
        check("engines hysteria v1 not all four ABIs",
            eng.contains("Hysteria v1") &&
                !eng.contains("all four ABIs") &&
                eng.contains("no x86"))
        check("engines libpsiphon alignment measured, phone open",
            eng.contains("no longer an open alignment blocker") &&
                eng.contains("real-phone 16KB evidence is " +
                    "still open"))

        val qa = read("QA-REPORT.md")
        val banner = qa.lines().getOrElse(2) { "" }
        check("qa banner vc33000 current",
            banner.contains("vc33000") &&
                !banner.contains("vc32900"))
        check("qa banner opens preserved",
            banner.contains("0 phone-closed") &&
                banner.contains("real-phone evidence still open") &&
                banner.contains("app/gradle.lockfile") &&
                banner.contains("F2"))

        val ci = read(".github/workflows/ci.yml")
        check("ci present", ci.isNotEmpty())
        check("ci no dead SBOM self-built exception",
            !ci.contains("SELF_BUILT") &&
                !ci.contains("may legitimately differ"))
        check("ci SBOM exact, fails closed wording",
            ci.contains("no hash exception for self-built") &&
                ci.contains("byte-match its pin"))
        check("ci no failure masking",
            !ci.contains("continue-on-error") &&
                !ci.contains("|| true"))

        println("Fix7CiDocsGuardTest: $passed passed, $failed failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
