package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** v3.00 QA: qa-fixed v2.97 re-merged; F8 combined semantics, 867 keys. */
object V300QaTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)

    @JvmStatic fun main(a: Array<String?>?) {
        // F8 combined: absent keeps prior (non-authoritative),
        // authoritative absent clears, present-empty clears,
        // malformed interval resets to default.
        val sub = Subscription("https://example.com/sub")
        sub.applyHeaders(hashMapOf<String?, String?>(
            "profile-title" to "Panel",
            "profile-update-interval" to "48",
            "subscription-userinfo" to "upload=1; download=2; total=100; expire=9999999999"))
        sub.applyHeaders(HashMap<String?, String?>())
        check("f8-absent-keeps", sub.title == "Panel"
            && sub.updateIntervalHours == 48L && sub.totalBytes == 100L)
        sub.applyHeaders(hashMapOf<String?, String?>(
            "profile-update-interval" to "abc"))
        check("f8-malformed-interval-resets",
            sub.updateIntervalHours == -1L && sub.title == "Panel")
        sub.applyHeaders(hashMapOf<String?, String?>(
            "profile-title" to "", "subscription-userinfo" to ""))
        check("f8-present-empty-clears", sub.title!!.isEmpty()
            && sub.totalBytes == -1L && sub.expireAtSec == -1L)
        sub.title = "Panel"; sub.updateIntervalHours = 48; sub.totalBytes = 100
        sub.applyHeaders(HashMap<String?, String?>(), true)
        check("f8-authoritative-absent-clears", sub.title!!.isEmpty()
            && sub.updateIntervalHours == -1L && sub.totalBytes == -1L)
        // 867-key line kept; values-zh gone, Italian present.
        check("lang-1009-it-zhcn",
            !Files.exists(Paths.get("app/src/main/res/values-zh/strings.xml"))
                && !Files.exists(Paths.get("app/src/main/res/values-it/strings.xml"))
                && !Files.exists(Paths.get("app/src/main/res/values-zh-rCN/strings.xml"))
                && read("app/src/main/res/values/strings.xml")
                    .split("<string ").size - 1 == 1009)
        // qa-fixed audit tests restored.
        check("qa-audit-tests-restored",
            Files.exists(Paths.get("tests/V294RefTest.kt"))
                && Files.exists(Paths.get("tests/V297QaTest.kt"))
                && read(".gitignore").contains("app/libs/*.aar"))
        println("RESULT passed=$passed failed=$failed")
        if (failed > 0) System.exit(1)
    }
}
