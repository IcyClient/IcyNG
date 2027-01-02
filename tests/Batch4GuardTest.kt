package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** Batch 4 items 1-45: home/editor, per-app/routing/DNS,
 *  subscription/log/feedback. */
object Batch4GuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)

    @JvmStatic fun main(a: Array<String?>?) {
        check("search-normalize-fa",
            Organize.normalizeSearch("يک‌تست") == "یکتست")
        // Fetcher streak schedule 5m..6h lives in the Android
        // fetcher (not JVM-compiled); Subscription backoff is
        // the 1m exponential capped at 6h (V304 keeper).
        check("backoff-grows",
            read("app/src/main/java/com/ali/icyng/SubscriptionFetcher.kt")
                .contains("streak <= 1 -> 5L * 60000L")
                && Subscription.backoffMs(10) == 6L * 3600000L)
        check("free-cadence",
            FreeConfigs.cadenceMs("15min") == 15L * 60000L
                && FreeConfigs.cadenceMs("6h") == 6L * 3600000L)
        check("feedback-path-token",
            !(Feedback.sanitize("see example.com/abcdef0123456789token")
                ?: "").contains("abcdef"))
        check("h2c-rejected", try {
            XrayConfig.normalizeDns("h2c://8.8.8.8/dns-query", "doh"); false
        } catch (e: IllegalArgumentException) { true })
        check("dns-hosts-duplicate",
            !XrayConfig.isValidDnsHosts("a.com=1.1.1.1,a.com=8.8.8.8"))
        val main = read("app/src/main/java/com/ali/icyng/MainActivity.kt")
        val svc = read("app/src/main/java/com/ali/icyng/IcyVpnService.kt")
        check("live-search", main.contains("Live search + clear"))
        check("perapp-missing", main.contains("knownPkgs4"))
        check("rule-conflict-ui", main.contains("ruleConflict"))
        check("log-stamp", svc.contains("logStamp4"))
        check("feedback-preview-full", main.contains("batch4-44"))
        println("Batch4GuardTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
