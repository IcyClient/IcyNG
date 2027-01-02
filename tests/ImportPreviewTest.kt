package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/**
 * Keeper tests for preview-first QR/text import on vc30600:
 * subscription-link recognition, invalid-input and cancel safety
 * (no save/fetch/selection move before confirmation), and
 * selection/data preservation after a confirmed import.
 * Synthetic only; no network and no real subscription.
 */
object ImportPreviewTest {
    private var passed = 0
    private var failed = 0

    private fun check(name: String, condition: Boolean) {
        if (condition) {
            passed++
            println("PASS $name")
        } else {
            failed++
            println("FAIL $name")
        }
    }

    private fun read(path: String): String =
        String(Files.readAllBytes(Paths.get(path)), Charsets.UTF_8)

    @JvmStatic fun main(args: Array<String?>?) {
        // ---- Subscription-link recognition ----
        val sub = "https://panel.example.com/sub/token123"
        check("sub-plain-recognized",
            Subscription.importSubscriptionUrl(sub) == sub)
        check("sub-query-recognized",
            Subscription.importSubscriptionUrl(
                "https://panel.example.com/sub?token=abc") ==
                "https://panel.example.com/sub?token=abc")
        check("sub-root-recognized",
            Subscription.importSubscriptionUrl(
                "https://panel.example.com") ==
                "https://panel.example.com")
        check("sub-explicit-port-path-recognized",
            Subscription.importSubscriptionUrl(
                "https://panel.example.com:8443/sub/token123") ==
                "https://panel.example.com:8443/sub/token123")
        check("sub-fragment-recognized",
            Subscription.importSubscriptionUrl(
                "https://panel.example.com/sub/token123#My%20Sub") ==
                "https://panel.example.com/sub/token123#My%20Sub")
        check("sub-quoted-recognized",
            Subscription.importSubscriptionUrl("  \"$sub\"  ") == sub)
        check("sub-host-preview-hides-token",
            Subscription.importSubscriptionHost(sub) ==
                "panel.example.com")

        // Shapes that must stay ordinary profile parsing / invalid.
        check("http-sub-not-recognized",
            Subscription.importSubscriptionUrl(
                "http://panel.example.com/sub/token123") == "")
        check("https-proxy-root-not-subscription",
            Subscription.importSubscriptionUrl(
                "https://proxy.example.com:443") == "")
        check("https-proxy-root-parses-as-profile",
            Profile.parseImport(
                "https://proxy.example.com:443")!!.size == 1)
        check("userinfo-not-subscription",
            Subscription.importSubscriptionUrl(
                "https://user:pass@panel.example.com/sub") == "")
        check("private-host-not-subscription",
            Subscription.importSubscriptionUrl(
                "https://127.0.0.1/sub/token123") == "")
        check("mixed-input-not-lone-subscription",
            Subscription.importSubscriptionUrl(
                sub + "\nvless://11111111-1111-4111-8111-" +
                    "111111111111@example.com:443#one") == "")
        check("blank-not-subscription",
            Subscription.importSubscriptionUrl("  ") == "")
        check("null-not-subscription",
            Subscription.importSubscriptionUrl(null) == "")

        // ---- Selection preservation ----
        check("selected-existing-preserved",
            Subscription.selectedIdAfterImport("keep-me", "new-one") ==
                "keep-me")
        check("selected-empty-falls-back-first-available",
            Subscription.selectedIdAfterImport("", "first") == "first")
        check("selected-null-falls-back-first-available",
            Subscription.selectedIdAfterImport(null, "first") == "first")
        check("selected-none-stays-empty",
            Subscription.selectedIdAfterImport("", null) == "")

        // ---- Invalid input leaves existing data untouched ----
        val existing = Profile()
        existing.id = "existing-id"
        existing.name = "Existing"
        existing.manual = false
        val current = mutableListOf<Profile?>(existing)
        val invalid = Profile.parseImportResult(
            "https://127.0.0.1/sub/token123")!!
        check("invalid-private-sub-no-profiles",
            invalid.profiles!!.isEmpty())
        check("invalid-input-existing-data-kept",
            current.size == 1 && current[0]!!.id == "existing-id" &&
                !current[0]!!.manual)

        // ---- Parsing/preview alone does not mutate existing data ----
        val link = "vless://11111111-1111-4111-8111-" +
            "111111111111@example.com:443?security=tls#Imported"
        val parsed = Profile.parseImportResult(link)!!
        check("preview-parse-finds-one", parsed.profiles!!.size == 1)
        check("preview-parse-does-not-save",
            current.size == 1 && current[0]!!.id == "existing-id")

        // Confirmed import adds without deleting/replacing existing.
        val added = Subscription.addManual(current, parsed.profiles)
        check("confirmed-import-adds-one", added == 1)
        check("confirmed-import-keeps-existing-first",
            current.size == 2 && current[0]!!.id == "existing-id")
        check("confirmed-import-selection-preserved",
            Subscription.selectedIdAfterImport(
                "existing-id", current[0]!!.id) == "existing-id")

        // Re-importing the same config is a duplicate, not a delete.
        val duplicate = Profile.parseImportResult(link)!!
        val addedAgain =
            Subscription.addManual(current, duplicate.profiles)
        check("duplicate-import-adds-none", addedAgain == 0)
        check("duplicate-import-keeps-all", current.size == 2)

        // ---- Source guards: confirmation gates save and fetch ----
        val main = read(
            "app/src/main/java/com/ali/icyng/MainActivity.kt")
        val importStart = main.indexOf("fun importText(text: String?)")
        val importEnd = main.indexOf(
            "/** Built-in QR scanner;", importStart)
        check("importText-found", importStart >= 0 && importEnd > importStart)
        val importSegment = if (importStart >= 0 && importEnd > importStart) {
            main.substring(importStart, importEnd)
        } else {
            ""
        }
        val compact = importSegment.replace(Regex("\\s+"), "")
        check("import-recognizes-subscription-before-profile-parse",
            importSegment.indexOf("importSubscriptionUrl") in
                0 until importSegment.indexOf("parseImportResult"))
        check("import-preview-confirm-sheet",
            importSegment.contains("confirmSheet(") &&
                importSegment.contains("R.string.import_preview_title") &&
                importSegment.contains("R.string.import_preview_profiles") &&
                importSegment.contains(
                    "R.string.import_preview_subscription"))
        check("import-save-only-from-confirm-action",
            compact.contains(
                "Runnable{saveConfirmedImport(found,parsedImport)}"))
        check("import-fetch-only-from-confirm-action",
            compact.contains(
                "Runnable{fetchSubscription(subscriptionUrl)}"))
        check("import-never-persists-new-selection",
            !importSegment.contains("setSelectedId"))
        check("import-preserves-selection-helper",
            importSegment.contains("selectedIdAfterImport"))
        check("import-preview-host-only",
            importSegment.contains("importSubscriptionHost"))

        val fetchStart = main.indexOf("fun fetchSubscription(url: String?)")
        val fetchEnd = main.indexOf("fun promptPaste()", fetchStart)
        val fetchSegment = if (fetchStart >= 0 && fetchEnd > fetchStart) {
            main.substring(fetchStart, fetchEnd)
        } else {
            ""
        }
        check("fetch-preserves-selection-helper",
            fetchSegment.contains("selectedIdAfterImport"))
        check("fetch-never-persists-new-selection",
            !fetchSegment.contains("setSelectedId"))

        // ---- Preview strings exist in every shipped locale ----
        val locales = listOf(
            "values", "values-fa", "values-ar",
            "values-ru", "values-tr")
        for (locale in locales) {
            val strings = read(
                "app/src/main/res/$locale/strings.xml")
            check("preview-strings-$locale",
                strings.contains("name=\"import_preview_title\"") &&
                    strings.contains(
                        "name=\"import_preview_profiles\"") &&
                    strings.contains(
                        "name=\"import_preview_subscription\"") &&
                    strings.contains(
                        "name=\"import_preview_truncated\""))
        }

        println("ImportPreviewTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
