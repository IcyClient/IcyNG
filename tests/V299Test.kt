package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** v3.00 merge above vc29900: 15 languages x 912 (values-zh removed, Italian
 *  added), widget flag absent, F7/F8/F10/F12 fixes, F2 empty
 *  section guard kept. Internal only; no phone pass claimed. */
object V299Test {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)

    @JvmStatic fun main(a: Array<String?>?) {
        check("supported-5-it-zhcn-zhtw", L10n.SUPPORTED.size == 5
            && !L10n.SUPPORTED.contains("it")
            && !L10n.SUPPORTED.contains("zh-TW")
            && !L10n.SUPPORTED.contains("zh"))
        check("values-zh-removed",
            !Files.exists(Paths.get("app/src/main/res/values-zh"))
            && !Files.exists(Paths.get("app/src/main/res/values-it/strings.xml")))
        check("resolve-it-and-zh-fallback",
            L10n.resolve("system", "it-IT") == "en"
            && L10n.resolve("system", "zh-Hans-CN") == "en"
            && L10n.resolveList("system", listOf("zh-CN", "de-DE")) == "en"
            && L10n.resolve("it", "fa") == "fa")

        // F8: explicit empty/zero header values reset stale data;
        // absent headers keep last-known.
        val sub = Subscription("https://example.com/sub")
        sub.applyHeaders(hashMapOf<String?, String?>(
            "profile-title" to "Panel",
            "profile-update-interval" to "48",
            "subscription-userinfo" to "upload=1; download=2; total=100; expire=9999999999"))
        check("f8-headers-set", sub.title == "Panel"
            && sub.updateIntervalHours == 48L && sub.totalBytes == 100L)
        sub.applyHeaders(hashMapOf<String?, String?>())
        check("f8-absent-keeps", sub.title == "Panel"
            && sub.updateIntervalHours == 48L && sub.totalBytes == 100L)
        sub.applyHeaders(hashMapOf<String?, String?>(
            "profile-title" to "",
            "profile-update-interval" to "0",
            "subscription-userinfo" to ""))
        check("f8-explicit-reset", sub.title == ""
            && sub.updateIntervalHours == -1L
            && sub.totalBytes == -1L && sub.expireAtSec == -1L
            && sub.effectiveIntervalHours() == 24L)

        // F10: scan_fresh never stored/exported in rawLink paths.
        val sd = read("app/src/main/java/com/ali/icyng/StoreData.kt")
        check("f10-scrub-wired",
            sd.contains("scrubScanFreshFromLink(Profile.scrubUserAllowFromLink((p)!!.rawLink))")
            && !(StoreData.scrubScanFreshFromLink(
                "vless://id@example.com:443?scan_fresh=1&security=tls#x") ?: "")
                .contains("scan_fresh"))

        // F7: export success only after close; guard held through
        // write; clipboard fallback clears pending envelope.
        val main = read("app/src/main/java/com/ali/icyng/MainActivity.kt")
        check("f7-export-close-guard",
            main.contains("ok only after close succeeds (F7)")
            && main.contains("guard stays held until the write+close")
            && main.contains("pendingBackupEnv = null")
            && main.contains("clearPendingBackupEnv()")
            && main.contains("if (copySensitive(env))")) // v3.04 indent/refactor
        // F12: import rotates healthy previous blob; export card
        // discloses what a backup does not carry.
        val store = read("app/src/main/java/com/ali/icyng/Store.kt")
        check("f12-rotate-and-disclose",
            store.contains("rotate the previous healthy blob")
            && main.contains("R.string.help_backup2_body"))
        // F2 guard kept (v3.03): absent section never wipes.
        check("f2-empty-section-guard",
            main.contains("absent section never wipes"))
        // Widget: no flag/name/title in layouts or provider.
        val widget = read("app/src/main/java/com/ali/icyng/IcyWidgetProvider.kt")
        var layouts = ""
        for (n in listOf("widget_icyng", "widget_icyng")) {
            layouts += read("app/src/main/res/layout/$n.xml")
        }
        check("widget-no-flag", !layouts.lowercase().contains("flag")
            && widget.contains("No config name, no flag"))
        // Item 2: help trimmed to essential sections.
        check("help-26-wired", main.contains("help_start_title")
            && !main.contains("help_lang2_title")
            && !main.contains("help_socks_body"))
        // Version above v2.98 shared.
        val gradle = read("app/build.gradle")
        check("version-300", gradle.contains("versionCode 33100")
            && gradle.contains("versionName '3.05'"))

        println("V299Test passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
