package com.ali.icyng

import java.io.File

// vc33000 fix2 group E keeper: reaudit defects
// 31,33,34,35,36,38,39,40,67,68,69,70,71,72,73,74,75,76,77,79
// (79 LAN part) + endpoint-scan exitPortFor (P1-4 scan path).
object V33000Fix2GroupETest {
    @JvmStatic fun main(args: Array<String>) {
        var passed = 0; var failed = 0
        fun check(name: String, ok: Boolean) {
            if (ok) passed++ else { failed++; println("FAIL $name") }
        }
        fun read(p: String): String = File(p).readText()
        val ma = read(
            "app/src/main/java/com/ali/icyng/MainActivity.kt")
        val manifest = read("app/src/main/AndroidManifest.xml")

        // 31/71 preset preview + copy, no dead Save.
        val locked = Routing.Rule("locked.example",
            Routing.ACTION_DIRECT).apply { locked = true }
        val open1 = Routing.Rule("a.example", Routing.ACTION_PROXY)
        val counts = Routing.presetReplaceCounts(
            arrayListOf(locked, open1, null))
        check("preset-counts", counts[0] == 1 && counts[1] == 1)
        check("preset-preview-confirm",
            ma.contains("R.string.preset_import_preview") &&
            ma.contains("Routing.presetReplaceCounts"))
        check("preset-export-copy",
            ma.contains("R.string.preset_copy") &&
            !ma.contains("\"Routing preset export\""))

        // 33 QR unique name + revoke + bitmap copy.
        check("qr-unique-revoke-copy",
            ma.contains("\"icyng-qr-\" +") &&
            ma.contains("revokeUriPermission") &&
            ma.contains("bmpCopy") &&
            !ma.contains("\"icyng-qr.png\""))

        // 34 no hardcoded fa/en warnText/explain remains.
        check("no-warntext", !Regex("""warnText\(\s*"""").containsMatchIn(ma) &&
            !Regex("""\bexplain\(""").containsMatchIn(ma))
        check("hc-keys-used", ma.contains("R.string.hc_001"))

        // 35/77 app font scale only; SP applies system once.
        check("fontscale-clamped",
            ma.contains("Math.min(1.5f, Math.max(0.85f, sys5)) / sys5"))
        check("fontscale-views",
            ma.contains("14f * fontScale()") &&
            ma.contains("22f * fontScale()"))

        // 36 AMOLED effective dark.
        check("amoled-dark",
            Theme.isDarkEffective("light", false, "amoled") &&
            !Theme.isDarkEffective("light", false, "blue") &&
            Theme.isDarkEffective("dark", false, "blue"))

        // 38 no directBootAware / locked-boot claim.
        check("no-directboot",
            !manifest.contains("android:directBootAware") &&
            !manifest.contains("LOCKED_BOOT_COMPLETED"))

        // 39/74 Tasker per-config tokens, caller, scroll.
        val tasker = read(
            "app/src/main/java/com/ali/icyng/TaskerPlugin.kt")
        check("tasker-per-config-token",
            tasker.contains("fun addToken") &&
            tasker.contains("fun tokenAccepted") &&
            tasker.contains("\"taskerTokens\"") &&
            tasker.contains("callingPackage") &&
            tasker.contains("R.string.tasker_token_warning"))
        check("tasker-scroll-insets",
            tasker.contains("ScrollView") &&
            tasker.contains("setOnApplyWindowInsetsListener"))

        // 40 dead observatoryType row gone.
        check("no-observatory-type-row",
            !ma.contains("\"observatoryType\", \"leastPing\""))

        // 67 preview shows masked full URL, not host only.
        check("masked-url",
            Routing.maskedUrlForPreview(
                "https://user:pw@h.example/sub?token=abc&x=1#f") ==
                "https://***@h.example/sub?token=***&x=***")
        check("preview-full-url",
            ma.contains("import_preview_subscription_full"))

        // 68 SEND dedupe/burst + safeStart nonce.
        check("send-spam-guard",
            ma.contains("lastShareHash") &&
            ma.contains("consumeSafeStartNonce"))

        // 69 notification re-ask with rationale + cooldown.
        check("notif-reask",
            ma.contains("shouldShowRequestPermissionRationale") &&
            ma.contains("notifPermAskedAtMs"))

        // 70 exactly one lanShare toggle row.
        check("one-lanshare-toggle",
            ma.split("toggle(getString(R.string.set_share_lan)")
                .size - 1 == 1 &&
            !ma.contains("R.string.set_allow_lan"))

        // 72 speed caps + warning.
        check("speed-caps",
            SpeedTest.MAX_DOWNLOAD_BYTES == 40000000L &&
            SpeedTest.MAX_UPLOAD_BYTES == 40000000L &&
            SpeedTest.uploadCapReached(40000000L) &&
            !SpeedTest.uploadCapReached(39999999L) &&
            ma.contains("R.string.speed_data_warning"))

        // 73 QR close + descriptions in both modes.
        val qr = read(
            "app/src/main/java/com/ali/icyng/QrScanActivity.kt")
        check("qr-close-desc",
            qr.split("R.string.qr_close").size - 1 >= 2 &&
            qr.contains("R.string.qr_torch") &&
            qr.contains("R.string.qr_zoom_in") &&
            qr.contains("R.string.qr_preview_desc"))

        // 75 widget locale direction + preview text.
        for (w in listOf("widget_icyng")) {
            val lay = read("app/src/main/res/layout/$w.xml")
            check("widget-$w",
                lay.contains("layoutDirection=\"locale\"") &&
                lay.contains("android:text=\"@string/widget_disconnected\""))
        }

        // 76 per-app language honoured.
        val l10n = read("app/src/main/java/com/ali/icyng/L10n.kt")
        check("per-app-locale",
            l10n.contains("LocaleManager") &&
            l10n.contains("applicationLocales") &&
            l10n.contains("appLocales(ctx)"))

        // 77 unused medium font deleted.
        check("no-medium-font",
            !File("app/src/main/res/font/vazirmatn_medium.ttf")
                .exists())

        // 79 short LAN explain is a string key now.
        val en = read("app/src/main/res/values/strings.xml")
        check("lan-short",
            en.contains("LAN devices connect with the proxy"))

        // P1-4 scan path uses instance exit port.
        check("scan-exit-port",
            ma.contains("(engine)!!.exitPortFor(tmp)") &&
            !ma.contains("AetherEngine.socksPortFor(tmp)"))

        // Strings: 1006 keys x 16, equal sets.
        val res = File("app/src/main/res")
        val dirs = res.listFiles()!!.filter {
            it.isDirectory && it.name.startsWith("values") }
        check("locales-5", dirs.size == 5)
        val keyRe = Regex("""<string name="([^"]+)">""")
        val sets = dirs.map { d ->
            keyRe.findAll(File(d, "strings.xml").readText())
                .map { it.groupValues[1] }.toSet() }
        check("strings-1006x5",
            sets.all { it.size == 1006 && it == sets[0] })

        // Manifest invariants kept.
        check("manifest-invariants",
            manifest.contains("CHANGE_NETWORK_STATE") &&
            manifest.contains("QUERY_ALL_PACKAGES") &&
            !manifest.contains("<permission"))

        println("V33000Fix2GroupETest: $passed passed, $failed failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
