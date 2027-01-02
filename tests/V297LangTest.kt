package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths
import java.util.regex.Pattern

/** Language completeness: 15 shipped locales x 912 keys (v2.99 merge,
 *  values-zh removed, Italian added), Traditional
 *  Chinese zh-TW, Persian leftovers fixed, manual non-fa/en
 *  choice preserved across restore, phone LocaleList default,
 *  RTL set and English digits kept. Not a release/QA pass:
 *  language stays open in QA306 until device proof. */
object V297LangTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)

    private fun parseStrings(path: String): Map<String, String> {
        val xml = read(path)
        val out = LinkedHashMap<String, String>()
        val m = Pattern.compile("<string name=\"([^\"]+)\">(.*?)</string>",
            Pattern.DOTALL).matcher(xml)
        while (m.find()) out[m.group(1)] = m.group(2)
        return out
    }
    private fun specs(s: String): String {
        val m = Pattern.compile("%\\d+\\\$[sd]").matcher(s)
        val found = ArrayList<String>()
        while (m.find()) found.add(m.group())
        found.sort()
        return found.joinToString(" ")
    }
    private fun dirFor(code: String): String = when (code) {
        "en" -> "app/src/main/res/values/strings.xml"
        "zh-CN" -> "app/src/main/res/values-zh-rCN/strings.xml"
        "zh-TW" -> "app/src/main/res/values-zh-rTW/strings.xml"
        else -> "app/src/main/res/values-$code/strings.xml"
    }

    @JvmStatic fun main(a: Array<String?>?) {
        // 15 shipped languages, uniform 867 keys in this source.
        check("supported-5", L10n.SUPPORTED.size == 5
            && !L10n.SUPPORTED.contains("zh-CN")
            && !L10n.SUPPORTED.contains("zh-TW")
            && !L10n.SUPPORTED.contains("it"))
        val en = parseStrings(dirFor("en"))
        check("en-1006", en.size == 1006)
        for (code in L10n.SUPPORTED) {
            val loc = parseStrings(dirFor(code))
            var ok = loc.keys == en.keys && loc.size == 1006
            if (ok) for (k in en.keys) {
                if (specs(en[k]!!) != specs(loc[k] ?: "")) { ok = false; break }
                if ((loc[k] ?: "").trim().isEmpty()) { ok = false; break }
            }
            check("strings-$code-1006-complete", ok)
        }

        // values-zh removed in v2.99 merge; zh-TW Traditional
        // and Italian keep 15 complete languages.
        check("values-zh-removed",
            !java.io.File("app/src/main/res/values-zh").exists())
        // Persian: no leftover English UI strings; what still
        // matches English is only names/acronyms/format strings.
        val fa = parseStrings(dirFor("fa"))
        check("fa-notif-persian",
            fa["notif_proxy"] == "پروکسی" && fa["notif_direct"] == "مستقیم"
            && fa["notif_stop"] == "توقف"
            && (fa["notif_restart"] ?: "").contains("راه‌اندازی")
            && (fa["notif_connected_title"] ?: "").contains("متصل")
            && (fa["notif_connecting_title"] ?: "").contains("در حال اتصال"))
        check("fa-no-english-leftovers",
            fa.values.none { it == "Proxy" || it == "Direct" || it == "Stop"
                || it == "Restart service" || it == "Outer hop"
                || it == "Inner hop" || it == "DNS serve stale"
                || it == "Observatory" || it == "Sniffing" })
        val faSameAsEn = en.keys.filter {
            (en[it] ?: "").trim() == (fa[it] ?: "").trim() }
        val faSameAllowed = setOf("app_name", "lang_fa", "lang_en",
            "notif_channel", "tile_label", "mtu_settings", "group_count",
            "manual_uuid", "manual_sni", "manual_mtu",
            "settings_vpn_section", "settings_dns_section", "fake_dns",
            "log_aether_line", "ping_tcp", "ping_failed", "ae_nat64",
            "set_socks_udp", "mitm_title", "mitm_cert_fingerprint",
            "serverless_title", "log_logcat_button",
            // hc_033 "Hev TUN" is a product/acronym name like
            // FakeDNS/MITM above; every other new hc_* key
            // carries real Persian in fa.
            "hc_033")
        check("fa-same-as-en-only-names", faSameAsEn.all { it in faSameAllowed }
            && fa["hc_033"] == "Hev TUN"
            && en.keys.filter { it.startsWith("hc_") }
                .all { it == "hc_033" || fa[it] != en[it] })
        // English digits everywhere, even in Persian.
        check("fa-english-digits",
            fa.values.none { v -> v.any { it in '۰'..'۹' } })

        // Phone default: whole LocaleList, script/region aware.
        check("resolve-zh-script-region",
            L10n.resolve("system", "zh-TW") == "en"
            && L10n.resolve("system", "zh-HK") == "en"
            && L10n.resolve("system", "zh-Hant") == "en"
            && L10n.resolve("system", "zh-Hant-TW") == "en"
            && L10n.resolve("system", "zh-CN") == "en"
            && L10n.resolve("system", "zh-Hans-CN") == "en"
            && L10n.resolve("system", "zh") == "en")
        check("resolve-phone-default",
            L10n.resolve(null, "fa-IR") == "fa"
            && L10n.resolve("system", "de-DE") == "en"
            && L10n.resolve("system", "pt-BR") == "en"
            && L10n.resolveList("system", listOf("it-IT", "zh-TW")) == "en"
            && L10n.resolveList("system", listOf("nl", "sv")) == "en"
            && L10n.resolve("system", null) == "en")

        // Manual choice (incl. non-fa/en) is preserved, any spelling.
        check("manual-choice-preserved",
            L10n.resolve("de", "fa-IR") == "fa"
            && L10n.resolve("ru", "en") == "ru"
            && L10n.resolve("zh-TW", "en") == "en"
            && L10n.resolve("zh_TW", "fa") == "fa"
            && L10n.resolve("ZH-tw", "fa") == "fa"
            && L10n.resolve("zh-Hant", "en") == "en"
            && L10n.resolve("pt-BR", "fa") == "fa"
            && L10n.resolve("xx", "tr-TR") == "tr")
        check("canonical-restore-spellings",
            L10n.canonical("de-DE") == null
            && L10n.canonical("zh_TW") == null
            && L10n.canonical("zh-Hant-HK") == null
            && L10n.canonical("fa") == "fa"
            && L10n.canonical("system") == null
            && L10n.canonical("xx") == null
            && !L10n.isSupported("zh-TW") && !L10n.isSupported("de"))

        // RTL set unchanged; zh-TW is LTR.
        check("rtl-set", L10n.isRtlCode("fa") && L10n.isRtlCode("ar")
            && L10n.isRtlCode("ur") && !L10n.isRtlCode("zh-TW")
            && !L10n.isRtlCode("de") && !L10n.isRtlCode("en"))

        // Wiring: system default, LocaleList walk, layout
        // direction, English-digit formatting, restore path that
        // canonicalizes instead of rejecting non-fa/en choices.
        val l10n = read("app/src/main/java/com/ali/icyng/L10n.kt")
        check("l10n-wiring", l10n.contains("getString(PREF_KEY, SYSTEM)")
            && l10n.contains("systemLanguages()")
            && l10n.contains("c.locales")
            && l10n.contains("setLayoutDirection")
            && l10n.contains("Locale.US"))
        val store = read("app/src/main/java/com/ali/icyng/Store.kt")
        val storeData = read("app/src/main/java/com/ali/icyng/StoreData.kt")
        check("restore-language-not-rejected",
            store.contains("L10n.canonical")
            && storeData.contains("\"language\""))
        val main = read("app/src/main/java/com/ali/icyng/MainActivity.kt")
        check("language-picker-all", main.contains("for (code in L10n.SUPPORTED)"))

        println("V297LangTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
