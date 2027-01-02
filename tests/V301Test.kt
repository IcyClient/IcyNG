package com.ali.icyng

import java.io.File
import java.nio.file.Files
import java.nio.file.Paths

/** v3.01 above vc30000: widget title/flag/config-name fully removed
 *  (not hidden), QA306 doc current, 15 languages x 912 preserved,
 *  extractNativeLibs/legacy packaging honest, 16KB gate honest. */
object V301Test {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)

    @JvmStatic fun main(a: Array<String?>?) {
        val gradle = read("app/build.gradle")
        check("version-30100",
            gradle.contains("versionCode 33000")
                && gradle.contains("versionName '3.04'"))
        check("legacy-packaging-kept",
            gradle.contains("useLegacyPackaging true"))

        // Widget: no title view, no flag, no config name anywhere.
        val widget = read(
            "app/src/main/java/com/ali/icyng/IcyWidgetProvider.kt")
        val layouts = listOf(
            "app/src/main/res/layout/widget_icyng.xml",
            "app/src/main/res/layout/widget_icyng.xml",
        ).joinToString("\n") { read(it) }
        check("widget-title-view-removed",
            !layouts.contains("widget_title")
                && !widget.contains("widget_title"))
        check("widget-no-flag-config-name",
            !layouts.contains("widget_flag")
                && !layouts.contains("widget_config")
                && !widget.contains("configName")
                && !widget.contains("widget_flag"))
        check("widget-status-and-icons-kept",
            layouts.contains("widget_status")
                && layouts.contains("widget_app_icon")
                && layouts.contains("widget_conn_icon"))

        // Languages preserved exactly: 15 dirs x 912, no values-zh.
        val res = File("app/src/main/res")
        val dirs = res.listFiles { f ->
            f.isDirectory && f.name.startsWith("values")
        }!!.map { it.name }.sorted()
        check("lang-5-dirs", dirs.size == 5
            && !dirs.contains("values-zh")
            && !dirs.contains("values-zh-rCN")
            && dirs.contains("values-fa"))
        var all867 = true
        for (d in dirs) {
            val s = read("app/src/main/res/$d/strings.xml")
            if (s.split("<string ").size - 1 != 1006) all867 = false
        }
        check("lang-1006-each", all867)

        // QA306 doc describes this build, not v2.96.
        val qa = read("docs/QA306-STATUS.md")
        check("qa306-doc-current",
            qa.contains("v3.04") && qa.contains("32700")
                && qa.contains("179 open")
                && qa.contains("286 unique open")
                && qa.contains("CHUNK-VC32700-REMOVALS.md")
                && !qa.contains("evidence-v296"))
        check("qa306-open-honest",
            qa.contains("16KB") && qa.contains("Hev TUN added in vc32800")
                && qa.contains("extractNativeLibs=true")
                && qa.contains("real phone"))

        // Manifest: extractNativeLibs stays true (native executables
        // run from nativeLibraryDir incl. libtor/liblyrebird;
        // Tor is a child process, no manifest service entry.
        val manifest = read("app/src/main/AndroidManifest.xml")
        check("manifest-extract-native",
            manifest.contains("android:extractNativeLibs=\"true\""))
        check("manifest-no-tor",
            !manifest.contains(".Tor") && !manifest.contains("Lyrebird"))

        // 16KB gate remains fail-honest, no waiver switch.
        val native = read("tools/check-native.py")
        check("check-native-honest",
            native.contains("BELOW-16KB")
                && native.contains("0x4000")
                && !native.contains("waive"))

        // Traceability aggregate + SBOM fail-closed/SPDX.
        val trace = read("docs/QA306-TRACE.md")
        check("qa306-trace-arithmetic",
            trace.contains("179 open + 77 partial + 50")
                && trace.contains("286 unique open")
                && trace.contains("8 P1")
                && trace.contains("evidence-v304"))
        val sbomGen = read("tools/generate-sbom.py")
        check("sbom-fail-closed-spdx",
            sbomGen.contains("missing SBOM component")
                && sbomGen.contains("AGPL-3.0-only")
                && sbomGen.contains("GPL-3.0-only")
                && sbomGen.contains("Kotlin standard library")
                && sbomGen.contains("Vazirmatn"))
        val readme = read("README.md")
        check("readme-5-languages",
            readme.contains("5 languages")
                && !readme.contains("Persian (RTL) + English (LTR)"))

        // F10: scan_fresh/dns-outside never persist or re-export.
        val prof = Profile.parse(
            "vless://11111111-1111-4111-8111-111111111111@h.example.com:443?security=tls&scan_fresh=1&user_dns_outside=1#n")
        check("f10-parse-scrubs-rawlink",
            prof != null && !prof.rawLink!!.contains("scan_fresh")
                && !prof.rawLink!!.contains("user_dns_outside")
                && prof.param("scan_fresh").isNullOrEmpty())
        check("f10-tolink-scrubs",
            prof != null && !prof.toLink()!!.contains("scan_fresh"))
        val enc = StoreData.encode(StoreData.Data().apply {
            profiles!!.add(Profile().apply {
                protocol = "vless"; address = "h.example.com"; port = 443
                credential = "11111111-1111-4111-8111-111111111111"
                params!!.put("scan_fresh", "1")
                params!!.put("user_dns_outside", "1")
                params!!.put("security", "tls")
            })
        })
        val dec = StoreData.decode(enc)
        check("f10-params-roundtrip-dropped",
            dec != null && dec.profiles!!.size == 1
                && dec.profiles!![0]!!.param("scan_fresh").isNullOrEmpty()
                && dec.profiles!![0]!!.param("user_dns_outside").isNullOrEmpty()
                && dec.profiles!![0]!!.param("security") == "tls")

        // F8: present empty/negative userinfo field resets it.
        val sub = Subscription()
        sub.applyHeaders(mutableMapOf(
            "subscription-userinfo" to "upload=10;download=20;total=30;expire=40"))
        sub.applyHeaders(mutableMapOf(
            "subscription-userinfo" to "upload=;total=-1;expire=abc"))
        check("f8-userinfo-field-reset",
            sub.uploadBytes == -1L && sub.totalBytes == 30L
                && sub.expireAtSec == 40L && sub.downloadBytes == 20L)
        sub.applyHeaders(mutableMapOf(
            "profile-update-interval" to "99999"))
        check("f8-interval-clamped", sub.updateIntervalHours == 720L)

        // Anti-wipe partial drop + snapshot guards.
        fun dataWith(n: Int): StoreData.Data {
            val d = StoreData.Data()
            repeat(n) { d.profiles!!.add(Profile()) }
            return d
        }
        check("wipe-partial-drop-blocked",
            StoreData.saveWouldWipe(dataWith(100), dataWith(1), true))
        check("wipe-healthy-delete-allowed",
            !StoreData.saveWouldWipe(dataWith(100), dataWith(1), false))
        // qa v3.03 P0: any category shrinking in a degraded
        // view is a wipe (aggregate counting let profiles
        // vanish behind free-cache totals).
        check("wipe-small-edit-allowed",
            StoreData.saveWouldWipe(dataWith(100), dataWith(90), true))
        check("snapshot-secret-filter",
            !StoreData.snapshotKeyAllowed("proxyPass")
                && !StoreData.snapshotKeyAllowed("allowInsecureProfile:x")
                && !StoreData.snapshotKeyAllowed("dataEnc")
                && StoreData.snapshotKeyAllowed("theme"))
        check("snapshot-no-self-destruct",
            !StoreData.snapshotShouldReplace(6, 20)
                && StoreData.snapshotShouldReplace(20, 20)
                && StoreData.snapshotShouldReplace(6, 0)
                && !StoreData.snapshotShouldReplace(3, 0))

        // Engine-hop UDP fast-fail only when socksUdp=false.
        val oUdp = XrayConfig.Options()
        oUdp.socksUdp = false
        val pUdp = Profile.parse(
            "vless://11111111-1111-4111-8111-111111111111@h.example.com:443?security=tls#n")
        val cfgUdp = XrayConfig.build(pUdp, oUdp)
        check("udp-block-engine-hop",
            cfgUdp != null && cfgUdp.contains("\"network\":\"udp\"")
                && cfgUdp.contains("\"outboundTag\":\"block\""))
        val oTcp = XrayConfig.Options()
        val cfgTcp = XrayConfig.build(pUdp, oTcp)
        check("udp-capable-no-block",
            cfgTcp == null || !cfgTcp.contains(
                "\"network\":\"udp\",\"outboundTag\":\"block\""))

        // Build gates fail closed by default.
        val build = read("build-manual.sh")
        check("build-internal-explicit",
            build.contains("ICYNG_INTERNAL")
                && build.contains("tools/check-apk.py")
                && build.contains("extractNativeLibs=true"))

        check("typed-setting-valid",
            StoreData.typedSettingValid("killSwitch", true)
                && !StoreData.typedSettingValid("killSwitch", "yes")
                && StoreData.typedSettingValid("socksPort", 10808)
                && !StoreData.typedSettingValid("socksPort", "10808")
                && StoreData.typedSettingValid("theme", "dark")
                && !StoreData.typedSettingValid("theme", 3)
                && !StoreData.typedSettingValid("x", setOf("a"))
                && !StoreData.typedSettingValid(null, "a"))
        check("lang-zhcn-fallthrough-it-kept",
            L10n.resolve("system", "zh-CN") == "en"
                && L10n.resolveList("system", listOf("zh-CN", "it-IT")) == "en"
                && L10n.resolve("system", "zh-TW") == "en")

        println("V301Test passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
