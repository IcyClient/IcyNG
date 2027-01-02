package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** v3.02 above vc30100: zh-CN merge completion (16 languages),
 *  degraded-cache anti-wipe, snapshot eligible counts, export
 *  allowlist, delete-all backup clear, probe race budget,
 *  WG outer-only recording, inbound hardening, cred length. */
object V302Test {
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
        check("version-30200", gradle.contains("versionCode 33000")
            && gradle.contains("versionName '3.04'"))

        // zh-CN joins zh-TW + it: 16 complete languages.
        check("supported-5-zhcn-zhtw-it", L10n.SUPPORTED.size == 5
            && !L10n.SUPPORTED.contains("zh-CN")
            && !L10n.SUPPORTED.contains("zh-TW")
            && !L10n.SUPPORTED.contains("it"))
        check("zhcn-resolve", L10n.resolve("system", "zh-CN") == "en"
            && L10n.resolve("system", "zh-Hans") == "en"
            && L10n.resolve("system", "zh-SG") == "en"
            && L10n.resolve("system", "zh") == "en"
            && L10n.resolve("system", "zh-TW") == "en"
            && L10n.resolve("system", "zh-HK") == "en"
            && L10n.resolve("zh_CN", "en") == "en"
           )
        check("degraded-status", StoreData.isDegradedStatus("restored-backup")
            && StoreData.isDegradedStatus("corrupt")
            && StoreData.isDegradedStatus("decrypt-failed")
            && !StoreData.isDegradedStatus("keystore")
            && !StoreData.isDegradedStatus(null))
        check("export-allowlist", StoreData.isExportableStatus("keystore")
            && StoreData.isExportableStatus("legacy-pending")
            && !StoreData.isExportableStatus("plaintext-legacy")
            && !StoreData.isExportableStatus("restored-backup")
            && !StoreData.isExportableStatus("corrupt")
            && !StoreData.isExportableStatus("future-version")
            && !StoreData.isExportableStatus("unknown"))
        val store = read("app/src/main/java/com/ali/icyng/Store.kt")
        check("cache-status-travels", store.contains("cachedStatus")
            && store.contains("isDegradedStatus(cachedStatus)"))

        // Snapshot eligible counts ignore excluded keys.
        val main = HashMap<String?, Any?>()
        for (i in 0 until 30) main["allowInsecureProfile:p$i"] = true
        main["dataEnc"] = "blob"; main["theme"] = "dark"
        val bak = HashMap<String?, Any?>()
        for (k in listOf("theme", "appearance", "language", "fontSize", "logLevel", "dnsMode"))
            bak[k] = "x"
        check("snapshot-eligible-count",
            StoreData.snapshotEligibleCount(main) == 1
                && StoreData.snapshotEligibleCount(bak) == 6
                && StoreData.shouldRestoreSettings(main, bak)
                && !StoreData.shouldRestoreSettings(bak, bak))

        // Delete-all clears rotated backup only when healthy.
        val empty = StoreData.Data()
        check("clear-backup-delete-all",
            StoreData.shouldClearBackup(empty, false)
                && !StoreData.shouldClearBackup(empty, true))

        // Probe race: per-host budget, Serverless window kept.
        check("probe-race-per-try",
            Health.probeRacePerTryMs(1600, 4) == 1600
                && Health.probeRacePerTryMs(9000, 4) == 9000
                && Health.probeRoundTimeoutMs(0, true) == 1000
                && Health.probeRoundTimeoutMs(1, true) == 1500)
        check("keep-tun-stale", Health.keepTunOnStaleCleanup(true, 3, 3)
            && !Health.keepTunOnStaleCleanup(false, 3, 3))

        // Owner: inner hop displayed (IP-only = WG :2408).
        check("gool-remembers-no-fabricated-inner",
            AetherEngine.parseHopEndpointLog(
                "[+] gool remembers 188.114.96.1 as its wireguard endpoint", true) == "188.114.96.1:2408")
        val f = AetherEditor.Fields()
        f.protocol = "gool"; f.innerHop = "5.6.7.8:2408"
        check("gool-apply-clears-inner",
            AetherEditor.applyScannedEndpoint(f, "1.2.3.4:443\n5.6.7.8:2408", 50, "gool")
                && f.outerHop == "1.2.3.4:443" && f.innerHop == "5.6.7.8:2408")
        val f2 = AetherEditor.Fields()
        f2.protocol = "gool"; f2.innerHop = "5.6.7.8:2408"
        check("gool-single-clears-stale-inner",
            AetherEditor.applyScannedEndpoint(f2, "1.2.3.4:443", 50, "gool")
                && f2.innerHop!!.isEmpty())

        // SOCKS credential length cap.
        check("creds-length-cap",
            Health.loopbackCredsUsable("u", "p")
                && Health.loopbackCredsUsable("u".repeat(255), "p".repeat(255))
                && !Health.loopbackCredsUsable("u".repeat(256), "p")
                && !Health.loopbackCredsUsable("u", "p".repeat(256))
                && !Health.loopbackCredsUsable("", "p"))

        // Inbound port-spec expansion cap.
        check("port-spec-cap", XrayConfig.validPortSpec("10808")
            && XrayConfig.validPortSpec("10800-10810")
            && !XrayConfig.validPortSpec("10000-20000")
            && !XrayConfig.validPortSpec("1-65535"))

        check("key-alias-missing-guard",
            store.contains("store key alias missing")
                && store.contains("dataEncBackup"))

        val svc = read("app/src/main/java/com/ali/icyng/IcyVpnService.kt")
        check("notification-always-english",
            svc.contains("L10n.wrapEnglish(this)"))

        // Merged from this side's v3.02 line (widget/QR/snapshot).
        for (l in listOf("widget_icyng","widget_icyng")) {
            val x = read("app/src/main/res/layout/$l.xml").lowercase()
            check("widget-$l-no-flag-no-name", !x.contains("flag") && !x.contains("config_name") && !x.contains("configname") && !x.contains("widget_title"))
        }
        val prov = read("app/src/main/java/com/ali/icyng/IcyWidgetProvider.kt")
        check("widget-provider-no-flag-no-name", !prov.contains("flagEmoji") && !prov.contains("widget_flag") && !prov.contains("configName"))
        fun keys302(d: String) = Regex("<string name=\"([^\"]+)\"").findAll(read("app/src/main/res/$d/strings.xml")).map { it.groupValues[1] }.toSet()
        val en302 = keys302("values")
        val dirs302 = java.nio.file.Files.list(java.nio.file.Paths.get("app/src/main/res")).filter { it.fileName.toString().startsWith("values") }.map { it.fileName.toString() }.toList()
        check("lang-1006-all-equal", en302.size == 1006 && dirs302.size == 5 && dirs302.all { keys302(it) == en302 })
        val sd302 = read("app/src/main/java/com/ali/icyng/StoreData.kt")
        check("f12-snapshot-present", store.contains("dataSnapEnc") && sd302.contains("snapshotEncrypt"))
        val qr302 = read("app/src/main/java/com/ali/icyng/QrScanActivity.kt")
        check("qr-present", qr302.contains("openGalleryPicker"))

        println("V302Test passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
