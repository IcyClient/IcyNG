package com.ali.icyng

import java.util.*

open class V280Test {
    companion object {
        internal @JvmField var passed: Int = 0
        internal @JvmField var failed: Int = 0
        internal @JvmStatic fun check(n: String?, c: Boolean) {
            if (c) {
                passed++
                (System.out)!!.println(("PASS " + n))
            } else {
                failed++
                (System.out)!!.println(("FAIL " + n))
            }
        }
        internal @JvmStatic fun read(n: String?): String? {
            return String((java.nio.file.Files.readAllBytes(java.nio.file.Paths.`get`(("app/src/main/java/com/ali/icyng/" + n))))!!, charset("UTF-8"))
        }
        @JvmStatic fun main(a: Array<String?>?) {
            // share: fresh generated wins, raw fallback only
            check("share-generated-first", "vless://x".equals(Health.shareableLink(" vless://y ", "vless://x")))
            check("share-raw-fallback", "vless://y".equals(Health.shareableLink(" vless://y ", "")))
            // scoped direct DNS only with iranBypass
            var o: XrayConfig.Options? = XrayConfig.Options()
            (o)!!.directDns = "localhost"
            (o)!!.iranBypass = false
            check("scoped-dns-off-without-iran", (XrayConfig.scopedDnsEntry(o))!!.isEmpty())
            (o)!!.iranBypass = true
            check("scoped-dns-on-with-iran", (XrayConfig.scopedDnsEntry(o))!!.contains("category-ir"))
            // subscription url port
            check("sub-url-port0", !((Subscription.validateUrl("https://example.com:0/sub"))!!.isEmpty()))
            check("sub-url-port-big", !((Subscription.validateUrl("https://example.com:99999/sub"))!!.isEmpty()))
            check("sub-url-ok", (Subscription.validateUrl("https://example.com/sub"))!!.isEmpty())
            // backup allowlist excludes proxy/port pins
            check("backup-no-httpproxyvpn", !(StoreData.backupSettingAllowed("httpProxyVpn")))
            check("backup-no-aetherport", !(StoreData.backupSettingAllowed("aetherListenPort")))
            check("backup-still-theme", StoreData.backupSettingAllowed("theme"))
            // Clash YAML removed; trojan link TLS default kept.
            var r: Profile.ImportResult? = Profile.parseImportResult("proxies:\n- name: t1\ntype: trojan\nserver: example.com\nport: 443\npassword: pw123\n")
            check("clash-yaml-not-imported", ((r)!!.profiles)!!.isEmpty() && (r)!!.truncated)
            check("trojan-link-tls-default", (XrayConfig.build(Profile.parse("trojan://pw123456@example.com:443#t"), XrayConfig.Options()))!!.contains("tlsSettings"))
            // manual build strips internal keys
            var f: ManualProfile.Fields? = ManualProfile.Fields()
            (f)!!.protocol = "trojan"
            (f)!!.address = "example.com"
            (f)!!.port = "443"
            (f)!!.password = "pw123"
            (f)!!.name = "t"
            (f)!!.security = "tls"
            ((f)!!.extraParams)!!.put("detour_credential", "secretpw")
            ((f)!!.extraParams)!!.put("clash_password", "secretpw")
            ((f)!!.extraParams)!!.put("sni", "example.com")
            var link: String? = ManualProfile.build(f)
            check("manual-no-detour-leak", ((!((link)!!.contains("secretpw")) && !((link)!!.contains("detour_"))) && !((link)!!.contains("clash_"))))
            // source-level guards
            var svc: String? = read("IcyVpnService.kt")
            var main: String? = read("MainActivity.kt")
            check("health-downlink-only", (svc)!!.contains("return downBytes"))
            check("flap-connecting-status", (svc)!!.contains("Honest status during flap backoff"))
            check("scan-attempt-escalation", (main)!!.contains("(1 + (attempt / 15))"))
            check("gzip-streaming-cap", (read("SubscriptionFetcher.kt"))!!.contains("gzip bomb"))
            check("backup-import-cap", (main)!!.contains("Backup.MAX_ENVELOPE_CHARS"))
            check("onnewintent-autoconnect", ((main)!!.contains("onNewIntent") && (main)!!.contains("handleAutoConnect(intent)")))
            check("config-change-theme", (main)!!.contains("onConfigurationChanged"))
            check("shareprovider-apk-case", (read("ShareProvider.kt"))!!.contains("lowerName"))
            // batch7-24: atom HTTP error is thrown in both modes;
            // only 404 falls through to /releases/latest.
            check("updater-atom-error", (read("Updater.kt"))!!.contains("else if (((r)!!.status != 404))"))
            check("custom-sniffing-force", (read("XrayConfig.kt"))!!.contains("custom/MITM with sniffing off"))
            (System.out)!!.println(((("RESULT passed=" + passed) + " failed=") + failed))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
