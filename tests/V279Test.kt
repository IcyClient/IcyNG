package com.ali.icyng

import java.util.*

open class V279Test {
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
            var uuid: String? = "11111111-1111-1111-1111-111111111111"
            // scan probe port: manual scan of chain profile -> main bind
            var chain: Profile? = Profile.parse("aether://?protocol=masque&psiphon=chain&peer=1.2.3.4:443#x")
            (chain)!!.manualScan = true
            check("scan-chain-probe-main-port", (AetherEngine.socksPortFor(chain) == -(1)))
            (chain)!!.manualScan = false
            check("chain-port-psiphon", (AetherEngine.socksPortFor(chain) == -(1)))
            // preview never discloses live session ports
            var f: AetherEditor.Fields? = AetherEditor.Fields()
            check("preview-no-session-port", (!((AetherEditor.previewCommand(f))!!.contains("1819")) && !((AetherEditor.previewCommand(f))!!.contains("1821"))))
            // tactics UI chooser + chain transform + health dead-engine
            var main: String? = read("MainActivity.kt")
            var svc: String? = read("IcyVpnService.kt")
            check("tactics-chooser", ((main)!!.contains("ae_psiphon_tactics_mode") && (main)!!.contains("(f)!!.psiphonTacticsMode")))
            check("chain-profile-transform", (svc)!!.contains("(o)!!.chainProfile = engineProfile"))
            check("health-engine-dead", (svc)!!.contains("engine process died"))
            check("scan-latest-endpoint", (main)!!.contains("(ep)!!.`set`(e)"))
            check("updater-download-guard", (main)!!.contains("openUpdateReleasePage") && !(main)!!.contains("updateDownloadInFlight")) // notify-only
            check("rules-reconnect", (main)!!.contains("reconnectAfterSettings()\n                toast(getString(R.string.rules_added))"))
            // subscription header sticky origin (fetcher keeps initial origin)
            check("header-sticky-origin", (read("SubscriptionFetcher.kt"))!!.contains("Origin stays the INITIAL url"))
            var h: MutableMap<String?, String?>? = LinkedHashMap<String?, String?>()
            (h)!!.put("Authorization", "Bearer SECRET")
            (h)!!.put("User-Agent", "UA")
            check("header-cross-origin-strip", !((Subscription.headersForHop(h, "https://a.example/sub", "https://b.example/x"))!!.containsKey("Authorization")))
            // redactedLink secrets + manual
            var ae: Profile? = Profile.parse("aether://?protocol=masque&upstream=socks5://u:secretpw@h:1080&psiphon_tactics={\"k\":\"secretpw\"}#x")
            check("redacted-aether-secret", !(((ae)!!.redactedLink())!!.contains("secretpw")))
            var trojan: Profile? = Profile()
            (trojan)!!.protocol = "trojan"
            (trojan)!!.address = "example.com"
            (trojan)!!.port = 443
            (trojan)!!.credential = "pw123"
            (trojan)!!.name = "t"
            check("redacted-manual-nonempty", (!(((trojan)!!.redactedLink())!!.isEmpty()) && !(((trojan)!!.redactedLink())!!.contains("pw123"))))
            // stale rawLink export
            var stale: Profile? = Profile.parse("trojan://oldpw@example.com:443#t")
            (stale)!!.credential = "newpw"
            check("export-fresh-credential", (((stale)!!.toLink())!!.contains("newpw") && !(((stale)!!.toLink())!!.contains("oldpw"))))
            var clash: Profile? = Profile.parse("trojan://pw@example.com:443#t")
            ((clash)!!.params)!!.put("clash_password", "oldpw")
            check("export-no-clash-secret", (!(((clash)!!.toLink())!!.contains("oldpw")) && !((StoreData.profileJson(clash))!!.contains("oldpw"))))
            // connectability = builder accepts
            var tuic: Profile? = Profile.parse("tuic://not-a-uuid@example.com:443#x")
            check("tuic-bad-uuid-unsupported", ((tuic == null) || !((tuic)!!.isConnectable())))
            var naive: Profile? = Profile.parse("naive+https://user@example.com:443#x")
            check("naive-no-pass-unsupported", ((naive == null) || !((naive)!!.isConnectable())))
            var reality: Profile? = Profile.parse((("vless://" + uuid) + "@example.com:443?security=reality&pbk=!!!&sid=zzzz#x"))
            check("reality-bad-pbk-unsupported", ((reality == null) || !((reality)!!.isConnectable())))
            var hy2: Profile? = Profile.parse("hysteria2://pw@example.com:443?congestion=bogus&upmbps=-5&ports=99999-1#x")
            check("hy2-bad-params-unsupported", ((hy2 == null) || !((hy2)!!.isConnectable())))
            var xh: Profile? = Profile.parse((("vless://" + uuid) + "@example.com:443?type=xhttp&security=tls&extra=%7B%22futureKey%22%3A1%7D#x"))
            check("xhttp-extra-unknown-stripped", (((xh != null) && (xh)!!.isConnectable()) && !(((xh)!!.`param`("extra"))!!.contains("futureKey"))))
            var masque: Profile? = Profile()
            (masque)!!.protocol = "masque"
            (masque)!!.address = "example.com"
            (masque)!!.port = 443
            check("masque-plain-ready", (masque)!!.isConnectable())
            // merge cap + dedupe empty id
            var e1: Profile? = Profile()
            (e1)!!.protocol = "trojan"
            (e1)!!.id = ""
            var e2: Profile? = Profile()
            (e2)!!.protocol = "trojan"
            (e2)!!.id = ""
            check("dedupe-empty-id", ((Subscription.dedupe(java.util.Arrays.asList(e1, e2)))!!.size == 2))
            // SS SIP002 + socks pass-only
            var ss: Profile? = Profile()
            (ss)!!.protocol = "shadowsocks"
            (ss)!!.address = "example.com"
            (ss)!!.port = 8388
            (ss)!!.credential = "päss>>"
            ((ss)!!.params)!!.put("method", "aes-128-gcm")
            (ss)!!.name = "s"
            var ssLink: String? = (ss)!!.toLink()
            check("ss-base64url", (!((ssLink)!!.contains("+")) && !((ssLink)!!.contains("="))))
            var socks: Profile? = Profile()
            (socks)!!.protocol = "socks"
            (socks)!!.address = "example.com"
            (socks)!!.port = 1080
            (socks)!!.credential = ""
            ((socks)!!.params)!!.put("pass", "secret")
            (socks)!!.name = "s"
            check("socks-pass-only", ((socks)!!.toLink())!!.contains(":secret@"))
            // secret trim: password edge spaces preserved
            var any: Profile? = Profile()
            (any)!!.protocol = "trojan"
            ((any)!!.params)!!.put("security", "tls")
            (any)!!.address = "example.com"
            (any)!!.port = 443
            (any)!!.credential = " pw "
            check("trojan-pass-untrimmed", (XrayConfig.build(any, XrayConfig.Options()))!!.contains("\"password\":\" pw \""))
            // clamp before validate: socks==http repaired
            var vl: Profile? = Profile.parse((("vless://" + uuid) + "@example.com:443?security=tls#x"))
            var o: XrayConfig.Options? = XrayConfig.Options()
            (o)!!.socksPort = 10808
            (o)!!.httpPort = 10808
            (o)!!.localProxy = true
            var clampOk: Boolean = true
            try {
                XrayConfig.build(vl, o)
            } catch (e: Exception) {
                clampOk = false
            }
            check("clamp-port-collision", (clampOk && ((o)!!.socksPort != (o)!!.httpPort)))
            // ads block on custom
            var cust: Profile? = Profile()
            (cust)!!.protocol = "custom"
            ((cust)!!.params)!!.put("rawConfig", (("{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{\"address\":\"example.com\",\"port\":443,\"id\":\"" + uuid) + "\"}}],\"inbounds\":[{\"tag\":\"tun-in\",\"protocol\":\"tun\"}]}"))
            var co: XrayConfig.Options? = XrayConfig.Options()
            (co)!!.blockAds = true
            (co)!!.iranBypass = false
            check("custom-ads-block", (XrayConfig.build(cust, co))!!.contains("geosite:category-ads-all"))
            // updater beta asset
            var rel: Updater.Release? = Updater.Release()
            (rel)!!.tag = "v2.79-beta1"
            var staleA: Updater.Asset? = Updater.Asset()
            (staleA)!!.name = "IcyNG-v2.70-arm64-v8a.apk"
            var freshA: Updater.Asset? = Updater.Asset()
            (freshA)!!.name = "IcyNG-v2.79-arm64-v8a.apk"
            ((rel)!!.assets)!!.add(staleA)
            ((rel)!!.assets)!!.add(freshA)
            check("updater-beta-asset", (Updater.selectAsset(rel, "arm64-v8a") == freshA))
            // feedback telegram cap
            var longRep: String? = Feedback.buildReport("t", java.lang.String.join("", Collections.nCopies(5000, "x")), "2.79", "14", "arm64", "-", "", false)
            check("feedback-telegram-cap", ((Feedback.telegramShareUrl(longRep))!!.length <= 7000))
            // geo categories
            var dir: java.io.File? = (java.nio.file.Files.createTempDirectory("geo279"))!!.toFile()
            var site: java.io.File? = java.io.File(dir, "geosite.dat")
            java.nio.file.Files.write(((site)!!.toPath())!!, "category-ir".toByteArray(charset("UTF-8")))
            check("geo-missing-categories", !(GeoUpdate.hasRequiredGeoCategories(site, "geosite.dat")))
            // Real protobuf entries (v3.04 audit): substring
            // text no longer counts as a category; each entry
            // is field1{field1=code}.
            fun geoEntry279(code: String): ByteArray {
                var cb = code.toByteArray(charset("UTF-8"))
                var inner = byteArrayOf(0x0a, cb.size.toByte()) + cb
                return byteArrayOf(0x0a, inner.size.toByte()) + inner
            }
            java.nio.file.Files.write(((site)!!.toPath())!!,
                geoEntry279("category-ir") + geoEntry279("category-ads-all")
                    + geoEntry279("category-porn"))
            check("geo-categories-ok", GeoUpdate.hasRequiredGeoCategories(site, "geosite.dat"))
            check("geo-rollback-precheck", !(GeoUpdate.rollbackGeoPair(dir)))
            // siteDomain trailing dot + IDN
            check("site-trailing-dot", "example.com".equals(Routing.siteDomain("www.example.com.")))
            check("site-idn", ((Routing.siteDomain("مثال.com") != null) && (Routing.siteDomain("مثال.com"))!!.startsWith("xn--")))
            // backup sanitize
            var d: StoreData.Data? = StoreData.Data()
            var sub: Subscription? = Subscription("https://a.example/sub")
            (sub)!!.allowInsecureHttp = true
            ((sub)!!.customHeaders)!!.put("Authorization", "x")
            ((d)!!.subscriptions)!!.add(sub)
            StoreData.sanitizeBackupImport(d)
            check("backup-sanitize", (!((sub)!!.allowInsecureHttp) && ((sub)!!.customHeaders)!!.isEmpty()))
            // version
            var gradle: String? = String((java.nio.file.Files.readAllBytes(java.nio.file.Paths.`get`("app/build.gradle")))!!, charset("UTF-8"))
            check("version-27900", ((gradle)!!.contains("versionCode 33000") && (gradle)!!.contains("versionName '3.04'")))
            check("ua-current", (Subscription.DEFAULT_USER_AGENT)!!.equals("IcyNG/2.88"))
            (System.out)!!.println((((("V279Test " + passed) + " PASS ") + failed) + " FAIL"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
