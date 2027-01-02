package com.ali.icyng

import java.util.*

open class V275Test {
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
        @JvmStatic fun main(a: Array<String?>?) {
            // backup setting types
            check("type-bool-ok", StoreData.backupSettingTypeMatches("iranBypass", 'b'))
            check("type-bool-string-rejected", !(StoreData.backupSettingTypeMatches("iranBypass", 's')))
            check("type-int-ok", StoreData.backupSettingTypeMatches("mtu", 'i'))
            check("type-int-string-rejected", !(StoreData.backupSettingTypeMatches("mtu", 's')))
            check("type-string-ok", StoreData.backupSettingTypeMatches("theme", 's'))
            check("type-long-ok", StoreData.backupSettingTypeMatches("updateIntervalHours", 'l'))
            var `in`: MutableMap<String?, String?>? = LinkedHashMap<String?, String?>()
            (`in`)!!.put("iranBypass", "s:false")
            (`in`)!!.put("mtu", "i:1280")
            (`in`)!!.put("theme", "s:dark")
            var filtered: MutableMap<String?, String?>? = StoreData.filterBackupSettings(`in`)
            check("filter-drops-wrong-type", (((filtered)!!.size == 2) && !((filtered)!!.containsKey("iranBypass"))))
            // profileJson no subscription leak
            var p: Profile? = Profile()
            (p)!!.protocol = "vless"
            (p)!!.address = "h.example.com"
            (p)!!.port = 443
            (p)!!.credential = "11111111-1111-1111-1111-111111111111"
            (p)!!.name = "x"
            (p)!!.subscription = "https://example.com/sub?token=abc"
            (p)!!.subscriptionId = "sid1"
            (p)!!.manual = false
            (p)!!.pingMs = (42).toLong()
            var json: String? = StoreData.profileJson(p)
            check("profilejson-no-sub", ((!((json)!!.contains("example.com/sub")) && !((json)!!.contains("sid1"))) && !((json)!!.contains("\"ping\""))))
            check("profilejson-reimport", ((Profile.parseImport(json))!!.size == 1))
            // Notify-only: dead sums-install helper is gone.
            check("sums-helper-removed", Updater::class.java.methods.none { it.name == "isSignedSumsAsset" })
            var hex: String? = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
            var html: String? = ((("<a href=\"/IcyClient/IcyNG/releases/download/v2.75/IcyNG-v2.75-arm64-v8a.apk\">a</a>" + " sha256:") + hex) + " <a href=\"/IcyClient/IcyNG/releases/download/v2.75/SHA256SUMS.txt\">s</a>")
            var assets: MutableList<Updater.Asset?>? = Updater.parseExpandedAssets(html, "v2.75")
            check("expanded-digest", ((((assets)!!.size == 2) && ((("sha256:" + hex)))!!.equals(((assets)!!.`get`(0))!!.digest)) && (((assets)!!.`get`(1))!!.digest)!!.isEmpty()))
            check("expected-sha-helper-removed", Updater::class.java.methods.none { it.name == "expectedSha256" })
            // health redact
            check("redact-obfsPassword", !((Health.redact("obfsPassword=shortpw"))!!.contains("shortpw")))
            check("redact-json-psk", !((Health.redact("{\"psk\":\"shortpw\"}"))!!.contains("shortpw")))
            check("redact-json-obfs", !((Health.redact("{\"obfsPassword\":\"shortpw\"}"))!!.contains("shortpw")))
            // routing tester precedence + regexp
            var geo: Routing.Rule? = Routing.Rule("g", Routing.ACTION_DIRECT)
            ((geo)!!.domains)!!.add("geosite:ir")
            var definite: Routing.Rule? = Routing.Rule("d", Routing.ACTION_BLOCK)
            ((definite)!!.domains)!!.add("domain:example.com")
            var r: Routing.EvalResult? = Routing.evaluate(java.util.Arrays.asList(geo, definite), "example.com", "", 443, "tcp")
            check("geo-pending-beats-later-match", (((r)!!.verdict == Routing.Verdict.GEO_CORE_DECIDES) && ((r)!!.rule == geo)))
            var rx: Routing.Rule? = Routing.Rule("rx", Routing.ACTION_DIRECT)
            ((rx)!!.domains)!!.add("regexp:^.*\\.example\\.com\$")
            check("regexp-match", ((Routing.evaluate(java.util.Arrays.asList(rx), "a.example.com", "", 443, "tcp"))!!.verdict == Routing.Verdict.MATCH))
            check("regexp-nomatch", ((Routing.evaluate(java.util.Arrays.asList(rx), "a.other.com", "", 443, "tcp"))!!.verdict == Routing.Verdict.NO_MATCH))
            // Aether editor strict lists
            check("iplist-bad-octet", !(AetherEditor.validIpList("999.1.1.1")))
            check("iplist-bad-port", !(AetherEditor.validIpList("1.2.3.4:99999")))
            check("iplist-bad-v6", !(AetherEditor.validIpList(":::")))
            check("iplist-good", AetherEditor.validIpList("1.2.3.4:443, [2001:db8::1]:443"))
            check("hostport-double-dot", !(AetherEditor.validHostPort("a..b:443")))
            check("hostport-good", AetherEditor.validHostPort("a.example.com:443"))
            // AntiDpi ranges
            var ad: AntiDpi? = AntiDpi()
            (ad)!!.fragmentEnabled = true
            (ad)!!.fragmentLengths = "20-10"
            (ad)!!.fragmentDelays = "10-20"
            check("frag-reversed-rejected", ((ad)!!.validate())!!.contains("bad-fragment-lengths"))
            (ad)!!.fragmentLengths = "10-20"
            (ad)!!.fragmentMaxSplit = "1,2"
            check("maxsplit-csv-rejected", (((ad)!!.validate())!!.contains("bad-fragment-maxsplit") || (((ad)!!.validate())!!.toString())!!.contains("maxsplit")))
            (ad)!!.fragmentMaxSplit = "99999999"
            check("maxsplit-huge-rejected", (((ad)!!.validate())!!.toString())!!.contains("maxsplit"))
            (ad)!!.fragmentMaxSplit = "3"
            check("frag-good", !((((ad)!!.validate())!!.toString())!!.contains("fragment")))
            (System.out)!!.println((((("V275: " + passed) + " passed, ") + failed) + " failed"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
