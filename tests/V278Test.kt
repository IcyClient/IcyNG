package com.ali.icyng

import java.util.*

open class V278Test {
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
            // scan: turbo default, fresh manual scan, no old peer
            check("scan-default-balanced", "balanced".equals(AetherEditor.Fields().scan))
            var ae: Profile? = Profile.parse("aether://1.2.3.4:443?protocol=masque&scan=turbo#ae")
            (ae)!!.manualScan = true
            var args: MutableList<String?>? = AetherEngine.buildArgs(ae, "/tmp/lib", "/tmp/state", 1819, 1821)
            check("manual-scan-fresh-no-peer", ((args)!!.contains("--scan") && !((args)!!.contains("--peer"))))
            var bare: Profile? = Profile.parse("aether://?protocol=masque&peer=1.2.3.4#x")
            check("bare-peer-needs-scan", AetherEngine.needsManualScan(bare))
            var badIp: Profile? = Profile.parse("aether://?protocol=masque&peer=999.999.999.999:443#x")
            check("bad-ipv4-needs-scan", AetherEngine.needsManualScan(badIp))
            var psiOnly: Profile? = Profile.parse("aether://?protocol=masque&psiphon=only&psiphonRegion=DE&psiphonMode=cdn#x")
            var pa: MutableList<String?>? = AetherEngine.buildArgs(psiOnly, "/tmp/lib", "/tmp/state", 1819, 1821)
            check("psiphon-only-aliases", ((pa)!!.contains("DE") && (pa)!!.contains("cdn")))
            var psiScanFail: Boolean = false
            (psiOnly)!!.manualScan = true
            try {
                AetherEngine.buildArgs(psiOnly, "/tmp/lib", "/tmp/state", 1819, 1821)
            } catch (e: Exception) {
                psiScanFail = true
            }
            check("psiphon-only-manual-scan-explicit", psiScanFail)
            // editor round-trip peer + psiphon shape
            var peerP: Profile? = Profile.parse("aether://?protocol=masque&peer=5.6.7.8:8443#x")
            var pf: AetherEditor.Fields? = AetherEditor.fromProfile(peerP)
            check("peer-roundtrip", ("5.6.7.8".equals((pf)!!.address) && ((pf)!!.port == 8443)))
            var shapeP: Profile? = Profile.parse("aether://?protocol=masque&psiphon_shape=chain#x")
            check("psiphon-shape-alias", "chain".equals((AetherEditor.fromProfile(shapeP))!!.psiphon))
            var tf: AetherEditor.Fields? = AetherEditor.Fields()
            (tf)!!.psiphon = "only"
            (tf)!!.psiphonTacticsMode = "on"
            (tf)!!.psiphonTactics = ""
            check("tactics-on-needs-json", (AetherEditor.validate(tf))!!.contains("psiphon-tactics-required"))
            var ef: AetherEditor.Fields? = AetherEditor.Fields()
            (ef)!!.exitCountry = "XX"
            check("exit-country-list", (AetherEditor.validate(ef))!!.contains("exit-country"))
            var mf: AetherEditor.Fields? = AetherEditor.Fields()
            (mf)!!.protocol = "mim"
            AetherEditor.applyScannedEndpoint(mf, "1.2.3.4:443", (50).toLong(), "mim")
            check("mim-scan-no-fake-inner", ("1.2.3.4:443".equals((mf)!!.outerHop) && ((mf)!!.innerHop)!!.isEmpty()))
            // register owner
            var s1: AetherEngine.ScanSession? = AetherEngine.ScanSession()
            var s2: AetherEngine.ScanSession? = AetherEngine.ScanSession()
            check("scan-claim", AetherEngine.claimScan(s1))
            check("scan-register-nonowner", !(AetherEngine.registerScan(s2, AetherEngine())))
            check("scan-register-owner", AetherEngine.registerScan(s1, AetherEngine()))
            AetherEngine.unregisterScan(s1)
            AetherEngine.releaseScanClaim(s1)
            // import/store
            var arr: StringBuilder? = StringBuilder("[")
            var i____loop1: Int = 0
            __loop1@ while ((i____loop1 < 2100)) {
                if ((i____loop1 > 0)) {
                    (arr)!!.append(",")
                }
                (((((arr)!!.append("\"vless://"))!!.append(uuid))!!.append("@h"))!!.append(i____loop1))!!.append(".example:443?security=tls#x\"")
                i____loop1++
            }
            (arr)!!.append("]")
            var ir: Profile.ImportResult? = Profile.parseImportResult((arr)!!.toString())
            check("json-array-cap", ((((ir)!!.profiles)!!.size <= 2000) && (ir)!!.truncated))
            check("pct-emoji", (Profile.pctDecode("🇮🇷%20x"))!!.equals("🇮🇷 x"))
            check("version-overflow", (Profile.compareVersion("9999999999.0", "26.0") > 0))
            var cust: Profile? = Profile()
            (cust)!!.protocol = "custom"
            check("custom-no-raw-not-ready", !((cust)!!.isConnectable()))
            var sub: Subscription? = Subscription("https://a.example/sub")
            (sub)!!.title = "old"
            (sub)!!.totalBytes = (100).toLong()
            (sub)!!.lastUpdatedAt = (123).toLong()
            (sub)!!.editNameAndUrl("", "https://b.example/sub")
            check("sub-edit-clears-meta", ((((sub)!!.title)!!.isEmpty() && ((sub)!!.totalBytes == (-(1)).toLong())) && ((sub)!!.lastUpdatedAt == (0).toLong())))
            var hs: Subscription? = Subscription("https://a.example/sub")
            ((hs)!!.customHeaders)!!.put("user-agent", "CustomUA")
            ((hs)!!.customHeaders)!!.put("X-Token", "1")
            ((hs)!!.customHeaders)!!.put("x-token", "2")
            var hh: MutableMap<String?, String?>? = (hs)!!.requestHeaders()
            check("header-dedupe", ((((hh)!!.size == 3) && "CustomUA".equals((hh)!!.`get`("user-agent"))) && "2".equals((hh)!!.`get`("x-token"))))
            var ov: Subscription? = Subscription("https://a.example/sub")
            (ov)!!.overrideAddress = "host:9999"
            check("override-addr-invalid", ((ov)!!.validateEdit())!!.contains("override-address"))
            // engine
            var loopFail: Boolean = false
            var lc: Profile? = Profile()
            (lc)!!.protocol = "custom"
            ((lc)!!.params)!!.put("rawConfig", "{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"loopback\"}],\"inbounds\":[{\"tag\":\"tun-in\",\"protocol\":\"tun\"}]}")
            try {
                XrayConfig.build(lc, XrayConfig.Options())
            } catch (e: Exception) {
                loopFail = true
            }
            check("custom-loopback-no-settings", loopFail)
            var privFail: Boolean = false
            var pc: Profile? = Profile()
            (pc)!!.protocol = "custom"
            ((pc)!!.params)!!.put("rawConfig", "{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"socks\",\"settings\":{\"address\":\"127.0.0.1\",\"port\":1080}}],\"inbounds\":[{\"tag\":\"tun-in\",\"protocol\":\"tun\"}]}")
            try {
                XrayConfig.build(pc, XrayConfig.Options())
            } catch (e: Exception) {
                privFail = true
            }
            check("custom-socks-address-private", privFail)
            check("anytls-removed", Profile.parse("anytls://@example.com:443#x") == null)
            check("shadowtls-removed", Profile.parse("shadowtls://pass123@example.com:443?version=9#x") == null)
            check("redact-camel", !((Health.redact("clientSecret=abc123 authToken=xyz"))!!.contains("abc123")))
            check("antidpi-ttl-reversed", !(AntiDpi.isValidDialMode("ttl.100-50")))
            check("antidpi-decoy-prefix", !(AntiDpi.isValidDialMode("decoyfoo.example.com")))
            check("antidpi-dup-token", !(AntiDpi.isValidDialMode("Decoy222.strict.strict.swap.example.com")))
            var rr: Routing.Rule? = Routing.Rule()
            ((rr)!!.domains)!!.add("geosite:category-ir")
            (rr)!!.ports = "443"
            (rr)!!.action = Routing.ACTION_DIRECT
            check("routing-geo-port-unknown", ((Routing.evaluate(java.util.Arrays.asList(rr), "example.com", "", -(1), ""))!!.verdict == Routing.Verdict.GEO_CORE_DECIDES))
            var rx: Routing.Rule? = Routing.Rule()
            ((rx)!!.domains)!!.add("regexp:(?P<n>a)")
            (rx)!!.action = Routing.ACTION_DIRECT
            check("routing-re2-reject", !((Routing.validate(rx))!!.isEmpty()))
            var longRep: String? = Feedback.buildReport("t", java.lang.String.join("", Collections.nCopies(5000, "x")), "2.78", "14", "arm64", "-", "", false)
            check("feedback-url-cap", ((Feedback.githubIssueUrl("title", longRep))!!.length <= 7100))
            check("geo-marker-internal", GeoUpdate.isInternalAssetName("geoip.dat.setbak.marker"))
            // manual downgrade
            var mf2: ManualProfile.Fields? = ManualProfile.Fields()
            (mf2)!!.protocol = "socks"
            (mf2)!!.address = "example.com"
            (mf2)!!.port = "1080"
            (mf2)!!.security = "tls"
            check("manual-socks-tls-reject", (ManualProfile.validate(mf2))!!.contains("security"))
            var pf2: ManualProfile.Fields? = ManualProfile.Fields()
            (pf2)!!.protocol = "aether"
            (pf2)!!.address = ""
            (pf2)!!.port = "0"
            check("manual-aether-not-manual-protocol", !ManualProfile.isSupported("aether"))
            // version
            var gradle: String? = String((java.nio.file.Files.readAllBytes(java.nio.file.Paths.`get`("app/build.gradle")))!!, charset("UTF-8"))
            check("version-27900", ((gradle)!!.contains("versionCode 33000") && (gradle)!!.contains("versionName '3.04'")))
            check("ua-current", (Subscription.DEFAULT_USER_AGENT)!!.equals("IcyNG/2.88"))
            check("no-lowest-ping", !((read("IcyVpnService.kt"))!!.contains("chooseLowestPingCountry")))
            // main-account scan review (v2.78)
            var wiw: Profile? = Profile.parse("aether://?protocol=wiw&psiphon=chain&handshake_via=US#t")
            (wiw)!!.manualScan = true
            var wa: String? = java.lang.String.join(" ", AetherEngine.buildArgs(wiw, "/n", "/s"))
            check("wiw-scan-flag", ((wa)!!.contains("--wiw-scan") && (wa)!!.contains("--scan ")))
            check("scan-keeps-psiphon", ((wa)!!.contains(" --psiphon ")))
            var mim: Profile? = Profile.parse("aether://?protocol=mim#t")
            (mim)!!.manualScan = true
            check("mim-scan-flag", (java.lang.String.join(" ", AetherEngine.buildArgs(mim, "/n", "/s")))!!.contains("--mim-scan"))
            var pin: Profile? = Profile.parse("aether://?protocol=masque&masque_sni=chatgpt.com&noize=gfw&peer=1.2.3.4:443#t")
            var pa2: String? = java.lang.String.join(" ", AetherEngine.buildArgs(pin, "/n", "/s"))
            check("sni-noize-pinned", ((pa2)!!.contains("--masque-sni chatgpt.com") && (pa2)!!.contains("--noize gfw")))
            (System.out)!!.println((((("V278Test " + passed) + " PASS ") + failed) + " FAIL"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
