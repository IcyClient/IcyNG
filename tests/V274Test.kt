package com.ali.icyng

import java.util.*

open class V274Test {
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
            var uuid: String? = "11111111-1111-1111-1111-111111111111"
            // Clash YAML mapping removed (vc32700): not imported,
            // truncated+invalid so subscriptions keep profiles.
            var clash: String? = "proxies:\n- name: v1\ntype: vless\nserver: h.example.com\nport: 443\nuuid: " + uuid + "\\n"
            var cl274: Profile.ImportResult? = Profile.parseImportResult(clash)
            check("clash-not-imported", ((cl274)!!.profiles)!!.isEmpty())
            check("clash-truncated-invalid", ((cl274)!!.truncated && (cl274)!!.invalid >= 1))
            // profileJson re-import + dns marker stripped
            var v: Profile? = Profile()
            (v)!!.protocol = "vless"
            (v)!!.address = "h.example.com"
            (v)!!.port = 443
            (v)!!.credential = uuid
            (v)!!.name = "v1"
            ((v)!!.params)!!.put("dns_inside", "0")
            ((v)!!.params)!!.put("user_dns_outside", "1")
            var json: String? = StoreData.profileJson(v)
            check("profilejson-no-dns-marker", !((json)!!.contains("user_dns_outside")))
            var re: MutableList<Profile?>? = Profile.parseImport(json)
            check("profilejson-reimport", (((re)!!.size == 1) && ((re)!!.`get`(0))!!.effectiveDnsInside()))
            var cu: Profile? = Profile()
            (cu)!!.protocol = "custom"
            (cu)!!.name = "c1"
            ((cu)!!.params)!!.put("rawConfig", "{\"inbounds\":[{\"protocol\":\"socks\",\"port\":10808}],\"outbounds\":[{\"protocol\":\"freedom\",\"tag\":\"direct\"}]}")
            var re2: MutableList<Profile?>? = Profile.parseImport(StoreData.profileJson(cu))
            check("profilejson-custom-reimport", (((re2)!!.size == 1) && "custom".equals(((re2)!!.`get`(0))!!.protocol)))
            // detour + vmess export round-trip
            var d: Profile? = Profile()
            (d)!!.protocol = "vless"
            (d)!!.address = "h.example.com"
            (d)!!.port = 443
            (d)!!.credential = uuid
            (d)!!.name = "d1"
            ((d)!!.params)!!.put("detour_protocol", "socks")
            ((d)!!.params)!!.put("detour_address", "127.0.0.1")
            ((d)!!.params)!!.put("detour_port", "1080")
            var rd: MutableList<Profile?>? = Profile.parseImport((d)!!.toLink())
            check("detour-export-failclosed", ((((rd)!!.size == 1) && "1".equals(((rd)!!.`get`(0))!!.`param`("detour_broken"))) && (((rd)!!.`get`(0))!!.`param`("detour_credential"))!!.isEmpty()))
            var vm: Profile? = Profile()
            (vm)!!.protocol = "vmess"
            (vm)!!.address = "h.example.com"
            (vm)!!.port = 443
            (vm)!!.credential = uuid
            (vm)!!.name = "vm1"
            ((vm)!!.params)!!.put("insecure", "1")
            ((vm)!!.params)!!.put("unknownX", "keepme")
            var rv: MutableList<Profile?>? = Profile.parseImport((vm)!!.toLink())
            check("vmess-export-unknown", ((((rv)!!.size == 1) && ((rv)!!.`get`(0))!!.insecureFlag()) && "keepme".equals(((rv)!!.`get`(0))!!.`param`("unknownX"))))
            // typed vmess/wg/http/detour cycle all rejected (vc32700)
            var sb: String? = (((((((((("{\"outbounds\":[" + "{\"type\":\"vmess\",\"tag\":\"a\",\"server\":\"h.example.com\",\"server_port\":443,\"uuid\":\"") + uuid) + "\",\"security\":\"none\",\"alter_id\":64},") + "{\"type\":\"http\",\"tag\":\"b\",\"server\":\"h.example.com\",\"server_port\":8080,\"username\":\"u\",\"password\":\"p\",\"tls\":{\"enabled\":false}},") + "{\"type\":\"wireguard\",\"tag\":\"c\",\"server\":\"h.example.com\",\"server_port\":51820,\"private_key\":\"") + B64.encode(ByteArray(32))) + "\",\"peer_public_key\":\"") + B64.encode(ByteArray(32))) + "\",\"pre_shared_key\":\"psk1\",\"mtu\":1280,\"reserved\":[1,2,3]}") + "]}")
            var sj: MutableList<Profile?>? = Profile.parseImport(sb)
            check("typed-all-rejected", ((sj)!!.isEmpty()))
            check("typed-vmess-rejected", (sj)!!.isEmpty())
            check("typed-http-rejected", (sj)!!.isEmpty())
            check("typed-wg-rejected", (sj)!!.isEmpty())
            var cyc: String? = (((("{\"outbounds\":[" + "{\"type\":\"vless\",\"tag\":\"a\",\"server\":\"h.example.com\",\"server_port\":443,\"uuid\":\"") + uuid) + "\",\"detour\":\"b\"},") + "{\"type\":\"socks\",\"tag\":\"b\",\"server\":\"127.0.0.1\",\"server_port\":1080,\"detour\":\"a\"}]}")
            var rep: Profile.ImportReport? = Profile.parseJsonImportReport(cyc)
            check("typed-cycle-rejected-counted", ((rep)!!.profiles)!!.isEmpty() && ((rep)!!.rejectedUnsupported > 0))
            // HY2 up/down in Xray
            var hy2: Profile? = Profile()
            (hy2)!!.protocol = "hysteria2"
            (hy2)!!.address = "h.example.com"
            (hy2)!!.port = 443
            (hy2)!!.credential = "pw"
            ((hy2)!!.params)!!.put("up", "50")
            ((hy2)!!.params)!!.put("down", "100 Mbps")
            ((hy2)!!.params)!!.put("ports", "20000-30000")
            var xc: String? = XrayConfig.build(hy2, XrayConfig.Options())
            check("hy2-updown", ((((xc)!!.contains("brutalUp") && (xc)!!.contains("50 mbps")) && (xc)!!.contains("100 mbps")) && !((xc)!!.contains("Mbps mbps"))))
            // Manual address/uuid/key
            check("manual-fqdn-dot", ManualProfile.validAddress("example.com."))
            check("manual-idn", ManualProfile.validAddress("مثال.com"))
            var f: ManualProfile.Fields? = ManualProfile.Fields()
            (f)!!.protocol = "vless"
            (f)!!.address = "h.example.com"
            (f)!!.port = "443"
            (f)!!.uuid = ((" " + uuid) + " ")
            check("manual-uuid-space", (ManualProfile.validate(f))!!.contains("uuid"))
            // validatePorts probe/noInbounds + custom inbound ports
            var o: XrayConfig.Options? = XrayConfig.Options()
            (o)!!.noInbounds = true
            (o)!!.socksPort = 1819
            (o)!!.lanShare = true
            var probeOk: Boolean = true
            try {
                XrayConfig.validatePorts(o)
            } catch (e: Exception) {
                probeOk = false
            }
            check("validateports-noinbounds", probeOk)
            check("validportspec", (((((XrayConfig.validPortSpec(443L) && XrayConfig.validPortSpec("20000-20010") && !XrayConfig.validPortSpec("20000-30000")) && !(XrayConfig.validPortSpec(99999L))) && !(XrayConfig.validPortSpec("abc"))) && !(XrayConfig.validPortSpec("30000-20000"))) && !(XrayConfig.validPortSpec(0L))))
            var custom: Profile? = Profile()
            (custom)!!.protocol = "custom"
            (custom)!!.name = "x"
            ((custom)!!.params)!!.put("rawConfig", (("{\"inbounds\":[{\"tag\":\"in\",\"protocol\":\"socks\",\"port\":99999}],\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"h.example.com\",\"port\":443,\"users\":[{\"id\":\"" + uuid) + "\"}]}]}}]}"))
            var customRejected: Boolean = false
            try {
                XrayConfig.build(custom, XrayConfig.Options())
            } catch (e: Exception) {
                customRejected = true
            }
            check("custom-inbound-bad-port", customRejected)
            // Aether SOCKS greeting fail-closed
            check("aether-socks-greeting", ((AetherEngine.isSocks5NoAuth(5, 0) && !(AetherEngine.isSocks5NoAuth(5, 2))) && !(AetherEngine.isSocks5NoAuth(-(1), -(1)))))
            // Audit batch 2
            var big: StoreData.Data? = StoreData.Data()
            var i____loop1: Int = 0
            __loop1@ while ((i____loop1 < 2001)) {
                var q: Profile? = Profile()
                (q)!!.protocol = "vless"
                (q)!!.address = (("h" + i____loop1) + ".example.com")
                (q)!!.port = 443
                (q)!!.credential = uuid
                (q)!!.refreshId()
                ((big)!!.profiles)!!.add(q)
                i____loop1++
            }
            check("encode-cap", ((((StoreData.decode(StoreData.encode(big)))!!.profiles)!!.size == 2000) && ((StoreData.decode(StoreData.encode(big)))!!.droppedRecords == 0)))
            var gd: java.io.File? = (java.nio.file.Files.createTempDirectory("geo274"))!!.toFile()
            java.nio.file.Files.write((java.io.File(gd, "geoip.dat").toPath())!!, "new".toByteArray(charset("UTF-8")))
            java.nio.file.Files.write((java.io.File(gd, "geoip.dat.setbak.marker").toPath())!!, "".toByteArray(charset("UTF-8")))
            GeoUpdate.recoverGeoSet(gd)
            check("geo-recover-absent-before", !(java.io.File(gd, "geoip.dat").exists()))
            check("updater-tag-repo", "v2.73".equals(Updater.tagFromAtom(("<link href=\"https://github.com/IcyClient/IcyNG/releases/tag/v2.73\"/>" + "<content>see https://github.com/other/repo/releases/tag/v99.0</content>"))))
            check("redact-key", (!((Health.redact("https://panel.example/sub?key=abcdefghijklmnop1234"))!!.contains("abcdefghijklmnop")) && !((Health.redact("{\"key\":\"abcdefghijklmnop1234\"}"))!!.contains("abcdefghijklmnop"))))
            var rr: Routing.Rule? = Routing.Rule("r1", Routing.ACTION_DIRECT)
            ((rr)!!.domains)!!.add("regexp:(?<=a)b\\.example\\.com\$")
            check("routing-re2-lookbehind", "bad-domain".equals(Routing.validate(rr)))
            var sub: Subscription? = Subscription()
            (sub)!!.url = "https://panel.example/sub"
            var hb: StringBuilder? = StringBuilder("Bearer ")
            var i____loop2: Int = 0
            __loop2@ while ((i____loop2 < 2000)) {
                (hb)!!.append('x')
                i____loop2++
            }
            ((sub)!!.customHeaders)!!.put("Authorization", (hb)!!.toString())
            check("sub-header-overlong", (((sub)!!.validateEdit())!!.contains("header") && !(((sub)!!.requestHeaders())!!.containsKey("Authorization"))))
            ((sub)!!.customHeaders)!!.clear()
            ((sub)!!.customHeaders)!!.put("X-Test", "a\u0001b")
            check("sub-header-control", ((sub)!!.validateEdit())!!.contains("header"))
            (System.out)!!.println((((("V274 " + passed) + " PASS ") + failed) + " FAIL"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
