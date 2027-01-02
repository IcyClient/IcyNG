package com.ali.icyng

import java.util.*

open class V236Test {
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
        internal @JvmStatic fun pin(): String? {
            var s: StringBuilder? = StringBuilder()
            var i____loop1: Int = 0
            __loop1@ while ((i____loop1 < 64)) {
                (s)!!.append('a')
                i____loop1++
            }
            return (s)!!.toString()
        }
        @JvmStatic fun main(a: Array<String?>?) {
            // Decorative pin: Reality / Aether / Psiphon
            var r: Profile? = Profile.parse((("vless://11111111-1111-1111-1111-111111111111@example.com:443?security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=abcd&sni=example.com&pcs=" + pin()) + "&insecure=1#r"))
            check("reality-pin-decorative", ((((r != null) && (r)!!.pinDecorative()) && "unsupported:pin-unsupported".equals((r)!!.connectability())) && ((r)!!.unsafeReasons())!!.contains("insecure-flag")))
            var ae: Profile? = Profile.parse((("aether://x?protocol=wg&pcs=" + pin()) + "&insecure=1#ae"))
            check("aether-pin-decorative", ((ae == null) || (ae)!!.pinDecorative()))
            if ((ae != null)) {
                check("aether-pin-unsupported", "unsupported:pin-unsupported".equals((ae)!!.connectability()))
            }
            var ps: Profile? = Profile.parse((("psiphon://x?pcs=" + pin()) + "&insecure=1#ps"))
            check("standalone-psiphon-removed", ps == null)
            // Real TLS pin still ready
            var t: Profile? = Profile.parse((("vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls&sni=example.com&pcs=" + pin()) + "&insecure=1#t"))
            check("tls-pin-still-ready", (((t != null) && !((t)!!.pinDecorative())) && "ready".equals((t)!!.connectability())))
            // Oversized param rejected at import (decode cap alignment)
            var big: StringBuilder? = StringBuilder()
            var i____loop2: Int = 0
            __loop2@ while ((i____loop2 < 70000)) {
                (big)!!.append('x')
                i____loop2++
            }
            var bp: Profile? = Profile.parse((("vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls&ech=" + big) + "#b"))
            check("oversized-param-rejected", (bp == null))
            // parseMany token cap: valid link after 10000 junk tokens not scanned
            var many: StringBuilder? = StringBuilder()
            var i____loop3: Int = 0
            __loop3@ while ((i____loop3 < 10050)) {
                (many)!!.append("x ")
                i____loop3++
            }
            (many)!!.append("vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls#late")
            check("parseMany-token-cap", (Profile.parseMany((many)!!.toString()))!!.isEmpty())
            var few: StringBuilder? = StringBuilder()
            var i____loop4: Int = 0
            __loop4@ while ((i____loop4 < 10)) {
                (few)!!.append("x ")
                i____loop4++
            }
            (few)!!.append("vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls#ok")
            check("parseMany-normal", ((Profile.parseMany((few)!!.toString()))!!.size == 1))
            // JSON rejectedTypes cap
            var js: StringBuilder? = StringBuilder("{\"outbounds\":[")
            var i____loop5: Int = 0
            __loop5@ while ((i____loop5 < 500)) {
                if ((i____loop5 > 0)) {
                    (js)!!.append(',')
                }
                (((js)!!.append("{\"type\":\"direct\",\"tag\":\"d"))!!.append(i____loop5))!!.append("\"}")
                i____loop5++
            }
            (js)!!.append("]}")
            var rep: Profile.ImportReport? = Profile.parseJsonImportReport((js)!!.toString())
            check("rejected-types-capped", (((rep)!!.rejectedDangerous == 500) && (((rep)!!.rejectedTypes)!!.size <= 100)))
            // Oversized rawConfig full config rejected
            var raw: StringBuilder? = StringBuilder("{\"inbounds\":[],\"outbounds\":[],\"remarks\":\"big\",\"pad\":\"")
            var i____loop6: Int = 0
            __loop6@ while ((i____loop6 < 1100000)) {
                (raw)!!.append('y')
                i____loop6++
            }
            (raw)!!.append("\"}")
            var rep2: Profile.ImportReport? = Profile.parseJsonImportReport((raw)!!.toString())
            check("oversized-rawconfig-rejected", (((rep2)!!.profiles)!!.isEmpty() && ((rep2)!!.rejectedInvalid >= 1)))
            // VMess manual edit preserves reality/headerType/extra fields
            var vm: Profile? = Profile.parse("vmess://11111111-1111-1111-1111-111111111111@example.com:443?security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=abcd&type=grpc&serviceName=svc&headerType=http&decoySni=decoy.example&mode=gun&sni=example.com#vm")
            check("vmess-parse", (vm != null))
            if ((vm != null)) {
                var f: ManualProfile.Fields? = ManualProfile.fromProfile(vm)
                (f)!!.name = "renamed"
                var edited: Profile? = ManualProfile.toEditedProfile(f)
                check("vmess-edit-preserves", ((((((((edited != null) && "reality".equals((edited)!!.`param`("security"))) && "http".equals((edited)!!.`param`("headerType"))) && "svc".equals((edited)!!.`param`("serviceName"))) && "decoy.example".equals((edited)!!.`param`("decoySni"))) && "gun".equals((edited)!!.`param`("mode"))) && !(((edited)!!.`param`("pbk"))!!.isEmpty())) && "abcd".equals((edited)!!.`param`("sid"))))
            }
            // Synthesize does not leak detour credential
            var d: Profile? = Profile.parse("vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls#d")
            (d)!!.rawLink = ""
            ((d)!!.params)!!.put("detour_protocol", "trojan")
            ((d)!!.params)!!.put("detour_address", "hop.example")
            ((d)!!.params)!!.put("detour_credential", "hopsecret")
            var syn: String? = (d)!!.toLink()
            // v2.74: chain marked broken (fail-closed), credential/
            // address still never leak into the share link.
            check("synthesize-no-detour-leak", ((!((syn)!!.contains("hopsecret")) && !((syn)!!.contains("hop.example"))) && (syn)!!.contains("detour_broken=1")))
            // Custom exit fails closed in buildSocksHop
            var custom: Profile? = Profile()
            (custom)!!.protocol = "custom"
            (custom)!!.name = "c"
            ((custom)!!.params)!!.put("rawConfig", "{}")
            var threw: Boolean = false
            try {
                XrayConfig.buildSocksHop(1819, XrayConfig.Options().apply { engineSocksUser = "icyng"; engineSocksPass = "testpass123456" }, null, custom)
            } catch (e: IllegalArgumentException) {
                threw = true
            }
            check("custom-exit-rejected", threw)
            // Pool member with own detour excluded
            var o: XrayConfig.Options? = XrayConfig.Options()
            (o)!!.balancerStrategy = "leastPing"
            var main: Profile? = Profile.parse("vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls#main")
            var member: Profile? = Profile.parse("vless://22222222-2222-2222-2222-222222222222@example.com:8443?security=tls#m")
            ((member)!!.params)!!.put("detour_protocol", "trojan")
            ((member)!!.params)!!.put("detour_address", "hop.example")
            ((member)!!.params)!!.put("detour_port", "443")
            ((member)!!.params)!!.put("detour_credential", "s")
            (member)!!.refreshId()
            var member2: Profile? = Profile.parse("vless://33333333-3333-3333-3333-333333333333@example.com:9443?security=tls#m2")
            (o)!!.pool = ArrayList<Profile?>(java.util.Arrays.asList(main, member, member2))
            var pool: MutableList<Profile?>? = XrayConfig.effectivePool(main, o)
            check("pool-detour-member-excluded", (!((pool)!!.contains((member)!!)) && (pool)!!.contains((member2)!!)))
            // Custom direct rule scoped to tun-in
            var o2: XrayConfig.Options? = XrayConfig.Options()
            (o2)!!.lanShare = true
            (o2)!!.proxyUser = "u"
            (o2)!!.proxyPass = "p"
            var rule: Routing.Rule? = Routing.Rule("r1", Routing.ACTION_DIRECT)
            ((rule)!!.domains)!!.add("example.org")
            (rule)!!.enabled = true
            (o2)!!.customRules = ArrayList<Routing.Rule?>(java.util.Arrays.asList(rule))
            var cfg: String? = XrayConfig.build(main, o2)
            check("custom-direct-tun-scoped", (cfg)!!.contains("\"inboundTag\":[\"tun-in\"],\"domain\":[\"domain:example.org\"]"))
            (System.out)!!.println(((("RESULT passed=" + passed) + " failed=") + failed))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
