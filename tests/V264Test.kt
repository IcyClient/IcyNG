package com.ali.icyng

open class V264Test {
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
            var s: AetherEngine.ScanSession? = AetherEngine.ScanSession()
            var i____loop1: Int = 0
            __loop1@ while ((i____loop1 < 8)) {
                (s)!!.nextRound()
                i____loop1++
            }
            check("scan-single-session", !((s)!!.exhausted()))
            var s2: AetherEngine.ScanSession? = AetherEngine.ScanSession()
            (s2)!!.nextRound()
            (s2)!!.record("1.2.3.4:443", (9).toLong())
            check("scan-samples", (!((s2)!!.exhausted()) && (s2)!!.hasResult()))
            var g1: Int = AetherEngine.WarpReg.begin()
            check("warp-gen-current", AetherEngine.WarpReg.isCurrent(g1))
            check("warp-stale-cancel-rejected", !(AetherEngine.WarpReg.cancel(((g1 + 99))!!)))
            check("warp-cancel-gen", (AetherEngine.WarpReg.cancel(g1) && AetherEngine.WarpReg.isCancelled(g1)))
            // Finding 21: a second begin while active is
            // rejected, never overwriting the live gen.
            check("warp-begin-while-active-rejected",
                AetherEngine.WarpReg.begin() == -1)
            AetherEngine.WarpReg.finish(g1)
            var g2: Int = AetherEngine.WarpReg.begin()
            check("warp-new-gen-not-cancelled", ((g2 != g1) && !(AetherEngine.WarpReg.isCancelled(g2))))
            AetherEngine.WarpReg.finish(g1)
            check("warp-stale-finish-ignored", AetherEngine.WarpReg.isCurrent(g2))
            AetherEngine.WarpReg.finish(g2)
            var uuid: String? = "11111111-1111-1111-1111-111111111111"
            var extra: String? = java.net.URLEncoder.encode("{\"mode\":\"packet-up\",\"xPaddingBytes\":\"100-1000\"}", java.nio.charset.StandardCharsets.UTF_8)
            var p: Profile? = Profile.parse((((("vless://" + uuid) + "@example.com:443?type=xhttp&security=reality&sni=www.example.org&fp=chrome&pbk=FAKEPBK456&sid=1234abcd&path=%2Fxh&extra=") + extra) + "#xh"))
            var cfg: String? = XrayConfig.build(p, XrayConfig.Options())
            check("xhttp-extra-mode-lifted", ((cfg)!!.contains("\"mode\":\"packet-up\"") && (cfg)!!.contains("xPaddingBytes")))
            check("xhttp-extra-no-mode", ((cfg)!!.indexOf("\"extra\"") > (cfg)!!.indexOf("\"mode\"")))
            var extra2: String? = java.net.URLEncoder.encode("{\"mode\":\"bogus\"}", java.nio.charset.StandardCharsets.UTF_8)
            var bad: Profile? = Profile.parse((((("vless://" + uuid) + "@example.com:443?type=xhttp&security=reality&sni=www.example.org&pbk=FAKEPBK456&path=%2Fxh&extra=") + extra2) + "#xh2"))
            var threw: Boolean = false
            try {
                XrayConfig.build(bad, XrayConfig.Options())
            } catch (e: IllegalArgumentException) {
                threw = true
            }
            check("xhttp-bad-mode-rejected", threw)
            check("maxretries-engine", ((Health.maxRetriesFor(true, 3) == 3) && (Health.maxRetriesFor(false, 3) == 3)))
            var g3: Int = AetherEngine.WarpReg.begin()
            check("warp-commit", AetherEngine.WarpReg.tryCommit(g3))
            check("warp-cancel-after-commit-rejected", !(AetherEngine.WarpReg.cancel(g3)))
            AetherEngine.WarpReg.finish(g3)
            var sl: String? = "[{\"remarks\":\"frag-oob\",\"inbounds\":[{\"tag\":\"mixed-in\",\"protocol\":\"mixed\",\"port\":10808}],\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"freedom\",\"streamSettings\":{\"sockopt\":{\"dialMode\":\"Decoy222.auto.example.com\"}}}]}]"
            var slp: MutableList<Profile?>? = Profile.parseImport(sl)
            check("serverless-name-independent", (((slp)!!.size == 1) && ((slp)!!.`get`(0))!!.isCustomKind("serverless")))
            var so: XrayConfig.Options? = XrayConfig.Options()
            (so)!!.socksPort = 10808
            (so)!!.loopbackUser = "u"
            (so)!!.loopbackPass = "p123456"
            var scfg: String? = XrayConfig.build((slp)!!.`get`(0), so)
            check("serverless-build-mixed-auth", (((scfg)!!.contains("mixed") && (scfg)!!.contains("10808")) && (scfg)!!.contains("dialMode")))
            var extra3: String? = java.net.URLEncoder.encode("{\"mode\":\"stream-up\",\"downloadSettings\":{\"address\":\"x\"},\"xPaddingBytes\":\"10-20\"}", java.nio.charset.StandardCharsets.UTF_8)
            var xh: Profile? = Profile.parse((((("vless://" + uuid) + "@example.com:443?type=xhttp&security=reality&sni=www.example.org&pbk=FAKEPBK456&path=%2Fxh&extra=") + extra3) + "&unknownKey=keepme#xh3"))
            check("xhttp-mode-param", "stream-up".equals((xh)!!.`param`("mode")))
            check("xhttp-export-no-extra-mode", (!(((xh)!!.toLink())!!.contains("downloadSettings")) && ((xh)!!.toLink())!!.contains("mode=stream-up")))
            check("unknown-preserved", "keepme".equals((xh)!!.`param`("unknownKey")))
            var links: Array<String?>? = arrayOf((("vless://" + uuid) + "@example.com:443?type=ws&security=tls&sni=example.com&host=example.com&path=%2Fws#ws"), (("vless://" + uuid) + "@example.com:443?type=grpc&security=tls&sni=example.com&serviceName=svc#grpc"), (("vless://" + uuid) + "@example.com:443?type=httpupgrade&security=tls&sni=example.com&host=example.com&path=%2Fhu#hu"), (("vless://" + uuid) + "@example.com:443?type=kcp&security=none&headerType=srtp&seed=abc#kcp"), (("vless://" + uuid) + "@example.com:443?type=tcp&security=reality&sni=www.example.org&pbk=FAKEPBK456&sid=1234abcd&flow=xtls-rprx-vision&fp=chrome#vision"), "trojan://pass123@example.com:443?type=ws&security=tls&sni=example.com&path=%2Ft#trojan", "hysteria2://pass123@example.com:443?sni=example.com&mport=443-8443#hy2")
            __loop2@ for (l in (links)!!) {
                var q: Profile? = Profile.parse(l)
                check("matrix-parse", (q != null))
                if ((q != null)) {
                    var c: String? = XrayConfig.build(q, XrayConfig.Options())
                    check(("matrix-build-" + (q)!!.protocol), ((c)!!.length > 50))
                }
            }
            var ssCred: String? = ((java.util.Base64.getUrlEncoder())!!.withoutPadding())!!.encodeToString("2022-blake3-aes-256-gcm:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".toByteArray(java.nio.charset.StandardCharsets.UTF_8))
            var ss: Profile? = Profile.parse((("ss://" + ssCred) + "@example.com:8388#ss2022"))
            check("ss2022-matrix", ((ss != null) && (XrayConfig.build(ss, XrayConfig.Options()))!!.contains("2022-blake3")))
            var vmJson: String? = (("{\"v\":\"2\",\"ps\":\"vm\",\"add\":\"example.com\",\"port\":\"443\",\"id\":\"" + uuid) + "\",\"aid\":\"0\",\"scy\":\"auto\",\"net\":\"ws\",\"type\":\"none\",\"host\":\"example.com\",\"path\":\"/vm\",\"tls\":\"tls\",\"sni\":\"example.com\"}")
            var vm: Profile? = Profile.parse(("vmess://" + (java.util.Base64.getEncoder())!!.encodeToString((vmJson)!!.toByteArray(java.nio.charset.StandardCharsets.UTF_8))))
            check("vmess-matrix", ((vm != null) && (XrayConfig.build(vm, XrayConfig.Options()))!!.contains("vmess")))
            var fm: String? = java.net.URLEncoder.encode("{\"tcp\":[{\"type\":\"fragment\",\"settings\":{\"packets\":\"tlshello\"}}]}", java.nio.charset.StandardCharsets.UTF_8)
            var fmp: Profile? = Profile.parse((((("vless://" + uuid) + "@example.com:443?type=tcp&security=tls&sni=example.com&finalmask=") + fm) + "#fm"))
            check("finalmask-matrix", ((fmp != null) && (XrayConfig.build(fmp, XrayConfig.Options()))!!.contains("fragment")))
            check("clash-yaml-not-imported", (Profile.parseImport("proxies:\n- name: c1\ntype: vless\nserver: example.com\nport: 443\nuuid: " + uuid + "\\n"))!!.isEmpty())
            var raw: String? = (("[{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"example.com\",\"port\":443,\"users\":[{\"id\":\"" + uuid) + "\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"ws\",\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"example.com\"},\"wsSettings\":{\"path\":\"/raw\"}}}]")
            check("raw-json-matrix", ((Profile.parseImport(raw))!!.size >= 1))
            var ho: XrayConfig.Options? = XrayConfig.Options()
            (ho)!!.localProxy = false
            (ho)!!.httpProxyVpn = true
            (ho)!!.loopbackUser = "u"
            (ho)!!.loopbackPass = "secret123"
            (ho)!!.httpPort = 18080
            var hcfg: String? = XrayConfig.build(Profile.parse((("vless://" + uuid) + "@example.com:443?type=tcp&security=tls&sni=example.com#h")), ho)
            check("http-vpn-unauth-loopback", ((hcfg)!!.contains("http-vpn") && (hcfg)!!.contains("18080")))
            check("http-vpn-no-407-creds", (!((hcfg)!!.contains("secret123")) || ((hcfg)!!.indexOf("secret123") < (hcfg)!!.indexOf("http-vpn"))))
            // shallowCopy/httpNoAuth: probe copy must not open http-vpn
            var po: XrayConfig.Options? = XrayConfig.Options()
            (po)!!.httpProxyVpn = true
            (po)!!.httpPort = 18081
            var probe: String? = XrayConfig.buildProbe(Profile.parse((("vless://" + uuid) + "@example.com:443?type=tcp&security=tls&sni=example.com#pr")), po)
            check("probe-no-http-vpn", !((probe)!!.contains("http-vpn")))
            // leastLoad observatory
            var lo: XrayConfig.Options? = XrayConfig.Options()
            (lo)!!.observatoryType = "leastLoad"
            (lo)!!.pool = java.util.Arrays.asList(Profile.parse((("vless://" + uuid) + "@example.com:443?type=tcp&security=tls&sni=example.com#a")), Profile.parse((("vless://" + uuid) + "@example.org:443?type=tcp&security=tls&sni=example.org#b")))
            (lo)!!.balancerStrategy = "leastLoad"
            check("leastload-build", (XrayConfig.build(((lo)!!.pool)!!.`get`(0), lo))!!.contains("burstObservatory"))
            // Validate: bad port rejected
            var vp: Boolean = false
            try {
                var bo: XrayConfig.Options? = XrayConfig.Options()
                (bo)!!.socksPort = 80
                (bo)!!.httpPort = 80
                XrayConfig.validatePorts(bo)
            } catch (e: IllegalArgumentException) {
                vp = true
            }
            check("validate-ports", vp)
            // hop: HY2 mport udpHop
            var hop: Profile? = Profile.parse("hysteria2://pass123@example.com:443?sni=example.com&mport=20000-40000#hop")
            check("hy2-hop", (XrayConfig.build(hop, XrayConfig.Options()))!!.contains("\"udphop\"") && (XrayConfig.build(hop, XrayConfig.Options()))!!.contains("20000-40000") && !(XrayConfig.build(hop, XrayConfig.Options()))!!.contains("\"udpHop\""))
            (System.out)!!.println((((("V264Test " + passed) + " PASS ") + failed) + " FAIL"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
