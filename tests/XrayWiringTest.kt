package com.ali.icyng

/** Synthetic regression tests for the 12 Xray wiring defects. */
open class XrayWiringTest {
    companion object {
        internal @JvmField var passed: Int = 0
        internal @JvmField var failed: Int = 0
        internal @JvmStatic fun check(name: String?, cond: Boolean) {
            if (cond) {
                passed++
                System.out.println("PASS " + name)
            } else {
                failed++
                System.out.println("FAIL " + name)
            }
        }
        internal @JvmStatic fun throwsBuild(block: () -> String?): Boolean {
            return try {
                block()
                false
            } catch (e: IllegalArgumentException) {
                true
            }
        }
        internal @JvmStatic fun vless(extra: String): Profile? {
            return Profile.parse(
                "vless://11111111-2222-3333-4444-555555555555" +
                    "@example.com:443?security=tls&sni=example.com" +
                    extra + "#synthetic")
        }
        @JvmStatic fun main(args: Array<String?>?) {
            // 1 mux: XHTTP off, flow XUDP-only, xdrive probe kept.
            var xhttpCfg = XrayConfig.build(
                vless("&type=xhttp&path=%2Fx&mux=8"),
                XrayConfig.Options())!!
            check("mux-xhttp-off", !(xhttpCfg.contains("multiplex")))
            var flowCfg = XrayConfig.build(
                vless("&type=tcp&flow=xtls-rprx-vision&mux=8" +
                    "&muxMaxReuseTimes=3"),
                XrayConfig.Options())!!
            check("mux-flow-xudp-only",
                flowCfg.contains("xudpMaxInnerConns") &&
                    !(flowCfg.contains("\"maxInnerConns\"")) &&
                    !(flowCfg.contains("\"maxReuseTimes\"")))
            var xdrive = vless("&type=xdrive&mux=8")
            var xdriveProbe = XrayConfig.buildProbe(
                xdrive, XrayConfig.Options())!!
            check("probe-xdrive-mux-kept",
                xdriveProbe.contains("multiplex"))
            check("xdrive-skip-rejected", throwsBuild {
                XrayConfig.build(
                    vless("&type=xdrive&mux=8&xudpProxyUDP443=skip"),
                    XrayConfig.Options())
            })

            // 2 Trojan flow.
            var trojan = Profile.parse(
                "trojan://synthetic@example.com:443?security=tls" +
                    "&sni=example.com&flow=xtls-rprx-vision#t")
            var trojanCfg = XrayConfig.build(
                trojan, XrayConfig.Options())!!
            check("trojan-flow-emitted",
                trojanCfg.contains("\"flow\":\"xtls-rprx-vision\""))

            // 3 targetStrategy / ForceIP / AsIs / sockopt.
            var forceCfg = XrayConfig.build(
                vless("&targetStrategy=ForceIP&tcpUserTimeout=1234"),
                XrayConfig.Options())!!
            check("forceip-normalized",
                forceCfg.contains(
                    "\"domainStrategy\":\"ForceIPv4v6\"") &&
                    forceCfg.contains("\"tcpUserTimeout\":1234") &&
                    !(forceCfg.contains("happyEyeballs")))
            var asisOptions = XrayConfig.Options()
            asisOptions.targetStrategy = "ForceIPv4"
            var asisCfg = XrayConfig.build(
                vless("&targetStrategy=AsIs"), asisOptions)!!
            check("asis-profile-wins-no-domain-strategy",
                !(asisCfg.contains(
                    "\"domainStrategy\":\"ForceIPv4\"")))
            var probeTarget = XrayConfig.buildProbe(
                vless("&targetStrategy=ForceIPv4"),
                XrayConfig.Options())!!
            check("probe-target-strategy-removed",
                !(probeTarget.contains(
                    "\"domainStrategy\":\"ForceIPv4\"")))
            var wg = Profile.parse(
                "wireguard://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA%3D@example.com:51820" +
                    "?publicKey=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE%3D&address=10.0.0.2/32" +
                    "&targetStrategy=ForceIP&tcpUserTimeout=2222#wg")
            var wgCfg = XrayConfig.build(wg, XrayConfig.Options())!!
            check("wg-sockopt-complete",
                wgCfg.contains("\"domainStrategy\":\"ForceIPv4v6\"") &&
                    wgCfg.contains("\"tcpUserTimeout\":2222"))

            // 4 process UID / no widening / custom protocol.
            var processRule = Routing.Rule(
                "app", Routing.ACTION_DIRECT)
            processRule.domains!!.add("domain:example.com")
            processRule.processes!!.add("com.example.synthetic")
            processRule.protocols!!.add("tls")
            var processOptions = XrayConfig.Options()
            processOptions.customRules =
                arrayListOf<Routing.Rule?>(processRule)
            processOptions.processUidResolver = { name ->
                if ("com.example.synthetic".equals(name)) 10123 else null
            }
            var processCfg = XrayConfig.build(
                vless(""), processOptions)!!
            check("process-package-to-uid",
                processCfg.contains("\"process\":[\"10123\"]") &&
                    !(processCfg.contains("com.example.synthetic")))
            var noResolverOptions = XrayConfig.Options()
            noResolverOptions.customRules =
                arrayListOf<Routing.Rule?>(processRule)
            var noResolverCfg = XrayConfig.build(
                vless(""), noResolverOptions)!!
            check("process-no-resolver-rule-omitted",
                !(noResolverCfg.contains("domain:example.com")))

            // 5 FakeDNS both pools routed before direct presets.
            var fakeOptions = XrayConfig.Options()
            fakeOptions.fakeDns = true
            fakeOptions.blockQuic = true
            var fakeCfg = XrayConfig.build(vless(""), fakeOptions)!!
            check("fakedns-ipv6-pool-routed",
                fakeCfg.contains(
                    "\"ip\":[\"198.18.0.0/15\",\"fc00::/18\"]") &&
                    fakeCfg.indexOf("fc00::/18") <
                        fakeCfg.indexOf("geoip:private"))

            // 6 http-vpn unauthenticated loopback only.
            var httpOptions = XrayConfig.Options()
            httpOptions.httpProxyVpn = true
            httpOptions.httpPort = 18080
            httpOptions.loopbackUser = "u"
            httpOptions.loopbackPass = "synthetic-pass"
            var httpCfg = XrayConfig.build(vless(""), httpOptions)!!
            var httpVpn = httpCfg.substring(
                httpCfg.indexOf("\"tag\":\"http-vpn\""))
            check("http-vpn-no-accounts",
                httpVpn.contains("\"settings\":{}") &&
                    !(httpVpn.substringBefore("sniffing")
                        .contains("synthetic-pass")))

            // 7 policy levels + dns-out userLevel.
            check("policy-levels",
                fakeCfg.contains(
                    "\"0\":{\"uplinkOnly\":0,\"downlinkOnly\":0}") &&
                    fakeCfg.contains(
                        "\"12\":{\"connIdle\":12") &&
                    fakeCfg.contains("\"userLevel\":12") &&
                    !(fakeCfg.contains("\"connIdle\":300")))

            // 8 balancer observatory/fallback by strategy.
            for (strategy in arrayOf("random", "roundRobin")) {
                var o = XrayConfig.Options()
                o.pool = arrayListOf<Profile?>(
                    vless(""), Profile.parse(
                        "vless://11111111-2222-3333-4444-555555555555" +
                            "@example.org:443?security=tls" +
                            "&sni=example.org#b"))
                o.balancerStrategy = strategy
                var cfg = XrayConfig.build(o.pool!![0], o)!!
                check("balancer-" + strategy + "-no-observatory",
                    !(cfg.contains("\"observatory\"")) &&
                        !(cfg.contains("burstObservatory")) &&
                        !(cfg.contains("fallbackTag")))
            }
            var pingOptions = XrayConfig.Options()
            pingOptions.pool = arrayListOf<Profile?>(
                vless(""), Profile.parse(
                    "vless://11111111-2222-3333-4444-555555555555" +
                        "@example.org:443?security=tls" +
                        "&sni=example.org#b"))
            pingOptions.balancerStrategy = "leastPing"
            var pingCfg = XrayConfig.build(
                pingOptions.pool!![0], pingOptions)!!
            check("balancer-leastping-observatory-fallback",
                pingCfg.contains("\"observatory\"") &&
                    pingCfg.contains("\"fallbackTag\":\"proxy-0\""))

            // 9 routing domainStrategy invalid -> AsIs; explicit scope.
            var routeOptions = XrayConfig.Options()
            routeOptions.domainStrategy = "bogus"
            var routeCfg = XrayConfig.build(vless(""), routeOptions)!!
            check("routing-domain-strategy-asis",
                routeCfg.contains(
                    "\"routing\":{\"domainStrategy\":\"AsIs\""))

            // 10 localProxy=false drops HTTP, keeps authenticated SOCKS.
            var localOptions = XrayConfig.Options()
            localOptions.localProxy = false
            var localCfg = XrayConfig.build(vless(""), localOptions)!!
            check("localproxy-http-only",
                localCfg.contains("\"tag\":\"socks-in\"") &&
                    !(localCfg.contains("\"tag\":\"http-in\"")))

            // 11 transports.
            var rawCfg = XrayConfig.build(
                vless("&type=tcp&headerType=http" +
                    "&host=a.example.com,b.example.com" +
                    "&path=%2Fa,%2Fb"),
                XrayConfig.Options())!!
            check("raw-host-path-lists",
                rawCfg.contains(
                    "\"path\":[\"/a\",\"/b\"]") &&
                    rawCfg.contains(
                        "\"Host\":[\"a.example.com\",\"b.example.com\"]"))
            var grpcCfg = XrayConfig.build(
                vless("&type=grpc&serviceName=svc"),
                XrayConfig.Options())!!
            check("grpc-timeout-defaults",
                grpcCfg.contains("\"idle_timeout\":60") &&
                    grpcCfg.contains("\"health_check_timeout\":20"))
            var kcpCfg = XrayConfig.build(
                vless("&type=kcp&security=none&headerType=srtp" +
                    "&host=synthetic-host"),
                XrayConfig.Options())!!
            check("kcp-host-only-dns",
                !(kcpCfg.contains("synthetic-host")))
            var xdCfg = XrayConfig.build(
                vless("&type=xdrive&remoteFolder=synthetic-folder"),
                XrayConfig.Options())!!
            check("xdrive-remote-folder",
                xdCfg.contains(
                    "\"remoteFolder\":\"synthetic-folder\""))
            var hyCfg = XrayConfig.build(
                Profile.parse(
                    "hysteria2://synthetic@example.com:443" +
                        "?sni=example.com&targetStrategy=ForceIP#hy"),
                XrayConfig.Options())!!
            check("hysteria2-alpn-h3-sockopt",
                hyCfg.contains("\"alpn\":[\"h3\"]") &&
                    hyCfg.contains(
                        "\"domainStrategy\":\"ForceIPv4v6\""))
            var wg6Options = XrayConfig.Options()
            wg6Options.ipv6 = false
            var wg6 = Profile.parse(
                "wireguard://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA%3D@example.com:51820" +
                    "?publicKey=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE%3D" +
                    "&address=10.0.0.2/32,fd00::2/128" +
                    "&allowedIPs=0.0.0.0/0,::/0" +
                    "&dns=1.1.1.1,2606:4700:4700::1111#wg6")
            var wg6Cfg = XrayConfig.build(wg6, wg6Options)!!
            check("wg-ipv6-off-filtered",
                !(wg6Cfg.contains("fd00::2")) &&
                    !(wg6Cfg.contains("::/0")) &&
                    !(wg6Cfg.contains("2606:4700")))

            var masque = Profile.parse(
                "masque://user1:pass1@masque.example.com:443" +
                    "?sni=masque.example.com&path=%2Fmasque" +
                    "&fp=chrome&targetStrategy=ForceIP" +
                    "&headers=%7B%22X-Test%22%3A%22yes%22%7D#mq")
            var masqueCfg = XrayConfig.build(
                masque, XrayConfig.Options())!!
            check("masque-headers-alpn-h3-sockopt",
                masqueCfg.contains("\"X-Test\":\"yes\"") &&
                    masqueCfg.contains("\"alpn\":[\"h3\"]") &&
                    !(masqueCfg.contains("\"fingerprint\"")) &&
                    masqueCfg.contains(
                        "\"domainStrategy\":\"ForceIPv4v6\""))

            // 12 DNS fallback / invalid split+hosts / custom fakedns.
            check("dns-disable-fallback-if-match",
                fakeCfg.contains("\"disableFallbackIfMatch\":true"))
            check("dns-no-fixed-fallback",
                !(fakeCfg.contains("1.0.0.1")))
            check("split-dns-invalid-rejected", throwsBuild {
                var o = XrayConfig.Options()
                o.splitDns = arrayListOf<String?>("not-an-entry")
                XrayConfig.build(vless(""), o)
            })
            check("dns-hosts-invalid-rejected", throwsBuild {
                var o = XrayConfig.Options()
                o.dnsHosts = "example.com=not-an-ip"
                XrayConfig.build(vless(""), o)
            })
            var custom = Profile()
            custom.protocol = "custom"
            custom.name = "synthetic-custom"
            custom.params!!.put("rawConfig",
                "{\"outbounds\":[{\"tag\":\"proxy\"," +
                    "\"protocol\":\"socks\"," +
                    "\"settings\":{\"servers\":[{\"address\":" +
                    "\"example.com\",\"port\":1080}]}," +
                    "\"streamSettings\":{\"sockopt\":" +
                    "{\"targetStrategy\":\"ForceIP\"}}}]," +
                    "\"dns\":{\"servers\":[\"fakedns\",\"1.1.1.1\"]}," +
                    "\"routing\":{\"rules\":[{\"type\":\"field\"," +
                    "\"process\":[\"com.example.synthetic\"]," +
                    "\"protocol\":[\"tls\"]," +
                    "\"outboundTag\":\"proxy\"}]}}")
            var customOptions = XrayConfig.Options()
            customOptions.processUidResolver = { 10123 }
            var customCfg = XrayConfig.build(
                custom, customOptions)!!
            // th R3-11 supersedes custom-fakedns stripping: the
            // custom fakedns server/pool/destOverride stay verbatim
            // and consistent; process UID/protocol/ForceIP still apply.
            check("custom-fakedns-kept-r3-process-uid",
                customCfg.contains("\"fakedns\"") &&
                    customCfg.contains("\"10123\"") &&
                    customCfg.contains("\"tls\"") &&
                    customCfg.contains(
                        "\"domainStrategy\":\"ForceIPv4v6\"") &&
                    !(customCfg.contains("\"ForceIP\"")))

            System.out.println(
                "XrayWiringTest: " + passed + " passed, " +
                    failed + " failed")
            if (failed > 0) {
                throw AssertionError("XrayWiringTest failures: " + failed)
            }
        }
    }
}
