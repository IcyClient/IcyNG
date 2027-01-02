package com.ali.icyng

open class V264BTest {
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
            // Endpoint scan: reference behavior
            check("scan-default-balanced", "balanced".equals(AetherEditor.Fields().scan))
            check("scan-no-off", !((java.util.Arrays.asList(*(AetherEditor.SCAN_MODES)!!))!!.contains("off")))
            var ae: Profile? = Profile.parse("aether://?protocol=masque#ae")
            check("scan-missing-balanced", "balanced".equals((AetherEditor.fromProfile(ae))!!.scan))
            var aeOff: Profile? = Profile.parse("aether://?protocol=masque&scan=off#ae2")
            check("scan-off-migrates-balanced", "balanced".equals((AetherEditor.fromProfile(aeOff))!!.scan))
            var args: MutableList<String?>? = AetherEngine.buildArgs(ae, "/tmp/lib", "/tmp/state", 1819, 1821)
            check("connect-no-scan", !((args)!!.contains("--scan")))
            check("connect-quick-reconnect", ((args)!!.contains("--quick-reconnect"))) // R3-23
            check("connect-no-endpoint-needs-manual", AetherEngine.needsManualScan(ae))
            var turbo: Profile? = Profile.parse("aether://?protocol=masque&scan=turbo#ae3")
            check("connect-no-scan-turbo", !((AetherEngine.buildArgs(turbo, "/tmp/lib", "/tmp/state", 1819, 1821))!!.contains("--scan")))
            var s: AetherEngine.ScanSession? = AetherEngine.ScanSession()
            (s)!!.nextRound()
            (s)!!.record("1.2.3.4:443", (90).toLong())
            (s)!!.record("5.6.7.8:443", (30).toLong())
            (s)!!.record("5.6.7.8:443", (40).toLong())
            check("scan-first-healthy", "1.2.3.4:443".equals((s)!!.bestEndpoint()))
            check("scan-enough-samples", (s)!!.enoughCandidates(1))
            check("scan-budget-balanced", (AetherEngine.ScanSession.roundTimeoutMs("balanced", 1) == (180000).toLong()))
            // Aether listen port
            check("listen-invalid-rejected", (AetherEngine.resolveSessionPort(80, null) == -(1)))
            check("listen-avoid-rejected", (AetherEngine.resolveSessionPort(10819, java.util.Collections.singleton(10819)) == -(1)))
            var free: Int = AetherEngine.resolveSessionPort(0, null)
            check("listen-random-default", ((free >= 32768) && (free <= 60999)))
            // DNS video defaults
            var o: XrayConfig.Options? = XrayConfig.Options()
            check("dns-remote-doh", "https://8.8.8.8/dns-query".equals((o)!!.dnsServer)) // R3-28
            check("dns-vpn", "8.8.8.8".equals((o)!!.vpnDns)) // R3-28
            check("dns-direct-localhost", "localhost".equals((o)!!.directDns))
            check("dns-local-fake-on", ((o)!!.localDns && (o)!!.fakeDns))
            check("dns-stale-off", ((!((o)!!.dnsServeStale) && !((o)!!.dnsParallel)) && !((o)!!.dnsValidateRegion)))
            check("mtu-1500", ((o)!!.mtu == 1500))
            var cfg: String? = XrayConfig.build(Profile.parse((("vless://" + uuid) + "@example.com:443?type=tcp&security=tls&sni=example.com#d")), o)
            check("dns-cfg-doh", (cfg)!!.contains("https://8.8.8.8/dns-query")) // R3-28
            check("dns-cfg-fakedns", (cfg)!!.contains("\"fakedns\""))
            check("dns-cfg-local-scoped", (cfg)!!.contains("\"address\":\"localhost\",\"domains\":[\"domain:local\""))
            check("dns-cfg-direct-scoped", (cfg)!!.contains("geosite:category-ir"))
            check("dns-cfg-no-expectips", !((cfg)!!.contains("expectIPs")))
            (o)!!.dnsValidateRegion = true
            var cfg2: String? = XrayConfig.build(Profile.parse((("vless://" + uuid) + "@example.com:443?type=tcp&security=tls&sni=example.com#d2")), o)
            check("dns-validate-expectips", (cfg2)!!.contains("\"expectIPs\":[\"geoip:ir\"]"))
            check("tun-dns-vpn", "8.8.8.8".equals(XrayConfig.tunDnsServer((o)!!.vpnDns))) // R3-28
            // leastLoad details / burstObservatory
            var lo: XrayConfig.Options? = XrayConfig.Options()
            (lo)!!.observatoryType = "leastLoad"
            (lo)!!.pool = java.util.Arrays.asList(Profile.parse((("vless://" + uuid) + "@example.com:443?type=tcp&security=tls&sni=example.com#a")), Profile.parse((("vless://" + uuid) + "@example.org:443?type=tcp&security=tls&sni=example.org#b")))
            (lo)!!.balancerStrategy = "leastLoad"
            var lc: String? = XrayConfig.build(((lo)!!.pool)!!.`get`(0), lo)
            check("leastload-burst", (((((lc)!!.contains("burstObservatory") && (lc)!!.contains("\"httpMethod\":\"HEAD\"")) && (lc)!!.contains("\"sampling\":2")) && (lc)!!.contains("\"interval\":\"300s\"")) && (lc)!!.contains("\"timeout\":\"30s\"")))
            var lp: XrayConfig.Options? = XrayConfig.Options()
            (lp)!!.pool = (lo)!!.pool
            (lp)!!.balancerStrategy = "leastPing"
            check("leastping-observatory", (XrayConfig.build(((lp)!!.pool)!!.`get`(0), lp))!!.contains("\"observatory\""))
            // Port hopping global fallback vs config wins
            var hop: Profile? = Profile.parse("hysteria2://pass123@example.com:443?sni=example.com&mport=20000-40000#hop")
            var ho: XrayConfig.Options? = XrayConfig.Options()
            (ho)!!.hysteriaHopInterval = 45
            check("hop-global", (XrayConfig.build(hop, ho))!!.contains("\"interval\":45"))
            var hop2: Profile? = Profile.parse("hysteria2://pass123@example.com:443?sni=example.com&mport=20000-40000&hopInterval=10#hop2")
            check("hop-config-wins", (XrayConfig.build(hop2, ho))!!.contains("\"interval\":10"))
            // shallowCopy completeness for new fields (Aether hop path)
            var so: XrayConfig.Options? = XrayConfig.Options()
            (so)!!.httpProxyVpn = true
            (so)!!.httpPort = 18082
            (so)!!.loopbackUser = "icygw-user"
            (so)!!.loopbackPass = "secret123"
            (so)!!.dnsValidateRegion = true
            (so)!!.engineSocksUser = "icyng"
            (so)!!.engineSocksPass = "testpass123456"
            var hopCfg: String? = XrayConfig.buildSocksHop(19090, so)
            check("aether-hop-http-vpn", ((hopCfg)!!.contains("http-vpn") && (hopCfg)!!.contains("18082")))
            check("aether-hop-validate", (hopCfg)!!.contains("expectIPs"))
            check("aether-hop-http-vpn-unauth", ((hopCfg)!!.substring((hopCfg)!!.indexOf("http-vpn"))).contains("\"settings\":{}"))
            // Feedback real payload + result channels
            check("fb-empty-invalid", !(Feedback.isValid("t", "  ")))
            var rep: String? = Feedback.buildReport("Bug", (("fails vless://" + uuid) + "@example.com:443#x"), "2.64", "14", "arm64-v8a", "Connected", "log line vless://abc@example.com", true)
            check("fb-redacted", (!((rep)!!.contains((uuid)!!)) && (rep)!!.contains("[redacted]")))
            check("fb-diagnostics", (((rep)!!.contains("Version: 2.64") && (rep)!!.contains("arm64-v8a")) && (rep)!!.contains("log (redacted)")))
            check("fb-no-log", !((Feedback.buildReport("", "x", "2.64", "14", "arm64", "-", "secretlog", false))!!.contains("secretlog")))
            check("fb-github", (Feedback.githubIssueUrl("a b", rep))!!.startsWith("https://github.com/IcyClient/IcyNG/issues/new?title=a%20b"))
            check("fb-telegram", (Feedback.telegramShareUrl(rep))!!.startsWith("https://t.me/share/url?"))
            // Backup allowlist includes new safe keys, excludes dns sources
            check("backup-new-keys", (((StoreData.backupSettingAllowed("dnsValidateRegion") && StoreData.backupSettingAllowed("leastLoadSampling")) && !(StoreData.backupSettingAllowed("aetherListenPort"))) && StoreData.backupSettingAllowed("autoTestAfterUpdate")))
            check("backup-no-dns-source", (!(StoreData.backupSettingAllowed("dns")) && !(StoreData.backupSettingAllowed("connInfoUrl"))))
            // Ping/speed: preset geoip must not force DNS resolve of
            // foreign domains; probe config minimal; buffer raised.
            var fo: XrayConfig.Options? = XrayConfig.Options()
            (fo)!!.iranBypass = true
            (fo)!!.blockAdult = true
            var fcfg: String? = XrayConfig.build(Profile.parse((("vless://" + uuid) + "@example.com:443?type=tcp&security=tls&sni=example.com#sp")), fo)
            check("iran-geoip-domain-resolves", ((fcfg)!!.contains("geoip:ir") && (fcfg)!!.contains("IPIfNonMatch")))
            check("iran-geosite-direct-kept", (fcfg)!!.contains("geosite:category-ir"))
            check("adult-block-kept", (fcfg)!!.contains("geosite:category-porn"))
            check("no-buffer-2048 dns idle policy", !(fcfg)!!.contains("\"bufferSize\":2048") && (fcfg)!!.contains("\"connIdle\":12") && !(fcfg)!!.contains("\"connIdle\":300") && (fcfg)!!.contains("\"userLevel\":12")) // R3-42
            var pcfg: String? = XrayConfig.buildProbe(Profile.parse((("vless://" + uuid) + "@example.com:443?type=tcp&security=tls&sni=example.com#pp")), fo)
            check("probe-minimal", ((!((pcfg)!!.contains("fakedns")) && !((pcfg)!!.contains("geosite:"))) && !((pcfg)!!.contains("geoip:"))))
            check("backoff-fast-first", (Health.backoffMs(0) == (0).toLong()))
            var sample: Profile? = Profile.parse(AetherEditor.SAMPLE_LINK)
            check("aether-sample-needs-manual-scan", (((sample != null) && (sample)!!.isConnectable()) && AetherEngine.needsManualScan(sample)))
            check("aether-sample-no-secret", ((!((AetherEditor.SAMPLE_LINK)!!.contains("key")) && !((AetherEditor.SAMPLE_LINK)!!.contains("token"))) && !((AetherEditor.SAMPLE_LINK)!!.contains("password"))))
            (System.out)!!.println((((("V264BTest " + passed) + " PASS ") + failed) + " FAIL"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
