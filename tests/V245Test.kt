package com.ali.icyng

open class V245Test {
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
            // Scan bounded rounds (v2.64 audit).
            var none: AetherEngine.ScanSession? = AetherEngine.ScanSession()
            check("scan-none-not-enough", !((none)!!.enoughCandidates(1)))
            // One healthy candidate >70ms: hunt 3 more rounds, then finish.
            var s: AetherEngine.ScanSession? = AetherEngine.ScanSession()
            (s)!!.nextRound()
            check("scan-record", (s)!!.record("1.2.3.4:443", (180).toLong()))
            check("scan-first-healthy-enough", (s)!!.enoughCandidates(1))
            (s)!!.record("1.2.3.4:443", (170).toLong())
            (s)!!.record("1.2.3.4:443", (175).toLong())
            check("scan-converges", (s)!!.enoughCandidates(1))
            check("scan-best-kept", "1.2.3.4:443".equals((s)!!.bestEndpoint()))
            // First healthy wins; later lower ping ignored (v2.56).
            var s2: AetherEngine.ScanSession? = AetherEngine.ScanSession()
            (s2)!!.nextRound()
            (s2)!!.record("1.1.1.1:443", (300).toLong())
            (s2)!!.nextRound()
            (s2)!!.record("2.2.2.2:443", (120).toLong())
            check("scan-first-wins", "1.1.1.1:443".equals((s2)!!.bestEndpoint()))
            // Sample cap per endpoint.
            var s3: AetherEngine.ScanSession? = AetherEngine.ScanSession()
            (s3)!!.nextRound()
            var i____loop1: Int = 0
            __loop1@ while ((i____loop1 < 50)) {
                (s3)!!.record("3.3.3.3:443", ((100 + i____loop1)).toLong())
                i____loop1++
            }
            check("scan-sample-cap", ((s3)!!.sampleCount() <= 9))
            // Cancel records nothing.
            var s4: AetherEngine.ScanSession? = AetherEngine.ScanSession()
            (s4)!!.cancel()
            check("scan-cancel-no-record", (!((s4)!!.record("4.4.4.4:443", (50).toLong())) && !((s4)!!.hasResult())))
            // Round timeout extra capped.
            check("scan-round-timeout-cap", ((AetherEngine.ScanSession.roundTimeoutMs("turbo", 100) == (90000).toLong()) && (AetherEngine.ScanSession.roundTimeoutMs("balanced", 1) == (180000).toLong())))
            // Widget tiers by real height.
            check("widget-tiers", ((((((Health.widgetTier(110, 40) == 0) && (Health.widgetTier(280, 110) == 0)) && (Health.widgetTier(280, 140) == 1)) && (Health.widgetTier(280, 180) == 2)) && (Health.widgetTier(280, 250) == 2)) && (Health.widgetTier(150, 220) == 0)))
            // Speed smoothing: chunky zero decays, sustained zero ends 0.
            check("speed-smooth", ((((Health.smoothSpeed((0).toLong(), (100000).toLong()) == (100000).toLong()) && (Health.smoothSpeed((100000).toLong(), (0).toLong()) == (50000).toLong())) && (Health.smoothSpeed((1500).toLong(), (0).toLong()) == (0).toLong())) && (Health.smoothSpeed((100000).toLong(), (100000).toLong()) == (100000).toLong())))
            var v: Long = (800000).toLong()
            var i____loop2: Int = 0
            __loop2@ while ((i____loop2 < 30)) {
                v = Health.smoothSpeed(v, (0).toLong())
                i____loop2++
            }
            check("speed-smooth-converges-zero", (v == (0).toLong()))
            // Home display speed includes direct, clamps negatives.
            check("display-speed", (((Health.displaySpeed((100).toLong(), (50).toLong()) == (150).toLong()) && (Health.displaySpeed((-(5)).toLong(), (50).toLong()) == (50).toLong())) && (Health.displaySpeed((0).toLong(), (0).toLong()) == (0).toLong())))
            // Stats double-count: proxy present => chain tags excluded.
            var st: LongArray? = Health.sumProxyStats(("proxy,uplink,100;proxy,downlink,200;frag,uplink,100;" + "frag,downlink,200;direct,uplink,50;direct,downlink,60"))
            check("stats-no-double-count", (((st)!![0] == (100).toLong()) && ((st)!![1] == (200).toLong())))
            // Custom-only still counts.
            var st2: LongArray? = Health.sumProxyStats("frag,uplink,100;frag,downlink,200;direct,uplink,50")
            check("stats-custom-only", (((st2)!![0] == (100).toLong()) && ((st2)!![1] == (200).toLong())))
            // Balancer members sum, chain excluded.
            var st3: LongArray? = Health.sumProxyStats("proxy-a,uplink,10;proxy-b,uplink,20;chain,uplink,30")
            check("stats-balancer", ((st3)!![0] == (30).toLong()))
            // Imported inbound credentials replaced by session account.
            var cj: String? = (((("[{\"remarks\":\"Serverless-oob\"," + "\"inbounds\":[{\"tag\":\"mixed-in\",\"port\":10808,") + "\"protocol\":\"mixed\",\"settings\":{\"auth\":\"password\",") + "\"accounts\":[{\"user\":\"imported\",\"pass\":\"known\"}]}}],") + "\"outbounds\":[{\"tag\":\"direct\",\"protocol\":\"direct\",\"streamSettings\":{\"finalmask\":{\"tcp\":[{\"type\":\"fragment\",\"settings\":{}}]}}}]}]")
            var cp: MutableList<Profile?>? = Profile.parseImport(cj)
            var co: XrayConfig.Options? = XrayConfig.Options()
            (co)!!.loopbackUser = "icyng"
            (co)!!.loopbackPass = "session-secret"
            var built: String? = XrayConfig.build((cp)!!.`get`(0), co, true)
            check("custom-imported-creds-replaced", ((!((built)!!.contains("imported")) && !((built)!!.contains("known"))) && (built)!!.contains("session-secret")))
            // Numeric private spellings across guards.
            check("private-spellings", ((((((Routing.privateLiteralHost("2130706433") && Routing.privateLiteralHost("127.1")) && Routing.privateLiteralHost("0177.0.0.1")) && Routing.privateLiteralHost("0x7f000001")) && Routing.privateLiteralHost("0x7f.1")) && !(Routing.privateLiteralHost("8.8.8.8"))) && !(Routing.privateLiteralHost("example.com"))))
            check("tun-addr", (((((((Routing.isValidTunAddrV4("172.19.0.1") && Routing.isValidTunAddrV4("10.0.0.2")) && !(Routing.isValidTunAddrV4("172.19.0.0"))) && !(Routing.isValidTunAddrV4("172.19.0.3"))) && !(Routing.isValidTunAddrV4("8.8.8.8"))) && !(Routing.isValidTunAddrV4("127.0.0.1"))) && !(Routing.isValidTunAddrV4("+172.19.0.1"))) && !(Routing.isValidTunAddrV4("0172.19.0.1"))))
            // item 45: userinfo is supported; the fetcher turns it
            // into a per-hop Authorization header and strips it
            // from the request URL, never cross-origin.
            check("sub-userinfo-accepted", ((Subscription.validateUrl("https://user:pass@example.com/sub"))!!.isEmpty()))
            // Non-proxy inbound dropped, tunnel kept.
            var cj2: String? = (((("[{\"remarks\":\"Serverless-oob\"," + "\"inbounds\":[{\"tag\":\"mixed-in\",\"port\":10808,\"protocol\":\"mixed\"},") + "{\"tag\":\"door\",\"port\":19090,\"protocol\":\"dokodemo-door\"},") + "{\"tag\":\"tls-decrypt\",\"port\":11666,\"protocol\":\"tunnel\"}],") + "\"outbounds\":[{\"tag\":\"direct\",\"protocol\":\"direct\",\"streamSettings\":{\"finalmask\":{\"tcp\":[{\"type\":\"fragment\",\"settings\":{}}]}}}]}]")
            var built2: String? = XrayConfig.build((Profile.parseImport(cj2))!!.`get`(0), co, true)
            check("custom-inbound-whitelist", (!((built2)!!.contains("dokodemo")) && !((built2)!!.contains("tls-decrypt"))))
            check("back-actions", ((((((Health.backAction(true, true, true, true, 1) == 1) && (Health.backAction(false, true, true, false, 1) == 2)) && (Health.backAction(false, false, true, false, 1) == 3)) && (Health.backAction(false, false, false, true, 3) == 4)) && (Health.backAction(false, false, false, false, 2) == 5)) && (Health.backAction(false, false, false, false, 0) == 0)))
            // HTTP/3 settable/saveable/applied even with fragment on.
            var hf: AetherEditor.Fields? = AetherEditor.Fields()
            (hf)!!.protocol = "masque"
            (hf)!!.transport = "h3"
            (hf)!!.fragment = true
            (hf)!!.opener = "auto"
            var hp: Profile? = AetherEditor.toProfile(hf, null)
            check("h3-save-applied", (("h3".equals((hp)!!.`param`("transport")) && (AetherEditor.validate(hf))!!.isEmpty()) && (AetherEngine.buildArgs(hp, "<native>", "<data>"))!!.contains("--h3")))
            var hf2: AetherEditor.Fields? = AetherEditor.Fields()
            (hf2)!!.protocol = "masque"
            (hf2)!!.transport = "h2"
            (hf2)!!.opener = "auto"
            var hp2: Profile? = AetherEditor.toProfile(hf2, null)
            check("h2-save-applied", ("h2".equals((hp2)!!.`param`("transport")) && (AetherEngine.buildArgs(hp2, "<native>", "<data>"))!!.contains("--h2")))
            // WARP key round-trip through profile save/reopen.
            var kf: AetherEditor.Fields? = AetherEditor.Fields()
            (kf)!!.protocol = "wg"
            (kf)!!.privateKey = "synthetic-private"
            (kf)!!.publicKey = "synthetic-public"
            var kp: Profile? = AetherEditor.toProfile(kf, null)
            var kf2: AetherEditor.Fields? = AetherEditor.fromProfile(kp)
            check("warp-key-roundtrip", ("synthetic-private".equals((kf2)!!.privateKey) && "synthetic-public".equals((kf2)!!.publicKey)))
            (System.out)!!.println((((("V245: " + passed) + " passed, ") + failed) + " failed"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
