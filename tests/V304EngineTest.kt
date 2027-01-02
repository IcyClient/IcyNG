package com.ali.icyng

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.file.Files

/** Audit v3.04 engine fixes (worker B): 25+1 items. */
object V304EngineTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun prof(proto: String, addr: String, port: Int, cred: String): Profile {
        val p = Profile()
        p.protocol = proto; p.address = addr; p.port = port
        p.credential = cred; p.name = proto; p.refreshId(); return p
    }
    private fun socksHop(addr: String): Profile = prof("socks", addr, 1080, "")
    private fun throws(f: () -> Unit): Boolean =
        try { f(); false } catch (e: Exception) { true }

    @JvmStatic fun main(a: Array<String?>?) {
        // 1. AetherEditor six fields explicit in toProfile.
        run {
            val f = AetherEditor.Fields()
            f.exitNode = "cfg-1"; f.sni = "cdn.example.com"
            f.ech = true; f.echValue = "AAECAwQFBgcICQ=="
            f.obfuscation = "gfw"; f.dnsInside = false
            f.decoySni = "www.google.com"
            val p = AetherEditor.toProfile(f, null)!!
            check("1-six-fields", p.param("exit_node") == "cfg-1" &&
                p.param("masque_sni") == "cdn.example.com" &&
                p.param("ech") == "AAECAwQFBgcICQ==" &&
                p.param("obfuscation") == "gfw" &&
                p.param("dns_inside") == "0" &&
                (p.param("user_dns_outside") ?: "").isEmpty() && // forced inside, no marker
                p.param("decoy_sni") == "www.google.com")
            val d = AetherEditor.toProfile(AetherEditor.Fields(), null)!!
            check("1-defaults", d.param("exit_node") == "freedom" &&
                d.param("masque_sni") == "auto" && d.param("ech") == "off" &&
                d.param("obfuscation") == "automatic" &&
                d.param("dns_inside") == "1" && d.param("decoy_sni") == "")
            val back = AetherEditor.fromProfile(p)!!
            check("1-ech-base64-roundtrip", back.ech &&
                back.echValue == "AAECAwQFBgcICQ==" && back.exitNode == "cfg-1")
            val auto = AetherEditor.Fields(); auto.ech = true
            check("1-ech-auto", AetherEditor.toProfile(auto, null)!!
                .param("ech") == "auto")
        }
        // 2. Psiphon shape canonical everywhere.
        check("2-shape", Profile.canonicalPsiphonShape(" chain ") == "chain" &&
            Profile.canonicalPsiphonShape("INSIDE") == "chain" &&
            Profile.canonicalPsiphonShape("true") == "chain" &&
            Profile.canonicalPsiphonShape("1") == "chain" &&
            Profile.canonicalPsiphonShape(" off ") == "off" &&
            Profile.canonicalPsiphonShape("false") == "off" &&
            Profile.canonicalPsiphonShape("0") == "off" &&
            Profile.canonicalPsiphonShape("no") == "off" &&
            Profile.canonicalPsiphonShape("") == "off" &&
            Profile.canonicalPsiphonShape(" Reverse ") == "reverse" &&
            Profile.canonicalPsiphonShape("only") == "only" &&
            Profile.canonicalPsiphonShape("bogus") == "unknown-psiphon-shape" &&
            Profile.psiphonShapeIssue("masque", " bogus ") == "unknown-psiphon-shape" &&
            Profile.psiphonShapeIssue("masque", " chain ") == "")
        run {
            val p = prof("aether", "", 0, "")
            p.params!!["protocol"] = "masque"
            p.params!!["psiphon"] = " chain "
            check("2-shape-profile", p.psiphonShape() == "chain" && p.hasPsiphon())
            val args = AetherEngine.buildArgs(p, "/native", "/data", 1819, 1821)!!
            check("2-shape-engine", args.contains("--psiphon"))
            p.params!!["psiphon"] = "bogus"
            check("2-shape-unknown-error",
                throws { AetherEngine.buildArgs(p, "/native", "/data", 1819, 1821) })
        }
        // 3. exitNodeId all aliases.
        run {
            var ok = true
            for (k in arrayOf("exit_node", "exitNode", "exit-node", "exit")) {
                val p = prof("aether", "", 0, ""); p.params!![k] = " cfg-9 "
                if (p.exitNodeId() != "cfg-9") ok = false
            }
            for (v in arrayOf("freedom", "none", "direct", "", " Freedom ")) {
                val p = prof("aether", "", 0, ""); p.params!!["exit_node"] = v
                if (p.exitNodeId() != "") ok = false
            }
            check("3-exit-node-id", ok)
        }
        // 4+5. Xray DNS remote, Iran scoped direct, pinned hosts.
        run {
            val p = prof("vless", "srv.example.com", 443,
                "00000000-0000-4000-8000-000000000001")
            p.params!!["security"] = "tls"; p.params!!["sni"] = "srv.example.com"
            val o = XrayConfig.Options()
            o.dnsServer = "https://dns.example.com/dns-query"
            o.iranBypass = true; o.directDns = "8.8.8.8"
            o.dnsHosts = "pin.example.com=1.2.3.4"
            val cfg = XrayConfig.build(p, o)!!
            check("4-dns-remote-iran-scoped",
                cfg.contains("https://dns.example.com/dns-query") &&
                cfg.contains("\"tag\":\"direct-dns\"") &&
                cfg.contains("geosite:category-ir"))
            check("4-pinned-hosts", cfg.contains("\"pin.example.com\":\"1.2.3.4\""))
            val o2 = XrayConfig.Options()
            o2.iranBypass = false; o2.directDns = "8.8.8.8"
            check("5-iran-scoped-off",
                !XrayConfig.build(p, o2)!!.contains("\"tag\":\"direct-dns\""))
        }
        // 6. Xray custom protocol canonical + Serverless preserved.
        check("6-custom-proto",
            XrayConfig.canonicalCustomProtocol(" Freedom ") == "freedom" &&
            XrayConfig.canonicalCustomProtocol("VLESS") == "vless" &&
            throws { XrayConfig.canonicalCustomProtocol("bogus") } &&
            throws { XrayConfig.canonicalCustomProtocol(null) } &&
            throws { XrayConfig.canonicalCustomProtocol(42L) })
        run {
            val p = prof("custom", "", 0, "")
            p.params!!["rawConfig"] = """{"outbounds":[
                {"tag":"block","protocol":" Blackhole ","settings":{}},
                {"tag":"proxy","protocol":" Freedom ","settings":
                 {"fragment":{"packets":"tlshello","lengths":["1","2"]}}}],
                "routing":{"rules":[{"type":"field","outboundTag":"proxy"}]}}"""
            check("6-serverless-connectable", p.connectability() == "ready")
            val built = XrayConfig.build(p, XrayConfig.Options(), false)!!
            check("6-serverless-builds", built.contains("\"protocol\":\"freedom\""))
            val bad = prof("custom", "", 0, "")
            bad.params!!["rawConfig"] =
                """{"outbounds":[{"tag":"x","protocol":"bogus"}]}"""
            check("6-custom-unknown", bad.connectability() == "unsupported:custom-config" &&
                throws { XrayConfig.build(bad, XrayConfig.Options(), false) })
        }
        // 7. Detour chain recursive, cycle/depth, Xray tags.
        run {
            val hop2 = socksHop("hop2.example.com")
            val hop1 = socksHop("hop1.example.com")
            Profile.foldDetourProfile(hop1, hop2)
            val main = prof("vless", "main.example.com", 443,
                "00000000-0000-4000-8000-000000000002")
            Profile.foldDetourProfile(main, hop1)
            val chain = main.detourChainProfiles()!!
            check("7-chain-recursive", chain.size == 2 &&
                chain[0]!!.address == "hop1.example.com" &&
                chain[1]!!.address == "hop2.example.com" &&
                main.connectability() == "ready")
            val built = XrayConfig.build(main, XrayConfig.Options(), false)!!
            check("7-xray-chain-tags", built.contains("\"tag\":\"chain\"") &&
                built.contains("\"tag\":\"chain-2\"") &&
                built.contains("\"dialerProxy\":\"chain-2\""))
            // depth > 8 explicit + connectability unsupported:detour
            var deep = socksHop("h9.example.com")
            for (i in 8 downTo 1) {
                val h = socksHop("h$i.example.com")
                Profile.foldDetourProfile(h, deep); deep = h
            }
            val deepMain = prof("vless", "main.example.com", 443,
                "00000000-0000-4000-8000-000000000004")
            Profile.foldDetourProfile(deepMain, deep)
            check("7-depth-cap", deepMain.connectability() == "unsupported:detour" ||
                throws { deepMain.detourChainProfiles() })
        }
        // 8. Endpoint-required protocols + custom config.
        run {
            var ok = true
            for (proto in arrayOf("shadowsocks", "vless", "vmess",
                    "trojan", "hysteria2")) {
                val p = prof(proto, "", 0, "secret")
                if (proto == "shadowsocks") p.params!!["method"] = "aes-128-gcm"
                if (p.connectability() != "unsupported:endpoint") ok = false
                val q = prof(proto, "ok.example.com", 70000, "secret")
                if (proto == "shadowsocks") q.params!!["method"] = "aes-128-gcm"
                if (q.connectability() != "unsupported:endpoint") ok = false
            }
            check("8-endpoint-required", ok)
            check("8-removed-not-connectable",
                arrayOf("tuic", "naive", "anytls", "shadowtls").all {
                    !prof(it, "ok.example.com", 443, "secret").isConnectable()
                })
            val c1 = prof("custom", "", 0, "")
            c1.params!!["rawConfig"] = """{"outbounds":[]}"""
            val c2 = prof("custom", "", 0, "")
            c2.params!!["rawConfig"] = """{"outbounds":[{"tag":"x"}]}"""
            val c3 = prof("custom", "", 0, "")
            c3.params!!["rawConfig"] = "not json"
            check("8-custom-config", c1.connectability() == "unsupported:custom-config" &&
                c2.connectability() == "unsupported:custom-config" &&
                c3.connectability() == "unsupported:custom-config")
        }
        // 9+10. GeoUpdate snapshot records + protobuf categories.
        run {
            fun entry(code: String, extra: String = ""): ByteArray {
                val codeB = code.toByteArray(Charsets.UTF_8)
                val extraB = extra.toByteArray(Charsets.UTF_8)
                val inner = ByteArrayOutputStream()
                inner.write(0x0a); inner.write(codeB.size); inner.write(codeB)
                if (extraB.isNotEmpty()) {
                    inner.write(0x12); inner.write(extraB.size); inner.write(extraB)
                }
                val body = inner.toByteArray()
                val out = ByteArrayOutputStream()
                out.write(0x0a)
                if (body.size < 128) out.write(body.size)
                else { out.write((body.size and 0x7f) or 0x80); out.write(body.size shr 7) }
                out.write(body); return out.toByteArray()
            }
            val dir = Files.createTempDirectory("geo").toFile()
            val site = File(dir, "geosite.dat")
            site.writeBytes(entry("category-ir") + entry("category-ads-all") +
                entry("category-porn"))
            check("10-geosite-exact", GeoUpdate.hasRequiredGeoCategories(site, "geosite.dat"))
            val trap = File(dir, "trap.dat")
            trap.writeBytes(entry("other", "category-ir category-ads-all category-porn"))
            // rename trick: check as geosite via copy
            val trapSite = File(dir, "geosite2.dat"); trap.copyTo(trapSite, true)
            check("10-substring-trap",
                !GeoUpdate.hasRequiredGeoCategories(trapSite, "geosite.dat"))
            val ip = File(dir, "geoip.dat")
            ip.writeBytes(entry("private") + entry("ir"))
            check("10-geoip-private-ir", GeoUpdate.hasRequiredGeoCategories(ip, "geoip.dat"))
            val corrupt = File(dir, "geoip2.dat")
            corrupt.writeBytes(entry("private") + byteArrayOf(0x0a, 0x7f, 0x01))
            check("10-corrupt-false", !GeoUpdate.hasRequiredGeoCategories(corrupt, "geoip.dat"))
            // duplicate names rejected, nothing changed
            val dl = File(dir, "dl.dat"); dl.writeBytes(entry("private") + entry("ir"))
            val sha = Updater.sha256Hex(dl)
            check("9-duplicate-names", !GeoUpdate.installGeoSet(dir,
                mutableListOf("geoip.dat", "geoip.dat"),
                mutableListOf(dl, dl), mutableListOf(sha, sha)))
        }
        // 11. IDN canonical host everywhere.
        check("11-idn", Profile.canonicalHost("bücher.example") == "xn--bcher-kva.example" &&
            Profile.canonicalHost("EXAMPLE.com.") == "example.com" &&
            Profile.canonicalHost("bad_host.example") == null &&
            Profile.canonicalHost("999.1.1.1") == null &&
            Profile.canonicalHost("12345") == null &&
            Profile.canonicalHost("1.2.3.4") == "1.2.3.4" &&
            !ManualProfile.validAddress("bad_host.example") &&
            ManualProfile.validAddress("bücher.example"))
        run {
            val f = ManualProfile.Fields()
            f.protocol = "vless"; f.address = "bücher.example"; f.port = "443"
            f.uuid = "00000000-0000-4000-8000-000000000005"; f.name = "idn"
            val link = ManualProfile.build(f)!!
            val parsed = Profile.parse(link)
            check("11-build-parse", link.contains("xn--bcher-kva.example") &&
                parsed != null && parsed.address == "xn--bcher-kva.example")
        }
        // 12. IPv6 embedded IPv4 position.
        check("12-ipv6-embedded", Routing.expandIpv6("::ffff:1.2.3.4") != null &&
            Routing.expandIpv6("1.2.3.4::") == null &&
            Routing.expandIpv6("1.2.3.4::1") == null &&
            Routing.expandIpv6("::1.2.3.4::") == null &&
            Routing.expandIpv6("1:2:3:4:5:6:1.2.3.4") != null)
        // 13. RE2 unsupported.
        check("13-re2", Routing.hasRe2Unsupported("\\Gabc") &&
            Routing.hasRe2Unsupported("\\h") && Routing.hasRe2Unsupported("\\H") &&
            Routing.hasRe2Unsupported("\\e") &&
            Routing.hasRe2Unsupported("[a-z&&[^b]]") &&
            !Routing.hasRe2Unsupported("\\\\G") &&
            !Routing.hasRe2Unsupported("[\\&\\&]") &&
            !Routing.hasRe2Unsupported("a&&b"))
        run {
            val r = Routing.Rule()
            r.domains!!.add("regexp:\\Gexample")
            check("13-re2-validate", Routing.validate(r) == "bad-domain")
        }
        // 14. SOCKS atyp.
        run {
            fun handshake(dest: String): ByteArray {
                val resp = byteArrayOf(5, 0, 5, 0, 0, 1, 127, 0, 0, 1, 0, 80)
                val out = ByteArrayOutputStream()
                Health.socksHandshake(ByteArrayInputStream(resp), out,
                    "", "", dest, 443)
                return out.toByteArray()
            }
            val v4 = handshake("1.2.3.4")
            val v6 = handshake("::ffff:1.2.3.4")
            val dom = handshake("bücher.example")
            check("14-atyp", v4[6].toInt() == 1 && v6[6].toInt() == 4 &&
                dom[6].toInt() == 3 &&
                String(dom, Charsets.UTF_8).contains("xn--bcher-kva.example") &&
                throws { handshake("fe80::1%eth0") })
        }
        // 15. No-body statuses + cap in exchangeHttp.
        check("15-no-body", Health.httpStatusHasNoBody(101) &&
            Health.httpStatusHasNoBody(204) && Health.httpStatusHasNoBody(304) &&
            !Health.httpStatusHasNoBody(200))
        run {
            val resp = "HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\n\r\nhello"
            var sinkBytes = 0
            val r = Health.exchangeHttp(
                ByteArrayInputStream(resp.toByteArray(Charsets.UTF_8)),
                ByteArrayOutputStream(), "example.com", 0, "/", null,
                object : Health.SocksBodySink {
                    override fun write(buf: ByteArray?, off: Int, len: Int): Boolean {
                        sinkBytes += len; return true
                    }
                })!!
            check("15-exchange-304", r.status == 304 && sinkBytes == 0)
        }
        // 16. SpeedTest drainBody.
        check("16-drain", !SpeedTest.drainBody(
            ByteArrayInputStream("hello".toByteArray()),
            "HTTP/1.1 200 OK\r\n\r\n") &&
            SpeedTest.drainBody(ByteArrayInputStream(ByteArray(0)),
                "HTTP/1.1 304 X\r\nContent-Length: 5\r\n\r\n") &&
            SpeedTest.drainBody(ByteArrayInputStream(ByteArray(0)),
                "HTTP/1.1 101 X\r\n\r\n") &&
            !SpeedTest.drainBody(ByteArrayInputStream("hello".toByteArray()),
                "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n") &&
            SpeedTest.drainBody(ByteArrayInputStream("hello".toByteArray()),
                "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n"))
        // 17. customProxyTag unique.
        run {
            val cfg = MiniJson.parseObject("""{"outbounds":[
                {"tag":"proxy","protocol":"blackhole"},
                {"protocol":"vless"}]}""")!!
            val tag = XrayConfig.customProxyTag(cfg)
            check("17-unique-proxy-tag", tag != "proxy" && tag!!.startsWith("proxy"))
        }
        // 18. unscopedRule coverage.
        run {
            val cfg = MiniJson.parseObject("""{"inbounds":[
                {"tag":"tun-in","protocol":"tun"},
                {"tag":"socks-in","protocol":"socks"},
                {"tag":"http-in","protocol":"http"}]}""")!!
            val socksOnly = MiniJson.parseObject(
                """{"inboundTag":["socks-in"]}""")!!
            val full = MiniJson.parseObject(
                """{"inboundTag":["tun-in","socks-in","http-in"]}""")!!
            val none = MiniJson.parseObject("""{}""")!!
            check("18-unscoped", !XrayConfig.unscopedRule(cfg, socksOnly) &&
                XrayConfig.unscopedRule(cfg, full) &&
                XrayConfig.unscopedRule(cfg, none))
        }
        // 19. Xray cert forms.
        run {
            val pem1 = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"
            val pem2 = "-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----"
            fun certCount(value: String): Int {
                val out = XrayConfig.validatedTlsCertificates(value)!!
                return (MiniJson.parse(out) as MutableList<*>).size
            }
            check("19-cert-forms",
                certCount(MiniJson.stringify(listOf(mapOf("certificate" to listOf(pem1, pem2))))!!) == 1 &&
                certCount(MiniJson.stringify(listOf(mapOf("certificate" to pem1), mapOf("certificate" to pem2)))!!) == 2 &&
                throws { certCount("[42]") } &&
                throws { certCount(MiniJson.stringify(listOf(mapOf("certificateFile" to "/etc/ca.pem")))!!) })
        }
        // 20. Owner-only credential file (Aether atomic write).
        run {
            val ae = File("app/src/main/java/com/ali/icyng/AetherEngine.kt").readText()
            check("20-owner-only",
                ae.contains("setReadable(false, false)") &&
                ae.contains("setReadable(true, true)"))
        }
        // 20b. Notification speed gate (source-level: service is Android).
        check("20b-notif-speed",
            File("app/src/main/java/com/ali/icyng/IcyVpnService.kt").readText()
                .contains("notificationShowsSpeed(showSpeed, running, statusCode)"))
        // 21. addOpt leading dash explicit.
        run {
            val p = prof("aether", "-evil.example.com", 443, "")
            p.params!!["protocol"] = "masque"
            check("21-addopt-dash",
                throws { AetherEngine.buildArgs(p, "/native", "/data", 1819, 1821) })
        }
        // 22. Scan pair ipVersion.
        run {
            val f = AetherEditor.Fields()
            f.protocol = "gool-classic"; f.ipVersion = "v4"
            val ok = AetherEditor.applyScannedEndpoint(f,
                "[2001:db8::1]:443\n1.2.3.4:443", 10)
            check("22-scan-pair-ipv6", ok && f.ipVersion == "both")
        }
        // 23. Updater asset/digest/sums/signer.
        run {
            val h1 = "a".repeat(64); val h2 = "b".repeat(64)
            val html = """
              <a href="/IcyClient/IcyNG/releases/download/v3.04/IcyNG-v3.04-arm64-v8a.apk">a</a>
              <a href="/IcyClient/IcyNG/releases/download/v3.04/IcyNG-v3.04.apk">b</a>
              sha256:$h2
              <a href="/IcyClient/IcyNG/releases/download/v3.040/IcyNG-v3.040.apk">c</a>
              sha256:$h1
            """.trimIndent()
            val assets = Updater.parseExpandedAssets(html, "v3.04")!!
            check("23-digest-attribution", assets.size == 2 &&
                assets[0]!!.digest == "" &&
                assets[1]!!.digest == "sha256:$h2")
            val rel = Updater.Release(); rel.tag = "v3.04"
            fun asset(name: String): Updater.Asset {
                val x = Updater.Asset(); x.name = name; return x
            }
            rel.assets!!.addAll(listOf(
                asset("IcyNG.apk"), asset("IcyNG-v3.04-universal.apk"),
                asset("IcyNG-v3.04-arm64_v8a.apk"),
                asset("IcyNG-v3.04-arm64-v8a.apk")))
            check("23-select-deterministic",
                Updater.selectAsset(rel, "arm64-v8a")!!.name ==
                    "IcyNG-v3.04-arm64-v8a.apk" &&
                Updater.selectAsset(rel, "x86")!!.name ==
                    "IcyNG-v3.04-universal.apk")
            // Notify-only: dead in-app-install helpers are gone.
            check("23-expected-sha-helper-removed", Updater::class.java.methods.none { it.name == "expectedSha256" })
            check("23-signer-lineage-helper-removed", Updater::class.java.methods.none { it.name == "sameSignerLineage" })
        }
        // 24+25. ExitInfo contradiction, zone, mergeSameIp.
        run {
            val r = ExitInfo.parse(
                """{"ip":"1.2.3.4","country_name":"Sweden",""" +
                """"country_code":"NL","city":"Amsterdam"}""")!!
            check("24-contradiction-city", r.ip == "1.2.3.4" &&
                r.countryCode == "" && r.country == "" && r.city == "")
            check("24-zone-id", ExitInfo.validIp("fe80::1%eth0") == "" &&
                ExitInfo.validIp("2001:db8::1") == "2001:db8::1")
            val first = ExitInfo.parse(
                """{"ip":"1.2.3.4","country_code":"SE"}""")!!
            val other = ExitInfo.parse(
                """{"ip":"5.6.7.8","country_code":"NL","city":"X"}""")!!
            val merged = ExitInfo.mergeSameIp(first, other)!!
            check("25-merge-different-ip", merged.ip == "1.2.3.4" &&
                merged.countryCode == "SE")
            val conflict = ExitInfo.parse(
                """{"ip":"1.2.3.4","country_code":"NL","city":"X"}""")!!
            val m2 = ExitInfo.mergeSameIp(first, conflict)!!
            check("25-merge-conflict", m2.ip == "1.2.3.4" &&
                m2.countryCode == "" && m2.country == "" && m2.city == "")
            val fill = ExitInfo.parse(
                """{"ip":"1.2.3.4","country_code":"SE","city":"Stockholm"}""")!!
            check("25-merge-same-ip",
                ExitInfo.mergeSameIp(first, fill)!!.city == "Stockholm")
        }
        println("V304EngineTest: $passed PASS, $failed FAIL")
        if (failed > 0) System.exit(1)
    }
}
