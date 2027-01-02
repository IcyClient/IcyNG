package com.ali.icyng

/** v3.02 audit PROFILE/XRAY/ROUTING/AETHER guard tests. Synthetic only. */
open class V302FixProfileTest {
    companion object {
        internal @JvmField var passed: Int = 0
        internal @JvmField var failed: Int = 0
        internal @JvmStatic fun check(name: String?, cond: Boolean) {
            if (cond) {
                passed++
                println("PASS " + name)
            } else {
                failed++
                println("FAIL " + name)
            }
        }
        internal @JvmStatic fun prof(proto: String?, addr: String?, port: Int, cred: String?): Profile {
            var p = Profile()
            p.protocol = proto
            p.address = addr
            p.port = port
            p.credential = cred
            p.name = proto + "-test"
            return p
        }
        @JvmStatic fun main(args: Array<String?>?) {
            var pin = "a".repeat(64)
            var wgKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            var uuid = "11111111-2222-4333-8444-555555555555"

            // --- custom config user rules / QUIC in proxy-only ---
            var custom = """[{"remarks":"c","inbounds":[{"tag":"mixed-in","protocol":"mixed","port":10808,"settings":{}}],"outbounds":[{"tag":"block","protocol":"block"},{"tag":"tcp-frag","protocol":"direct","streamSettings":{"finalmask":{"tcp":[{"type":"fragment","settings":{}}]}}},{"tag":"udp-direct","protocol":"direct","streamSettings":{"sockopt":{}}}],"routing":{"rules":[{"network":"tcp","ip":["0.0.0.0/0","::/0"],"outboundTag":"tcp-frag"},{"network":"udp","ip":["0.0.0.0/0","::/0"],"outboundTag":"udp-direct"},{"port":"0-65535","outboundTag":"block"}]}}]"""
            var cp = Profile.parseImport(custom)!![0]!!
            var o = XrayConfig.Options()
            o.proxyOnly = true
            o.socksPort = 10808
            o.loopbackUser = "u"
            o.loopbackPass = "p123456789"
            o.blockQuic = true
            var rule = Routing.Rule("mine", Routing.ACTION_BLOCK)
            rule.domains!!.add("domain:example.net")
            o.customRules!!.add(rule)
            var built = XrayConfig.build(cp, o, true)!!
            check("custom-proxyonly-no-tun", !built.contains("\"inboundTag\":[\"tun-in\"],\"domain\":[\"domain:example.net\"]"))
            check("custom-proxyonly-rule-scope", built.contains("domain:example.net") &&
                (built.contains("\"inboundTag\":[\"mixed-in\"") || built.contains("\"inboundTag\":[\"socks-in\"")))
            check("custom-proxyonly-quic", built.contains("\"network\":\"udp\",\"port\":\"443\""))

            // --- Hysteria2 rate aliases / obfs (Clash YAML removed) ---
            var clash = "proxies:\n  - name: h1\n    type: hysteria2\n    server: example.com\n    port: 443\n    password: pw123\n"
            check("clash-yaml-not-imported", Profile.parseImport(clash)!!.isEmpty())
            var clashP = prof("hysteria2", "example.com", 443, "pw123")
            clashP.params!!.put("pinSHA256", pin); clashP.params!!.put("up", "bad-rate"); clashP.params!!.put("down", "100")
            check("hy2-rate-alias-invalid", clashP.connectability() == "unsupported:hy2-rate")
            var hy = prof("hysteria2", "example.com", 443, "pw")
            hy.params!!.put("pinSHA256", pin)
            hy.params!!.put("obfs", "salamander")
            check("hy2-obfs-empty-pw", hy.connectability() == "unsupported:hy2-obfs-password")
            var hy2 = prof("hysteria2", "example.com", 443, "pw")
            hy2.params!!.put("pinSHA256", pin)
            hy2.params!!.put("up", "50")
            hy2.params!!.put("down", "100 Mbps")
            check("hy2-rate-mbps-ok", hy2.isConnectable())
            var hyThrow = false
            try { XrayConfig.outbound(hy) } catch (e: Exception) {
                hyThrow = (e.message ?: "").contains("obfs requires a password")
            }
            check("hy2-obfs-empty-pw-build-throws", hyThrow)

            // --- editor save/repair non-connectable ---
            var f = ManualProfile.Fields()
            f.protocol = "vless"
            f.name = "repair-me"
            f.address = "example.com"
            f.port = "443"
            f.uuid = uuid
            f.transport = "tcp"
            f.security = "reality"
            f.publicKeyReality = "AAAA"
            var edited = ManualProfile.toEditedProfile(f)
            check("editor-fixture-nonconnectable", edited != null && !edited.isConnectable())
            check("editor-save-nonconnectable", edited != null && edited.name == "repair-me")

            // --- mixed JSON array ---
            var mixed = """[{"remarks":"c","inbounds":[{"tag":"mixed-in","protocol":"mixed","port":10808,"settings":{}}],"outbounds":[{"tag":"proxy","protocol":"freedom"}]},{"protocol":"trojan","tag":"a","settings":{"servers":[{"address":"example.com","port":443,"password":"pw"}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"example.com"}}},"trojan://pw@example.org:443#t"]"""
            var mixedList = Profile.parseImport(mixed)!!
            check("mixed-array-all-kept", mixedList.size == 3 &&
                mixedList.any { it!!.protocol == "custom" } &&
                mixedList.any { it!!.protocol == "trojan" } &&
                mixedList.any { it!!.protocol == "trojan" })
            var mixed2 = """[{"remarks":"c","inbounds":[{"tag":"mixed-in","protocol":"mixed","port":10808,"settings":{}}],"outbounds":[{"tag":"proxy","protocol":"freedom"}]},{"protocol":"trojan","tag":"a","settings":{"servers":[{"address":"example.com","port":443,"password":"pw"}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"example.com"}}}]"""
            check("mixed-array-custom-plus-outbound", Profile.parseImport(mixed2)!!.size == 2)

            // --- routing regexp / IPv6 ---
            fun ruleWith(d: String): Routing.Rule {
                var r = Routing.Rule("r", Routing.ACTION_PROXY)
                r.domains!!.add(d)
                return r
            }
            check("regexp-possessive-rejected", Routing.validate(ruleWith("regexp:a++")) == "bad-domain")
            check("regexp-possessive-brace-rejected", Routing.validate(ruleWith("regexp:a{1,3}+")) == "bad-domain")
            check("regexp-lazy-ok", Routing.validate(ruleWith("regexp:a+?\\.example\\.com")).isNullOrEmpty())
            check("regexp-class-plus-ok", Routing.validate(ruleWith("regexp:[a+]+\\.example\\.com")).isNullOrEmpty())
            check("ipv6-zero-group-compression", Routing.expandIpv6("1:2:3:4:5:6:7:8::") == null)
            check("ipv6-valid-compression", Routing.expandIpv6("2001:db8::1") != null)

            // --- detour ready/build (Xray) ---
            var main302 = prof("vless", "example.com", 443, uuid)
            main302.params!!.put("security", "tls"); main302.params!!.put("sni", "example.com")
            main302.params!!.put("detour_protocol", "tuic")
            main302.params!!.put("detour_address", "hop.example.com")
            main302.params!!.put("detour_port", "443")
            main302.params!!.put("detour_credential", uuid)
            check("detour-removed-hop-not-ready", main302.connectability() == "unsupported:detour")
            var hop = prof("vmess", "example.com", 443, uuid)
            hop.params!!.put("security", "none"); hop.params!!.put("type", "tcp")
            hop.params!!.put("alterId", "4")
            var hopThrew = false
            try { XrayConfig.outbound(hop) } catch (e: Exception) { hopThrew = (e.message ?: "").contains("alterId") }
            check("detour-vmess-alterid-explicit", hopThrew)
            var fpP = prof("vless", "example.com", 443, uuid)
            fpP.params!!.put("security", "tls"); fpP.params!!.put("sni", "example.com")
            fpP.params!!.put("fp", "unsafe")
            var fpOut = try { XrayConfig.build(fpP, XrayConfig.Options())!! } catch (e: Exception) { "" }
            check("fp-unsafe-xray-fingerprint", fpOut.contains("\"fingerprint\":\"unsafe\""))

            // --- JSON import Xray fields ---
            var xj = """{"outbounds":[{"protocol":"vless","tag":"v","settings":{"address":"example.com","port":443,"id":"$uuid","encryption":"none"},"mux":{"enabled":true,"concurrency":8,"xudpConcurrency":16,"xudpProxyUDP443":"allow"},"streamSettings":{"network":"ws","security":"tls","tlsSettings":{"serverName":"example.com","echConfigList":["ZWNodGVzdA=="],"certificates":[{"usage":"verify","certificate":["-----BEGIN CERTIFICATE-----","MIIBtest","-----END CERTIFICATE-----"]}]},"wsSettings":{"path":"/ws","headers":{"Host":"cdn.example.com","X-Test":"yes"}},"sockopt":{"tcpKeepAliveInterval":30,"tcpNoDelay":true,"happyEyeballs":{"tryDelayMs":200,"prioritizeIPv6":true,"interleave":3,"maxConcurrentTry":9}}}}]}"""
            var xp = Profile.parseImport(xj)!![0]!!
            check("json-import-headers", xp.param("ws_header_X-Test") == "yes" && xp.param("host") == "cdn.example.com")
            check("json-import-mux", xp.param("mux") == "8" && xp.param("muxXudpConcurrency") == "16")
            check("json-import-sockopt", xp.param("sockoptTcpKeepAliveInterval") == "30" && xp.param("heTryDelayMs") == "200")
            check("json-import-tls-cert", xp.param("tlsCertificates")!!.contains("MIIBtest"))
            var xBuilt = XrayConfig.build(xp, XrayConfig.Options())!!
            check("json-import-roundtrip-build", xBuilt.contains("X-Test") && xBuilt.contains("\"xudpMaxInnerConns\":16") &&
                xBuilt.contains("tcpKeepAliveInterval") && xBuilt.contains("certificates") && xBuilt.contains("MIIBtest") &&
                xBuilt.contains("\"tryDelayMs\":200"))

            // --- JSON import typed fields rejected (vc32700) ---
            var sbj = """{"outbounds":[{"type":"vless","tag":"v","server":"example.com","server_port":443,"uuid":"$uuid","multiplex":{"enabled":true,"protocol":"h2mux","max_connections":4},"tls":{"enabled":true,"server_name":"example.com","certificate":["-----BEGIN CERTIFICATE-----
            MIIBsz
            -----END CERTIFICATE-----"],"ech":{"enabled":true,"query_server_name":"ech.example.com"},"reality":{"enabled":true,"public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","short_id":"abcd","handshake":{"server":"hs.example.com","server_port":8443}}},"transport":{"type":"ws","path":"/ws","headers":{"Host":"cdn.example.com","X-Test":"yes"}}}]}"""
            var sbpList = Profile.parseImport(sbj)!!
            check("json-typed-rejected", sbpList.isEmpty())
            check("json-typed-handshake-not-imported", sbpList.isEmpty())
            check("json-typed-fields-not-imported", sbpList.isEmpty())

            var markJson = """{"outbounds":[{"protocol":"vless","tag":"v","settings":{"address":"example.com","port":443,"id":"$uuid","encryption":"none"},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"example.com"},"sockopt":{"mark":123}}}]}"""
            var markP = Profile.parseImport(markJson)!![0]!!
            check("json-sockopt-mark-gated", markP.connectability() == "unsupported:sockopt")

            // --- type=raw / fm ---
            var ss = prof("shadowsocks", "example.com", 8388, "pw")
            ss.params!!.put("method", "aes-256-gcm")
            ss.params!!.put("type", "raw")
            check("ss-type-raw-no-stream", !XrayConfig.outbound(ss)!!.contains("streamSettings"))
            var sk = prof("socks", "example.com", 1080, "user")
            sk.params!!.put("pass", "pw")
            sk.params!!.put("type", "raw")
            check("socks-type-raw-no-stream", !XrayConfig.outbound(sk)!!.contains("streamSettings"))
            var ssFm = prof("shadowsocks", "example.com", 8388, "pw")
            ssFm.params!!.put("method", "aes-256-gcm")
            ssFm.params!!.put("type", "raw")
            ssFm.params!!.put("fm", """{"tcp":[{"type":"fragment","settings":{}}]}""")
            check("ss-fm-alias-kept", XrayConfig.outbound(ssFm)!!.contains("fragment"))

            // --- streamSettings mutation / duplicate Host ---
            var kcp = prof("vless", "example.com", 443, uuid)
            kcp.params!!.put("type", "kcp")
            kcp.params!!.put("security", "none")
            kcp.params!!.put("seed", "abc")
            kcp.params!!.put("headerType", "srtp")
            var kcpOut = XrayConfig.outbound(kcp)!!
            check("streamsettings-no-mutation", !kcp.params!!.containsKey("_kcp_legacy_udp") && kcpOut.contains("mkcp-legacy"))
            var ws = prof("vless", "example.com", 443, uuid)
            ws.params!!.put("type", "ws")
            ws.params!!.put("security", "tls")
            ws.params!!.put("sni", "example.com")
            ws.params!!.put("host", "a.example.com")
            ws.params!!.put("ws_header_Host", "b.example.com")
            var wsOut = XrayConfig.outbound(ws)!!
            check("ws-no-duplicate-host", wsOut.split("\"host\":\"a.example.com\"").size - 1 == 1 && !wsOut.contains("\"Host\"") && !wsOut.contains("b.example.com"))

            // --- WireGuard / MASQUE ---
            var wg = prof("wireguard", "example.com", 2408, wgKey)
            wg.params!!.put("publicKey", wgKey)
            wg.params!!.put("address", "10.0.0.2/32")
            wg.params!!.put("keepalive", "99999")
            check("wg-keepalive-unbounded", wg.connectability() == "unsupported:wireguard-keepalive")
            var wg2 = prof("wireguard", "example.com", 2408, wgKey)
            wg2.params!!.put("publicKey", wgKey)
            wg2.params!!.put("address", "10.0.0.2/32")
            wg2.params!!.put("dns", "dns.example.com")
            check("wg-hostname-dns", wg2.connectability() == "unsupported:wireguard-dns")
            var wg3 = prof("wireguard", "example.com", 2408, wgKey)
            wg3.params!!.put("publicKey", wgKey)
            wg3.params!!.put("address", "10.0.0.2/32")
            wg3.params!!.put("wg_peer9_publicKey", wgKey)
            wg3.params!!.put("wg_peer9_endpoint", "peer9.example.com:2408")
            wg3.params!!.put("wg_peer9_allowedIPs", "10.0.0.9/32")
            check("wg-peer9-ready", wg3.isConnectable())
            check("wg-peer9-emitted", XrayConfig.outbound(wg3)!!.contains("peer9.example.com:2408"))
            var mq = prof("masque", "example.com", 443, "")
            mq.params!!.put("privateKey", "priv")
            check("masque-partial-warp", mq.connectability() == "unsupported:masque-warp-incomplete")
            var mq2 = prof("masque", "example.com", 443, "")
            mq2.params!!.put("dns", "dns.example.com")
            check("masque-hostname-dns", mq2.connectability() == "unsupported:masque-dns")
            var aetherMq = prof("aether", "example.com", 443, "")
            aetherMq.params!!.put("protocol", "masque")
            aetherMq.params!!.put("warpPrivateKey", "priv")
            aetherMq.params!!.put("warpPublicKey", "pub")
            aetherMq.params!!.put("tunnelAddress", "172.16.0.2/32")
            check("needs-aether-engine-aliases", !XrayConfig.needsAetherEngine(aetherMq))

            // --- Aether endpoint parsing ---
            check("aether-endpoint-case", AetherEngine.parseEndpointLog("CANDIDATE OK 192.0.2.1:443") == "192.0.2.1:443")
            check("aether-endpoint-linebreak", AetherEngine.parseEndpointLog("candidate ok\n192.0.2.1:443") == "192.0.2.1:443")
            // batch3: any zone-scoped endpoint is rejected as a
            // public gateway; public IPv6 without zone parses.
            check("aether-endpoint-zone", AetherEngine.parseEndpointLog("candidate ok [2001:db8::1%eth0]:443") == "" && AetherEngine.parseEndpointLog("candidate ok [2606:4700:4700::1111]:443") == "[2606:4700:4700::1111]:443")
            check("aether-endpoint-bad-zone", AetherEngine.parseEndpointLog("candidate ok [2001:db8::1%bad!zone]:443") == "")
            check("aether-hop-case-linebreak", AetherEngine.parseHopEndpointLog("GOOL READY: MASQUE\n192.0.2.1:443 carries wireguard 192.0.2.2:2408", true) == "192.0.2.2:2408")
            check("aether-trailing-dot-fqdn", AetherEditor.validHostPort("example.com.:443") &&
                !AetherEditor.validHostPort("example.com..:443"))
            check("aether-zone-validation", AetherEditor.validHostPort("[2001:db8::1%eth0]:443") &&
                !AetherEditor.validHostPort("[2001:db8::1%bad!]:443"))

            println("V302FixProfileTest passed=" + passed + " failed=" + failed)
            if (failed > 0) System.exit(1)
        }
    }
}
