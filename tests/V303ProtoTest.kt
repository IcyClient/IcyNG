package com.ali.icyng

/** v3.03 slice B: AUDIT-ANDROID-V302 "found but not fixed" protocol items. */
object V303ProtoTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun prof(proto: String, addr: String = "example.com", port: Int = 443,
                     cred: String = "secret"): Profile {
        val p = Profile(); p.protocol = proto; p.address = addr
        p.port = port; p.credential = cred; p.name = proto; return p
    }
    private fun throwsBuild(p: Profile): Boolean {
        return try { XrayConfig.build(p, XrayConfig.Options()); false }
        catch (e: Exception) { true }
    }

    @JvmStatic fun main(a: Array<String?>?) {
        val uuid = "11111111-2222-3333-4444-555555555555"

        // 1. Custom user rules + block-QUIC alive in proxy-only
        //    (no tun-in inbound exists there).
        val sl = """[{"remarks":"Serverless-test","inbounds":[{"tag":"mixed-in","protocol":"mixed","port":10808,"settings":{}}],"outbounds":[{"tag":"block","protocol":"block"},{"tag":"tcp-frag","protocol":"direct","streamSettings":{"finalmask":{"tcp":[{"type":"fragment","settings":{}}]}}},{"tag":"udp-direct","protocol":"direct","streamSettings":{"sockopt":{}}}],"routing":{"rules":[{"network":"tcp","ip":["0.0.0.0/0","::/0"],"outboundTag":"tcp-frag"},{"network":"udp","ip":["0.0.0.0/0","::/0"],"outboundTag":"udp-direct"},{"port":"0-65535","outboundTag":"block"}]}}]"""
        val slp = Profile.parseImport(sl)!![0]!!
        val so = XrayConfig.Options()
        so.proxyOnly = true; so.blockQuic = true
        so.loopbackUser = "u"; so.loopbackPass = "p123456789"
        val cr = Routing.Rule("mine", Routing.ACTION_BLOCK)
        cr.domains!!.add("domain:example.net")
        so.customRules!!.add(cr)
        val builtCustom = XrayConfig.build(slp, so, true)!!
        val cfgMap = MiniJson.parseObject(builtCustom)!!
        val rules = (cfgMap["routing"] as Map<*, *>)["rules"] as List<*>
        fun ruleTags(match: (Map<*, *>) -> Boolean): List<*> {
            for (r in rules) {
                val rm = r as Map<*, *>
                if (match(rm)) return (rm["inboundTag"] as? List<*>) ?: emptyList<Any>()
            }
            return emptyList<Any>()
        }
        val userTags = ruleTags { (it["domain"] as? List<*>)?.contains("domain:example.net") == true }
        check("custom-user-rule-proxy-only-scope",
            userTags.contains("mixed-in") && !userTags.contains("tun-in"))
        val quicTags = ruleTags { it["network"] == "udp" && it["port"] == "443" }
        check("custom-block-quic-proxy-only-scope",
            quicTags.contains("mixed-in") && !quicTags.contains("tun-in") &&
                !quicTags.contains("dns-in"))

        // 2. Hysteria2 rates validated; obfs needs password.
        //    Clash YAML import removed (vc32700).
        check("clash-yaml-not-imported",
            Profile.parseImport("proxies:\n  - name: hy\n    type: hy2\n    server: h.example.com\n    port: 443\n    password: pw\n")!!.isEmpty())
        fun hy2Prof(extra: Map<String, String>): Profile {
            val p = Profile(); p.protocol = "hysteria2"; p.address = "h.example.com"
            p.port = 443; p.credential = "pw"; p.name = "hy"
            p.params!!.put("sni", "s.example.com")
            for ((k, v) in extra) p.params!!.put(k, v)
            p.refreshId(); return p
        }
        check("hy2-bad-rate-not-ready",
            hy2Prof(mapOf("up" to "abc")).connectability() == "unsupported:hy2-rate")
        check("hy2-negative-rate-not-ready",
            hy2Prof(mapOf("down" to "-5")).connectability() == "unsupported:hy2-rate")
        val gbps = hy2Prof(mapOf("up" to "1 Gbps", "down" to "50 Mbps"))
        check("hy2-gbps-rate-normalized",
            gbps.isConnectable() &&
                XrayConfig.build(gbps, XrayConfig.Options())!!.contains("1000 mbps"))
        val obfsNoPw = hy2Prof(mapOf("obfs" to "salamander"))
        check("hy2-obfs-empty-password-not-ready",
            obfsNoPw.connectability() == "unsupported:hy2-obfs-password" &&
                throwsBuild(obfsNoPw))

        // 3. Mixed JSON array: custom + plain outbound both import,
        //    non-object entries counted.
        val mixed = """[{"remarks":"c","inbounds":[{"tag":"socks-in","protocol":"socks","port":10808}],"outbounds":[{"tag":"direct","protocol":"freedom","streamSettings":{"sockopt":{"dialMode":"Decoy222.auto.chatgpt.com"}}}]},
            {"protocol":"trojan","tag":"a","settings":{"servers":[{"address":"example.com","port":443,"password":"pw"}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"example.com"}}},
            "junk"]"""
        val mixedRep = Profile.parseJsonImportReport(mixed)!!
        check("mixed-array-custom-and-outbound",
            mixedRep.profiles!!.size == 2 &&
                mixedRep.profiles!!.any { it!!.protocol == "custom" } &&
                mixedRep.profiles!!.any { it!!.protocol == "trojan" })
        check("mixed-array-nonobject-counted", mixedRep.rejectedInvalid >= 1)

        // 4. Routing regexp possessive quantifiers (RE2-invalid).
        fun ruleWith(rx: String): Routing.Rule {
            val r = Routing.Rule("r", Routing.ACTION_BLOCK)
            r.domains!!.add("regexp:" + rx); return r
        }
        check("regexp-possessive-rejected",
            Routing.validate(ruleWith("a++\\.example\\.com")) == "bad-domain" &&
                Routing.validate(ruleWith("a{1,3}+x")) == "bad-domain" &&
                Routing.validate(ruleWith("a*+x")) == "bad-domain")
        check("regexp-lazy-and-class-plus-ok",
            Routing.validate(ruleWith("a+?\\.example\\.com")) == "" &&
                Routing.validate(ruleWith("[a+]+\\.example\\.com")) == "" &&
                Routing.validate(ruleWith("a\\+\\.example\\.com")) == "")

        // 5. IPv6 zero-group "::" compression rejected.
        check("ipv6-zero-group-compression-rejected",
            Routing.expandIpv6("1:2:3:4:5:6:7::8") == null &&
                Routing.expandIpv6("1:2:3:4:5:6:7:8::") == null &&
                Routing.expandIpv6("1:2:3:4:5:6::8") != null &&
                Routing.expandIpv6("1::") != null &&
                Routing.expandIpv6("::") != null)

        // 6. Detour ready/build alignment (Xray).
        fun vlessMain(): Profile {
            val p = prof("vless", cred = uuid)
            p.params!!.put("security", "tls"); p.params!!.put("sni", "example.com"); return p
        }
        val ssHop = vlessMain()
        ssHop.params!!.put("detour_protocol", "shadowsocks")
        ssHop.params!!.put("detour_address", "hop.example.com")
        ssHop.params!!.put("detour_port", "8388")
        ssHop.params!!.put("detour_credential", "sspw")
        ssHop.params!!.put("detour_param_method", "aes-256-gcm")
        ssHop.params!!.put("detour_param_plugin", "v2ray-plugin")
        ssHop.params!!.put("detour_param_plugin-opts", "mode=websocket;tls;host=cdn.example.com")
        ssHop.params!!.put("detour_param_type", "ws")
        ssHop.params!!.put("detour_param_security", "tls")
        ssHop.params!!.put("detour_param_host", "cdn.example.com")
        ssHop.params!!.put("detour_param_path", "/ws")
        check("detour-ss-plugin-ws-builds",
            ssHop.isConnectable() &&
                XrayConfig.build(ssHop, XrayConfig.Options())!!.contains("\"network\":\"ws\""))

        val removedHop = vlessMain()
        removedHop.params!!.put("detour_protocol", "tuic")
        removedHop.params!!.put("detour_address", "hop.example.com")
        removedHop.params!!.put("detour_port", "443")
        removedHop.params!!.put("detour_credential", uuid)
        check("detour-removed-hop-not-ready",
            removedHop.connectability() == "unsupported:detour")

        val vmessHop = vlessMain()
        vmessHop.params!!.put("detour_protocol", "vmess")
        vmessHop.params!!.put("detour_address", "hop.example.com")
        vmessHop.params!!.put("detour_port", "443")
        vmessHop.params!!.put("detour_credential", uuid)
        vmessHop.params!!.put("detour_param_alterId", "64")
        vmessHop.params!!.put("detour_param_scy", "aes-128-gcm")
        vmessHop.params!!.put("detour_param_security", "tls")
        check("detour-vmess-alterid-explicit",
            !vmessHop.isConnectable() || throwsBuild(vmessHop))

        val fpHop = vlessMain()
        fpHop.params!!.put("detour_protocol", "trojan")
        fpHop.params!!.put("detour_address", "hop.example.com")
        fpHop.params!!.put("detour_port", "443")
        fpHop.params!!.put("detour_credential", "pw")
        fpHop.params!!.put("detour_param_security", "tls")
        fpHop.params!!.put("detour_param_fp", "unsafe")
        val fpCfg = try { XrayConfig.build(fpHop, XrayConfig.Options())!! } catch (e: Exception) { "" }
        check("detour-fp-unsafe-xray-fingerprint", fpCfg.contains("\"fingerprint\":\"unsafe\""))

        // 7. JSON import keeps supported fields.
        val pem = "-----BEGIN CERTIFICATE-----\\nMIIB\\n-----END CERTIFICATE-----"
        val xrayJson = """{"outbounds":[{"protocol":"vless","tag":"v","settings":{"address":"example.com","port":443,"id":"$uuid","encryption":"none"},
            "streamSettings":{"network":"ws","security":"tls",
              "tlsSettings":{"serverName":"example.com","cipherSuites":"TLS_AES_128_GCM_SHA256",
                "curvePreferences":["X25519","secp256r1"],"enableSessionResumption":true,
                "disableSystemRoot":true,"echConfigList":"QUJD",
                "certificates":[{"usage":"verify","certificate":["$pem"]}]},
              "wsSettings":{"path":"/ws","headers":{"Host":"cdn.example.com","X-Custom":"keepme"}},
              "sockopt":{"targetStrategy":"ForceIPv4","tcpKeepAliveInterval":30,"tcpNoDelay":true,"mark":7}},
            "mux":{"enabled":true,"concurrency":4,"xudpConcurrency":16,"xudpProxyUDP443":"skip"}}]}"""
        val xj = Profile.parseImport(xrayJson)!![0]!!
        val xjCfg = XrayConfig.build(xj, XrayConfig.Options())!!
        check("json-import-tls-fields",
            xj.param("cipherSuites") == "TLS_AES_128_GCM_SHA256" &&
                xj.param("curvePreferences") == "X25519,secp256r1" &&
                xjCfg.contains("certificates") && xjCfg.contains("BEGIN CERTIFICATE") &&
                xjCfg.contains("disableSystemRoot") && xjCfg.contains("enableSessionResumption"))
        check("json-import-headers-mux-sockopt",
            xj.param("ws_header_X-Custom") == "keepme" &&
                xjCfg.contains("X-Custom") && xjCfg.contains("\"xudpMaxInnerConns\":16") &&
                xjCfg.contains("\"xudpProxyUDP443\":\"skip\"") &&
                xjCfg.contains("\"tcpKeepAliveInterval\":30") &&
                !xjCfg.contains("tcpNoDelay") && xjCfg.contains("ForceIPv4"))

        val sbCert = """{"outbounds":[{"type":"vless","tag":"v","server":"example.com","server_port":443,"uuid":"$uuid",
            "tls":{"enabled":true,"server_name":"example.com","certificate":["$pem"],
              "ech":{"enabled":true,"config":["QUJD","REVG"],"query_server_name":"example.com"}},
            "transport":{"type":"ws","path":"/ws","headers":{"host":"cdn.example.com","X-Other":"yes"}}}]}"""
        val sbpList = Profile.parseImport(sbCert)!!
        check("json-import-typed-cert-ech-rejected", sbpList.isEmpty())
        val sbBad = """{"outbounds":[{"type":"vless","tag":"v","server":"example.com","server_port":443,"uuid":"$uuid",
            "tls":{"enabled":true,"server_name":"example.com","certificate_path":"/etc/ca.pem"}}]}"""
        // Typed import removed: rejected, never a profile.
        // profile is not lost (qa v3.02).
        check("json-import-typed-cert-file-rejected",
            Profile.parseJsonImportReport(sbBad)!!.profiles!!.isEmpty())
        val sbHs = """{"outbounds":[{"type":"vless","tag":"v","server":"example.com","server_port":443,"uuid":"$uuid",
            "tls":{"enabled":true,"server_name":"example.com","reality":{"enabled":true,
              "public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","short_id":"abcd",
              "handshake":{"server":"other.example.com","server_port":8443}}}}]}"""
        check("json-import-reality-handshake-mismatch-rejected",
            Profile.parseJsonImportReport(sbHs)!!.profiles!!.isEmpty())

        // 8. Explicit type=raw plain SS/SOCKS not wrapped; fm kept.
        val ssRaw = prof("shadowsocks", port = 8388)
        ssRaw.params!!.put("method", "aes-256-gcm")
        ssRaw.params!!.put("type", "raw"); ssRaw.params!!.put("security", "none")
        check("ss-raw-plain-no-streamsettings",
            !XrayConfig.outbound(ssRaw)!!.contains("streamSettings"))
        val ssFm = prof("shadowsocks", port = 8388)
        ssFm.params!!.put("method", "aes-256-gcm")
        ssFm.params!!.put("fm", """{"tcp":[{"type":"fragment","settings":{"packets":"tlshello","lengths":["1-3"],"delays":["1-2"]}}]}""")
        val ssFmCfg = XrayConfig.build(ssFm, XrayConfig.Options())!!
        check("ss-fm-kept", ssFmCfg.contains("finalmask") && ssFmCfg.contains("fragment"))
        val socksRaw = prof("socks", port = 1080, cred = "u")
        socksRaw.params!!.put("pass", "p"); socksRaw.params!!.put("type", "raw")
        check("socks-raw-plain-no-streamsettings",
            !XrayConfig.outbound(socksRaw)!!.contains("streamSettings"))

        // 9. streamSettings does not mutate the shared profile;
        //    duplicate WS Host emitted once.
        val kcp = prof("vless", cred = uuid)
        kcp.params!!.put("type", "kcp"); kcp.params!!.put("seed", "seed1")
        kcp.params!!.put("fm", "not-json")
        val before = HashMap(kcp.params!!)
        throwsBuild(kcp)
        check("streamsettings-no-profile-mutation",
            kcp.params == before && !kcp.params!!.containsKey("_kcp_legacy_udp"))
        val wsDup = prof("vless", cred = uuid)
        wsDup.params!!.put("type", "ws"); wsDup.params!!.put("security", "tls")
        wsDup.params!!.put("sni", "example.com"); wsDup.params!!.put("host", "cdn.example.com")
        wsDup.params!!.put("ws_header_host", "other.example.com")
        wsDup.params!!.put("ws_header_Host", "third.example.com")
        val wsCfg = XrayConfig.build(wsDup, XrayConfig.Options())!!
        check("ws-duplicate-host-once",
            wsCfg.split("\"host\":\"cdn.example.com\"").size - 1 == 1 && !wsCfg.contains("\"Host\"") && !wsCfg.contains("other.example.com") && !wsCfg.contains("third.example.com"))

        // 10. WireGuard / MASQUE gaps.
        val wgKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        fun wg(): Profile {
            val p = prof("wireguard", port = 51820, cred = wgKey)
            p.params!!.put("publicKey", wgKey)
            p.params!!.put("address", "10.0.0.2/32"); return p
        }
        val wgKa = wg(); wgKa.params!!.put("keepalive", "99999")
        check("wg-keepalive-bounded",
            wgKa.connectability() == "unsupported:wireguard-keepalive" && throwsBuild(wgKa))
        val wgDns = wg(); wgDns.params!!.put("dns", "dns.example.com")
        // Readiness rejects; builder drops hostname, never
        // emits it (v2.32 keeper).
        check("wg-dns-hostname-not-ready",
            wgDns.connectability() == "unsupported:wireguard-dns"
                && !XrayConfig.build(wgDns, XrayConfig.Options())!!.contains("dns.example.com"))
        val wgPeer9 = wg()
        wgPeer9.params!!.put("wg_peer9_publicKey", wgKey)
        wgPeer9.params!!.put("wg_peer9_endpoint", "peer9.example.com:51820")
        wgPeer9.params!!.put("wg_peer9_allowedIPs", "10.9.0.0/24")
        check("wg-peer-after-8-emitted",
            XrayConfig.build(wgPeer9, XrayConfig.Options())!!.contains("peer9.example.com"))
        val masqueBad = prof("masque")
        masqueBad.params!!.put("privateKey", "priv")
        check("masque-incomplete-warp-not-ready",
            masqueBad.connectability() == "unsupported:masque-warp-incomplete")
        val masqueDns = prof("masque"); masqueDns.params!!.put("dns", "dns.example.com")
        check("masque-dns-hostname-not-ready",
            masqueDns.connectability() == "unsupported:masque-dns")
        val aetherMasque = prof("aether")
        aetherMasque.params!!.put("protocol", "masque")
        aetherMasque.params!!.put("warpPrivateKey", "priv")
        aetherMasque.params!!.put("warpPublicKey", "pub")
        aetherMasque.params!!.put("tunnelAddress", "172.16.0.2/32")
        check("needs-aether-engine-warp-aliases",
            !XrayConfig.needsAetherEngine(aetherMasque))
        aetherMasque.params!!.put("scan", "true")
        check("needs-aether-engine-explicit-scan",
            XrayConfig.needsAetherEngine(aetherMasque))

        // 11. Aether endpoint edges.
        check("aether-endpoint-failure-after-marker",
            AetherEngine.parseEndpointLog("candidate ok 1.2.3.4:443 failed")!!.isEmpty() &&
                AetherEngine.parseHopEndpointLog("inner endpoint 1.2.3.4:443 unreachable", true)!!.isEmpty())
        check("aether-endpoint-marker-case",
            AetherEngine.parseEndpointLog("Selected Masque Gateway 1.2.3.4:443") == "1.2.3.4:443" &&
                AetherEngine.parseHopEndpointLog("GOOL REMEMBERS 1.2.3.4:443 5.6.7.8:2408", true) == "5.6.7.8:2408")
        check("aether-endpoint-ipv6-zone",
            AetherEngine.parseEndpointLog("candidate ok [fe80::1%eth0]:443")!!.isEmpty() &&
                AetherEngine.parseEndpointLog("candidate ok [2606:4700:4700::1111]:443") == "[2606:4700:4700::1111]:443" &&
                AetherEngine.parseEndpointLog("candidate ok [fe80::1%]:443")!!.isEmpty() &&
                AetherEngine.parseEndpointLog("candidate ok [fe80::1%bad zone]:443")!!.isEmpty())
        check("aether-endpoint-fqdn-trailing-dot",
            AetherEditor.validEndpointValue("example.com.:443") &&
                !AetherEditor.validEndpointValue("[fe80::1%]:443") &&
                AetherEditor.validEndpointValue("[fe80::1%eth0]:443"))

        // 12. Manual editor: invalid values named by validate, and
        //     an unconnectable profile stays saveable/repairable.
        fun fields(proto: String): ManualProfile.Fields {
            val f = ManualProfile.Fields()
            f.protocol = proto; f.name = "t"; f.address = "example.com"; f.port = "443"
            return f
        }
        val shadow = fields("shadowtls"); shadow.credential = "pw"
        check("manual-shadowtls-removed",
            ManualProfile.validate(shadow)!!.contains("protocol"))
        val tuicBad = fields("tuic"); tuicBad.credential = "not-a-uuid"
        check("manual-tuic-removed",
            ManualProfile.validate(tuicBad)!!.contains("protocol"))
        val hyBad = fields("hysteria2"); hyBad.password = "pw"; hyBad.obfs = "salamander"
        check("manual-hy2-obfs-needs-password",
            ManualProfile.validate(hyBad)!!.contains("obfsPassword"))
        val realityWs = fields("vless"); realityWs.uuid = uuid
        realityWs.transport = "ws"; realityWs.security = "reality"
        realityWs.publicKeyReality = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        check("manual-reality-ws-rejected",
            ManualProfile.validate(realityWs)!!.contains("transport"))
        val xhttpBad = fields("vless"); xhttpBad.uuid = uuid
        xhttpBad.transport = "xhttp"; xhttpBad.mode = "bogus"
        check("manual-xhttp-mode-validated",
            ManualProfile.validate(xhttpBad)!!.contains("mode"))
        val insecure = fields("vless"); insecure.uuid = uuid
        insecure.security = "tls"; insecure.allowInsecure = "1"
        val repair = ManualProfile.toEditedProfile(insecure)
        check("manual-unconnectable-still-saveable",
            repair != null && !repair.isConnectable())

        println("V303ProtoTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
