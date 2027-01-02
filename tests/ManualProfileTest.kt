package com.ali.icyng

/** Manual editor field-by-field links must round-trip through Profile. */
class ManualProfileTest {
    companion object {
        internal @JvmField var passed: Int = 0
        internal @JvmField var failed: Int = 0
        internal @JvmStatic fun ok(name: String?, cond: Boolean) {
            if (cond) {
                passed++
            } else {
                failed++
                (System.out)!!.println(("FAIL " + name))
            }
        }
        internal @JvmStatic fun base(proto: String?): ManualProfile.Fields? {
            var f: ManualProfile.Fields? = ManualProfile.Fields()
            (f)!!.protocol = proto
            (f)!!.name = ("Test " + proto)
            (f)!!.address = "example.com"
            (f)!!.port = "443"
            return f
        }
        internal @JvmStatic fun roundTrip(name: String?, f: ManualProfile.Fields?): Profile? {
            var link: String? = ManualProfile.build(f)
            ok((name + " link built"), ((link != null) && !((link)!!.isEmpty())))
            var p: Profile? = Profile.parse(link)
            ok((name + " parses"), (p != null))
            if ((p != null)) {
                ok((name + " protocol"), (((f)!!.protocol)!!.equals((p)!!.protocol) || ("shadowsocks".equals((f)!!.protocol) && "shadowsocks".equals((p)!!.protocol))))
                ok((name + " connectable"), (p)!!.isConnectable())
            }
            return p
        }
        @JvmStatic fun main(args: Array<String?>?) {
            var uuid: String? = "11111111-2222-3333-4444-555555555555"
            var vmess: ManualProfile.Fields? = base("vmess")
            (vmess)!!.uuid = uuid
            (vmess)!!.encryption = "auto"
            (vmess)!!.transport = "ws"
            (vmess)!!.security = "tls"
            (vmess)!!.sni = "example.com"
            (vmess)!!.host = "example.com"
            (vmess)!!.path = "/ws"
            var p: Profile? = roundTrip("vmess", vmess)
            ok("vmess uuid", ((p != null) && (uuid)!!.equals((p)!!.credential)))
            ok("vmess ws", ((p != null) && "ws".equals((p)!!.`param`("type"))))
            var vless: ManualProfile.Fields? = base("vless")
            (vless)!!.uuid = uuid
            (vless)!!.flow = "xtls-rprx-vision"
            (vless)!!.encryption = "none"
            (vless)!!.transport = "tcp"
            (vless)!!.security = "reality"
            (vless)!!.sni = "example.com"
            (vless)!!.fingerprint = "chrome"
            (vless)!!.publicKeyReality = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
            (vless)!!.shortId = "0123abcd"
            p = roundTrip("vless-reality", vless)
            ok("vless flow", ((p != null) && "xtls-rprx-vision".equals((p)!!.`param`("flow"))))
            ok("vless reality", ((p != null) && "reality".equals((p)!!.`param`("security"))))
            var ss: ManualProfile.Fields? = base("shadowsocks")
            (ss)!!.method = "aes-256-gcm"
            (ss)!!.password = "s3cret-synthetic"
            p = roundTrip("ss", ss)
            ok("ss method", (((p != null) && ((p)!!.rawLink)!!.contains("aes-256-gcm")) || ((p != null) && "aes-256-gcm".equals((p)!!.`param`("method")))))
            var socks: ManualProfile.Fields? = base("socks")
            (socks)!!.port = "1080"
            (socks)!!.username = "user1"
            (socks)!!.password = "pass1"
            roundTrip("socks", socks)
            var http: ManualProfile.Fields? = base("http")
            (http)!!.port = "8080"
            (http)!!.username = "user1"
            (http)!!.password = "pass1"
            (http)!!.security = "tls"
            roundTrip("http", http)
            var trojan: ManualProfile.Fields? = base("trojan")
            (trojan)!!.password = "s3cret-synthetic"
            (trojan)!!.transport = "ws"
            (trojan)!!.security = "tls"
            (trojan)!!.sni = "example.com"
            (trojan)!!.path = "/tj"
            roundTrip("trojan", trojan)
            var hy2: ManualProfile.Fields? = base("hysteria2")
            (hy2)!!.password = "s3cret-synthetic"
            (hy2)!!.sni = "example.com"
            (hy2)!!.obfs = "salamander"
            (hy2)!!.obfsPassword = "obfs-pass"
            (hy2)!!.pinSha256 = "AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA"
            p = roundTrip("hy2", hy2)
            ok("hy2 obfs kept", ((p != null) && ((p)!!.rawLink)!!.contains("salamander")))
            var wg: ManualProfile.Fields? = base("wireguard")
            (wg)!!.port = "51820"
            (wg)!!.privateKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            (wg)!!.publicKey = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
            (wg)!!.localAddress = "10.0.0.2/32"
            (wg)!!.mtu = "1280"
            roundTrip("wireguard", wg)
            var masque: ManualProfile.Fields? = base("masque")
            (masque)!!.sni = "example.com"
            roundTrip("masque", masque)
            // Validation failures
            var bad: ManualProfile.Fields? = base("vless")
            ok("vless needs uuid", !((ManualProfile.validate(bad))!!.isEmpty()))
            bad = base("wireguard")
            (bad)!!.privateKey = "x"
            ok("wg needs public key", !((ManualProfile.validate(bad))!!.isEmpty()))
            bad = base("shadowsocks")
            (bad)!!.password = "x"
            ok("ss needs method", !((ManualProfile.validate(bad))!!.isEmpty()))
            bad = base("dnst")
            ok("dnst unsupported", (!(ManualProfile.isSupported("dnst")) && !((ManualProfile.validate(bad))!!.isEmpty())))
            bad = base("vless")
            (bad)!!.uuid = uuid
            (bad)!!.port = "0"
            ok("bad port rejected", !((ManualProfile.validate(bad))!!.isEmpty()))
            // ---- Edit every config in-app: fromProfile -> change -> save
            var links: Array<Array<String?>>? = arrayOf(arrayOf("vless", (("vless://" + uuid) + "@example.com:443?encryption=none&type=ws&security=tls&sni=example.com&path=%2Fws&custom=keepme#SubVLESS")), arrayOf("vmess", null), arrayOf("trojan", "trojan://s3cret-synthetic@example.com:443?type=ws&security=tls&sni=example.com#SubTrojan"), arrayOf("shadowsocks", null), arrayOf("socks", "socks://user1:pass1@example.com:1080#SubSocks"), arrayOf("http", "http://user1:pass1@example.com:8080?security=tls#SubHttp"), arrayOf("hysteria2", "hysteria2://s3cret-synthetic@example.com:443?sni=example.com&obfs=salamander&obfs-password=obfs-pass#SubHY2"), arrayOf("wireguard", null), arrayOf("masque", "masque://example.com:443?sni=chatgpt.com#SubMasque"))
            // fill vmess/ss/wg from builders above
            ((links)!![1])!![1] = ManualProfile.build(vmess)
            ((links)!![3])!![1] = ManualProfile.build(ss)
            ((links)!![7])!![1] = ManualProfile.build(wg)
            __loop1@ for (row in (links)!!) {
                var orig: Profile? = Profile.parse((row)!![1])
                ok((("edit " + (row)!![0]) + " parses"), (orig != null))
                if ((orig == null)) {
                    continue@__loop1
                }
                (orig)!!.manual = false
                (orig)!!.subscriptionId = "sub-1"
                var ef: ManualProfile.Fields? = ManualProfile.fromProfile(orig)
                (ef)!!.name = ("Edited " + (row)!![0])
                (ef)!!.address = "edited.example.com"
                (ef)!!.port = "8443"
                var edited: Profile? = ManualProfile.toEditedProfile(ef)
                ok((("edit " + (row)!![0]) + " saves"), (edited != null))
                if ((edited != null)) {
                    ok((("edit " + (row)!![0]) + " name"), ((edited)!!.name)!!.equals(("Edited " + (row)!![0])))
                    ok((("edit " + (row)!![0]) + " address"), ((edited)!!.address)!!.equals("edited.example.com"))
                    ok((("edit " + (row)!![0]) + " port"), ((edited)!!.port == 8443))
                    ok((("edit " + (row)!![0]) + " detached manual"), ((edited)!!.manual && ((edited)!!.subscriptionId)!!.isEmpty()))
                    ok((("edit " + (row)!![0]) + " ping reset"), ((edited)!!.pingMs == (-(2)).toLong()))
                }
            }
            // Unknown/extra parameter is editable and preserved, not dropped
            var orig: Profile? = Profile.parse(((links)!![0])!![1])
            var ef: ManualProfile.Fields? = ManualProfile.fromProfile(orig)
            ok("edit extra param shown", "keepme".equals(((ef)!!.extraParams)!!.`get`("custom")))
            ((ef)!!.extraParams)!!.put("custom", "changed")
            var edited: Profile? = ManualProfile.toEditedProfile(ef)
            ok("edit extra param applied", ((edited != null) && "changed".equals((edited)!!.`param`("custom"))))
            ok("edit structured sni kept", ((edited != null) && "example.com".equals((edited)!!.`param`("sni"))))
            // Advanced PattNG fields round-trip + apply in Xray config
            var advOrig: Profile? = Profile.parse(((links)!![0])!![1])
            var af: ManualProfile.Fields? = ManualProfile.fromProfile(advOrig)
            (af)!!.mux = "8"
            (af)!!.finalMask = "{\"tcp\":[{\"type\":\"fragment\",\"settings\":{}}]}"
            (af)!!.dialMode = "Decoy222.auto.chatgpt.com"
            (af)!!.decoySni = "chatgpt.com"
            (af)!!.tcpUserTimeout = "10000"
            (af)!!.browserDialer = "1"
            (af)!!.targetStrategy = "UseIP"
            (af)!!.allowInsecure = "0"
            (af)!!.alpn = "h2,http/1.1"
            (af)!!.cipherSuites = "TLS_AES_128_GCM_SHA256"
            (af)!!.curvePreferences = "X25519,secp256r1"
            (af)!!.sessionResumption = "1"
            (af)!!.ech = "QUJDREVG"
            (af)!!.verifyName = "example.com"
            (af)!!.certFingerprint = "AA:BB:CC"
            (af)!!.spiderX = "/spider"
            (af)!!.pqv = "synthetic-pqv"
            (af)!!.mode = "auto"
            (af)!!.serviceName = "svc"
            (af)!!.headerType = "none"
            var advEdited: Profile? = ManualProfile.toEditedProfile(af)
            ok("advanced saves", (advEdited != null))
            if ((advEdited != null)) {
                var back: ManualProfile.Fields? = ManualProfile.fromProfile(advEdited)
                ok("advanced mux round-trip", "8".equals((back)!!.mux))
                ok("advanced dialMode round-trip", "Decoy222.auto.chatgpt.com".equals((back)!!.dialMode))
                ok("advanced alpn round-trip", "h2,http/1.1".equals((back)!!.alpn))
                ok("advanced ech round-trip", "QUJDREVG".equals((back)!!.ech))
                ok("advanced cert round-trip", "AA:BB:CC".equals((back)!!.certFingerprint))
                var cfg: String? = XrayConfig.build(advEdited, XrayConfig.Options())
                ok("advanced mux applied", (cfg)!!.contains("\"multiplex\"") && !(cfg)!!.contains("\"mux\":{"))
                ok("advanced tcpUserTimeout applied", (cfg)!!.contains("tcpUserTimeout"))
                ok("advanced targetStrategy applied", (cfg)!!.contains("UseIP"))
                ok("advanced curve applied", (cfg)!!.contains("curvePreferences"))
                ok("advanced session applied", (cfg)!!.contains("enableSessionResumption"))
                ok("advanced verify applied", (cfg)!!.contains("verifyPeerCertByName"))
                ok("advanced finalMask applied", (cfg)!!.contains("finalmask"))
            }
            // Only last ping kind displayed
            var pingP: Profile? = Profile.parse(((links)!![0])!![1])
            (pingP)!!.pingMs = (500).toLong()
            (pingP)!!.tcpPingMs = (40).toLong()
            (pingP)!!.lastPingKind = "tcp"
            ok("ping shows tcp last", (((pingP)!!.displayedPingMs() == (40).toLong()) && "tcp".equals((pingP)!!.displayedPingKind())))
            (pingP)!!.lastPingKind = "real"
            ok("ping shows real last", ((pingP)!!.displayedPingMs() == (500).toLong()))
            (pingP)!!.tcpPingMs = (-(1)).toLong()
            (pingP)!!.lastPingKind = "tcp"
            ok("ping failed -1", ((pingP)!!.displayedPingMs() == (-(1)).toLong()))
            // Transport/security field matrix.
            ok("matrix-ws-tls", (((ManualProfile.visibleFields("vless", "ws", "tls"))!!.contains("host") && (ManualProfile.visibleFields("vless", "ws", "tls"))!!.contains("sni")) && !((ManualProfile.visibleFields("vless", "ws", "tls"))!!.contains("serviceName"))))
            ok("matrix-grpc-reality", ((((ManualProfile.visibleFields("vless", "grpc", "reality"))!!.contains("serviceName") && (ManualProfile.visibleFields("vless", "grpc", "reality"))!!.contains("publicKeyReality")) && (ManualProfile.visibleFields("vless", "grpc", "reality"))!!.contains("spiderX")) && !((ManualProfile.visibleFields("vless", "grpc", "reality"))!!.contains("host"))))
            ok("matrix-tcp-none", ((ManualProfile.visibleFields("trojan", "tcp", "none"))!!.contains("headerType") && !((ManualProfile.visibleFields("trojan", "tcp", "none"))!!.contains("sni"))))
            ok("matrix-xhttp", ((ManualProfile.visibleFields("vless", "xhttp", "tls"))!!.contains("mode") && (ManualProfile.visibleFields("vless", "xhttp", "tls"))!!.contains("path")))
            ok("matrix-wg-fields", (((ManualProfile.visibleFields("wireguard", "tcp", "tls"))!!.contains("presharedKey") && (ManualProfile.visibleFields("wireguard", "tcp", "tls"))!!.contains("reserved")) && (ManualProfile.visibleFields("wireguard", "tcp", "tls"))!!.contains("remoteDns")))
            ok("matrix-vmess-alterid", ((ManualProfile.visibleFields("vmess", "tcp", "none"))!!.contains("alterId") && !((ManualProfile.visibleFields("vless", "tcp", "none"))!!.contains("alterId"))))
            (System.out)!!.println((((("ManualProfileTest: " + passed) + " passed, ") + failed) + " failed"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
