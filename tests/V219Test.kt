package com.ali.icyng

/** v2.19 chunk tests: Aether endpoint clear, scheduled update,
 *  QR hardening, StoreData schema, port validation, name sanitize. */
open class V219Test {
    companion object {
        internal @JvmField var passed: Int = 0
        internal @JvmField var failed: Int = 0
        internal @JvmStatic fun check(name: String?, cond: Boolean) {
            if (cond) {
                passed++
                (System.out)!!.println(("PASS " + name))
            } else {
                failed++
                (System.out)!!.println(("FAIL " + name))
            }
        }
        @JvmStatic fun main(args: Array<String?>?) {
            // Aether: protocol change clears scanned endpoint + hops
            var f: AetherEditor.Fields? = AetherEditor.Fields()
            (f)!!.protocol = "masque"
            (f)!!.address = "162.159.198.2"
            (f)!!.port = 1701
            (f)!!.outerHop = "1.2.3.4:443"
            (f)!!.innerHop = "5.6.7.8:443"
            check("aether-clear-on-protocol-change", (((((AetherEditor.clearEndpointOnProtocolChange(f, "wg") && ((f)!!.address)!!.isEmpty()) && ((f)!!.port == 0)) && ((f)!!.outerHop)!!.isEmpty()) && ((f)!!.innerHop)!!.isEmpty()) && "wg".equals((f)!!.protocol)))
            (f)!!.address = "9.9.9.9"
            (f)!!.port = 4443
            check("aether-same-protocol-keeps-endpoint", (!(AetherEditor.clearEndpointOnProtocolChange(f, "wg")) && "9.9.9.9".equals((f)!!.address)))
            // Scheduled update due logic
            check("update-manual-only", !(Updater.isDue((0).toLong(), (100000).toLong(), (0).toLong())))
            check("update-never-checked-due", Updater.isDue((0).toLong(), (100000).toLong(), (24).toLong()))
            check("update-not-due", !(Updater.isDue((100000).toLong(), ((100000 + 3600000)).toLong(), (24).toLong())))
            check("update-due", Updater.isDue((100000).toLong(), (100000 + (24L * 3600000)), (24).toLong()))
            // QR hardening
            check("qr-null", (QrDecode.decodeFrame(null, 10, 10))!!.isEmpty())
            check("qr-bad-dims", (QrDecode.decodeFrame(ByteArray(10), 100, 100))!!.isEmpty())
            check("qr-overflow-dims", ((QrDecode.rotate90(ByteArray(16), 100000, 100000))!!.size == 0))
            check("qr-camera-nan", (QrDecode.pickMainCamera(floatArrayOf((java.lang.Float.NaN)!!, (java.lang.Float.POSITIVE_INFINITY)!!, 4.4f)) == 2))
            check("qr-camera-null", (QrDecode.pickMainCamera(null) == -(1)))
            // StoreData future version refused, not downgraded
            var fut: StoreData.Data? = StoreData.decode("{\"version\":99,\"profiles\":[]}")
            check("storedata-future-version", ((fut)!!.futureVersion && ((fut)!!.profiles)!!.isEmpty()))
            // Edited full fields win over stale rawLink
            var blob: String? = ((((("{\"version\":2,\"profiles\":[{" + "\"link\":\"vless://00000000-0000-0000-0000-000000000000@old.example.com:443#old\",") + "\"name\":\"edited\",\"protocol\":\"vless\",") + "\"address\":\"new.example.com\",\"port\":8443,") + "\"credential\":\"00000000-0000-0000-0000-000000000000\",") + "\"params\":{\"encryption\":\"none\"}}]}")
            var d: StoreData.Data? = StoreData.decode(blob)
            check("storedata-full-fields-win", (((((d)!!.profiles)!!.size == 1) && "new.example.com".equals((((d)!!.profiles)!!.`get`(0))!!.address)) && ((((d)!!.profiles)!!.`get`(0))!!.port == 8443)))
            // Duplicate ids deduped + counted
            var dup: String? = (("{\"version\":2,\"profiles\":[" + "{\"link\":\"socks5://u:p@a.example.com:1080#a\"},") + "{\"link\":\"socks5://u:p@a.example.com:1080#a\"}]}")
            var dd: StoreData.Data? = StoreData.decode(dup)
            check("storedata-dedupe-counted", ((((dd)!!.profiles)!!.size == 1) && ((dd)!!.droppedRecords >= 1)))
            // Port validation: collision + LAN auth
            var o: XrayConfig.Options? = XrayConfig.Options()
            (o)!!.socksPort = 10808
            (o)!!.httpPort = 10808
            var collision: Boolean = false
            try {
                XrayConfig.validatePorts(o)
            } catch (e: IllegalArgumentException) {
                collision = true
            }
            check("xray-port-collision", collision)
            var o2: XrayConfig.Options? = XrayConfig.Options()
            (o2)!!.sniffingEnabled = false
            (o2)!!.fakeDns = false
            // fakeDNS would force sniffing on
            var cfg: String? = XrayConfig.build(Profile.parse("socks5://u:p@a.example.com:1080#a"), o2)
            check("xray-sniffing-off-obeyed", (cfg)!!.contains("\"sniffing\":{\"enabled\":false"))
            // Name sanitize: bidi/control stripped, capped
            var dirty: String? = ("ab‮cd\u0007" + "x".repeat(300))
            var clean: String? = Profile.sanitizeName(dirty)
            check("name-sanitize", (((clean)!!.startsWith("abcd") && ((clean)!!.length <= 128)) && ((clean)!!.indexOf('‮') < 0)))
            // Duplicate conflicting query param: first wins + marker
            var p: Profile? = Profile.parse(("vless://00000000-0000-0000-0000-000000000000@a.example.com:443" + "?encryption=none&encryption=mlkem#n"))
            check("dup-param-first-wins", (((p != null) && "none".equals((p)!!.`param`("encryption"))) && "encryption".equals((p)!!.`param`("_dup_param"))))
            // Iranian sites direct by default (owner): default Options carry
            // geosite:category-ir + domain:.ir + geoip:ir direct rules, and
            // they appear before the final proxy rule.
            var oIran: XrayConfig.Options? = XrayConfig.Options()
            check("iran-direct-default-on", (oIran)!!.iranBypass)
            var cfg2: String? = XrayConfig.build(Profile.parse("vless://00000000-0000-0000-0000-000000000000@a.example.com:443?encryption=none#n"), oIran)
            var irIdx: Int = (cfg2)!!.indexOf("geosite:category-ir")
            check("iran-direct-rules-present", (((irIdx >= 0) && (cfg2)!!.contains("domain:.ir")) && (cfg2)!!.contains("geoip:ir")))
            check("iran-direct-before-final-proxy", ((irIdx >= 0) && (irIdx < (cfg2)!!.lastIndexOf("\"outboundTag\":\"proxy\""))))
            // RFC 7748 Alice vector + length/all-zero guards
            var alicePriv: ByteArray? = hexBytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
            check("x25519-rfc7748-alice", "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a".equals(hexString((X25519.fromPrivate(alicePriv))!!.publicKey)))
            var threw: Boolean = false
            try {
                X25519.scalarMult(ByteArray(31), ByteArray(32))
            } catch (e: IllegalArgumentException) {
                threw = true
            }
            check("x25519-short-scalar-rejected", threw)
            threw = false
            try {
                X25519.scalarMult(alicePriv, ByteArray(32))
            } catch (e: IllegalArgumentException) {
                threw = true
            }
            check("x25519-all-zero-u-rejected", threw)
            check("tun-mtu-default-1500", (XrayConfig.Options().mtu == 1500))
            // Handshake combo auto-corrected (owner screenshot error)
            var hf: AetherEditor.Fields? = AetherEditor.Fields()
            (hf)!!.handshakePsiphon = true
            (hf)!!.protocol = "wg"
            (hf)!!.transport = "h2"
            (hf)!!.psiphon = "reverse"
            (hf)!!.ipVersion = "v6"
            check("handshake-combo-normalized", ((((AetherEditor.normalizeHandshakeCombo(hf) && ((hf)!!.protocol)!!.equals("masque")) && ((hf)!!.transport)!!.equals("h3")) && ((hf)!!.psiphon)!!.equals("chain")) && ((hf)!!.ipVersion)!!.equals("both")))
            var hf2: AetherEditor.Fields? = AetherEditor.Fields()
            (hf2)!!.handshakePsiphon = false
            (hf2)!!.protocol = "wg"
            check("handshake-off-untouched", (!(AetherEditor.normalizeHandshakeCombo(hf2)) && ((hf2)!!.protocol)!!.equals("wg")))
            (System.out)!!.println(((("RESULT passed=" + passed) + " failed=") + failed))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
        internal @JvmStatic fun hexBytes(s: String?): ByteArray? {
            var `out`: ByteArray? = ByteArray(((s)!!.length / 2))
            var i____loop1: Int = 0
            __loop1@ while ((i____loop1 < (out)!!.size)) {
                (`out`)!![i____loop1] = (((java.lang.Integer.parseInt((s)!!.substring((i____loop1 * 2), ((i____loop1 * 2) + 2)), 16)) as Number?)!!).toByte()
                i____loop1++
            }
            return `out`
        }
        internal @JvmStatic fun hexString(b: ByteArray?): String? {
            var sb: StringBuilder? = StringBuilder()
            __loop2@ for (x in (b)!!) {
                (sb)!!.append(java.lang.String.format("%02x", x))
            }
            return (sb)!!.toString()
        }
    }
}
